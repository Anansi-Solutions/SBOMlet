/**
 * The write-free pipeline core shared by generate and check: buildOutputs renders everything in
 * memory and never writes; runGenerate holds the only writeFileSync calls, so check can never
 * overwrite the files it gates on.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, relative } from "node:path";

import { assertSyftSbomSize, DOCKER_SBOM_FORMAT_VERSION } from "../collectors/dockerOs";
import { assessPackages } from "../enrich/assess";
import { enrichUnknowns } from "../enrich/enrich";
import { type IntensiveOptions } from "../enrich/scancode";
import {
  assertDependencyGraphCoverage,
  targetsWithDependencyGraph,
} from "../merge/dependencyGraphs";
import { mergeSbomsWithIntake, type CollectedSbom, type SbomIntake } from "../merge/merge";
import {
  parseClarificationsAt,
  withImportedClarifications,
} from "../policy/parse/clarificationsFile";
import { crossValidatePolicy } from "../policy/engine/crossValidate";
import {
  asRelativePath,
  asTargetIdentity,
  compareCodeUnits,
  DOCKER_IDENTITY_PREFIX,
  toSortedDependenciesJson,
  type CanonicalDependencies,
  type EvaluatedDependencies,
  type Purl,
  type RelativePath,
  type TargetIdentity,
  type Verdict,
} from "../model/dependencies";
import { annotateFindings } from "../normalize/normalize";
import { BUILTIN_OVERRIDES } from "../policy/engine/builtinOverrides";
import { acceptedContainerNotices, evaluate } from "../policy/engine/evaluate";
import { acceptedSystemCopyleft, systemCopyleftSummaries } from "../policy/engine/systemCopyleft";
import { parsePolicy } from "../policy/parse/parse";
import {
  resolveTargetProfile,
  suppressionOverlapNotices,
  unusedWorkspaceTargetWarnings,
} from "../policy/engine/target";
import { alignTables } from "../render/alignTables";
import { renderCyclonedx } from "../render/cyclonedx";
import { renderMarkdown, type PolicyView, type TargetProfileSummary } from "../render/markdown";
import { renderNotices } from "../render/notices";
import { globToRegExp } from "../targets/discover";
import { applyContainerScopes } from "./containerScope";
import { inventoryIntakeWarning } from "./coverage";
import { resolveContained, resolveFrom } from "./paths";
import { sanitizeForLog, writePolicySummary } from "./summary";
import { collectTargets } from "./targets";
import type { GenerateOptions } from "./options";
import type { Policy } from "../policy/schema";
import type { TargetProfile } from "../policy/compat";

/**
 * The default directory for tool-generated committed artifacts - the enrichment
 * cache and the Docker OS SBOM. It resolves against the SCANNED repo (--repo-root;
 * --base-dir only in single-target mode), so the generated state binds to the repo being scanned,
 * never the invocation dir: the CLI, in-process callers, and the GitHub Action all read the same
 * committed files. A policy `[cache] dir` overrides the subdirectory (validated repo-relative, so
 * it can never escape); the anchor stays the repo root. Collecting the artifacts in one hidden dir
 * - instead of scattering dotfiles across the repo root - is the whole point of the [cache] table.
 */
export const DEFAULT_CACHE_DIR = ".sbomlet.cache";

/** The enrichment cache filename inside the resolved cache dir. */
export const ENRICHMENT_CACHE_FILE = "licenses.cache.json";

/**
 * The dedicated ScanCode analysis memo filename inside the resolved cache dir : a COMMITTED cache
 * with a lifecycle separate from the registry enrichment cache - the intensive ScanCode lane
 * results live here, not in {@link ENRICHMENT_CACHE_FILE}, so the two caches version and invalidate
 * independently. Resolved via the same {@link cacheDir}, so a policy `[cache]
 * dir` steers both to the same directory.
 */
export const SCANCODE_CACHE_FILE = "scancode.cache.json";

/**
 * The committed docker image SBOM filename inside the cache dir: a deterministic emitter's output,
 * committed and consumed as a scope:"os" merge input, never scanned per-run. A missing file means
 * no os entries - no docker, no syft, fully offline. The generate-docker-sbom subcommand populates
 * it by building or pulling a real image and scanning its full contents; generate and check read
 * the same committed bytes.
 */
export const DOCKER_SBOM_FILE = "docker.sbom.json";

/**
 * The filename this tool wrote before the docker.sbom.json rename. Never read as an input: its
 * presence without the current file means the repo predates the rename, and proceeding would
 * silently drop the docker inventory it holds, so the reader fails loudly and names the remedy
 * instead.
 */
export const LEGACY_DOCKER_SBOM_FILE = "docker-os.sbom.json";

/**
 * Everything buildOutputs renders in memory, plus the data check needs to gate on. Optional keys
 * are present only when their input was configured (cyclonedxPath) or loaded (policy), via
 * conditional spread - "absent" stays observable, never undefined-but-present.
 */
export interface BuiltOutputs {
  /** Rendered THIRD_PARTY_LICENSES.md - renderer-owned bytes. */
  licensesMd: string;
  /** Rendered THIRD_PARTY_NOTICES.md companion - always built. */
  noticesMd: string;
  /** CycloneDX 1.6 export - present only when cyclonedxPath is set. */
  cyclonedxJson?: string;
  /**
   * Sorted-key dump JSON: the EvaluatedDependencies (findings + verdicts) on a policy run, the
   * annotated model otherwise.
   */
  dumpJson: string;
  /** Verdict stream - present ONLY when a policy was loaded. */
  verdicts?: Verdict[];
  /** The parsed policy - present ONLY when policyPath was given. */
  policy?: Policy;
  /** Merged package count, for the generate progress line. */
  packageCount: number;
  /** The annotated, container-rescoped model every surface downstream reads. */
  model: CanonicalDependencies;
  /** Positions in the combined clarify list that decided something, for unused-entry accounting. */
  usedClarifyIndices: ReadonlySet<number>;
  /**
   * Purls of unknowns the enrichment stage could not satisfy from the committed cache in check mode
   * (no entry, no fetch allowed). Empty in generate mode (generate fetches on a miss). check maps
   * these to stale (exit 2).
   */
  staleUnknowns: Purl[];
}

/**
 * The docker SBOM formats this version reads: 2, a file with no `formatVersion` (or `2`) whose rows
 * carry one `licenses` array shared by every member image, and the current per-image format.
 */
type SidecarFormat = 2 | typeof DOCKER_SBOM_FORMAT_VERSION;

/** A sidecar component narrowed to its attribution. */
interface AttributedSidecarComponent {
  /** The committed row without `licensesByImage`: what the merge reads. */
  row: Record<string, unknown>;
  /** The non-empty string images the row was found in. */
  images: string[];
  /** Each member image's own claims; undefined for a format-2 row. */
  claimsByImage: ReadonlyMap<string, unknown[]> | undefined;
}

/** A narrowed sidecar: the parsed doc plus typed components and images. */
interface AttributedSidecar {
  doc: Record<string, unknown>;
  components: AttributedSidecarComponent[];
  images: ReadonlyArray<{ image: string; source: string }>;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

/**
 * dockerImages → unique {image, source} entries, or undefined on any flaw: a non-array, a
 * non-object entry, a missing/empty image or source, or a duplicate image name (which would make a
 * membership's source ambiguous).
 */
function narrowSidecarImages(value: unknown): Array<{ image: string; source: string }> | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }

  const entries: Array<{ image: string; source: string }> = [];
  const seen = new Set<string>();

  for (const raw of value) {
    if (typeof raw !== "object" || raw === null) {
      return undefined;
    }

    const { image, source } = raw as { image?: unknown; source?: unknown };

    if (!isNonEmptyString(image) || !isNonEmptyString(source)) {
      return undefined;
    }

    if (seen.has(image)) {
      return undefined;
    }

    seen.add(image);
    entries.push({ image, source });
  }

  return entries;
}

/**
 * A row's `images` → its memberships, or undefined when missing, empty, repeating an image, or
 * naming anything but an image listed in dockerImages. An EMPTY membership is a flaw too - it would
 * drop the component from every fan-out input, and dropped inventory is the one failure this reader
 * must never allow.
 */
function narrowMemberships(value: unknown, listed: ReadonlySet<string>): string[] | undefined {
  if (!Array.isArray(value) || value.length === 0) {
    return undefined;
  }

  const memberships: string[] = [];

  for (const entry of value) {
    if (!isNonEmptyString(entry) || !listed.has(entry) || memberships.includes(entry)) {
      return undefined;
    }

    memberships.push(entry);
  }

  return memberships;
}

/**
 * A format-3 row's `licensesByImage` → its per-image claims, or undefined unless it is an object
 * keyed by exactly the row's images, each holding an array.
 */
function narrowClaimsByImage(
  value: unknown,
  images: readonly string[],
): Map<string, unknown[]> | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }

  const byImage = value as Record<string, unknown>;
  const keys = Object.keys(byImage);

  if (keys.length !== images.length || !keys.every((key) => images.includes(key))) {
    return undefined;
  }

  const claims = new Map<string, unknown[]>();

  for (const image of images) {
    const licenses = Object.hasOwn(byImage, image) ? byImage[image] : undefined;

    if (!Array.isArray(licenses)) {
      return undefined;
    }

    claims.set(image, licenses);
  }

  return claims;
}

/**
 * One row → its attributed component, or undefined on any flaw: a non-object, bad memberships, or a
 * claims field that does not match the format (a format-2 row carrying `licensesByImage`, a
 * format-3 row carrying a unioned `licenses` or malformed `licensesByImage`).
 */
function narrowSidecarComponent(
  raw: unknown,
  listed: ReadonlySet<string>,
  format: SidecarFormat,
): AttributedSidecarComponent | undefined {
  if (typeof raw !== "object" || raw === null) {
    return undefined;
  }

  const { licensesByImage, ...row } = raw as Record<string, unknown>;
  const images = narrowMemberships(row["images"], listed);

  if (images === undefined) {
    return undefined;
  }

  if (format === 2) {
    return licensesByImage === undefined ? { row, images, claimsByImage: undefined } : undefined;
  }

  const claimsByImage = narrowClaimsByImage(licensesByImage, images);

  if (claimsByImage === undefined || "licenses" in row) {
    return undefined;
  }

  return { row, images, claimsByImage };
}

/** A flawed row as an error names it: its index, plus `"name@version"` when both are strings. */
function sidecarRowLabel(raw: unknown, index: number): string {
  const { name, version } = (typeof raw === "object" && raw !== null ? raw : {}) as {
    name?: unknown;
    version?: unknown;
  };
  const position = `components[${index}]`;

  return typeof name === "string" && typeof version === "string"
    ? `${position} ${JSON.stringify(sanitizeForLog(`${name}@${version}`))}`
    : position;
}

/**
 * components → attributed components, or the label of the first flawed row; undefined when it is
 * not an array.
 */
function narrowSidecarComponents(
  value: unknown,
  listed: ReadonlySet<string>,
  format: SidecarFormat,
): AttributedSidecarComponent[] | { flawedRow: string } | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }

  const components: AttributedSidecarComponent[] = [];

  for (const [index, raw] of value.entries()) {
    const component = narrowSidecarComponent(raw, listed, format);

    if (component === undefined) {
      return { flawedRow: sidecarRowLabel(raw, index) };
    }

    components.push(component);
  }

  return components;
}

/**
 * One image's view of a row: a format-3 row carries that image's own claims as `licenses`; a
 * format-2 row passes through with the one claim set every member image shares.
 */
function componentForImage(
  { row, claimsByImage }: AttributedSidecarComponent,
  image: string,
): Record<string, unknown> {
  return claimsByImage === undefined ? row : { ...row, licenses: claimsByImage.get(image) };
}

/**
 * All-or-nothing narrowing: the typed sidecar when EVERY component and EVERY dockerImages entry
 * narrows cleanly, otherwise the first flawed row's label (undefined for a document-level flaw)
 * - the caller then fails the whole run, never building a partial per-image model.
 */
function narrowAttributedSidecar(
  doc: Record<string, unknown>,
  format: SidecarFormat,
): AttributedSidecar | { flawedRow: string | undefined } {
  const images = narrowSidecarImages(doc["dockerImages"]);

  if (images === undefined) {
    return { flawedRow: undefined };
  }

  const listed = new Set(images.map((entry) => entry.image));
  const components = narrowSidecarComponents(doc["components"], listed, format);

  if (components === undefined) {
    return { flawedRow: undefined };
  }

  return Array.isArray(components) ? { doc, components, images } : components;
}

/** The committed file's format: 2 when `formatVersion` is absent or 2; undefined if unreadable. */
function sidecarFormatOf(formatVersion: unknown): SidecarFormat | undefined {
  if (formatVersion === undefined || formatVersion === 2) {
    return 2;
  }

  return formatVersion === DOCKER_SBOM_FORMAT_VERSION ? DOCKER_SBOM_FORMAT_VERSION : undefined;
}

/**
 * Read the committed docker SBOM as scope:"os" merge inputs, or undefined when it does not exist
 * (the offline cache-miss equivalent - no os entries, never a live scan). The default path is
 * {@link DOCKER_SBOM_FILE} inside the resolved cache `dir` (repo-root-anchored), so the Action
 * - running from its own directory - reads the consumer repo's committed SBOM, not a stray file
 * beside the action; an explicit CLI path overrides it. The file is size-gated before any read (a
 * committed artifact must never balloon a run), then parsed; a non-JSON file throws on JSON.parse
 * - the correct loud failure for a tampered committed artifact.
 *
 * The sidecar FANS OUT to one input per image with targetIdentity "docker:" + source, so a purl
 * shared across images gets one occurrence per image through the untouched mergeSboms - exactly
 * like a package shared across two workspaces. A sidecar missing any attribution (a component
 * without `images`, an image entry without `source`) is malformed and fails the run loudly:
 * silently dropping docker inventory is the one failure this reader must never allow. The fan-out
 * iterates the sidecar's stored order (the emitter sorts dockerImages by image), so repeated reads
 * are byte-identical.
 *
 * @remarks
 * Format 3 hands each image exactly its own claims, so images that disagree reach the merge as a
 * cross-image conflict. A format-2 file (no `formatVersion`, or `2`) is still read: its one claim
 * set per row goes to every member image, so it cannot show such a conflict. The next
 * `generate-docker-sbom` run rewrites it as format 3. Any other `formatVersion` fails the run.
 */
function readCommittedDockerSbom(opts: GenerateOptions, dir: string): CollectedSbom[] | undefined {
  const osSbomPath =
    opts.dockerSbomPath !== undefined
      ? resolveFrom(resolvedRepoRoot(opts) ?? opts.baseDir, opts.dockerSbomPath)
      : resolveFrom(dir, DOCKER_SBOM_FILE);

  if (!existsSync(osSbomPath)) {
    // Not a compatibility read - the legacy file's CONTENT is never used. Its presence without the
    // current file means the repo predates the rename, and returning undefined here would silently
    // drop the docker inventory.
    if (
      opts.dockerSbomPath === undefined &&
      existsSync(resolveFrom(dir, LEGACY_DOCKER_SBOM_FILE))
    ) {
      throw new Error(
        `legacy ${LEGACY_DOCKER_SBOM_FILE} found — re-run the docker scan ` +
          `(task generate DOCKER=1) to write ${DOCKER_SBOM_FILE}, then delete ` +
          `the legacy file`,
      );
    }

    return undefined;
  }

  // Size gate BEFORE read: a committed artifact must never balloon a run.
  assertSyftSbomSize(osSbomPath);
  const parsed: unknown = JSON.parse(readFileSync(osSbomPath, "utf8"));
  const doc =
    typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  const format = sidecarFormatOf(doc["formatVersion"]);

  if (format === undefined) {
    throw new Error(
      `${osSbomPath} has formatVersion ${sanitizeForLog(JSON.stringify(doc["formatVersion"]))}, ` +
        `which this version does not read (it reads 2 and ${DOCKER_SBOM_FORMAT_VERSION}) — ` +
        `re-run the docker scan (task generate DOCKER=1) to regenerate it`,
    );
  }

  const attributed = narrowAttributedSidecar(doc, format);

  if ("flawedRow" in attributed) {
    const where = attributed.flawedRow === undefined ? "" : ` (${attributed.flawedRow})`;

    throw new Error(
      `${osSbomPath} is not a per-image attributed docker SBOM${where} — ` +
        `re-run the docker scan (task generate DOCKER=1) to regenerate it`,
    );
  }

  return attributed.images.map(({ image, source }) => ({
    sbom: {
      ...attributed.doc,
      components: attributed.components
        .filter((component) => component.images.includes(image))
        .map((component) => componentForImage(component, image)),
    },
    targetIdentity: asTargetIdentity(`${DOCKER_IDENTITY_PREFIX}${source}`),
    scope: "os",
  }));
}

/**
 * The policy path as it lands in the committed document's pointer line: repo-root-relative and
 * forward-slash, so the bytes are identical on every checkout and never leak an absolute machine
 * path. (Using the raw --policy value broke determinism when an absolute path was passed - e.g.
 * from the GitHub Action, which must run from its own directory, not the repo root.)
 */
function policyPointerPath(opts: GenerateOptions): RelativePath {
  const policyFile = resolveFrom(opts.baseDir, opts.policyPath!);
  const repoRoot = resolvedRepoRoot(opts);

  if (repoRoot === undefined) {
    return asRelativePath(basename(policyFile));
  }

  return asRelativePath(relative(repoRoot, policyFile).replaceAll("\\", "/"));
}

/** What anchoring a repo-relative path takes: the scanned root, and what it resolves against. */
export type RepoAnchor = Pick<GenerateOptions, "repoRoot" | "baseDir">;

/**
 * The scanned repo's absolute root, or undefined in single-target mode (no --repo-root). Committed
 * artifacts - the cache dir and the policy pointer line - anchor here so they bind to the repo
 * being scanned, not the invocation directory (--base-dir), which diverges for in-process callers
 * and the Action.
 */
function resolvedRepoRoot(opts: RepoAnchor): string | undefined {
  return opts.repoRoot === undefined ? undefined : resolveFrom(opts.baseDir, opts.repoRoot);
}

/**
 * The resolved cache directory: where tool-generated committed artifacts live (the enrichment
 * cache, the Docker OS SBOM). It anchors to the SCANNED repo (--repo-root; --base-dir in
 * single-target mode), so it binds to the repo being scanned, not the invocation dir - which
 * diverges for in-process callers and the GitHub Action. A policy `[cache] dir` overrides the
 * subdirectory (validated repo-relative, so it can never escape); DEFAULT_CACHE_DIR otherwise.
 */
function cacheDir(opts: GenerateOptions, policy: Policy | undefined): string {
  return resolveFrom(
    resolvedRepoRoot(opts) ?? opts.baseDir,
    policy?.cache?.dir ?? DEFAULT_CACHE_DIR,
  );
}

/**
 * Resolve the cache directory for a caller that has NOT already parsed the policy (verify-cache,
 * generate-docker-sbom). Reads the policy file - when given and present - for its `[cache] dir`,
 * then anchors to the scanned repo exactly as the in-process {@link cacheDir} does. A malformed
 * policy throws PolicyError, the same exit-3 config error the gate raises, so the audit never runs
 * against a half-read policy.
 */
export function resolveCacheDir(opts: {
  baseDir?: string;
  repoRoot?: string;
  policyPath?: string;
}): string {
  const repoRoot =
    opts.repoRoot === undefined ? undefined : resolveFrom(opts.baseDir, opts.repoRoot);
  let dirSetting: string | undefined;

  if (opts.policyPath !== undefined) {
    const file = resolveFrom(opts.baseDir, opts.policyPath);

    if (existsSync(file)) {
      dirSetting = parsePolicy(readFileSync(file, "utf8")).cache?.dir;
    }
  }

  return resolveFrom(repoRoot ?? opts.baseDir, dirSetting ?? DEFAULT_CACHE_DIR);
}

/**
 * Where this policy's `clarifications` file lives, or undefined when it declares none. The path
 * anchors to the SCANNED repo - the same anchor the default policy is discovered under - so one
 * text resolves identically from the repository, an in-process caller, and the Action. Both the
 * read and refresh-clarifications' rewrite go through here, so the containment check covers each.
 *
 * @throws Error when the declared path resolves outside the scanned repository.
 */
export function clarificationsFilePath(opts: RepoAnchor, policy: Policy): string | undefined {
  return policy.clarifications === undefined
    ? undefined
    : resolveContained(
        resolvedRepoRoot(opts) ?? opts.baseDir,
        policy.clarifications,
        "clarifications",
      );
}

/**
 * The policy with the entries of its `clarifications` file appended, or the policy unchanged when
 * it declares none. A file that is not there is a config error naming both the policy that declared
 * it and the path searched: a policy must never run as though it had said nothing.
 */
function withClarificationsFile(opts: GenerateOptions, policy: Policy, policyFile: string): Policy {
  const file = clarificationsFilePath(opts, policy);

  if (file === undefined) {
    return policy;
  }

  let text: string;

  try {
    text = readFileSync(file, "utf8");
  } catch {
    throw new Error(
      `clarifications file is missing or unreadable: ${policyFile} declares ` +
        `clarifications = "${policy.clarifications}", expected ${file}`,
    );
  }

  return withImportedClarifications(policy, parseClarificationsAt(file, text));
}

/**
 * The committed enrichment cache path: {@link ENRICHMENT_CACHE_FILE} inside the cache `dir`, unless
 * --enrichment-cache overrides it (resolved against the repo root, as before). check reads it
 * offline; generate may write it on a miss.
 */
function enrichmentCachePath(opts: GenerateOptions, dir: string): string {
  return opts.enrichmentCachePath !== undefined
    ? resolveFrom(resolvedRepoRoot(opts) ?? opts.baseDir, opts.enrichmentCachePath)
    : resolveFrom(dir, ENRICHMENT_CACHE_FILE);
}

/**
 * The committed ScanCode memo path: {@link SCANCODE_CACHE_FILE} inside the cache `dir`, unless
 * --scancode-cache overrides it (resolved against the repo root, symmetric with the enrichment
 * cache path). Exported for direct testing and for the ScanCode replay stage - buildOutputs threads
 * it into assessPackages.
 */
export function scancodeCachePath(opts: GenerateOptions, dir: string): string {
  return opts.scancodeCachePath !== undefined
    ? resolveFrom(resolvedRepoRoot(opts) ?? opts.baseDir, opts.scancodeCachePath)
    : resolveFrom(dir, SCANCODE_CACHE_FILE);
}

/**
 * Construct {@link IntensiveOptions} for the enrichUnknowns call - ONLY when mode is "generate" AND
 * opts.intensive is true - an opt-in boundary: check never reaches this function with mode
 * "generate" (runCheck forces "check"), and a default generate call has opts.intensive absent, so
 * the common case returns undefined and the intensive lane is never even
 * constructed, let alone invoked. targetDirs comes from the SAME collect loop
 * this run already walked - never a fresh discovery - so the assessment scan's candidate roots can
 * never drift from what generate actually scanned.
 */
function intensiveOptionsFor(
  mode: "generate" | "check",
  opts: GenerateOptions,
  targetDirs: string[],
): IntensiveOptions | undefined {
  if (mode !== "generate" || opts.intensive !== true) {
    return undefined;
  }

  return {
    targetDirs,
    ...(opts.packageTimeoutMs !== undefined ? { timeoutMs: opts.packageTimeoutMs } : {}),
  };
}

/**
 * The analyzed container SOURCES - the bare repo-relative identity of every docker:<source>
 * occurrence target carried by ANY package, deduped. The bare form (prefix stripped) is what a
 * `[[docker.development]]` glob matches against, mirroring `[docker].ignore`'s own bare-source
 * patterns. Occurrence-keyed, not scope-keyed: this runs BEFORE {@link applyContainerScopes}
 * re-keys application-ecosystem container packages to scope "app", and it must not lose an app-only
 * container just because its packages already carry the gating scope.
 */
function analyzedContainerSources(model: CanonicalDependencies): ReadonlySet<string> {
  const sources = new Set<string>();

  for (const pkg of model.packages) {
    for (const occurrence of pkg.occurrences) {
      if (!occurrence.target.startsWith(DOCKER_IDENTITY_PREFIX)) {
        continue;
      }

      sources.add(occurrence.target.slice(DOCKER_IDENTITY_PREFIX.length));
    }
  }

  return sources;
}

/**
 * Resolve PolicyView.developmentContainers: match each policy `[[docker.development]]` glob against
 * the analyzed container sources via {@link globToRegExp} - the SAME matcher `[docker].ignore`
 * uses, never a new dialect. Two patterns matching the same container fold into one entry (a Set),
 * so resolution is idempotent regardless of overlapping globs. Absent [docker] table or an empty
 * `development` array yields an empty set, the conservative default (every container reads
 * "production").
 *
 * A pattern matching NO analyzed container source is a dead entry - most likely a mistyped source
 * path - and prints one stderr warning naming it, mirroring the unused scoped-rule posture. The
 * check reuses the SAME per-pattern match loop that resolves classification, so a pattern can never
 * be dead here and classifying above (one matcher, one truth). Placement-only: this never touches
 * verdicts or the exit code.
 */
function resolveDevelopmentContainers(
  model: CanonicalDependencies,
  policy: Policy | undefined,
): ReadonlySet<string> {
  const entries = policy?.docker?.development ?? [];

  if (entries.length === 0) {
    return new Set();
  }

  const sources = analyzedContainerSources(model);
  const resolved = new Set<string>();

  for (const entry of entries) {
    const matcher = globToRegExp(entry.source);
    let matched = false;

    for (const source of sources) {
      if (matcher.test(source)) {
        resolved.add(`${DOCKER_IDENTITY_PREFIX}${source}`);
        matched = true;
      }
    }

    if (!matched) {
      process.stderr.write(
        `policy: [[docker.development]] "${sanitizeForLog(entry.source)}" ` +
          `matches no analyzed container image\n`,
      );
    }
  }

  return resolved;
}

/**
 * Target-lane adoption/shadowing hygiene (policy/target.ts's two pure builders) - printed alongside
 * the policy summary, policy runs only. Every value is policy- or SBOM-derived, so it routes
 * through sanitizeForLog exactly like writePolicySummary's own lines. Split out of buildOutputs to
 * keep it within the complexity budget.
 */
function writeTargetHygieneNotices(model: CanonicalDependencies, policy: Policy): void {
  for (const message of unusedWorkspaceTargetWarnings(model, policy)) {
    process.stderr.write(`policy warning: ${sanitizeForLog(message)}\n`);
  }

  for (const message of suppressionOverlapNotices(policy)) {
    process.stderr.write(`policy: ${sanitizeForLog(message)}\n`);
  }
}

/**
 * Project policy.target into the header lines' resolved-profile summary (PolicyView.targetProfile):
 * the complete project-level profile when declared, plus every [[target.workspace]] override
 * resolved to ITS OWN complete profile via resolveTargetProfile(entry.path, policy) - reusing the
 * exact per-occurrence resolution the target lane itself applies (path-as-its-own-target always
 * resolves to that entry, never a broader ancestor, so this is never a second, drift-prone merge of
 * the network/distribution inheritance), sorted by path for determinism. Undefined absent [target]
 * - the generated header lines then stay off entirely, so a no-target policy renders unchanged.
 */
function targetProfileSummaryOf(policy: Policy): TargetProfileSummary | undefined {
  const target = policy.target;

  if (target === undefined) {
    return undefined;
  }

  const workspaces = target.workspaces
    .map((entry) => {
      const profile = resolveTargetProfile(asTargetIdentity(entry.path), policy);

      return profile === undefined ? undefined : { path: entry.path, profile };
    })
    .filter((entry): entry is { path: string; profile: TargetProfile } => entry !== undefined)
    .sort((a, b) => compareCodeUnits(a.path, b.path));

  return {
    ...(target.profile !== undefined ? { project: target.profile } : {}),
    workspaces,
  };
}

/**
 * Project the PolicyView the document renderer consumes. The policy pointer path is
 * repo-root-relative (policyPointerPath) so the committed bytes stay stable across platforms. The
 * author-supplied [document] title + preamble, and the resolved target-profile summary, flow into
 * the licenses-document renderer only (never the notices companion), via conditional spread so
 * "absent" stays observable.
 */
function projectPolicyView(
  policy: Policy,
  policyPath: RelativePath,
  model: CanonicalDependencies,
  verdicts: ReadonlyArray<Verdict>,
  developmentContainers: ReadonlySet<string>,
): PolicyView {
  const targetProfile = targetProfileSummaryOf(policy);

  return {
    policyPath,
    suppressedWorkspaces: policy.suppressedWorkspaces,
    verdicts,
    developmentContainers,
    acceptedContainerNotices: acceptedContainerNotices(model, policy, verdicts),
    systemCopyleftSummaries: systemCopyleftSummaries(model, policy, verdicts),
    acceptedSystemCopyleft: acceptedSystemCopyleft(model, policy, verdicts),
    ...(policy.document !== undefined ? { document: policy.document } : {}),
    ...(targetProfile !== undefined ? { targetProfile } : {}),
  };
}

/**
 * The write-free pipeline core shared by generate and check: validate policy (when given) ->
 * resolve/discover targets -> per-target dispatch+scan -> one merged model -> unconditional
 * annotation -> evaluate + stderr summary (when a policy is loaded) -> render every configured
 * output in memory. This
 * function never calls writeFileSync - generate writes the returned strings,
 * check byte-compares them against the committed files, so check can never overwrite the files it
 * is gating on.
 */
/**
 * The targets whose collector lane derives a dependency graph, established once the model exists
 * and before anything reads it.
 *
 * @throws Error when a target whose lane derives a graph arrived without one - the config-error
 * exit path, taken here because it would otherwise surface as a wall of misleading verdicts.
 */
function checkedDependencyGraphTargets(
  model: CanonicalDependencies,
  inputs: ReadonlyArray<CollectedSbom>,
): ReadonlySet<TargetIdentity> {
  const targets = targetsWithDependencyGraph(inputs);

  assertDependencyGraphCoverage(model, targets);
  return targets;
}

/**
 * Print, per merge input, the counted-vs-inventoried gap, the purls the merge minted, and the
 * components it skipped, so a component the merge cannot identify is reported rather than silently
 * missing from the inventory.
 */
function reportInventoryIntake(
  inputs: ReadonlyArray<CollectedSbom>,
  intake: ReadonlyArray<SbomIntake>,
  log: (line: string) => void,
): void {
  for (const [index, input] of inputs.entries()) {
    const inputIntake = intake[index];
    const warning =
      inputIntake === undefined ? undefined : inventoryIntakeWarning(input.sbom, inputIntake);

    if (warning !== undefined) {
      log(warning);
    }
  }
}

export async function buildOutputs(opts: GenerateOptions): Promise<BuiltOutputs> {
  // Load + validate the policy before any target resolution or scan: an invalid policy must abort
  // through the exit-3 config-error path immediately, never after minutes of scanning. TomlError
  // (caret-annotated syntax message) and PolicyError (aggregated table-path problems) propagate
  // verbatim to main()'s catch → fail().
  let policy: Policy | undefined;

  if (opts.policyPath !== undefined) {
    // Read from the base-dir-resolved path and name the resolved absolute path on failure - a
    // relative path in the error would read as repo-root-relative while the file was searched
    // elsewhere.
    const policyFile = resolveFrom(opts.baseDir, opts.policyPath);
    let policyText: string;

    try {
      policyText = readFileSync(policyFile, "utf8");
    } catch {
      // ENOENT and friends → the target.ts error idiom naming the path.
      throw new Error(`policy file is missing or unreadable: expected ${policyFile}`);
    }

    policy = withClarificationsFile(opts, parsePolicy(policyText), policyFile);
  }

  // The committed-artifact directory (the enrichment cache + Docker OS SBOM), resolved once from
  // the parsed policy's `[cache] dir` (or the default) so the cache read and the Docker-SBOM read
  // below agree on one location.
  const dir = cacheDir(opts, policy);

  // The collect loop owns the per-target stderr lines; the sink is provided here so the pipeline
  // stays the single place wiring stderr.
  const log = (line: string): void => {
    process.stderr.write(`${line}\n`);
  };
  const { inputs, targetDirs } = await collectTargets(opts, log);

  // Thread the committed docker SBOM into the merge when it exists - one scope:"os" input per
  // attributed image. A missing file is the offline cache-miss equivalent - no os entries, no
  // docker, no syft.
  const osInputs = readCommittedDockerSbom(opts, dir);

  if (osInputs !== undefined) {
    inputs.push(...osInputs);
  }

  // One merged model from all targets: shared packages appear once with every consumer in their
  // occurrences.
  const { model, intake } = mergeSbomsWithIntake(inputs);

  reportInventoryIntake(inputs, intake, log);

  const graphTargets = checkedDependencyGraphTargets(model, inputs);

  // ENRICH stage - runs BEFORE annotate so an appended source:"registry" claim flows through the
  // SAME normalizeRaw as a generator claim (one SPDX path), and clarify > registry > generator
  // precedence holds for free. generate may fetch on a cache miss and write the committed cache;
  // check NEVER fetches or writes - a miss-needing-enrichment surfaces as a stale unknown (exit 2).
  const mode = opts.mode ?? "check";
  const intensive = intensiveOptionsFor(mode, opts, targetDirs);
  const { model: enriched, staleUnknowns } = await enrichUnknowns(model, {
    mode,
    cachePath: enrichmentCachePath(opts, dir),
    verbose: opts.verbose,
  });

  // ScanCode ASSESSMENT stage - a peer stage, not a subordinate lane inside enrichUnknowns. It runs
  // AFTER registry enrichment so that, for each package, both the quick-check answer and the
  // in-depth answer exist: the registry lane keeps its own cache/negative semantics untouched, and
  // conflicts stay detectable downstream. It replays the committed ScanCode memo for EVERY package
  // in both modes and, under generate --intensive only, analyzes the full package set. Consciously
  // accepted: a package whose ONLY answer is a memoized ScanCode claim is still registry-fetched on
  // the next generate (it is zero-claim entering this stage) - desired, because both assessments
  // must exist for a disagreement to surface.
  const { model: assessed } = await assessPackages(enriched, {
    mode,
    memoPath: scancodeCachePath(opts, dir),
    verbose: opts.verbose,
    ...(intensive !== undefined ? { intensive } : {}),
  });

  // Normalization runs unconditionally: annotateFindings with an empty clarify list when no policy
  // is loaded, so the License column shows normalized expressions and the notices appendix can
  // decompose them without --policy. The no-policy dump equals the annotated model. The shipped
  // tool-level BUILTIN_OVERRIDES set is always threaded in: it is imported config (pure - no I/O in
  // the engine), staleness-guarded, and project [[clarify]] wins over it on conflict.
  const { model: annotated, usedClarifyIndices } = annotateFindings(
    assessed,
    policy?.clarify ?? [],
    BUILTIN_OVERRIDES,
  );

  // The container re-scope transform: resolve the development-container set ONCE - from the
  // still-"os"-scoped annotated model, so an app-only container is never lost - and feed the SAME
  // set to the scope transform AND the render classification below (one resolution, two consumers).
  // Runs unconditionally (even without a policy): the transform only ever NARROWS which packages
  // carry the gating "app" scope, so the annotated model stays the honest one everywhere
  // downstream, dump-model included.
  const developmentContainers = resolveDevelopmentContainers(annotated, policy);
  const scoped = applyContainerScopes(annotated, developmentContainers);

  // Policy stage: pure engine calls - evaluate verdicts, surface the summary on stderr, and project
  // the PolicyView for the document renderer. Policy-authored strings reaching the .md route
  // through escapeCell inside the renderers.
  let verdicts: Verdict[] | undefined;
  let policyView: PolicyView | undefined;

  if (policy !== undefined && opts.policyPath !== undefined) {
    // Everything about a [[compatible]] entry the scan can contradict, checked against the model
    // the engine is about to read rather than the merged one. Scope is the difference: the docker
    // collector stamps every component "os", and the transform above is what decides which of them
    // an "os-package-unmodified" entry may legitimately describe.
    crossValidatePolicy(scoped, policy, graphTargets);
    verdicts = evaluate(scoped, policy, graphTargets);
    writePolicySummary(policy, scoped, verdicts, usedClarifyIndices);
    writeTargetHygieneNotices(scoped, policy);
    policyView = projectPolicyView(
      policy,
      policyPointerPath(opts),
      scoped,
      verdicts,
      developmentContainers,
    );
  }

  // Dump surface: with a policy run the dump is the EvaluatedDependencies (findings + verdicts);
  // without one it is the re-scoped model.
  const evaluated: EvaluatedDependencies | undefined =
    verdicts === undefined ? undefined : { packages: scoped.packages, verdicts };
  const dumpJson = toSortedDependenciesJson(evaluated ?? scoped);

  return {
    licensesMd: alignTables(renderMarkdown(scoped, policyView)),
    noticesMd: renderNotices(scoped),
    ...(opts.cyclonedxPath !== undefined
      ? { cyclonedxJson: renderCyclonedx(scoped, verdicts, developmentContainers) }
      : {}),
    dumpJson,
    ...(verdicts !== undefined ? { verdicts } : {}),
    ...(policy !== undefined ? { policy } : {}),
    packageCount: scoped.packages.length,
    model: scoped,
    usedClarifyIndices,
    staleUnknowns,
  };
}

/**
 * generate = buildOutputs + the only writeFileSync calls in the cli/pipeline/gate trio: the
 * licenses document, the notices companion (always), the CycloneDX export when configured, and the
 * optional dump-model JSON, each written verbatim with one "wrote" stderr line per rendered
 * document. Returns the rendered licenses markdown so tests can reuse it directly (the e2e
 * double-generate test compares two returned strings byte-for-byte).
 */
export async function runGenerate(opts: GenerateOptions): Promise<string> {
  // generate is the only mode allowed to fetch + write the enrichment cache.
  const outputs = await buildOutputs({ ...opts, mode: "generate" });

  // Every write path anchors to --base-dir: the stderr "wrote" lines name the resolved paths so the
  // user sees where the files landed.
  if (opts.dumpModelPath !== undefined) {
    // Sorted-key JSON debug surface for golden-file tests.
    writeFileSync(resolveFrom(opts.baseDir, opts.dumpModelPath), outputs.dumpJson);
  }

  // Write the exact rendered strings - the renderers own the bytes.
  const outputPath = resolveFrom(opts.baseDir, opts.outputPath);

  writeFileSync(outputPath, outputs.licensesMd);
  process.stderr.write(`wrote ${sanitizeForLog(outputPath)} (${outputs.packageCount} packages)\n`);
  const noticesPath = resolveFrom(opts.baseDir, opts.noticesPath);

  writeFileSync(noticesPath, outputs.noticesMd);
  process.stderr.write(`wrote ${sanitizeForLog(noticesPath)}\n`);
  if (opts.cyclonedxPath !== undefined && outputs.cyclonedxJson !== undefined) {
    const cyclonedxPath = resolveFrom(opts.baseDir, opts.cyclonedxPath);

    writeFileSync(cyclonedxPath, outputs.cyclonedxJson);
    process.stderr.write(`wrote ${sanitizeForLog(cyclonedxPath)}\n`);
  }

  return outputs.licensesMd;
}
