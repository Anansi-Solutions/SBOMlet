/**
 * syft Docker OS-package collector - a HYBRID of the cdxgen adapter (exec + version pin +
 * specVersion assert) and the terraform collector (minimal deterministic CycloneDX re-emit + size
 * gate). It is GENERATE-ONLY and is NOT a registry Collector: `gate/check.ts` runs collectTargets
 * on the check path, so a registered collector would force a docker daemon onto every CI check. Its
 * committed SBOM is consumed as a merge INPUT by the pipeline, never discovered per-run.
 *
 * Why syft: a comparison spike measured syft filling 96.7% dpkg + 100% apk licenses where cdxgen
 * `-t docker` fills 0% dpkg - and OS-package + license extraction across BOTH dpkg and apk is the
 * hard part of this collector.
 *
 * Flow per image (ONE posture - every scan reads the image's FULL contents):
 *  1. Probe local presence with `docker inspect`; if the image is absent (nonzero exit)
 *     `docker pull` it first. A locally present ref is scanned as-is and never re-pulled, so a
 *     stale local tag is never silently refreshed and the network is never raced into the
 *     determinism contract.
 *  2. `syft <image> -o cyclonedx-json=<tmp>` via execTool (argv array ONLY - the image ref is an
 *     operand, never a shell string: command injection is impossible by construction).
 *  3. assertSyftSbomSize stat-gates the output before any read (DoS bound), then parse and assert
 *     specVersion === "1.6" (pin verification).
 *  4. filterOsComponents keeps EVERY component carrying name+version+purl, across ecosystems
 *     (deb/apk/npm/pypi/...) - syft's purl-less file/operating-system/generic entries are dropped.
 *  5. `docker inspect --format '{{json .RepoDigests}}' <image>` records the PLATFORM RepoDigest
 *     actually scanned (NOT `buildx imagetools inspect`, which returns the manifest-LIST digest);
 *     an image with no RepoDigests (a local-only / never-pushed build) records digest "".
 *
 * Emit: a minimal deterministic `{ bomFormat, specVersion:"1.6", formatVersion:3, components,
 * dockerImages }` doc and nothing else (no serialNumber, no metadata,
 * no timestamp). Each component carries `images` - the sorted membership of `dockerImages[].image`
 * values it was seen in - and `licensesByImage`, each of those images' own claims; each
 * dockerImages entry carries `source`, the identity the image came from (the Dockerfile identity
 * for built images, the requested ref verbatim otherwise). Serialized via the tool-wide
 * `toSortedJson` contract so a double-emit is byte-identical by
 * construction. Zero new runtime deps - syft and docker are orchestrated
 * pinned CLIs, same posture as cdxgen/tofu.
 */

import { existsSync, mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  asDependencyName,
  asDependencyVersion,
  asRawLicense,
  compareCodeUnits,
  toSortedJson,
  tryAsPurl,
  type DependencyName,
  type DependencyVersion,
  type Purl,
} from "../model/dependencies";
import { canonicalizeExpression } from "../normalize/expression";
import { execTool } from "./exec";

/**
 * Collector tool identity. The literal version is the pin - it is mirrored in mise.toml
 * (`aqua:anchore/syft@1.45.1`) and asserted by test/dockerOs.test.ts so a version bump must be
 * conscious. Re-verify against `mise x -- syft version` when refreshing (07-RESEARCH "valid until
 * ~2026-07-15").
 */
export const SYFT_TOOL = { name: "syft", version: "1.45.1" } as const;

/**
 * DoS bound: real syft CycloneDX output is sub-MiB (postgres:18 ≈ 543 KB);
 * 64 MiB is generous headroom. The stat gate fires before any read/parse so a hostile/huge SBOM can
 * never balloon memory.
 */
export const MAX_SYFT_SBOM_BYTES = 64 * 1024 * 1024;

/**
 * The committed docker SBOM format this tool writes, stored as the top-level `formatVersion`.
 * Format 3 keeps each image's claims apart (`licensesByImage`); format 2, a file with no
 * `formatVersion`, stored one unioned `licenses` array per component.
 */
export const DOCKER_SBOM_FORMAT_VERSION = 3;

/** Per-run + per-image timeout for the syft scan / docker inspect spawns. */
const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;

/**
 * Stat-gate a syft SBOM path against MAX_SYFT_SBOM_BYTES BEFORE any read or parse. Mirrors
 * terraform.ts assertTerraformLockSize.
 */
export function assertSyftSbomSize(path: string): void {
  const size = statSync(path).size;

  if (size > MAX_SYFT_SBOM_BYTES) {
    throw new Error(
      `syft SBOM at ${path} is ${size} bytes, over the ` +
        `${MAX_SYFT_SBOM_BYTES}-byte cap — refusing to parse it ` +
        `(real syft SBOMs are sub-MiB)`,
    );
  }
}

/**
 * The verified syft 1.45.1 argv. Options come FIRST (the `cyclonedx-json=<file>` output target so
 * syft writes deterministic JSON to the per-run temp file), then a `--` END-OF-OPTIONS separator,
 * then the image OPERAND last. The image ref is always an argv operand (never a shell string
 * - command injection is impossible by construction); the `--` is DEFENSE-IN-DEPTH so that even a
 * defensively dash-prefixed ref can never be parsed by syft as a flag. syft accepts
 * `syft -o <fmt>=<file> -- <image>` (verified against syft 1.45.1). The literal `cyclonedx-json`
 * format is grep-detectable and locked byte-for-byte by test/dockerOs.test.ts - any flag change
 * must consciously break that test and invalidate the committed OS-SBOM goldens.
 */
export function syftArgs(image: string, outFile: string): string[] {
  return ["-o", `cyclonedx-json=${outFile}`, "--", image];
}

/**
 * docker inspect argv that prints the image's RepoDigests JSON array to stdout. The image is the
 * OPERAND after a `--` END-OF-OPTIONS separator (symmetry with syftArgs): a dash-prefixed operand
 * can never be parsed by `docker inspect` as a flag. The ref is always an argv operand, never a
 * shell string - command injection is impossible by construction.
 */
export function dockerInspectArgs(image: string): string[] {
  return ["inspect", "--format", "{{json .RepoDigests}}", "--", image];
}

/**
 * docker pull argv for the probe-first implicit pull. The image is the OPERAND after a `--`
 * END-OF-OPTIONS separator (symmetry with dockerInspectArgs/ syftArgs): a dash-prefixed operand can
 * never be parsed by `docker pull` as a flag, and the ref is always an argv operand, never a shell
 * string. Pull runs ONLY when the presence probe finds the image absent locally - a present tag is
 * scanned as-is, so the network is never raced into the determinism contract and a stale local tag
 * is never silently refreshed.
 */
export function dockerPullArgs(image: string): string[] {
  return ["pull", "--", image];
}

/**
 * The three CycloneDX license-claim shapes syft emits per OS package. These are EXACTLY the shapes
 * the merge's `licenseClaimsOf` reads (validate/sbom.ts: SbomExpressionClaim / SbomIdClaim /
 * SbomNameClaim), so preserving them verbatim is what makes OS packages render REAL licenses
 * instead of unknown.
 */
export type OsLicense =
  | { license: { id: string } }
  | { license: { name: string } }
  | { expression: string };

/**
 * One retained OS component: the minimal deterministic emit shape. The `licenses` array is the
 * syft-resolved CycloneDX license claims, PRESERVED so the merge picks them up (the whole reason
 * syft was chosen - 96.7% dpkg / 100% apk fill). Omitted entirely when syft resolved no license for
 * the package (field-absent, never an empty array, so the field stays meaningful and the emit
 * byte-stable).
 */
export interface OsComponent {
  type: "library";
  name: DependencyName;
  version: DependencyVersion;
  purl: Purl;
  licenses?: OsLicense[];
}

/**
 * One EMITTED component: an OsComponent identity plus its cross-image membership. Attribution
 * attaches ONLY in the cross-image union ({@link unionOsComponents}) - {@link filterOsComponents}
 * stays per-image and membership-free.
 */
export interface AttributedOsComponent extends Omit<OsComponent, "licenses"> {
  /** The sorted `dockerImages[].image` values the component was seen in. */
  images: string[];
  /**
   * Each member image's own sorted, deduped claims (empty when it carried none), keyed by image.
   */
  licensesByImage: Record<string, OsLicense[]>;
}

/**
 * The image→platform-digest sidecar entry. `source` records the identity the image came from: the
 * Dockerfile identity for built images (the exact string `--list-dockerfiles` prints), the
 * requested ref verbatim for pre-existing images (source === image). A digest never appears in a
 * source - digests live in `digest`, so a re-pin can never churn an identity.
 */
export interface DockerImageDigest {
  image: string;
  digest: string;
  source: string;
}

/**
 * One image to scan: the ref handed to syft/docker as an operand plus the source identity it stands
 * for, carried into the emitted `dockerImages[].source` (see {@link DockerImageDigest}).
 */
export interface ScanImage {
  image: string;
  source: string;
}

/** A syft CycloneDX component as we narrow it - only the fields we read. */
interface RawComponent {
  name?: unknown;
  version?: unknown;
  purl?: unknown;
  licenses?: unknown;
}

/**
 * Narrow one raw `licenses[]` entry to a known CycloneDX claim shape, returning the normalized
 * OsLicense or undefined for any foreign/malformed entry (which is then dropped). The
 * id/name/expression order mirrors licenseClaimsOf's precedence: an entry carrying BOTH license.id
 * and a stray field still maps to the id claim.
 */
function narrowLicense(raw: unknown): OsLicense | undefined {
  if (typeof raw !== "object" || raw === null) {
    return undefined;
  }

  const entry = raw as {
    license?: { id?: unknown; name?: unknown };
    expression?: unknown;
  };
  const license = entry.license;

  if (license !== undefined && license !== null) {
    if (typeof license.id === "string" && license.id.length > 0) {
      return { license: { id: license.id } };
    }

    if (typeof license.name === "string" && license.name.length > 0) {
      return { license: { name: license.name } };
    }
  }

  if (typeof entry.expression === "string" && entry.expression.length > 0) {
    return { expression: entry.expression };
  }

  return undefined;
}

/**
 * Canonical sort key for a normalized OsLicense: a discriminator (`0:` id, `1:` name, `2:`
 * expression) plus its value. syft's per-component license order is not guaranteed stable, so
 * sorting by this key makes the re-emit byte-identical regardless of syft's emission order (the
 * double-emit identity contract must hold WITH licenses).
 */
function licenseSortKey(license: OsLicense): string {
  if ("expression" in license) {
    return `2:${license.expression}`;
  }

  if ("id" in license.license) {
    return `0:${license.license.id}`;
  }

  return `1:${license.license.name}`;
}

/**
 * Extract + normalize + deterministically sort a component's syft license claims. Returns undefined
 * (field-absent) when the component carries no recognizable license - never an empty array - so the
 * emit shape stays meaningful and byte-stable.
 */
function osLicensesOf(raw: RawComponent): OsLicense[] | undefined {
  const licenses = raw.licenses;

  if (!Array.isArray(licenses)) {
    return undefined;
  }

  const narrowed = licenses.map(narrowLicense).filter((l): l is OsLicense => l !== undefined);

  if (narrowed.length === 0) {
    return undefined;
  }

  return narrowed.sort((a, b) => compareCodeUnits(licenseSortKey(a), licenseSortKey(b)));
}

/** A parsed syft CycloneDX doc - only the fields we read. */
interface RawSyftSbom {
  specVersion?: unknown;
  components?: unknown;
}

/**
 * True iff the raw component carries a non-empty string name+version+purl, across ALL ecosystems
 * (deb/apk/npm/pypi/...) - the single full-image-contents predicate. Drops syft's purl-less
 * file/operating-system/generic noise and any component with an empty name/version/purl.
 */
function isPurlComponent(raw: RawComponent): raw is {
  name: string;
  version: string;
  purl: string;
} {
  const { name, version, purl } = raw;

  if (typeof name !== "string" || name.length === 0) {
    return false;
  }

  if (typeof version !== "string" || version.length === 0) {
    return false;
  }

  if (typeof purl !== "string" || purl.length === 0) {
    return false;
  }

  return true;
}

/**
 * Filter syft's raw components down to the retained set, purl-sorted and purl-deduped first-wins
 * (mirrors terraform.ts componentsOf) - the whole emission is a pure function of bytes.
 *
 * ONE posture: keep EVERY component carrying a non-empty string name+version+purl, across all
 * ecosystems (deb/apk/npm/pypi/...) - the full image contents. syft's purl-less
 * file/operating-system/generic noise and empty-name/version/purl entries are dropped.
 */
export function filterOsComponents(sbom: unknown): OsComponent[] {
  const components = (sbom as RawSyftSbom).components;

  if (!Array.isArray(components)) {
    return [];
  }

  const byPurl = new Map<string, OsComponent>();

  for (const raw of components as RawComponent[]) {
    if (!isPurlComponent(raw)) {
      continue;
    }

    // syft output is external, so a component whose purl is not a `pkg:` package URL is dropped
    // tolerantly (never thrown on) - real syft purls always pass, so the committed OS SBOM is
    // unchanged.
    const purl = tryAsPurl(raw.purl);

    if (purl === undefined) {
      continue;
    }

    // First-wins keying by purl: a duplicate purl collapses to one row.
    if (byPurl.has(raw.purl)) {
      continue;
    }

    const licenses = osLicensesOf(raw);

    byPurl.set(raw.purl, {
      type: "library",
      name: asDependencyName(raw.name),
      version: asDependencyVersion(raw.version),
      purl,
      // Field-absent when syft resolved no license - keeps the emit byte-stable (toSortedJson omits
      // undefined) and the field meaningful.
      ...(licenses !== undefined ? { licenses } : {}),
    });
  }

  return [...byPurl.values()].sort((a, b) => compareCodeUnits(a.purl, b.purl));
}

/** The value a claim carries, whatever its CycloneDX shape. */
export function osLicenseValue(license: OsLicense): string {
  if ("expression" in license) {
    return license.expression;
  }

  return "id" in license.license ? license.license.id : license.license.name;
}

/** Order-, duplicate-, shape- and spelling-insensitive key for one image's claim set. */
function claimSetKey(licenses: readonly OsLicense[]): string {
  const values = licenses.map((license) =>
    canonicalizeExpression(asRawLicense(osLicenseValue(license))),
  );

  return [...new Set(values)].sort(compareCodeUnits).join("\0");
}

/** One purl whose license claims differ between the images that contain it. */
export interface OsClaimDivergence {
  purl: Purl;
  /** Every containing image with its own claims (empty when it carried none), image-sorted. */
  claimsByImage: { image: string; licenses: OsLicense[] }[];
}

/** Dedupe claims by shape and value, sorted by {@link licenseSortKey}. */
function unionLicenses(a: readonly OsLicense[], b: readonly OsLicense[]): OsLicense[] {
  const byKey = new Map<string, OsLicense>();

  for (const license of [...a, ...b]) {
    byKey.set(licenseSortKey(license), license);
  }

  return [...byKey.entries()]
    .sort(([keyA], [keyB]) => compareCodeUnits(keyA, keyB))
    .map(([, license]) => license);
}

/** The divergence for one row when its images declare different license values. */
function claimDivergenceOf({
  purl,
  images,
  licensesByImage,
}: AttributedOsComponent): OsClaimDivergence | undefined {
  const claimsByImage = images.map((image) => ({ image, licenses: licensesByImage[image] ?? [] }));
  const distinct = new Set(claimsByImage.map(({ licenses }) => claimSetKey(licenses)));

  return distinct.size < 2 ? undefined : { purl, claimsByImage };
}

/**
 * Cross-image membership UNION: fold each image's filtered components into one purl-keyed set where
 * a purl shared between images is ONE row whose `images` lists every containing image and whose
 * `licensesByImage` keeps each image's own claims, so no image order can drop or misattribute a
 * claim. Name and version are the first-seen values (the purl pins both).
 *
 * @returns The purl-sorted rows, and one divergence per purl whose claim sets differ between
 * images.
 */
export function unionOsComponents(
  perImage: ReadonlyArray<{ image: string; components: OsComponent[] }>,
): [AttributedOsComponent[], OsClaimDivergence[]] {
  const byPurl = new Map<
    string,
    { identity: Omit<OsComponent, "licenses">; claims: Map<string, OsLicense[]> }
  >();

  for (const { image, components } of perImage) {
    for (const { licenses = [], ...identity } of components) {
      const entry = byPurl.get(identity.purl) ?? { identity, claims: new Map() };

      byPurl.set(identity.purl, entry);
      // A duplicated ref in the scan set folds into its one membership entry.
      entry.claims.set(image, unionLicenses(entry.claims.get(image) ?? [], licenses));
    }
  }

  const merged = [...byPurl.values()]
    .map(({ identity, claims }): AttributedOsComponent => {
      const byImage = [...claims.entries()].sort(([a], [b]) => compareCodeUnits(a, b));

      // fromEntries defines own properties, so no image ref can reach the prototype.
      return {
        ...identity,
        images: byImage.map(([image]) => image),
        licensesByImage: Object.fromEntries(byImage),
      };
    })
    .sort((a, b) => compareCodeUnits(a.purl, b.purl));
  const divergences = merged
    .map(claimDivergenceOf)
    .filter((divergence) => divergence !== undefined);

  return [merged, divergences];
}

/**
 * Serialize the minimal deterministic OS-SBOM doc:
 * `{ bomFormat, specVersion:"1.6", formatVersion, components, dockerImages }` and nothing else - no
 * serialNumber, no metadata, no timestamp. dockerImages entries carry `source` alongside
 * image/digest, and the sidecar is sorted by image. Uses the tool-wide `toSortedJson` contract
 * (sorted keys, LF, indent 2) so a double-emit from the same inputs is byte-identical.
 */
export function emitDockerOsDoc(
  components: AttributedOsComponent[],
  dockerImages: DockerImageDigest[],
): string {
  const sortedImages = [...dockerImages].sort((a, b) => compareCodeUnits(a.image, b.image));

  return toSortedJson({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    formatVersion: DOCKER_SBOM_FORMAT_VERSION,
    components,
    dockerImages: sortedImages,
  });
}

/** Options mirror the cdxgen/terraform adapters' per-run temp-dir injection. */
export interface DockerOsCollectOptions {
  /** Hard wall-clock limit per spawn; defaults to 10 minutes. */
  timeoutMs?: number;
  /** Pass child stdout/stderr through to process.stderr. */
  verbose?: boolean;
  /** Executable that runs the pinned syft binary. Defaults to "syft". */
  syftBin?: string;
  /** Executable for the digest probe. Defaults to "docker". */
  dockerBin?: string;
  /** Per-run temp directory; defaults to a fresh mkdtemp under os tmpdir. */
  tempDir?: string;
}

/** The collector result: the serialized doc plus the per-image SBOM temp paths. */
export interface DockerOsResult {
  doc: string;
  sbomPaths: string[];
  /** Purls whose license claims differ across the scanned images, purl-sorted. */
  claimDivergences: OsClaimDivergence[];
}

/**
 * Scan one image with syft and return its raw SBOM path. The size gate fires before any read;
 * specVersion is asserted with an actionable error naming the full invocation (cdxgen.ts
 * pin-verification idiom).
 */
async function scanImage(
  image: string,
  outFile: string,
  syftBin: string,
  opts: { timeoutMs: number; verbose: boolean },
): Promise<unknown> {
  const args = syftArgs(image, outFile);
  const invocation = `${syftBin} ${args.join(" ")}`;

  await execTool(syftBin, args, {
    timeoutMs: opts.timeoutMs,
    verbose: opts.verbose,
  });

  if (!existsSync(outFile)) {
    throw new Error(`syft produced no output file at ${outFile}\ninvocation: ${invocation}`);
  }

  // Size gate BEFORE read (DoS bound).
  assertSyftSbomSize(outFile);

  // Read outside the parse try: an I/O failure must surface as itself, not as a misleading "not
  // valid JSON" message (cdxgen.ts idiom).
  const rawOutput = readFileSync(outFile, "utf8");
  const sbom = parseSyftOutput(rawOutput, outFile, invocation);

  return sbom;
}

/** Parse + specVersion-assert the syft output, naming the invocation on failure. */
function parseSyftOutput(rawOutput: string, outFile: string, invocation: string): unknown {
  let parsed: unknown;

  try {
    parsed = JSON.parse(rawOutput);
  } catch (error) {
    throw new Error(
      `syft output at ${outFile} is not valid JSON: ${String(error)}\n` +
        `invocation: ${invocation}`,
      { cause: error },
    );
  }

  const specVersion = (parsed as RawSyftSbom).specVersion;

  if (specVersion !== "1.6") {
    throw new Error(
      `syft output specVersion is ${JSON.stringify(specVersion)}, expected ` +
        `"1.6" — wrong syft version or flags?\ninvocation: ${invocation}`,
    );
  }

  return parsed;
}

/**
 * Resolve the PLATFORM RepoDigest of the scanned image via
 * `docker inspect --format '{{json .RepoDigests}}'`. Selects ONE digest
 * DETERMINISTICALLY from the daemon-returned set via {@link selectDigest}
 * (repo-match, else compareCodeUnits-smallest) so the committed docker.sbom.json is byte-stable
 * across machines - NOT the daemon-order-dependent `digests[0]`, and NOT the manifest-list digest a
 * `buildx imagetools inspect` would return. Returns "" when the image has no RepoDigests (a
 * local-only / never-pushed build - e.g. a just-built tag), which is the generalized digest-less
 * identity.
 */
async function resolveDigest(
  image: string,
  dockerBin: string,
  opts: { timeoutMs: number; verbose: boolean },
): Promise<string> {
  const args = dockerInspectArgs(image);
  const invocation = `${dockerBin} ${args.join(" ")}`;
  const { stdout } = await execTool(dockerBin, args, {
    timeoutMs: opts.timeoutMs,
    verbose: opts.verbose,
  });

  const digests = parseRepoDigests(stdout, invocation);

  // Absent RepoDigests → the generalized digest-less identity (a local-only, never-pushed image,
  // e.g. a just-built tag). Never a throw: resolveDigest runs only AFTER a successful scan, so ""
  // can never mask a typo'd ref - an absent ref fails earlier at the pull/scan step.
  return selectDigest(image, digests) ?? "";
}

/**
 * Deterministically select ONE RepoDigest from the daemon-returned set.
 * `docker inspect --format '{{json .RepoDigests}}'` returns a daemon-ORDER-dependent array: an
 * image pulled from / pushed to multiple registries carries multiple RepoDigests whose array order
 * varies by machine. Selecting `digests[0]` therefore makes the committed docker.sbom.json
 * machine-dependent, breaking byte-determinism (the check would flag a stale artifact). This
 * selects a pure function of the digest SET, never of emission order:
 *   1. PREFER the digest whose repository (the part before `@sha256:`) matches the requested image
 *      ref's repository - that is the registry the user
 *      asked about, the most meaningful identity;
 *   2. FALL BACK to the compareCodeUnits-SMALLEST digest (a deterministic
 *      function of the set) when no repository matches.
 * The common single-element case returns that one element either way - behavior identical to the
 * prior `digests[0]`. Returns undefined for an empty set (the caller throws).
 */
export function selectDigest(image: string, digests: readonly string[]): string | undefined {
  if (digests.length === 0) {
    return undefined;
  }

  // Sort a COPY by code units first so every subsequent pick is order-stable.
  const sorted = [...digests].sort(compareCodeUnits);
  // Prefer the digest whose repository matches the requested image's repository.
  const wantRepo = repositoryOf(image);

  if (wantRepo !== undefined) {
    const match = sorted.find((d) => repositoryOf(d) === wantRepo);

    if (match !== undefined) {
      return match;
    }
  }

  // No repo match → the code-unit-smallest digest (deterministic over the set).
  return sorted[0];
}

/**
 * The repository portion of an image ref or a RepoDigest - everything before an `@sha256:` digest
 * and before any `:tag`. Returns undefined for an empty input. Used to match a requested image ref
 * against a RepoDigest's repository so the selected digest is the registry the user asked about. A
 * port in a registry host (`registry:5000/app`) is preserved: only a `:tag` AFTER the last `/` is
 * stripped.
 */
function repositoryOf(ref: string): string | undefined {
  if (ref === "") {
    return undefined;
  }

  // Strip an `@<digest>` suffix first (RepoDigest form `repo@sha256:...`).
  const atIndex = ref.indexOf("@");
  const withoutDigest = atIndex === -1 ? ref : ref.slice(0, atIndex);
  // Strip a trailing `:tag` only when the colon is AFTER the last `/` (so a registry host:port
  // before the path is not mistaken for a tag).
  const lastSlash = withoutDigest.lastIndexOf("/");
  const lastColon = withoutDigest.lastIndexOf(":");
  const repo = lastColon > lastSlash ? withoutDigest.slice(0, lastColon) : withoutDigest;

  return repo === "" ? undefined : repo;
}

/** Parse the `{{json .RepoDigests}}` stdout into a string array. */
export function parseRepoDigests(stdout: string, invocation: string): string[] {
  let parsed: unknown;

  try {
    parsed = JSON.parse(stdout.trim());
  } catch (error) {
    throw new Error(
      `docker inspect RepoDigests output is not valid JSON: ${String(error)}\n` +
        `invocation: ${invocation}`,
      { cause: error },
    );
  }

  if (!Array.isArray(parsed)) {
    return [];
  }

  return parsed.filter((d): d is string => typeof d === "string");
}

/**
 * Scan + filter + identify ONE image with the single posture: probe local presence, implicitly pull
 * when absent, scan the FULL contents, then resolve the digest (pinned when RepoDigests exist, ""
 * when they do not). Extracted from collectDockerOsSbom to keep that orchestrator under the
 * complexity bound (mirrors the resolveLiveScanImages / run*Mode extraction precedent).
 */
async function collectOneImage(
  image: string,
  outFile: string,
  opts: {
    syftBin: string;
    dockerBin: string;
    spawnOpts: { timeoutMs: number; verbose: boolean };
  },
): Promise<{
  components: OsComponent[];
  digest: string;
  sbomPath: string;
}> {
  // Probe-first implicit pull: a locally-present ref is scanned as-is (never re-pulled, so a stale
  // tag is never silently refreshed); only an absent ref is pulled, and if the pull fails the error
  // surfaces BEFORE any scan or digest resolution ("" can never mask a typo'd ref).
  if (!(await imageIsPresentLocally(image, opts.dockerBin, opts.spawnOpts))) {
    await execTool(opts.dockerBin, dockerPullArgs(image), opts.spawnOpts);
  }

  const sbom = await scanImage(image, outFile, opts.syftBin, opts.spawnOpts);
  const components = filterOsComponents(sbom);
  const digest = await resolveDigest(image, opts.dockerBin, opts.spawnOpts);

  return { components, digest, sbomPath: outFile };
}

/**
 * True iff `docker inspect <image>` exits zero - the image is present in the local daemon. A
 * nonzero exit (execTool rejects) means absent; we never parse `docker images` output (a fragile,
 * format-unstable hand-roll). The same `docker inspect` the digest step runs, used here only for
 * its exit code.
 */
async function imageIsPresentLocally(
  image: string,
  dockerBin: string,
  spawnOpts: { timeoutMs: number; verbose: boolean },
): Promise<boolean> {
  try {
    await execTool(dockerBin, dockerInspectArgs(image), spawnOpts);
    return true;
  } catch {
    return false;
  }
}

/**
 * Orchestrate per-image scan + digest + filter, union all images' components into one purl-keyed
 * sorted list carrying per-image membership, build the sorted dockerImages sidecar (each entry
 * carrying its source identity), and return the deterministic doc, the per-image SBOM temp paths,
 * and any cross-image claim divergences. Async for interface symmetry with the other collectors.
 *
 * Images are scanned in compareCodeUnits-SORTED order (never the caller's argv order), so the temp
 * file names and every first-seen field are a function of the image SET, matching the
 * resolveDiscoveredImages / resolveTargetedDockerfiles convention.
 */
export async function collectDockerOsSbom(
  images: readonly ScanImage[],
  opts: DockerOsCollectOptions = {},
): Promise<DockerOsResult> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const verbose = opts.verbose ?? false;
  const syftBin = opts.syftBin ?? "syft";
  const dockerBin = opts.dockerBin ?? "docker";
  const tempDir = opts.tempDir ?? mkdtempSync(join(tmpdir(), "licenses-syft-"));
  const spawnOpts = { timeoutMs, verbose };

  const perImage: { image: string; components: OsComponent[] }[] = [];
  const dockerImages: DockerImageDigest[] = [];
  const sbomPaths: string[] = [];

  const sortedImages = [...images].sort((a, b) => compareCodeUnits(a.image, b.image));
  let index = 0;

  for (const { image, source } of sortedImages) {
    const outFile = join(tempDir, `syft-${index}.json`);

    index += 1;
    const result = await collectOneImage(image, outFile, {
      syftBin,
      dockerBin,
      spawnOpts,
    });

    sbomPaths.push(result.sbomPath);
    perImage.push({ image, components: result.components });
    dockerImages.push({ image, digest: result.digest, source });
  }

  const [components, claimDivergences] = unionOsComponents(perImage);

  return { doc: emitDockerOsDoc(components, dockerImages), sbomPaths, claimDivergences };
}
