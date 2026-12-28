/**
 * Pure policy engine: evaluate(model, policy) → Verdict[].
 *
 * Pure fold over the model - no I/O, no fs/process, no logging, no CycloneDX knowledge; the CLI
 * owns file reads and stderr. Identical model + policy always produce the identical Verdict[],
 * sorted compareCodeUnits on (purl, occurrenceTarget).
 *
 * Precondition: model.packages carry `finding` (annotateFindings ran). A missing finding is treated
 * as unknown - defensive, never throws.
 *
 * Precedence per (package × occurrence), highest → lowest:
 *   0. Deny - denyRuleFor matches the finding's expression (license mode, electing over the union
 *      of all license deny allowlists - see docs/glossary.md#election - so an OR across separate
 *      deny entries is denied; an OR finding with a branch electable out of the union is not
 *      denied) or the package name (name mode, for non-SPDX use-restriction riders like
 *      Commons-Clause) → fail, denied[i], terminal. Deny also consults the pre-override observed
 *      expression (finding.observedExpression): if either the observed or the possibly-overridden
 *      finding expression is denied, deny fires, so a denied observed license can never be licensed
 *      back in by an override that rewrites it. Deny sits above every accept lever, and above the
 *      stale-override lane: a use-restricted / source-available license can never be licensed back
 *      in by a compatible rule, a workspace suppression, the dev-scope downgrade, a stale override,
 *      or a successfully-applied override. Name-mode deny does not require a parseable expression,
 *      so an unknown-finding rider still fails.
 *   1. compatible match="package" (exact name, exact version when the rule pins one) → ok,
 *      compatible[i] - excluded from copyleft flagging everywhere.
 *   2. compatible match="license": satisfies(finding.expression, rule.allowlist) against the
 *      pre-decomposed allowlist from schema validation → ok, compatible[i].
 *   3. The target-compatibility lane (targetLaneVerdict / targetVerdict, wiring policy/target.ts's
 *      resolveTargetProfile into compat/classify.ts's classifyExpression) - active only when BOTH a
 *      governing target profile resolves for this occurrence AND the finding has a parseable
 *      (non-imprecise, non-null) expression; os-scope packages never enter this lane. Five
 *      outcomes: compatible → overrideCitation ?? target:ok; held-internal (a
 *      copyleft/AGPL obligation the usage profile takes out of scope) → ok target:internal-use;
 *      boundary → warn target:boundary; incompatible → fail target:incompatible (dev-downgraded via
 *      applyDevScope); a matrix-uncovered pair → the unknown_pair knob (warn/fail, fail also
 *      dev-downgraded). A ref-carrying elected branch (under the target-aware election) instead
 *      falls through to the unchanged unknown lane below, never target:ok. Absent a governing
 *      profile, or on an imprecise/null finding, this lane is a no-op and today's walk is
 *      byte-identical.
 *   4. copyleft-flagged (isCopyleft on the elected branch - an OR with a permissive branch elects
 *      the permissive branch and is not copyleft; a deny-covered or opaque branch is never elected
 *      while a better-ranked one remains) and the occurrence target is or is under a suppressed
 *      path and the suppression is justified (the elected expression satisfies the workspace's
 *      declared license, or that license absorbs every copyleft leaf in it per workspaceAbsorbs) →
 *      suppressed, workspace.copyleft_suppressed[i]. A path match without that justification falls
 *      through to the normal default chain. A target-governed occurrence never reaches this tier at
 *      all (tier 3 above decides it first), so a suppression entry a target governs is effectively
 *      dead there
 *      - see policy/target.ts's suppressionOverlapNotices.
 *   5. Defaults: copyleft → fail (default:copyleft, reason names the elected expression and the
 *      occurrence target; an os-scope AGPL leaf escalates to default:agpl-container unless a
 *      complete project target profile declares network = false, which demotes it to the routine
 *      would-be default:copyleft fail instead, the reason naming the declared basis); unknown
 *      finding → policy.unknownHandling as warn or fail (default:unknown); elected content that
 *      still carries a LicenseRef-/DocumentRef- leaf after election (a bare ref, or an AND that
 *      keeps one alongside a known conjunct) → same default:unknown handling, never default:ok
 *      - its content is unknowable to the tool; otherwise ok (default:ok). Beside a copyleft
 *      license that tier 4 or an ignored scope lets pass, the ref gets this verdict on its own.
 *   A package that states several license parts - a precise one, families known without a version,
 *   labels not recognized as a license - gets tiers 2 to 5 for its precise part, the imprecise lane
 *   for each family and the unknown lane for the labels, which a system package only shows. The
 *   most severe verdict decides (fail, warn, suppressed, ok) and its reason names every part, so a
 *   license rule accepts only the license it names. Deny, stale, conflict and tier 1 decide for the
 *   package. Clarify sits above all of these by having already replaced the finding in
 *   annotateFindings; a clarified package whose verdict falls through to
 *   default:ok cites clarify[i] instead, so usage stays visible. An entry whose recorded detections
 *   still hold but whose stated justification the current signal disproves fails as
 *   clarify:invalid[i], directly below the stale lane and above everything numbered here.
 *
 * Every verdict-affecting match is exact-ID or satisfies-based - package rules compare name/version
 * by string equality, license rules go through spdx-satisfies on validated allowlists (never
 * re-parsed, never substring-matched), suppression paths match segment-aware (`target === path ||
 * target.startsWith(path + "/")`), and every verdict carries a machine-readable rule id plus a
 * reason naming the deciding input.
 *
 * The normative decision tree is docs/reference/dependency-classification.md - update both
 * together.
 */
import parseSpdx from "spdx-expression-parse";
import satisfies from "spdx-satisfies";

import {
  compareCodeUnits,
  conjunctionOf,
  impreciseFamilyLabel,
  labelsJudgedUnknown,
  matchesIdentityPrefix,
  statesSeveralParts,
  type AssessmentConflict,
  type LicenseFamily,
  type LicenseFinding,
  type CanonicalDependencies,
  type DependencyIntroduction,
  type Occurrence,
  type PackageEntry,
  type Purl,
  type StaleOverride,
  type TargetIdentity,
  type Verdict,
} from "../../model/dependencies";
import {
  conjunctionLabel,
  copyleftLeafIds,
  elect,
  hasRefLeaf,
  isCopyleft,
  renderNode,
  withoutLicenses,
  type ExpressionNode,
} from "../../normalize/expression";
import { observedSignalBySource } from "../../findings/signals";
import {
  classifyExpression,
  formatProfileLabel,
  targetBoundaryReason,
  targetIncompatibleReason,
  targetInternalUseReason,
  targetOkReason,
  targetUnknownPairReason,
  TARGET_RULE_BOUNDARY,
  TARGET_RULE_INCOMPATIBLE,
  TARGET_RULE_INTERNAL_USE,
  TARGET_RULE_OK,
  TARGET_RULE_UNKNOWN_PAIR,
  type ReasonContext,
  type TargetProfile,
} from "../compat";
import { clarifyCitation, clarifyInvalidRuleId, type ClarifyRule } from "../schema/clarify";
import { ruleReason } from "../schema/diagnostics";
import { AGPL_IDS } from "../../normalize/copyleft";
import { COULD_BE_COPYLEFT_FAMILIES } from "../../normalize/family";
import { matchesPackage, scopeCoversTarget } from "../../selectors/match";
import { BUILTIN_DENY_RULE_ID } from "./builtinDenylist";
import {
  branchRankers,
  denyRuleAmong,
  exemptedLeafTest,
  exemptionAwareDenyRules,
  passedOverOpaqueBranches,
  withBestRankedBranches,
  type BranchRankers,
  type DenyMatch,
  type ExemptionAwareDenyRules,
  type IndexedDenyRule,
} from "./deny";
import { voidedCompatibleEntries, voidedEntryKey, type VoidedEntry } from "./chain";
import { workspaceAbsorbs } from "./workspaceAbsorption";
import { justificationValidity, type JustificationValidity } from "./justificationValidity";
import { resolveTargetProfile } from "./target";
import type {
  CompatibleLicenseRule,
  CompatiblePackageRule,
  CompatibleRule,
} from "../schema/compatible";
import type { SuppressedWorkspace } from "../schema/exemptions";
import type { Policy } from "../schema";

/** Per-package facts computed once before the per-occurrence walk. */
export interface Assessment {
  /** The precise part's normalized expression; null = none is known (or it does not parse). */
  expression: string | null;
  /** Rendered elected branch of `expression`; null with it. */
  elected: string | null;
  /**
   * Elected AST node (suppression walks its copyleft leaves; the verdict walk also checks it for a
   * surviving LicenseRef-/DocumentRef- leaf).
   */
  electedNode: ExpressionNode | null;
  /**
   * The PRE-election parsed node pruned to its best-ranked branches, copyleft left unranked - null
   * exactly when `electedNode` is null. The target lane's classifyExpression needs the raw tree,
   * never the already-elected branch: elect()'s own non-target-aware preference can discard the
   * branch a target-aware election would have picked (the Apache-2.0-vs-GPL-2.0-only counterexample
   * in compat/classify.ts's module doc), so feeding it the post-election node would silently
   * pre-discard what the lane exists to recover. Inert when no target is declared - nothing else
   * reads it.
   */
  rawNode: ExpressionNode | null;
  /** isCopyleft on the elected node - the elected branch decides. */
  copyleft: boolean;
  /** The unassessable OR branches a known one was elected over, which the verdict reason names. */
  opaqueAlternatives: readonly string[];
  /**
   * Every family known without a version. They apply beside `expression` when both are present, and
   * never reach satisfies(); each is judged in the present-but-needs-clarify lane.
   */
  impreciseFamilies: readonly LicenseFamily[];
  /** The families offered instead of `expression`, which the verdict reason names. */
  alternativeFamilies: readonly LicenseFamily[];
  /** The labels judged together as one unknown license, beside at least one known part. */
  unrecognizedLabels: readonly string[];
}

const UNKNOWN_ASSESSMENT: Assessment = {
  expression: null,
  elected: null,
  electedNode: null,
  rawNode: null,
  copyleft: false,
  opaqueAlternatives: [],
  impreciseFamilies: [],
  alternativeFamilies: [],
  unrecognizedLabels: [],
};

/** True when the assessment holds a precise part. */
function hasExpression(
  assessment: Assessment | undefined,
): assessment is Assessment & { expression: string } {
  return assessment !== undefined && assessment.expression !== null;
}

/**
 * Parse the finding's precise part once and derive election + copyleft flag. Election ranks each OR
 * branch clean, exempted, copyleft, opaque, then denied ({@link BranchRank}) and takes the
 * best-ranked one, so `GPL-3.0-only OR BUSL-1.1` is judged on its GPL branch unless the policy
 * exempts BUSL-1.1, and `GPL-3.0-only OR LicenseRef-Commercial` always is;
 * {@link elect} breaks ties among equally ranked branches. The expression was produced by the
 * normalizer (or validated policy schema via clarify), so it parses by construction; the defensive
 * catch keeps the never-throws posture by degrading to unknown instead of crashing the run.
 *
 * The families and the unrecognized labels of the finding are carried beside it, never part of the
 * expression.
 */
export function assessPackage(entry: PackageEntry, rankers: BranchRankers): Assessment {
  const { expression, families } = conjunctionOf(entry.finding);
  const precise = expression === null ? UNKNOWN_ASSESSMENT : assessExpression(expression, rankers);

  return {
    ...precise,
    impreciseFamilies: families,
    alternativeFamilies: entry.finding?.alternativeFamilies ?? [],
    unrecognizedLabels: labelsJudgedUnknown(entry.finding),
  };
}

/** Assesses one expression; an unparseable one is unknown. */
function assessExpression(expression: string, rankers: BranchRankers): Assessment {
  try {
    const parsed = parseSpdx(expression) as ExpressionNode;
    const electedNode = elect(withBestRankedBranches(parsed, rankers.election));

    return {
      ...UNKNOWN_ASSESSMENT,
      expression,
      elected: renderNode(electedNode),
      electedNode,
      rawNode: withBestRankedBranches(parsed, rankers.targetLane),
      copyleft: isCopyleft(electedNode),
      opaqueAlternatives: passedOverOpaqueBranches(parsed, rankers.election),
    };
  } catch {
    return UNKNOWN_ASSESSMENT;
  }
}

/**
 * What the license still requires beside the licenses the policy exempts, or undefined when it
 * requires nothing else: GPL-3.0-only for `BUSL-1.1 AND GPL-3.0-only` with BUSL-1.1 exempted.
 */
function besideExempted(assessment: Assessment, policy: Policy): Assessment | undefined {
  const { expression, electedNode, rawNode } = assessment;

  if (expression === null || electedNode === null || rawNode === null) {
    return undefined;
  }

  const isExempted = exemptedLeafTest(policy);
  const required = withoutLicenses(electedNode, isExempted);

  if (required === undefined) {
    return undefined;
  }

  const whole = withoutLicenses(parseSpdx(expression) as ExpressionNode, isExempted) ?? required;

  return {
    ...UNKNOWN_ASSESSMENT,
    expression: renderNode(whole),
    elected: renderNode(required),
    electedNode: required,
    rawNode: withoutLicenses(rawNode, isExempted) ?? required,
    copyleft: isCopyleft(required),
    alternativeFamilies: assessment.alternativeFamilies,
  };
}

/**
 * The references a copyleft license requires beside it, assessed as if they stood alone:
 * LicenseRef-Vendor for `GPL-3.0-only AND LicenseRef-Vendor`. Undefined when there are none.
 */
function besideCopyleft({ copyleft, electedNode }: Assessment): Assessment | undefined {
  const references =
    copyleft && electedNode !== null
      ? withoutLicenses(electedNode, (leaf) => !hasRefLeaf(leaf))
      : undefined;

  if (references === undefined) {
    return undefined;
  }

  const expression = renderNode(references);

  return {
    ...UNKNOWN_ASSESSMENT,
    expression,
    elected: expression,
    electedNode: references,
    rawNode: references,
  };
}

interface IndexedRule<T> {
  index: number;
  rule: T;
}

/** The package-form entry deciding an occurrence, plus what the chains at that target say of it. */
interface JudgedPackageRule extends IndexedRule<CompatiblePackageRule> {
  /** Present when a package the entry accepts here arrives around every parent it names. */
  voidedBy?: VoidedEntry;
}

/**
 * A compatible rule applies at a target iff some `where` entry is the everywhere token, or some
 * `where` entry covers the target as an identity prefix.
 */
function appliesAt(rule: CompatibleRule, target: TargetIdentity): boolean {
  return scopeCoversTarget(rule.where, target);
}

/**
 * First compatible package rule whose selector covers the package and whose `where` scope covers
 * the occurrence target.
 */
function packageRuleFor(
  entry: PackageEntry,
  target: TargetIdentity,
  policy: Policy,
): IndexedRule<CompatiblePackageRule> | undefined {
  for (const [index, rule] of policy.compatible.entries()) {
    if (rule.match === "package" && matchesPackage(rule, entry) && appliesAt(rule, target)) {
      return { index, rule };
    }
  }

  return undefined;
}

/**
 * Did the scan record how this occurrence arrives at its target?
 *
 * A direct dependency and a transitive one with at least one introducer both do. The two shapes
 * that do not are an absent introduction and a transitive one nothing reachable introduces, and
 * both are routine rather than exotic: BOM-graph provenance empties `introducedBy` for a component
 * no chain from the project reaches, and the poetry lane produces the same for a name resolved at
 * several versions.
 */
function recordsHowItArrives(introduction: DependencyIntroduction | undefined): boolean {
  return (
    introduction !== undefined && (introduction.direct || introduction.introducedBy.length > 0)
  );
}

/**
 * The package-form entry deciding this occurrence, carrying what the chains at its target say.
 *
 * Undefined when no entry matches - and also when the target has a dependency graph while the scan
 * did not record how this occurrence arrives ({@link recordsHowItArrives}): an entry says whose use
 * of the package was judged, which decides nothing where how it arrives went unrecorded. The
 * occurrence falls through to the lanes below rather than being accepted on a path nobody saw.
 *
 * @privateRemarks
 * The voiding side deliberately does NOT mirror this. An arrival nobody recorded is not evidence of
 * a bypass, so it never contradicts an entry - it only fails to support one.
 */
function judgedPackageRule(
  entry: PackageEntry,
  occurrence: Occurrence,
  policy: Policy,
  voided: ReadonlyMap<string, VoidedEntry>,
  targetsWithDependencyGraph: ReadonlySet<string>,
): JudgedPackageRule | undefined {
  const target = occurrence.target;
  const matched = packageRuleFor(entry, target, policy);

  if (matched === undefined) {
    return undefined;
  }

  if (targetsWithDependencyGraph.has(target) && !recordsHowItArrives(occurrence.introduction)) {
    return undefined;
  }

  const voidedBy = voided.get(voidedEntryKey(matched.index, target));

  return voidedBy === undefined ? matched : { ...matched, voidedBy };
}

/**
 * First compatible license rule whose pre-decomposed allowlist satisfies the finding's expression
 * and whose `where` scope covers the occurrence target. The allowlist was validated and decomposed
 * by the schema - the pattern is never re-parsed here; the catch is purely defensive (never-throws
 * posture).
 */
function licenseRuleFor(
  expression: string,
  target: TargetIdentity,
  policy: Policy,
): IndexedRule<CompatibleLicenseRule> | undefined {
  for (const [index, rule] of policy.compatible.entries()) {
    if (rule.match !== "license" || !appliesAt(rule, target)) {
      continue;
    }

    let matched: boolean;

    try {
      matched = satisfies(expression, [...rule.allowlist]);
    } catch {
      matched = false;
    }

    if (matched) {
      return { index, rule };
    }
  }

  return undefined;
}

/**
 * Segment-aware suppression match (delegates to matchesIdentityPrefix - the same comparison
 * compatible `where` scopes use).
 */
function suppressionFor(
  target: TargetIdentity,
  policy: Policy,
): IndexedRule<SuppressedWorkspace> | undefined {
  for (const [index, rule] of policy.suppressedWorkspaces.entries()) {
    if (matchesIdentityPrefix(target, rule.path)) {
      return { index, rule };
    }
  }

  return undefined;
}

/**
 * Suppression justification: a path match alone is not enough - the finding's copyleft obligations
 * must be absorbable by the workspace's own declared license. Returns the relationship text for the
 * audit-trail reason, or undefined when suppression is unjustified (the verdict then falls through
 * the normal default chain).
 *
 * Two branches:
 *   (a) the elected expression satisfies the workspace license itself;
 *   (b) the workspace license absorbs every copyleft leaf of the elected expression
 *       ({@link workspaceAbsorbs}, directional: an LGPL-2.1-only workspace never absorbs AGPL, and
 *       GPL-2.0-only never absorbs GPL-3.0-only).
 */
function suppressionJustification(
  electedNode: ExpressionNode,
  elected: string,
  rule: SuppressedWorkspace,
): string | undefined {
  try {
    if (satisfies(elected, [rule.license])) {
      return `elected "${elected}" satisfies the workspace license ${rule.license}`;
    }
  } catch {
    // defensive: fall through to the matrix check
  }

  const leaves = copyleftLeafIds(electedNode);

  if (leaves.length === 0 || !leaves.every((leaf) => workspaceAbsorbs(rule.license, leaf))) {
    return undefined;
  }

  return (
    `every copyleft obligation in elected "${elected}" can be absorbed into a work ` +
    `under the workspace license ${rule.license}`
  );
}

/** Same matching as annotateFindings: first clarify rule for this package. */
function clarifyIndexFor(entry: PackageEntry, policy: Policy): number {
  return policy.clarify.findIndex((rule) => matchesPackage(rule, entry));
}

/**
 * Verdict for an imprecise finding. It never reached satisfies() (null expression) and is never
 * default:copyleft (no parseable leaf). Routing is by the literal COULD_BE_COPYLEFT_FAMILIES token
 * set, not a COPYLEFT_FAMILY lookup, which is keyed by exact SPDX ids and returns undefined for a
 * bare family token (silently mis-classifying it as permissive):
 *   - os-scope (a container system package, the OS-ecosystem allowlist) and family is the bare
 *     "AGPL" token → fail, rule "default:agpl-container" (checked first - the imprecise mirror of
 *     the elected-AGPL escalation in copyleftVerdict; a bare AGPL label could carry the same
 *     network-copyleft obligation and must never be parked at a warn). An application-ecosystem
 *     container package is scope "app" here (re-keyed upstream) and falls through to the next
 *     branch instead.
 *   - family in the set (bare GPL/AGPL/LGPL) → flagged-for-review under `[unknown]` handling, rule
 *     "default:imprecise-copyleft": a warn, or a fail with the same scope downgrades
 *     default:unknown gets. Never silently passed.
 *   - family not in the set (a known-permissive family like BSD) → a non-gating warn, rule
 *     "default:imprecise". Surfaced for optional `[[clarify]]` disambiguation, but never a hard
 *     fail purely for being imprecise.
 */
/**
 * The declared-network basis clause appended to a demoted AGPL-container reason: a complete project
 * target profile's `network` flag now OWNS the "containers are network-deployed" applicability fact
 * the AGPL-container heuristic used to guess (the container-design reconciliation) - `network =
 * false` takes the AGPL section-13 obligation out of scope, and the routine os-scope copyleft
 * treatment decides from there.
 */
function declaredNetworkFalseBasis(): string {
  return (
    "the declared target profile's network = false takes the AGPL section-13 obligation out of " +
    "scope (not network-deployed per the declaration) — treated as routine base-image copyleft"
  );
}

/**
 * The imprecise mirror of {@link demotedAgplContainerVerdict}: a bare-`AGPL` os-scope package under
 * a complete project profile with `network = false` demotes to the routine would-be
 * default:copyleft fail (through {@link applyScopeDowngrades}, i.e. `[os_dependencies]`) instead
 * of the escalation, the reason naming the declared basis.
 */
function demotedImpreciseAgplVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  target: string,
  policy: Policy,
): Verdict {
  const failVerdict: Verdict = {
    ...base,
    status: "fail",
    rule: "default:copyleft",
    reason: `imprecise license family "AGPL" in container system package "${target}" would normally escalate to the network-copyleft obligation, but ${declaredNetworkFalseBasis()}`,
  };

  return applyScopeDowngrades(failVerdict, entry, occurrence, policy);
}

function impreciseVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  family: LicenseFamily,
  policy: Policy,
): Verdict {
  const target = occurrence.target;

  if (entry.scope === "os" && family === "AGPL") {
    const profile = policy.target?.profile;

    if (profile !== undefined && !profile.network) {
      return demotedImpreciseAgplVerdict(base, entry, occurrence, target, policy);
    }

    return {
      ...base,
      status: "fail",
      rule: "default:agpl-container",
      reason: `imprecise license family "AGPL" in container system package "${target}" could carry the AGPL network-copyleft obligation (section 13 reaches server-side use) — disambiguate via a [[clarify]] override, or add a scoped [[compatible]] rule if the container is accepted`,
    };
  }

  if (COULD_BE_COPYLEFT_FAMILIES.has(family)) {
    const verdict: Verdict = {
      ...base,
      status: policy.unknownHandling,
      rule: "default:imprecise-copyleft",
      reason: `imprecise license family "${family}" in "${target}" could carry a copyleft obligation — disambiguate via a [[clarify]] override (not silently passed)`,
    };

    return policy.unknownHandling === "fail"
      ? applyScopeDowngrades(verdict, entry, occurrence, policy)
      : verdict;
  }

  return {
    ...base,
    status: "warn",
    rule: "default:imprecise",
    reason: `imprecise license family "${family}" in "${target}" is present but under-specified — disambiguate the precise SPDX id via a [[clarify]] override`,
  };
}

/** What the override recorded and what is seen instead - the fact half of {@link staleVerdict}. */
export function staleDivergence(stale: StaleOverride): string {
  const observed = stale.observed.length > 0 ? stale.observed.join(", ") : "(nothing)";

  if (stale.unaccounted !== undefined) {
    return `the ${stale.source} signal reports "${stale.unaccounted}", which the recorded expression does not account for`;
  }

  if (stale.expected === false) {
    return `it recorded no ${stale.source} detection, but ${stale.source} now reports "${observed}"`;
  }

  return stale.observed.length === 0
    ? `it recorded the ${stale.source} detection "${stale.expected}", but there is no current ${stale.source} detection`
    : `it recorded the ${stale.source} detection "${stale.expected}", but ${stale.source} now reports "${observed}"`;
}

/**
 * A stale override fails the gate loudly before any other lane: what the override recorded is no
 * longer what the package shows, so an old assertion could be masking a relicense. The reason names
 * the package and the divergence; the rule id is distinct and actionable
 * ("override:stale[clarify|builtin]"), and the remedy names the project entry to open - in the id
 * space of the file holding it - or the shipped set when no project entry governs the package.
 * Mapped to exit 1 (a compliance-relevant gate failure) via the violations → exitCodeFor mapping
 * - the stale assertion is never applied.
 */
function staleVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  stale: NonNullable<PackageEntry["finding"]>["staleOverride"],
  decided: ClarifyDecision | undefined,
): Verdict {
  const s = stale as NonNullable<typeof stale>;
  const remedy =
    s.level === "clarify" && decided !== undefined
      ? clarifyCitation(decided.rule)
      : `the ${s.level} override`;

  return {
    ...base,
    status: "fail",
    rule: `override:stale[${s.level}]`,
    reason:
      `STALE override on "${entry.name}@${entry.version}": ${staleDivergence(s)} — the ` +
      `disambiguation was NOT applied (a stale override could mask a ` +
      `relicense). Update or remove ${remedy}.`,
  };
}

/** The [[clarify]] entry governing a package, and whether its stated reason still holds. */
interface ClarifyDecision {
  /** Position in the combined entry list - what unused accounting counts. */
  readonly index: number;
  /** The entry itself, which every id naming it is spelled from. */
  readonly rule: ClarifyRule;
  readonly validity: JustificationValidity;
}

/**
 * What the entry governing this package says of itself against the signal seen now, or undefined
 * when no [[clarify]] entry governs it. The signal is re-partitioned from the package's own claims,
 * so it is the same view the recorded detections were weighed against.
 */
function clarifyDecision(entry: PackageEntry, policy: Policy): ClarifyDecision | undefined {
  const finding = entry.finding;

  if (finding === undefined) {
    return undefined;
  }

  const index = clarifyIndexFor(entry, policy);
  const rule = policy.clarify[index];

  if (rule === undefined) {
    return undefined;
  }

  return {
    index,
    rule,
    validity: justificationValidity(rule, observedSignalBySource(entry.licenseClaims, finding)),
  };
}

/**
 * An entry whose recorded detections all still hold, but whose stated reason the current signal
 * disproves, fails directly below the stale lane. The expression WAS applied - the detection record
 * is right and only the reason for preferring the expression is not - so the remedy is to re-file
 * the entry, and the reason names the values it can move to.
 */
function invalidJustificationVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  decided: ClarifyDecision | undefined,
): Verdict | undefined {
  if (decided === undefined) {
    return undefined;
  }

  const validity = decided.validity;

  if (validity.outcome !== "invalid") {
    return undefined;
  }

  return {
    ...base,
    status: "fail",
    rule: clarifyInvalidRuleId(decided.rule),
    reason: `INVALID justification on "${entry.name}@${entry.version}": ${validity.reason}`,
  };
}

/**
 * An unresolved ScanCode-vs-quick-check disagreement fails the gate - a warn would recreate the
 * silent-absorption failure mode this verdict exists to prevent. The reason names the package, the
 * in-depth assessed expression, the disagreeing quick-check values, and the [[clarify]] remedy.
 */
function scancodeConflictVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  conflict: Extract<AssessmentConflict, { kind: "scancode" }>,
): Verdict {
  const disagreeing = conflict.disagreeing.length > 0 ? conflict.disagreeing.join(", ") : "(none)";

  return {
    ...base,
    status: "fail",
    rule: "conflict:scancode",
    reason:
      `ASSESSMENT CONFLICT on "${entry.name}@${entry.version}": the in-depth ` +
      `ScanCode assessment found "${conflict.assessed}" but the declared/registry ` +
      `answer says "${disagreeing}" — resolve via a [[clarify]] override ` +
      `recording your decision (question the quick check, or re-assess).`,
  };
}

/**
 * A cross-image license-claim divergence fails the gate exactly like a ScanCode disagreement - a
 * human must record which image's claim is right. The reason names every diverging image and its
 * claim set (or "no declared license"), and the [[clarify]] remedy.
 */
function crossImageConflictVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  conflict: Extract<AssessmentConflict, { kind: "cross-image-claims" }>,
): Verdict {
  const perImage = conflict.byTarget
    .map(
      (t) => `${t.target}: ${t.claims.length > 0 ? t.claims.join(", ") : "(no declared license)"}`,
    )
    .join("; ");

  return {
    ...base,
    status: "fail",
    rule: "conflict:cross-image-claims",
    reason:
      `CROSS-IMAGE LICENSE CONFLICT on "${entry.name}@${entry.version}": docker ` +
      `images disagree on its declared license — ${perImage} — resolve via a ` +
      `[[clarify]] override recording your decision.`,
  };
}

/**
 * Dispatch to the matching conflict verdict builder. Both conflict sources share this one gate slot
 * (see verdictFor) - a fail, not a warn, because either kind needs a human decision.
 */
function conflictVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  conflict: AssessmentConflict,
): Verdict {
  return conflict.kind === "cross-image-claims"
    ? crossImageConflictVerdict(base, entry, conflict)
    : scancodeConflictVerdict(base, entry, conflict);
}

/**
 * Citation for an override that fell through to the default:ok lane. A project clarify
 * (clarifyIndexFor !== -1) is cited in its own file's id space; a tool-level builtin (no clarify
 * entry) cites the distinct "override:builtin[i]" rule id it carries - never plain default:ok, so a
 * shipped disambiguation stays auditable. Returns undefined when this is not an override-decided
 * verdict (the caller then falls through to default:ok).
 */
function overrideCitation(
  entry: PackageEntry,
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  target: string,
  expression: string | null,
  policy: Policy,
): Verdict | undefined {
  if (entry.finding?.source !== "override") {
    return undefined;
  }

  const clarifyIndex = clarifyIndexFor(entry, policy);

  if (clarifyIndex !== -1) {
    const rule = policy.clarify[clarifyIndex];

    if (rule !== undefined) {
      return {
        ...base,
        status: "ok",
        rule: clarifyCitation(rule),
        reason: `clarified to "${expression}": ${ruleReason(rule.justification, rule.comment)}`,
      };
    }
  }

  const overrideRule = entry.finding.overrideRule;

  if (overrideRule !== undefined) {
    return {
      ...base,
      status: "ok",
      rule: overrideRule,
      reason: `disambiguated to "${expression}" by a shipped tool-level override in "${target}"`,
    };
  }

  return undefined;
}

function quotedList(names: readonly string[]): string {
  return names.map((name) => `"${name}"`).join(", ");
}

/**
 * Adds to a verdict that the package also offers `alternatives`, which the tool cannot assess, and
 * - unless the package passes anyway - how to accept the package under one. Applied before the
 * scope downgrades, whose suffix must end the reason.
 */
function namingAlternatives(verdict: Verdict, alternatives: readonly string[]): Verdict {
  if (alternatives.length === 0) {
    return verdict;
  }

  const several = alternatives.length > 1;
  const names = quotedList(alternatives);
  const remedy =
    verdict.status === "fail" || verdict.status === "warn"
      ? ` - accept this package with a [[compatible]] entry if ` +
        `${several ? "one of those licenses" : "that license"} applies to you`
      : "";

  return {
    ...verdict,
    reason: `${verdict.reason}; the alternative${several ? "s" : ""} ${names} cannot be assessed${remedy}`,
  };
}

/** {@link namingAlternatives} for every reference and family offered beside the judged license. */
function namingOpaqueAlternatives(verdict: Verdict, assessment: Assessment): Verdict {
  const { opaqueAlternatives, alternativeFamilies } = assessment;

  return namingAlternatives(verdict, [
    ...opaqueAlternatives,
    ...alternativeFamilies.map(impreciseFamilyLabel),
  ]);
}

/** Reason suffix of a would-be fail that `[dev_dependencies] handling = "warn"` downgraded. */
export const DEV_DOWNGRADE_REASON_SUFFIX =
  " — downgraded to warn: dev-only occurrence (dev_dependencies=warn)";

/** Reason suffix of a would-be fail that `[os_dependencies] handling = "warn"` downgraded. */
export const OS_DOWNGRADE_REASON_SUFFIX =
  " — downgraded to warn: os-scope base-image package (os_dependencies=warn)";

/** The scope lever that turned a would-be fail into this warn, if any. */
export function warnDowngrade({ status, reason }: Verdict): "dev" | "os" | undefined {
  if (status !== "warn") {
    return undefined;
  }

  if (reason.endsWith(DEV_DOWNGRADE_REASON_SUFFIX)) {
    return "dev";
  }

  return reason.endsWith(OS_DOWNGRADE_REASON_SUFFIX) ? "os" : undefined;
}

/**
 * Per-occurrence dev-scope downgrade, applied only to a verdict that would otherwise be a default
 * fail (default:copyleft, or default:unknown when unknownHandling="fail"). Keyed strictly on
 * occurrence.isDevDependency:
 *   - a production occurrence → the fail is returned unchanged (the load-bearing safety property
 *     - a shipped copyleft/unknown can never be dev-downgraded).
 *   - a dev occurrence branches on policy.devDependencies:
 *       "fail"   → no downgrade (gate dev exactly like prod).
 *       "warn"   → status "warn", reason appends the auditable dev-only cause,
 *                  rule id preserved so the origin stays traceable.
 *       "ignore" → status "ok", reason names the explicit dev-only opt-out.
 * Higher-precedence lanes (suppression, compatible, clarify, stale, imprecise) never reach this
 * helper - it sits at the would-be default-fail terminals only.
 */
function applyDevScope(failVerdict: Verdict, occurrence: Occurrence, policy: Policy): Verdict {
  if (!occurrence.isDevDependency) {
    return failVerdict;
  }

  const handling = policy.devDependencies;

  if (handling === "fail") {
    return failVerdict;
  }

  if (handling === "ignore") {
    return {
      ...failVerdict,
      status: "ok",
      reason: `${failVerdict.reason} — dev-only occurrence ignored (dev_dependencies=ignore)`,
    };
  }

  return {
    ...failVerdict,
    status: "warn",
    reason: `${failVerdict.reason}${DEV_DOWNGRADE_REASON_SUFFIX}`,
  };
}

/**
 * Package-level os-scope downgrade, applied only to a verdict that would otherwise be a default
 * fail (default:copyleft, or default:unknown when unknownHandling="fail"). Keyed strictly on the
 * package-level entry.scope === "os" (distinct from applyDevScope's occurrence-level
 * isDevDependency) - the container re-scope transform (pipeline.ts) keeps this "os" iff the package
 * is on the OS-ecosystem allowlist, so this check is now ecosystem-accurate: a container system
 * package, never an application dependency baked into an image:
 *   - an app-scope package → the fail is returned unchanged (the os knob never touches app
 *     dependencies, container or not).
 *   - an os-scope package branches on policy.osDependencies:
 *       "fail"   → no downgrade (an os-scope copyleft gates like an app one).
 *       "warn"   → status "warn", reason appends the auditable os-scope cause,
 *                  rule id preserved so the origin stays traceable.
 *       "ignore" → status "ok", reason names the explicit os-only opt-out.
 * Deny is terminal-0 above this helper (denyVerdict returns first in verdictFor), so a denied os
 * package is never reached here.
 */
function applyOsScope(failVerdict: Verdict, entry: PackageEntry, policy: Policy): Verdict {
  if (entry.scope !== "os") {
    return failVerdict;
  }

  const handling = policy.osDependencies;

  if (handling === "fail") {
    return failVerdict;
  }

  if (handling === "ignore") {
    return {
      ...failVerdict,
      status: "ok",
      reason: `${failVerdict.reason} — os-scope base-image package ignored (os_dependencies=ignore)`,
    };
  }

  return {
    ...failVerdict,
    status: "warn",
    reason: `${failVerdict.reason}${OS_DOWNGRADE_REASON_SUFFIX}`,
  };
}

/**
 * Compose the two scope downgraders at a would-be-default-fail terminal. The os lane runs first so
 * an os-scope package is owned by os_dependencies; the dev lane runs on the result, but the two
 * never interact: an os-scope package is never a dev occurrence in the app sense, and an app
 * package never routes through the os lane. Applying os-then-dev keeps an os-scope copyleft at warn
 * even under dev_dependencies=fail: once os downgrades the fail to warn, applyDevScope's "fail"
 * branch returns that warn unchanged.
 */
function applyScopeDowngrades(
  failVerdict: Verdict,
  entry: PackageEntry,
  occurrence: Occurrence,
  policy: Policy,
): Verdict {
  return applyDevScope(applyOsScope(failVerdict, entry, policy), occurrence, policy);
}

/**
 * Terminal-0 deny resolution. Returns the first matching deny rule, checking, in order:
 *   1. the combined assessment expression (name-mode also matches entry.name) -
 *      electing over the union of license deny allowlists;
 *   2. the pre-override observedExpression - a denied observed license an
 *      override rewrote can never be licensed back in;
 *   3. every observed per-claim precise expression - a denied claim is seen however the claims
 *      combine, in every scope.
 * Checks 2–3 pass null as the name so they consult the license allowlist only (name-mode already
 * had its chance against entry.name in check 1) - a per-claim expression must never re-trigger a
 * name-mode rule. Defensive: a finding with no observed expressions simply skips check 3.
 */
function firstDeny(
  rules: ReadonlyArray<IndexedDenyRule>,
  entry: PackageEntry,
  expression: string | null,
): DenyMatch | undefined {
  const combined = denyRuleAmong(rules, expression, entry.name);

  if (combined !== undefined) {
    return combined;
  }

  const observed = entry.finding?.observedExpression;

  if (observed !== undefined) {
    const hit = denyRuleAmong(rules, observed, entry.name);

    if (hit !== undefined) {
      return hit;
    }
  }

  for (const obs of entry.finding?.observedExpressions ?? []) {
    const hit = denyRuleAmong(rules, obs, entry.name);

    if (hit !== undefined) {
      return hit;
    }
  }

  return undefined;
}

/**
 * The exemption decision for an elected branch only an exempted shipped default denies, so the
 * package takes the exemption's warn instead of passing on that branch.
 */
function exemptedElection(
  rules: ExemptionAwareDenyRules,
  entry: PackageEntry,
  elected: string | null,
): DenyDecision | undefined {
  const match =
    elected === null ? undefined : denyRuleAmong(rules.exemptedFirst, elected, entry.name);

  return match === undefined ? undefined : { rule: match, exempted: true };
}

/** The deny lane's decision for one package. */
interface DenyDecision {
  /** The rule cited: one still in force, or an exempted shipped default when `exempted`. */
  readonly rule: DenyMatch;
  /** True when only shipped defaults the policy exempts deny the package. */
  readonly exempted: boolean;
}

/**
 * Decides the exemption on the expression, not on one attributed rule: the package fails when the
 * rules still in force deny it (`SSPL-1.0 AND BUSL-1.1` with only BUSL exempted), and is exempted
 * only when the denial needs an exempted default.
 */
function denyDecision(
  rules: ExemptionAwareDenyRules,
  entry: PackageEntry,
  expression: string | null,
): DenyDecision | undefined {
  const inForce = firstDeny(rules.inForce, entry, expression);

  if (inForce !== undefined) {
    return { rule: inForce, exempted: false };
  }

  const lifted = firstDeny(rules.exemptedFirst, entry, expression);

  return lifted === undefined ? undefined : { rule: lifted, exempted: true };
}

/** The deny lane's decision on the license as stated, else on the branch elected from it. */
function denialOf(
  rules: ExemptionAwareDenyRules,
  entry: PackageEntry,
  { expression, elected }: Assessment,
): DenyDecision | undefined {
  return denyDecision(rules, entry, expression) ?? exemptedElection(rules, entry, elected);
}

/** How a deny rule's pattern reads in a verdict reason. */
function denyPatternText({ rule }: IndexedDenyRule): string {
  return rule.match === "license"
    ? `license pattern "${rule.pattern}"`
    : `package name "${rule.pattern}"`;
}

/**
 * Terminal-0 deny verdict. A matched deny rule force-fails the package with the `denied[i]` rule id
 * and a reason naming the matched license/pattern, every other rule the denial rests on (an OR the
 * deny union covers only across rules), and the source-available rationale. It is a `fail` → mapped
 * to a violation (exit 1) by the existing violations → exitCodeFor mapping. This sits above every
 * other lane (incl. stale), so applyDevScope is never reached for a denied verdict
 * - a dev-only occurrence of a denied license still fails.
 */
function denyVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  denyMatch: DenyMatch,
): Verdict {
  const { ruleId, rule } = denyMatch;
  const others = denyMatch.contributing
    .slice(1)
    .map((other) => `${other.ruleId} (${denyPatternText(other)})`);
  const together = others.length > 0 ? `, together with ${others.join(", ")}` : "";

  return {
    ...base,
    status: "fail",
    rule: ruleId,
    reason:
      `DENIED by ${denyPatternText(denyMatch)}: ${rule.reason}${together} — a use-restricted / ` +
      `source-available license cannot be redistributed in client-shipped ` +
      `artifacts, so no compatible rule, workspace suppression, dev-scope ` +
      `downgrade, or override can license it back in (deny is terminal).`,
  };
}

interface SourceAvailableExemption {
  readonly index: number;
  readonly license: string;
  readonly reason: string;
}

/**
 * The [[allow_source_available]] entry lifting an exempted shipped default (ADR-0013), or undefined
 * for any other rule. The package then surfaces as a warn citing the exemption, so an accepted
 * source-available licence stays visible rather than silently passing.
 */
function sourceAvailableExemption(
  policy: Policy,
  denyRule: IndexedDenyRule,
): SourceAvailableExemption | undefined {
  if (denyRule.ruleId !== BUILTIN_DENY_RULE_ID || denyRule.rule.match !== "license") {
    return undefined;
  }

  const license = denyRule.rule.pattern;
  const index = policy.allowSourceAvailable.findIndex((entry) => entry.license === license);

  if (index === -1) {
    return undefined;
  }

  return { index, license, reason: policy.allowSourceAvailable[index]!.reason };
}

/** Warn verdict for an exempted source-available licence (ADR-0013). */
function exemptionVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  exemption: SourceAvailableExemption,
): Verdict {
  return {
    ...base,
    status: "warn",
    rule: `allow_source_available[${exemption.index}]`,
    reason:
      `source-available license "${exemption.license}" is ALLOWED by an ` +
      `explicit policy exemption: ${exemption.reason} — surfaced as a warning ` +
      `because it is source-available and would otherwise fail by default.`,
  };
}

/**
 * Default:unknown verdict for elected content that still carries a LicenseRef-/DocumentRef- leaf
 * after election. Election ranks a known branch above an opaque one unless a deny rule covers it,
 * so "GPL-3.0-only OR LicenseRef-x" elects GPL-3.0-only and never reaches this function - a ref
 * surviving election means no undenied branch is known, or an AND kept the ref alongside a known
 * conjunct. Reuses the "default:unknown" rule id and [unknown] handling verbatim: the reference's
 * content is unknowable to the tool, so a confident default:ok would misrepresent an assessment
 * that never happened. Same dev/os downgrade semantics as unknownVerdict.
 */
function refUnknownVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  policy: Policy,
): Verdict {
  const verdict = namingAlternatives(
    {
      ...base,
      status: policy.unknownHandling,
      rule: "default:unknown",
      reason: `elected "${assessment.elected}" for "${entry.name}@${entry.version}" in "${occurrence.target}" carries an unassessed LicenseRef/DocumentRef reference whose content is unknowable to the tool ([unknown] handling = "${policy.unknownHandling}")`,
    },
    assessment.alternativeFamilies.map(impreciseFamilyLabel),
  );

  return policy.unknownHandling === "fail"
    ? applyScopeDowngrades(verdict, entry, occurrence, policy)
    : verdict;
}

/**
 * Default:unknown verdict for a package without any known license, or for the labels beside a known
 * one that are not recognized as a license. The dev-scope downgrade applies only to a would-be
 * fail: a default:unknown already "warn" (unknownHandling="warn") is non-gating and is never
 * downgraded.
 */
function unknownVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  unrecognizedLabels: readonly string[],
  policy: Policy,
): Verdict {
  const subject = `"${entry.name}@${entry.version}"`;
  const unknown =
    unrecognizedLabels.length === 0
      ? `license of ${subject} is unknown`
      : `${subject} also states ${quotedList(unrecognizedLabels)}, not recognized as a license,`;
  const verdict: Verdict = {
    ...base,
    status: policy.unknownHandling,
    rule: "default:unknown",
    reason: `${unknown} in "${occurrence.target}" ([unknown] handling = "${policy.unknownHandling}")`,
  };

  return policy.unknownHandling === "fail"
    ? applyScopeDowngrades(verdict, entry, occurrence, policy)
    : verdict;
}

/**
 * Container AGPL escalation: an os-scope system package (the OS-ecosystem allowlist - an
 * application-ecosystem container package is re-keyed to scope "app" upstream and never reaches
 * this branch) whose elected expression carries an AGPL leaf is a real fail, never the routine
 * os-downgraded warn - network copyleft (AGPL section 13) applies to server-side container use, so
 * it must not be softened by os_dependencies="warn"/"ignore" the way ordinary base-image GPL/LGPL
 * is. Bypasses applyScopeDowngrades entirely (both the os and dev lanes); the reason names the
 * elected expression, the container target, the network-interaction rationale, and the scoped
 * `[[compatible]]` remedy.
 */
function agplContainerVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  target: string,
  elected: string,
): Verdict {
  return {
    ...base,
    status: "fail",
    rule: "default:agpl-container",
    reason: `AGPL leaf in elected "${elected}" is a network-copyleft obligation (AGPL section 13 reaches server-side use) in container system package "${target}" — not routine base-image copyleft; add a scoped [[compatible]] rule if this container is accepted`,
  };
}

/**
 * A complete project target profile's `network = false` demotes the precise AGPL-container
 * escalation to the routine would-be default:copyleft fail (through {@link applyScopeDowngrades},
 * i.e. `[os_dependencies]`), the reason naming the declared basis - the explicit flag now owns the
 * applicability fact the escalation used to guess (the container-design reconciliation).
 */
function demotedAgplContainerVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  target: string,
  assessment: Assessment,
  policy: Policy,
): Verdict {
  const failVerdict: Verdict = {
    ...base,
    status: "fail",
    rule: "default:copyleft",
    reason: `copyleft license "${assessment.elected}" in container system package "${target}" carries an AGPL leaf that would normally escalate to the network-copyleft obligation, but ${declaredNetworkFalseBasis()}`,
  };

  return applyScopeDowngrades(
    namingOpaqueAlternatives(failVerdict, assessment),
    entry,
    occurrence,
    policy,
  );
}

/**
 * Copyleft lane: a copyleft elected branch is suppressed when its occurrence sits in a
 * family-justified suppressed workspace; otherwise an os-scope package whose elected expression
 * carries an AGPL leaf escalates to a real fail (agplContainerVerdict, checked before the scope
 * downgraders so os_dependencies can never soften it); otherwise it is a would-be
 * default:copyleft fail routed through the scope downgraders.
 * Split out of verdictFor to keep the precedence walk within the complexity budget; the behavior is
 * unchanged - it runs only when assessment.copyleft is true, below compatible and above the
 * imprecise/unknown lanes.
 */
function copyleftVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  policy: Policy,
): Verdict {
  const target = occurrence.target;
  const suppression = suppressionFor(target, policy);

  if (suppression !== undefined && assessment.electedNode !== null && assessment.elected !== null) {
    const { index, rule } = suppression;
    const justification = suppressionJustification(
      assessment.electedNode,
      assessment.elected,
      rule,
    );

    if (justification !== undefined) {
      return namingOpaqueAlternatives(
        {
          ...base,
          status: "suppressed",
          rule: `workspace.copyleft_suppressed[${index}]`,
          reason: `copyleft "${assessment.elected}" suppressed in "${target}": ${justification} — workspace "${rule.path}" (${rule.description})`,
        },
        assessment,
      );
    }
  }

  if (
    entry.scope === "os" &&
    assessment.electedNode !== null &&
    assessment.elected !== null &&
    copyleftLeafIds(assessment.electedNode).some((id) => AGPL_IDS.has(id))
  ) {
    const profile = policy.target?.profile;

    if (profile !== undefined && !profile.network) {
      return demotedAgplContainerVerdict(base, entry, occurrence, target, assessment, policy);
    }

    return namingOpaqueAlternatives(
      agplContainerVerdict(base, target, assessment.elected),
      assessment,
    );
  }

  return applyScopeDowngrades(
    namingOpaqueAlternatives(
      {
        ...base,
        status: "fail",
        rule: "default:copyleft",
        reason: `copyleft license "${assessment.elected}" (from "${assessment.expression}") is not allowed in "${target}" and no compatible rule or workspace suppression applies`,
      },
      assessment,
    ),
    entry,
    occurrence,
    policy,
  );
}

/**
 * The target-compatibility lane: decides a governed, parseable (non-imprecise, non-null) occurrence
 * against its resolved {@link TargetProfile} via the pure compatibility engine (compat/classify.ts
 * + compat/profile.ts), returning undefined when the lane should NOT decide - the caller then
 * falls through to today's copyleft/imprecise/unknown walk unchanged. Two cases return undefined:
 * the elected branch still carries a LicenseRef-/DocumentRef- leaf after the TARGET-AWARE election
 * (an opaque reference's content is unknowable to the tool, so it routes to the existing [unknown]
 * handling, never `target:ok`); and a defensive `unassessed-ref` fallthrough that can never
 * actually be reached given the check above (the modulated class is only ever `unassessed-ref` when
 * a ref leaf survives into `result.elected`).
 *
 * Maps classifyExpression's five ModulatedClass outcomes: `compatible` → `overrideCitation` first
 * (a clarified package landing target:ok keeps citing `clarify[i]`), else `target:ok`;
 * `held-internal` → ok `target:internal-use` (never overrideCitation - the distinct id must always
 * stay visible, even for a clarified package, per the internal-use hold's own repudiation
 * mitigation); `boundary` → warn `target:boundary`; `incompatible` → fail `target:incompatible`,
 * composed with `applyDevScope` (a dev-only occurrence downgrades exactly like `default:copyleft`
 * does); `residual` → the `unknown_pair` knob (warn by default), a `fail` position also composed
 * with `applyDevScope`. `os` never reaches this lane at all (the caller gates on `entry.scope !==
 * "os"` before calling) - the os reconciliation lives in copyleftVerdict/impreciseVerdict instead,
 * so `applyDevScope` alone (never the os leg of `applyScopeDowngrades`) is the correct, and only,
 * downgrade here.
 */
function targetVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  profile: TargetProfile,
  policy: Policy,
): Verdict | undefined {
  if (assessment.rawNode === null) {
    return undefined;
  }

  const result = classifyExpression(profile, assessment.rawNode);

  if (hasRefLeaf(result.elected)) {
    return undefined;
  }

  const ctx: ReasonContext = {
    elected: renderNode(result.elected),
    occurrenceTarget: occurrence.target,
    profileLabel: formatProfileLabel(profile),
    source: result.sources.join("; "),
  };
  const decided = (status: Verdict["status"], rule: string, reason: string): Verdict =>
    namingOpaqueAlternatives({ ...base, status, rule, reason }, assessment);

  switch (result.class) {
    case "compatible": {
      const citation = overrideCitation(
        entry,
        base,
        occurrence.target,
        assessment.expression,
        policy,
      );

      return citation ?? decided("ok", TARGET_RULE_OK, targetOkReason(ctx));
    }

    case "held-internal":
      return decided("ok", TARGET_RULE_INTERNAL_USE, targetInternalUseReason(ctx));
    case "boundary":
      return decided("warn", TARGET_RULE_BOUNDARY, targetBoundaryReason(ctx));
    case "incompatible":
      return applyDevScope(
        decided("fail", TARGET_RULE_INCOMPATIBLE, targetIncompatibleReason(ctx)),
        occurrence,
        policy,
      );
    case "residual": {
      const knob = policy.target?.unknownPair ?? "warn";
      const verdict = decided(knob, TARGET_RULE_UNKNOWN_PAIR, targetUnknownPairReason(ctx));

      return knob === "fail" ? applyDevScope(verdict, occurrence, policy) : verdict;
    }

    case "unassessed-ref":
      return undefined;
  }
}

/** One version pin rendered for a verdict reason: a single string, or a list joined with commas. */
function versionText(version: string | ReadonlyArray<string>): string {
  return typeof version === "string" ? version : version.join(", ");
}

/** How a package-form rule names what it governs, quoted for the verdict reason. */
function packageRuleSubject(rule: CompatiblePackageRule): string {
  if (rule.packages !== undefined) {
    return rule.packages
      .map((member) => `"${member.name}@${versionText(member.version)}"`)
      .join(", ");
  }

  const selector = rule.name ?? (rule.pattern as string);

  if (rule.version === undefined) {
    return `"${selector}"`;
  }

  return `"${selector}@${versionText(rule.version)}"`;
}

/**
 * Why an entry decides nothing here: the chain that arrives past everything it was judged under,
 * named first, because it is the cause and the failing row may only be collateral. One text for
 * every occurrence the entry governs at this target - what went wrong is the entry's, not any one
 * package's.
 */
function voidedReason(rule: CompatiblePackageRule, voided: VoidedEntry, target: string): string {
  const judged = rule.asDependencyOf.map((parent) => `"${parent}"`).join(", ");

  return `${voided.chain.join(" → ")} introduces "${voided.name}" in "${target}" past everything this acceptance was judged under (${judged}): "as-dependency-of" does not cover how it arrives, so the entry accepts nothing here. Name the introducer, or split the entry so each acceptance covers one way in.`;
}

/** Tier 1: the package-form entry accepts the package, or fails it when its judgment is voided. */
function packageRuleVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  { index, rule, voidedBy }: JudgedPackageRule,
): Verdict {
  if (voidedBy !== undefined) {
    return {
      ...base,
      status: "fail",
      rule: `compatible:voided[${index}]`,
      reason: voidedReason(rule, voidedBy, base.occurrenceTarget),
    };
  }

  return {
    ...base,
    status: "ok",
    rule: `compatible[${index}]`,
    reason: `package ${packageRuleSubject(rule)} accepted by compatible package rule: ${ruleReason(rule.rationale, rule.comment)}`,
  };
}

/**
 * Tier 2: the license-form entry accepts the precise part of the license, and nothing beside it.
 */
function licenseRuleVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  assessment: Assessment,
  { index, rule }: IndexedRule<CompatibleLicenseRule>,
): Verdict {
  return {
    ...base,
    status: "ok",
    rule: `compatible[${index}]`,
    reason: `"${assessment.expression}" satisfies compatible license pattern "${rule.pattern}": ${ruleReason(rule.rationale, rule.comment)}`,
  };
}

/**
 * Activation gate for {@link targetVerdict}, split out of verdictFor to keep the precedence walk
 * within the complexity budget: os-scope never activates the lane (the AGPL-container/network
 * reconciliation lives in copyleftVerdict/impreciseVerdict instead, gated on entry.scope === "os"
 * there); an imprecise/null finding (no rawNode) never activates it either; otherwise a governing
 * profile is resolved once per occurrence and, when present, targetVerdict decides.
 */
function targetLaneVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  policy: Policy,
): Verdict | undefined {
  if (entry.scope === "os" || assessment.rawNode === null) {
    return undefined;
  }

  const profile = resolveTargetProfile(occurrence.target, policy);

  if (profile === undefined) {
    return undefined;
  }

  return targetVerdict(base, entry, occurrence, assessment, profile, policy);
}

/** The verdict one license part gets on its own, with the name a reason gives the part. */
interface PartVerdict {
  readonly part: string;
  readonly verdict: Verdict;
}

/** How much a verdict asks of the reader; the highest one decides for the package. */
const SEVERITY: Readonly<Record<Verdict["status"], number>> = {
  ok: 0,
  suppressed: 1,
  warn: 2,
  fail: 3,
};

/** Adds the package's whole license to a verdict reached without judging each part. */
function namingEveryPart(verdict: Verdict, finding: LicenseFinding | undefined): Verdict {
  if (!statesSeveralParts(finding)) {
    return namingOfferedFamilies(verdict, finding);
  }

  return withWholeLicense(verdict, finding);
}

/** Adds the package's whole license to a verdict when it offers a family beside a license. */
function namingOfferedFamilies(verdict: Verdict, finding: LicenseFinding | undefined): Verdict {
  return finding?.alternativeFamilies === undefined ? verdict : withWholeLicense(verdict, finding);
}

/** `verdict` with a last sentence that states the package's whole license. */
function withWholeLicense(verdict: Verdict, finding: LicenseFinding | undefined): Verdict {
  const sentence = /[.!?]$/.test(verdict.reason) ? verdict.reason : `${verdict.reason}.`;
  const license = conjunctionLabel({
    ...conjunctionOf(finding),
    alternativeFamilies: finding?.alternativeFamilies,
  });

  return { ...verdict, reason: `${sentence} The package states "${license}".` };
}

/**
 * The most severe of the verdicts, its reason naming every part; the first one decides a tie. The
 * deciding reason comes last, because a scope downgrade is recognized by how the reason ends.
 */
function strictestVerdict(parts: readonly PartVerdict[]): Verdict {
  const deciding = parts.reduce((strictest, candidate) =>
    SEVERITY[candidate.verdict.status] > SEVERITY[strictest.verdict.status] ? candidate : strictest,
  ).verdict;

  if (parts.length === 1) {
    return deciding;
  }

  const named = parts.map(({ part, verdict }) => `"${part}" (${verdict.status}, ${verdict.rule})`);

  return { ...deciding, reason: `strictest of ${named.join(" and ")}: ${deciding.reason}` };
}

/** The verdicts on the precise licenses of a package. */
interface PreciseVerdicts {
  readonly precise: readonly PartVerdict[];
  /** The references beside a copyleft license, when their verdict is more severe than its own. */
  readonly reference?: PartVerdict;
}

/**
 * The strictest of the verdicts on the precise licenses, if any, one verdict per family, and one
 * for the unrecognized labels. When two are equally severe, a bare AGPL decides, so its obligation
 * is the one cited when the policy lets every part pass; then the precise part, then a family that
 * could be copyleft, then the labels, then a permissive family. A license held for internal use
 * comes before the AGPL, since a hold must stay visible. A reference decides only when it is more
 * severe than everything else.
 */
function strictestPartVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  { precise, reference }: PreciseVerdicts,
  policy: Policy,
): Verdict {
  const { impreciseFamilies, unrecognizedLabels } = assessment;
  const judged = (isIncluded: (family: LicenseFamily) => boolean): PartVerdict[] =>
    impreciseFamilies.filter(isIncluded).map((family) => ({
      part: impreciseFamilyLabel(family),
      verdict: impreciseVerdict(base, entry, occurrence, family, policy),
    }));
  const isAgpl = (family: LicenseFamily): boolean => family === "AGPL";
  const couldBeCopyleft = (family: LicenseFamily): boolean =>
    COULD_BE_COPYLEFT_FAMILIES.has(family);

  const isHeld = precise.some(({ verdict }) => verdict.rule === TARGET_RULE_INTERNAL_USE);

  return strictestVerdict([
    ...(isHeld ? [...precise, ...judged(isAgpl)] : [...judged(isAgpl), ...precise]),
    ...judged((family) => couldBeCopyleft(family) && !isAgpl(family)),
    ...(unrecognizedLabels.length === 0
      ? []
      : [
          {
            part: `${unrecognizedLabels.join(", ")} (unrecognized)`,
            verdict: unknownVerdict(base, entry, occurrence, unrecognizedLabels, policy),
          },
        ]),
    ...judged((family) => !couldBeCopyleft(family)),
    ...(reference === undefined ? [] : [reference]),
  ]);
}

/** Tiers 2 to 5 for the precise part of the license, whose expression is known. */
function preciseVerdict(
  base: { purl: Purl; occurrenceTarget: TargetIdentity },
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  licenseRule: IndexedRule<CompatibleLicenseRule> | undefined,
  policy: Policy,
): Verdict {
  const target = occurrence.target;

  if (licenseRule !== undefined) {
    return namingOfferedFamilies(licenseRuleVerdict(base, assessment, licenseRule), entry.finding);
  }

  // The target-compatibility lane: below deny/stale/conflict/compatible, above copyleft/unknown.
  // targetLaneVerdict returns undefined when the lane should not decide (no governing profile,
  // os-scope, or a ref-carrying elected branch), so the walk falls through to the lanes below.
  const targetDecided = targetLaneVerdict(base, entry, occurrence, assessment, policy);

  if (targetDecided !== undefined) {
    return targetDecided;
  }

  if (assessment.copyleft) {
    return copyleftVerdict(base, entry, occurrence, assessment, policy);
  }

  const citation = overrideCitation(entry, base, target, assessment.expression, policy);

  if (citation !== undefined) {
    return citation;
  }

  // A LicenseRef-/DocumentRef- leaf that survived election is unassessed content, not a clean
  // permissive finding - route it through the same [unknown] handling as a genuine unknown rather
  // than a confident default:ok. Election already moved a known branch out from under a sibling ref
  // when one was electable, so anything reaching here either is the ref or is an AND that keeps one
  // alongside a known conjunct.
  if (assessment.electedNode !== null && hasRefLeaf(assessment.electedNode)) {
    return refUnknownVerdict(base, entry, occurrence, assessment, policy);
  }

  return namingOpaqueAlternatives(
    {
      ...base,
      status: "ok",
      rule: "default:ok",
      reason: `"${assessment.expression}" (elected "${assessment.elected}") carries no copyleft obligation in "${target}"`,
    },
    assessment,
  );
}

/**
 * The verdict on the precise part, and the one on the references it requires beside a copyleft
 * license, which get the verdict they would get alone. A license rule that accepts the whole part
 * settles its references too, whichever alternative it accepts.
 */
function preciseVerdicts(
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment & { expression: string },
  licenseRule: IndexedRule<CompatibleLicenseRule> | undefined,
  policy: Policy,
): PreciseVerdicts {
  const base = { purl: entry.purl, occurrenceTarget: occurrence.target };
  const verdict = preciseVerdict(base, entry, occurrence, assessment, licenseRule, policy);
  const partLabel = (expression: string): string =>
    conjunctionLabel({
      expression,
      families: [],
      alternativeFamilies: assessment.alternativeFamilies,
    });
  const whole = { precise: [{ part: partLabel(assessment.expression), verdict }] };
  const references = licenseRule === undefined ? besideCopyleft(assessment) : undefined;

  if (!hasExpression(references) || assessment.electedNode === null) {
    return whole;
  }

  const rule = licenseRuleFor(references.expression, occurrence.target, policy);
  const reference = {
    part: references.expression,
    verdict: preciseVerdict(base, entry, occurrence, references, rule, policy),
  };

  if (SEVERITY[reference.verdict.status] <= SEVERITY[verdict.status]) {
    return whole;
  }

  const known = withoutLicenses(assessment.electedNode, hasRefLeaf) ?? assessment.electedNode;

  return { precise: [{ part: partLabel(renderNode(known)), verdict }], reference };
}

/**
 * The verdicts on the precise licenses of an exempted package. An exemption settles the license it
 * names, so what else the package requires is judged as it would be alone.
 */
function exemptedPartVerdicts(
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  exemption: SourceAvailableExemption,
  policy: Policy,
): PreciseVerdicts {
  const base = { purl: entry.purl, occurrenceTarget: occurrence.target };
  const verdict = namingOfferedFamilies(exemptionVerdict(base, exemption), entry.finding);
  const others = besideExempted(assessment, policy);

  if (!hasExpression(others)) {
    return { precise: [{ part: assessment.expression ?? exemption.license, verdict }] };
  }

  const licenseRule = licenseRuleFor(others.expression, occurrence.target, policy);

  const { precise, ...beside } = preciseVerdicts(entry, occurrence, others, licenseRule, policy);

  return { precise: [{ part: exemption.license, verdict }, ...precise], ...beside };
}

/** Walk the precedence chain for one (package × occurrence). */
function verdictFor(
  entry: PackageEntry,
  occurrence: Occurrence,
  assessment: Assessment,
  packageRule: JudgedPackageRule | undefined,
  licenseRule: IndexedRule<CompatibleLicenseRule> | undefined,
  denied: DenyDecision | undefined,
  clarifyDecided: ClarifyDecision | undefined,
  policy: Policy,
): Verdict {
  const { finding } = entry;
  const base = { purl: entry.purl, occurrenceTarget: occurrence.target };

  // Terminal-0: a denied license/rider can never be licensed back in - unless the matched deny is a
  // shipped source-available default the consumer exempted via [[allow_source_available]]
  // (ADR-0013), which surfaces as a warn instead.
  if (denied !== undefined) {
    const exemption = denied.exempted ? sourceAvailableExemption(policy, denied.rule) : undefined;

    if (exemption === undefined) {
      return namingEveryPart(denyVerdict(base, denied.rule), finding);
    }

    if (packageRule !== undefined && packageRule.voidedBy === undefined) {
      return namingEveryPart(exemptionVerdict(base, exemption), finding);
    }

    const parts = exemptedPartVerdicts(entry, occurrence, assessment, exemption, policy);

    return strictestPartVerdict(base, entry, occurrence, assessment, parts, policy);
  }

  const stale = finding?.staleOverride;

  if (stale !== undefined) {
    return namingEveryPart(staleVerdict(base, entry, stale, clarifyDecided), finding);
  }

  // Directly below stale, and never reached by an entry that failed it: the recorded detections
  // hold, and what the entry concluded from them no longer does.
  const disproved = invalidJustificationVerdict(base, entry, clarifyDecided);

  if (disproved !== undefined) {
    return namingEveryPart(disproved, finding);
  }

  // conflict:scancode sits directly below stale and above compatible - a fail, not a warn, because
  // human involvement is necessary and a warn is ignorable (rationale on conflictVerdict). A stale
  // override is strictly more urgent so it fires first; no compatible rule may auto-absorb a
  // disputed answer, so this precedes the compatible lanes.
  const conflict = finding?.conflict;

  if (conflict !== undefined) {
    return namingEveryPart(conflictVerdict(base, entry, conflict), finding);
  }

  if (packageRule !== undefined) {
    return namingEveryPart(packageRuleVerdict(base, packageRule), finding);
  }

  if (assessment.expression === null && assessment.impreciseFamilies.length === 0) {
    return unknownVerdict(base, entry, occurrence, [], policy);
  }

  const parts = hasExpression(assessment)
    ? preciseVerdicts(entry, occurrence, assessment, licenseRule, policy)
    : { precise: [] };

  return strictestPartVerdict(base, entry, occurrence, assessment, parts, policy);
}

/**
 * Pure. Precondition: model.packages carry `finding` (annotateFindings ran); a missing finding is
 * treated as unknown - defensive, documented. Returns one verdict per (package × occurrence),
 * sorted compareCodeUnits on (purl, occurrenceTarget).
 */
export function evaluate(
  model: CanonicalDependencies,
  policy: Policy,
  targetsWithDependencyGraph: ReadonlySet<TargetIdentity>,
): Verdict[] {
  const verdicts: Verdict[] = [];
  // Which package entries the recorded introduction chains contradict, decided once per entry and
  // target before the walk below reads the answer per occurrence.
  const voided = voidedCompatibleEntries(model, policy, targetsWithDependencyGraph);
  const rankers = branchRankers(policy);
  const denyRules = exemptionAwareDenyRules(policy);

  for (const entry of model.packages) {
    const assessment = assessPackage(entry, rankers);
    // Terminal-0 deny match computed once per package: license-mode reads the assessment
    // expression, electing over the deny allowlists (see docs/glossary.md#election); name-mode
    // reads the package name (works even when the expression is null - the use-restriction rider
    // case).
    //
    // Deny is terminal over overrides: an override may have rewritten a denied observed license
    // (e.g. BUSL-1.1 → MIT) into the assessment
    // expression. Deny must also consult the pre-override observed expression;
    // if either the observed or the (possibly-overridden) finding expression is denied, deny fires.
    // A denied observed license can never be licensed back in by any override (deny is terminal
    // over overrides).
    //
    // Deny also consults the set of every observed per-claim precise expression
    // (finding.observedExpressions): if any observed expression is denied, deny fires - regardless
    // of how combine rendered the finding (precise/imprecise/unknown), in every scope. Name-mode
    // (passed null here) is inert per observed expression - it already matched via entry.name
    // above.
    const denied = denialOf(denyRules, entry, assessment);
    // Decided once per package: the clarify entry governing it is the same at every occurrence.
    const clarifyDecided = clarifyDecision(entry, policy);

    for (const occurrence of entry.occurrences) {
      // Compatible matches are per occurrence: an unscoped rule accepts the package at every
      // occurrence; a `where`-scoped rule only at the occurrences its identity prefixes cover.
      // Package form is consulted before license form, each in TOML order; the first match wins.
      const packageRule = judgedPackageRule(
        entry,
        occurrence,
        policy,
        voided,
        targetsWithDependencyGraph,
      );
      const licenseRule =
        packageRule === undefined && assessment.expression !== null
          ? licenseRuleFor(assessment.expression, occurrence.target, policy)
          : undefined;

      verdicts.push(
        verdictFor(
          entry,
          occurrence,
          assessment,
          packageRule,
          licenseRule,
          denied,
          clarifyDecided,
          policy,
        ),
      );
    }
  }

  return verdicts.sort(
    (a, b) =>
      compareCodeUnits(a.purl, b.purl) || compareCodeUnits(a.occurrenceTarget, b.occurrenceTarget),
  );
}

/**
 * One accepted-AGPL container obligation: an os-scope (container system package) occurrence whose
 * elected license carries the AGPL network-copyleft obligation (precise: an AGPL_IDS leaf in the
 * elected expression; imprecise: the bare "AGPL" family token, the same predicates
 * agplContainerVerdict and impreciseVerdict already gate on) but whose verdict at that occurrence
 * is an acceptance - status "ok" via a `[[compatible]]` rule - rather than the
 * default:agpl-container fail. Surfaced as a non-blocking special notice
 * (render/markdown.ts) instead of vanishing: the obligation is accepted, not absent.
 */
export interface AcceptedContainerNotice {
  readonly purl: Purl;
  readonly name: string;
  readonly version: string;
  /** Elected SPDX expression, the bare "AGPL" family token, or every part joined. */
  readonly license: string;
  /** Deduped, compareCodeUnits-sorted occurrence targets accepted at. */
  readonly targets: ReadonlyArray<string>;
  /** The accepting `compatible[i]` rule id (citation, mirrors Verdict.rule). */
  readonly rule: string;
  /** The accepting verdict's reason (citation, mirrors Verdict.reason). */
  readonly reason: string;
}

/**
 * An assessment carries the AGPL network-copyleft obligation - precise (an AGPL_IDS leaf in the
 * elected expression) or imprecise (the bare "AGPL" family token) - the exact two predicates
 * agplContainerVerdict and impreciseVerdict already gate os-scope escalation on, reused here so
 * detection can never drift from the escalation itself.
 */
export function carriesAgplObligation(assessment: Assessment): boolean {
  if (
    assessment.electedNode !== null &&
    copyleftLeafIds(assessment.electedNode).some((id) => AGPL_IDS.has(id))
  ) {
    return true;
  }

  return assessment.impreciseFamilies.includes("AGPL");
}

/**
 * True for a verdict rule that ACCEPTS an AGPL obligation without a real fail: a `[[compatible]]`
 * rule (the only lever above the AGPL-container escalation in the precedence walk), or the
 * network=false-demoted `default:copyleft` outcome landing "ok" via `os_dependencies = "ignore"`
 * - a demoted-ok row must never go silent, so it gets the same notice-style visibility (the "AGPL
 * obligation never silently absent" invariant holds regardless of the profile feature). Both
 * require status "ok" at the call site; this only narrows which rule ids qualify.
 */
function acceptsAgplObligation(rule: string): boolean {
  return rule.startsWith("compatible[") || rule === "default:copyleft";
}

/** The license an accepted-AGPL notice shows, with every family it holds or offers. */
function agplNoticeLicense(entry: PackageEntry, assessment: Assessment): string {
  const { elected, impreciseFamilies, alternativeFamilies } = assessment;

  return statesSeveralParts(entry.finding) || alternativeFamilies.length > 0
    ? conjunctionLabel({ expression: elected, families: impreciseFamilies, alternativeFamilies })
    : (elected ?? "AGPL");
}

/**
 * Accepted-AGPL container notices: one entry per os-scope package carrying the AGPL obligation with
 * at least one occurrence whose verdict is an acceptance - status "ok" via {@link
 * acceptsAgplObligation}. A package with no accepted occurrence contributes nothing; a package also
 * carrying a fail elsewhere is still returned here - the render layer drops the notice of a purl
 * with a fail verdict. Sorted by purl (compareCodeUnits) for determinism; each notice's targets are
 * deduped and sorted the same way.
 */
export function acceptedContainerNotices(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
): AcceptedContainerNotice[] {
  const rankers = branchRankers(policy);
  const verdictByKey = new Map<string, Verdict>();

  for (const verdict of verdicts) {
    verdictByKey.set(`${verdict.purl}\u0000${verdict.occurrenceTarget}`, verdict);
  }

  const notices: AcceptedContainerNotice[] = [];

  for (const entry of model.packages) {
    if (entry.scope !== "os") {
      continue;
    }

    const assessment = assessPackage(entry, rankers);

    if (!carriesAgplObligation(assessment)) {
      continue;
    }

    const targets: string[] = [];
    let rule: string | undefined;
    let reason: string | undefined;

    for (const occurrence of entry.occurrences) {
      const verdict = verdictByKey.get(`${entry.purl}\u0000${occurrence.target}`);

      if (
        verdict === undefined ||
        verdict.status !== "ok" ||
        !acceptsAgplObligation(verdict.rule)
      ) {
        continue;
      }

      targets.push(occurrence.target);
      if (rule === undefined) {
        rule = verdict.rule;
        reason = verdict.reason;
      }
    }

    if (targets.length === 0 || rule === undefined || reason === undefined) {
      continue;
    }

    notices.push({
      purl: entry.purl,
      name: entry.name,
      version: entry.version,
      license: agplNoticeLicense(entry, assessment),
      targets: [...new Set(targets)].sort(compareCodeUnits),
      rule,
      reason,
    });
  }

  return notices.sort((a, b) => compareCodeUnits(a.purl, b.purl));
}

/** Ids of every deny rule some package's denial rests on, the cited one or not. */
function denyingRuleIds(model: CanonicalDependencies, policy: Policy): Set<string> {
  const rules = exemptionAwareDenyRules(policy);
  const rankers = branchRankers(policy);
  const ids = new Set<string>();

  for (const entry of model.packages) {
    const decision = denyDecision(rules, entry, assessPackage(entry, rankers).expression);

    for (const rule of decision?.rule.contributing ?? []) {
      ids.add(rule.ruleId);
    }
  }

  return ids;
}

/**
 * The part of the license the license-form rules were consulted for under a verdict citing `rule`,
 * or would have been had a package-form rule not come first. Undefined when they never were.
 */
function licenseRuleSubject(
  rule: string,
  assessment: Assessment,
  isExempted: boolean,
  policy: Policy,
): Assessment | undefined {
  const cited = /^compatible(?::voided)?\[(\d+)\]$/.exec(rule);

  if (cited !== null) {
    return policy.compatible[Number(cited[1])]?.match === "package" ? assessment : undefined;
  }

  if (isExempted) {
    return besideExempted(assessment, policy);
  }

  const walked =
    (rule.startsWith("default:") && rule !== BUILTIN_DENY_RULE_ID) ||
    rule.startsWith("workspace.copyleft_suppressed[");

  return walked ? assessment : undefined;
}

/**
 * Indices of license-form compatible rules that matched an occurrence something else decided: a
 * package-form rule consulted first, or another part of the license beside the one they accept.
 * They are not unused.
 */
function outrankedLicenseRules(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
): Set<number> {
  const decidedBy = new Map(verdicts.map((v) => [`${v.purl}\u0000${v.occurrenceTarget}`, v.rule]));
  const rankers = branchRankers(policy);
  const denyRules = exemptionAwareDenyRules(policy);
  const outranked = new Set<number>();

  for (const entry of model.packages) {
    const assessment = assessPackage(entry, rankers);
    const isExempted = denialOf(denyRules, entry, assessment)?.exempted === true;

    for (const occurrence of entry.occurrences) {
      const rule = decidedBy.get(`${entry.purl}\u0000${occurrence.target}`) ?? "";
      const subject = licenseRuleSubject(rule, assessment, isExempted, policy);
      const references = subject === undefined ? undefined : besideCopyleft(subject);
      const matched = [subject, references]
        .filter(hasExpression)
        .map(({ expression }) => licenseRuleFor(expression, occurrence.target, policy))
        .find((licenseRule) => licenseRule !== undefined);

      if (matched !== undefined) {
        outranked.add(matched.index);
      }
    }
  }

  return outranked;
}

/**
 * Rule ids of deny/compatible/clarify entries that never decided anything - stale-policy hygiene.
 * Deny usage counts every rule a denial rests on, cited or not. Compatible usage is read from cited
 * verdict rules (a license-form compatible rule also counts when a package-form rule outranked it
 * on an occurrence it matched); clarify usage comes from annotateFindings' usedClarifyIndices (a
 * clarify rule is "used" when it replaced a finding, even if a higher-precedence compatible rule
 * decided the final verdict). Suppression entries are never reported. Returned in TOML array order:
 * deny first, then compatible, then clarify.
 */
export function unusedRuleIds(
  policy: Policy,
  model: CanonicalDependencies,
  verdicts: ReadonlyArray<Verdict>,
  usedClarifyIndices: ReadonlySet<number>,
): string[] {
  const cited = new Set(verdicts.map((v) => v.rule));
  const outranked = outrankedLicenseRules(model, policy, verdicts);
  const unused: string[] = [];

  const denying = denyingRuleIds(model, policy);

  policy.deny.forEach((_, index) => {
    if (!cited.has(`denied[${index}]`) && !denying.has(`denied[${index}]`)) {
      unused.push(`denied[${index}]`);
    }
  });
  policy.compatible.forEach((_, index) => {
    const id = `compatible[${index}]`;

    // An entry whose judgment the chains contradicted decided every occurrence it governs - as a
    // failure. Reporting it "unused" beside those failures would contradict them.
    if (!cited.has(id) && !cited.has(`compatible:voided[${index}]`) && !outranked.has(index)) {
      unused.push(id);
    }
  });
  policy.clarify.forEach((rule, index) => {
    // An entry the signal disproved decided every occurrence it governs - as a failure. Reporting
    // it "unused" beside those failures would contradict them.
    if (!usedClarifyIndices.has(index) && !cited.has(clarifyInvalidRuleId(rule))) {
      unused.push(clarifyCitation(rule));
    }
  });
  return unused;
}

/** A [[clarify]] entry the current signal has left with nothing to correct. */
export interface UnnecessaryClarifyEntry {
  /** The entry's citation id, as every other surface spells it. */
  readonly rule: string;
  /** Which of the entry's own assertions has become moot, in the words the maintainer reads. */
  readonly reason: string;
}

/**
 * Why the entry governing this package has nothing left to do here, or undefined while it still has
 * something. An entry finishes two ways: the sources caught up with it, so its expression was never
 * applied because the observed finding already satisfied it, or its stated reason became moot. A
 * stale entry is doing something - failing - and is neither.
 */
function mootReason(
  finding: PackageEntry["finding"],
  decided: ClarifyDecision,
): string | undefined {
  if (finding === undefined || finding.staleOverride !== undefined) {
    return undefined;
  }

  if (finding.source !== "override") {
    return finding.expression === null
      ? undefined
      : `the sources now report "${finding.expression}", which already satisfies the recorded expression`;
  }

  return decided.validity.outcome === "unnecessary" ? decided.validity.reason : undefined;
}

/**
 * The concrete versions a clarify entry pins. Empty when it pins none - such an entry covers every
 * version, so there is no absent version to guard.
 */
function pinnedVersions(rule: ClarifyRule): string[] {
  const { version } = rule;

  if (version === undefined) {
    return [];
  }

  return typeof version === "string" ? [version] : [...version];
}

/**
 * The entries a maintainer can drop: those the sources have caught up with, and those whose
 * justification was true and whose subject has since gone away - a scan that stopped
 * over-reporting, two sources that came to agree.
 *
 * Never a verdict and never printed. An entry is reported only when EVERY package it governs says
 * the same thing, so one package still needing it - or one where the recorded detection itself
 * diverged - keeps it. Sorted by entry position for a stable answer.
 */
export function unnecessaryClarifyEntries(
  model: CanonicalDependencies,
  policy: Policy,
): UnnecessaryClarifyEntry[] {
  const moot = new Map<number, string>();
  const needed = new Set<number>();
  const seenVersions = new Map<number, Set<string>>();

  for (const entry of model.packages) {
    const decided = clarifyDecision(entry, policy);

    if (decided === undefined) {
      continue;
    }

    // Record that this pinned version was actually present this run. An entry is finished only when
    // every version it pins was seen AND found moot: a pinned version absent from the scan may be a
    // temporarily-absent package the entry must keep guarding, so it blocks removal below
    // - dropping the whole entry would discard that pin and leave the gate without a clarification
    // when the version reappears.
    let seen = seenVersions.get(decided.index);

    if (seen === undefined) {
      seen = new Set();
      seenVersions.set(decided.index, seen);
    }

    seen.add(entry.version);

    const reason = mootReason(entry.finding, decided);

    if (reason === undefined) {
      needed.add(decided.index);
    } else if (!moot.has(decided.index)) {
      moot.set(decided.index, reason);
    }
  }

  const allPinnedVersionsSeen = (index: number): boolean => {
    const seen = seenVersions.get(index) ?? new Set<string>();

    return pinnedVersions(policy.clarify[index]!).every((version) => seen.has(version));
  };

  return [...moot]
    .filter(([index]) => !needed.has(index) && allPinnedVersionsSeen(index))
    .sort(([a], [b]) => a - b)
    .map(([index, reason]) => ({ rule: clarifyCitation(policy.clarify[index]!), reason }));
}
