/**
 * Per-container counts of the copyleft system packages a report can state once instead of row by
 * row: those the policy leaves as a routine warning, and those its `[[compatible]]` entries accept.
 *
 * Pure projections over evaluated verdicts; neither changes a verdict.
 */
import {
  compareCodeUnits,
  impreciseFamilyLabel,
  type CanonicalDependencies,
  type PackageEntry,
  type Purl,
  type TargetIdentity,
  type Verdict,
} from "../../model/dependencies";
import { copyleftLeafTexts, hasRefLeaf } from "../../normalize/expression";
import { COULD_BE_COPYLEFT_FAMILIES } from "../../normalize/family";
import { branchRankers, type BranchRankers } from "./deny";
import { assessPackage, carriesAgplObligation, type Assessment } from "./evaluate";
import type { Policy } from "../schema";
import type { CompatibleRule, Rationale } from "../schema/compatible";

/** How many of a container's packages carry one license. */
export interface LicenseCount {
  /** One SPDX id with its exception when it has one, or a family label like "GPL (imprecise)". */
  readonly license: string;
  readonly packages: number;
}

/** One container's system packages warned only by `default:copyleft`. */
export interface SystemCopyleftSummary {
  /** The container's `docker:<source>` identity. */
  readonly target: TargetIdentity;
  /** The counted packages, sorted. */
  readonly purls: ReadonlyArray<Purl>;
  /** Sorted by license. A package under two copyleft licenses counts under each. */
  readonly licenses: ReadonlyArray<LicenseCount>;
  /** How many counted packages also declare a label that was not recognized as a license. */
  readonly unrecognizedLabels: number;
}

/** How many of a container's packages were accepted for one rationale. */
export interface RationaleCount {
  readonly rationale: Rationale;
  readonly packages: number;
}

/** One container's copyleft system packages that `[[compatible]]` entries accept. */
export interface AcceptedSystemCopyleft extends SystemCopyleftSummary {
  /** Sorted by rationale. Each package counts once, under the entry that accepted it. */
  readonly rationales: ReadonlyArray<RationaleCount>;
  /** How many counted packages require or offer a license reference that cannot be assessed. */
  readonly unassessedReferences: number;
}

/** What a copyleft system package counts as in the tables. */
interface CopyleftObligation {
  /** Its distinct copyleft SPDX ids. */
  readonly licenses: ReadonlyArray<string>;
  /** The label of each family that could be copyleft. */
  readonly families: ReadonlyArray<string>;
  /** True when the license neither holds nor offers a family known without a version. */
  readonly isPrecise: boolean;
  /** True when the license requires a `LicenseRef-`, or offers one that is not denied. */
  readonly hasUnassessedReference: boolean;
}

/** A copyleft system package at one container, with the verdict it got there. */
interface SystemCopyleftOccurrence extends CopyleftObligation {
  readonly purl: Purl;
  readonly hasUnrecognizedLabel: boolean;
  readonly verdict: Verdict;
}

function holdsUnassessedReference({ electedNode, opaqueAlternatives }: Assessment): boolean {
  return (electedNode !== null && hasRefLeaf(electedNode)) || opaqueAlternatives.length > 0;
}

/** The copyleft obligation of a package, or undefined for AGPL, which has its own notice. */
function copyleftObligation(
  entry: PackageEntry,
  rankers: BranchRankers,
): CopyleftObligation | undefined {
  const assessment = assessPackage(entry, rankers);
  const { copyleft, electedNode, impreciseFamilies, alternativeFamilies } = assessment;

  if (carriesAgplObligation(assessment)) {
    return undefined;
  }

  const preciseLicenses = copyleft && electedNode !== null ? copyleftLeafTexts(electedNode) : [];
  const familyLabels = impreciseFamilies
    .filter((family) => COULD_BE_COPYLEFT_FAMILIES.has(family))
    .map(impreciseFamilyLabel);

  if (preciseLicenses.length + familyLabels.length === 0) {
    return undefined;
  }

  return {
    licenses: [...new Set(preciseLicenses)],
    families: familyLabels,
    isPrecise: impreciseFamilies.length + alternativeFamilies.length === 0,
    hasUnassessedReference: holdsUnassessedReference(assessment),
  };
}

/** The copyleft occurrences of system packages, as far as `counted` counts them, by container. */
function occurrencesByContainer(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
  counted: (occurrence: SystemCopyleftOccurrence) => SystemCopyleftOccurrence | undefined,
): [TargetIdentity, SystemCopyleftOccurrence[]][] {
  const rankers = branchRankers(policy);
  const packageByPurl = new Map<Purl, Omit<SystemCopyleftOccurrence, "verdict">>();

  for (const entry of model.packages) {
    const obligation = entry.scope === "os" ? copyleftObligation(entry, rankers) : undefined;

    if (obligation !== undefined) {
      const hasUnrecognizedLabel = (entry.finding?.unrecognizedTokens ?? []).length > 0;

      packageByPurl.set(entry.purl, { ...obligation, purl: entry.purl, hasUnrecognizedLabel });
    }
  }

  const byContainer = new Map<TargetIdentity, SystemCopyleftOccurrence[]>();

  for (const verdict of verdicts) {
    const obligation = packageByPurl.get(verdict.purl);
    const occurrence = obligation === undefined ? undefined : counted({ ...obligation, verdict });

    if (occurrence === undefined) {
      continue;
    }

    const occurrences = byContainer.get(verdict.occurrenceTarget) ?? [];

    occurrences.push(occurrence);
    byContainer.set(verdict.occurrenceTarget, occurrences);
  }

  return [...byContainer].sort(([a], [b]) => compareCodeUnits(a, b));
}

/** Occurrences of each value, sorted by value. */
function tally<T extends string>(values: Iterable<T>): [value: T, count: number][] {
  const counts = new Map<T, number>();

  for (const value of values) {
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }

  return [...counts].sort(([a], [b]) => compareCodeUnits(a, b));
}

function summaryOf(
  target: TargetIdentity,
  occurrences: ReadonlyArray<SystemCopyleftOccurrence>,
): SystemCopyleftSummary {
  const licenses = occurrences.flatMap((occurrence) => [
    ...occurrence.licenses,
    ...occurrence.families,
  ]);

  return {
    target,
    purls: occurrences.map(({ purl }) => purl).sort(compareCodeUnits),
    licenses: tally(licenses).map(([license, packages]) => ({ license, packages })),
    unrecognizedLabels: occurrences.filter(({ hasUnrecognizedLabel }) => hasUnrecognizedLabel)
      .length,
  };
}

/**
 * One summary per container with a routine copyleft warning, sorted by container.
 *
 * A package with an unassessed reference is excluded: those terms may be the ones that matter, so
 * its warning needs reading on its own. So does the warning of a package with an imprecise family
 * beside its license or offered instead of it, whose version is still to be settled.
 */
export function systemCopyleftSummaries(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
): SystemCopyleftSummary[] {
  return occurrencesByContainer(model, policy, verdicts, (occurrence) =>
    occurrence.verdict.status === "warn" &&
    occurrence.verdict.rule === "default:copyleft" &&
    occurrence.isPrecise &&
    !occurrence.hasUnassessedReference
      ? occurrence
      : undefined,
  ).map(([target, occurrences]) => summaryOf(target, occurrences));
}

/** The `[[compatible]]` entry that accepted this occurrence, if one did. */
function acceptingRule(verdict: Verdict, policy: Policy): CompatibleRule | undefined {
  const cited = verdict.status === "ok" ? /^compatible\[(\d+)\]$/.exec(verdict.rule) : null;

  return cited === null ? undefined : policy.compatible[Number(cited[1])];
}

/**
 * What an entry accepted of an occurrence: all of it for a package entry, the precise licenses only
 * for a license entry. Undefined when that is no copyleft license.
 */
function acceptedPartOf(
  occurrence: SystemCopyleftOccurrence,
  policy: Policy,
): SystemCopyleftOccurrence | undefined {
  const rule = acceptingRule(occurrence.verdict, policy);

  if (rule?.match === "license") {
    return occurrence.licenses.length === 0 ? undefined : { ...occurrence, families: [] };
  }

  return rule === undefined ? undefined : occurrence;
}

/** One block per container with an accepted copyleft system package, sorted by container. */
export function acceptedSystemCopyleft(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
): AcceptedSystemCopyleft[] {
  return occurrencesByContainer(model, policy, verdicts, (occurrence) =>
    acceptedPartOf(occurrence, policy),
  ).map(([target, occurrences]) => ({
    ...summaryOf(target, occurrences),
    rationales: tally(
      occurrences.flatMap(({ verdict }) => acceptingRule(verdict, policy)?.rationale ?? []),
    ).map(([rationale, packages]) => ({ rationale, packages })),
    unassessedReferences: occurrences.filter(({ hasUnassessedReference }) => hasUnassessedReference)
      .length,
  }));
}
