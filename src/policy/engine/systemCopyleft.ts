/**
 * Per-container counts of the copyleft system packages a report can state once instead of row by
 * row: those the policy leaves as a routine warning, and those its `[[compatible]]` entries accept.
 *
 * Pure projections over evaluated verdicts; neither changes a verdict.
 */
import {
  compareCodeUnits,
  type CanonicalDependencies,
  type Purl,
  type TargetIdentity,
  type Verdict,
} from "../../model/dependencies";
import { copyleftLeafTexts, hasRefLeaf, type ExpressionNode } from "../../normalize/expression";
import { branchRankers } from "./deny";
import { assessPackage, carriesAgplObligation, type Assessment } from "./evaluate";
import type { Policy } from "../schema";
import type { Rationale } from "../schema/compatible";

/** How many of a container's packages carry one license. */
export interface LicenseCount {
  /** One SPDX id, with its exception when it has one. */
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
}

/** A system package the shared table text can describe. */
interface RoutineCopyleftPackage {
  readonly electedNode: ExpressionNode;
  readonly hasUnrecognizedLabel: boolean;
}

/** A copyleft system package at one container, with the verdict it got there. */
interface SystemCopyleftOccurrence extends RoutineCopyleftPackage {
  readonly purl: Purl;
  readonly verdict: Verdict;
}

/**
 * The elected license when it is a plain copyleft obligation, else undefined.
 *
 * AGPL is excluded because it has its own escalation and notice. A `LicenseRef-` is excluded, as an
 * alternative or as a part, because its terms are unknown and may be the ones that matter.
 */
function routineCopyleftNode(assessment: Assessment): ExpressionNode | undefined {
  const { copyleft, electedNode, opaqueAlternatives } = assessment;

  if (!copyleft || electedNode === null || opaqueAlternatives.length > 0) {
    return undefined;
  }

  return hasRefLeaf(electedNode) || carriesAgplObligation(assessment) ? undefined : electedNode;
}

/** The routine copyleft occurrences of system packages whose verdict `selects`, by container. */
function occurrencesByContainer(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
  selects: (verdict: Verdict) => boolean,
): [TargetIdentity, SystemCopyleftOccurrence[]][] {
  const rankers = branchRankers(policy);
  const routineByPurl = new Map<Purl, RoutineCopyleftPackage>();

  for (const entry of model.packages) {
    const electedNode =
      entry.scope === "os" ? routineCopyleftNode(assessPackage(entry, rankers)) : undefined;

    if (electedNode !== undefined) {
      const hasUnrecognizedLabel = (entry.finding?.unrecognizedTokens ?? []).length > 0;

      routineByPurl.set(entry.purl, { electedNode, hasUnrecognizedLabel });
    }
  }

  const byContainer = new Map<TargetIdentity, SystemCopyleftOccurrence[]>();

  for (const verdict of verdicts) {
    const routine = routineByPurl.get(verdict.purl);

    if (routine === undefined || !selects(verdict)) {
      continue;
    }

    const occurrences = byContainer.get(verdict.occurrenceTarget) ?? [];

    occurrences.push({ ...routine, purl: verdict.purl, verdict });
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
  const licenses = occurrences.flatMap(({ electedNode }) => [
    ...new Set(copyleftLeafTexts(electedNode)),
  ]);

  return {
    target,
    purls: occurrences.map(({ purl }) => purl).sort(compareCodeUnits),
    licenses: tally(licenses).map(([license, packages]) => ({ license, packages })),
    unrecognizedLabels: occurrences.filter(({ hasUnrecognizedLabel }) => hasUnrecognizedLabel)
      .length,
  };
}

/** One summary per container with a routine copyleft warning, sorted by container. */
export function systemCopyleftSummaries(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
): SystemCopyleftSummary[] {
  return occurrencesByContainer(
    model,
    policy,
    verdicts,
    ({ status, rule }) => status === "warn" && rule === "default:copyleft",
  ).map(([target, occurrences]) => summaryOf(target, occurrences));
}

/** The rationale of the `[[compatible]]` entry that accepted this occurrence, if one did. */
function acceptingRationale(verdict: Verdict, policy: Policy): Rationale | undefined {
  const cited = verdict.status === "ok" ? /^compatible\[(\d+)\]$/.exec(verdict.rule) : null;

  return cited === null ? undefined : policy.compatible[Number(cited[1])]?.rationale;
}

/** One block per container with an accepted routine copyleft package, sorted by container. */
export function acceptedSystemCopyleft(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
): AcceptedSystemCopyleft[] {
  const rationaleOf = (verdict: Verdict): Rationale | undefined =>
    acceptingRationale(verdict, policy);

  return occurrencesByContainer(
    model,
    policy,
    verdicts,
    (verdict) => rationaleOf(verdict) !== undefined,
  ).map(([target, occurrences]) => ({
    ...summaryOf(target, occurrences),
    rationales: tally(occurrences.flatMap(({ verdict }) => rationaleOf(verdict) ?? [])).map(
      ([rationale, packages]) => ({ rationale, packages }),
    ),
  }));
}
