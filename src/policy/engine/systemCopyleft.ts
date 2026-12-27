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
import { copyleftLeafTexts, type ExpressionNode } from "../../normalize/expression";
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

/** One container's system packages whose only finding is a `default:copyleft` warning. */
export interface SystemCopyleftSummary {
  /** The container's `docker:<source>` identity. */
  readonly target: TargetIdentity;
  /** The counted packages, sorted. */
  readonly purls: ReadonlyArray<Purl>;
  /** Sorted by license. A package under two copyleft licenses counts under each. */
  readonly licenses: ReadonlyArray<LicenseCount>;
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

/** A copyleft system package at one container, with the verdict it got there. */
interface SystemCopyleftOccurrence {
  readonly purl: Purl;
  readonly electedNode: ExpressionNode;
  readonly verdict: Verdict;
}

/**
 * The elected license when it is a plain copyleft obligation, else undefined.
 *
 * AGPL is excluded because it has its own escalation and notice, and an expression with an
 * unassessable alternative because that alternative may be the license that applies.
 */
function routineCopyleftNode(assessment: Assessment): ExpressionNode | undefined {
  const { copyleft, electedNode, opaqueAlternatives } = assessment;

  if (!copyleft || electedNode === null || opaqueAlternatives.length > 0) {
    return undefined;
  }

  return carriesAgplObligation(assessment) ? undefined : electedNode;
}

/** The routine copyleft occurrences of system packages whose verdict `selects`, by container. */
function occurrencesByContainer(
  model: CanonicalDependencies,
  policy: Policy,
  verdicts: ReadonlyArray<Verdict>,
  selects: (verdict: Verdict) => boolean,
): [TargetIdentity, SystemCopyleftOccurrence[]][] {
  const rankers = branchRankers(policy);
  const nodeByPurl = new Map<Purl, ExpressionNode>();

  for (const entry of model.packages) {
    const node =
      entry.scope === "os" ? routineCopyleftNode(assessPackage(entry, rankers)) : undefined;

    if (node !== undefined) {
      nodeByPurl.set(entry.purl, node);
    }
  }

  const byContainer = new Map<TargetIdentity, SystemCopyleftOccurrence[]>();

  for (const verdict of verdicts) {
    const electedNode = nodeByPurl.get(verdict.purl);

    if (electedNode === undefined || !selects(verdict)) {
      continue;
    }

    const occurrences = byContainer.get(verdict.occurrenceTarget) ?? [];

    occurrences.push({ purl: verdict.purl, electedNode, verdict });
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
