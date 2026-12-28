/**
 * Per-value justification predicates: whether a `[[clarify]]` entry's stated reason still holds
 * against what the sources report now.
 *
 * Each value of the closed justification set asserts something specific about the two lanes - the
 * declared/registry claim and the in-depth scan - and most of those assertions are checkable. One
 * the evidence disproves fails the gate. One whose subject has simply gone away leaves the entry
 * unnecessary rather than wrong: that is a signal for the maintainer, never a failure.
 *
 * Every predicate reads the licences a lane's members resolve to. A member naming no licence ("Dual
 * License") weighs on nothing, and one naming only a family ("BSD") weighs only on an entry that
 * adopts the declared claim. A family that a label joins to other names ("MIT and BSD") weighs on
 * every entry, since recording the label records both. A lane that stopped reporting what the entry
 * recorded is the staleness precondition's business, decided before any of this runs.
 */

import parseSpdx from "spdx-expression-parse";

import {
  asRawLicense,
  type CanonicalLicense,
  type LicenseFamily,
  type RawLicense,
} from "../../model/dependencies";
import {
  andLeaves,
  canonicalizeExpression,
  leafIds,
  orLeaves,
  type ExpressionNode,
} from "../../normalize/expression";
import { coversFamily, isInFamily } from "../../normalize/family";
import { readLabel } from "../../normalize/label";
import { partsOf } from "../../findings/labelParts";
import { accountsFor } from "../../findings/overrides";
import { JUSTIFICATION_LANES, type DetectedSource, type Justification } from "../schema/clarify";
import type { ObservedSignal } from "../../findings/signals";

/** What a validity check reads off an entry: its stated reason and the expression it records. */
export interface JustifiedExpression {
  readonly justification: Justification;
  readonly expression: CanonicalLicense;
}

/**
 * The verdict on one entry's justification.
 *
 * `invalid` is a gate failure - the reason names the divergence and the sanctioned refile.
 * `unnecessary` is the maintainer signal: the justification was true and the thing it corrected is
 * gone, so the entry can be dropped.
 */
export type JustificationValidity =
  | { readonly outcome: "ok" }
  | { readonly outcome: "invalid"; readonly reason: string }
  | { readonly outcome: "unnecessary"; readonly reason: string };

const OK: JustificationValidity = { outcome: "ok" };

/** The values an entry the evidence disproves can legally move to, named in every reason. */
const REFILE =
  "file the entry under the justification the evidence now supports, under " +
  '"contradictory-claims-recorded" when the sources genuinely disagree, or accept the licence ' +
  'outright with a [[compatible]] entry whose rationale is "license-reviewed"';

function invalid(detail: string, justification: Justification): JustificationValidity {
  return {
    outcome: "invalid",
    reason: `"${justification}" no longer holds: ${detail} — ${REFILE}.`,
  };
}

function unnecessary(detail: string, justification: Justification): JustificationValidity {
  return {
    outcome: "unnecessary",
    reason: `"${justification}" has nothing left to correct: ${detail}.`,
  };
}

/** Every precise expression a lane member states, in lane order. */
function preciseMembers(lane: ReadonlyArray<RawLicense>): CanonicalLicense[] {
  return lane
    .flatMap((member) => partsOf(readLabel(member)))
    .flatMap((part) => (part.kind === "license" ? [part.expression] : []));
}

/** Every family a lane member names without a version, in lane order. */
function familiesOf(lane: ReadonlyArray<RawLicense>): LicenseFamily[] {
  const families = lane
    .flatMap((member) => partsOf(readLabel(member)))
    .flatMap((part) => (part.kind === "family" ? [part.family] : []));

  return [...new Set(families)];
}

/** The families a lane member joins to other names in one label. */
function joinedFamiliesOf(lane: ReadonlyArray<RawLicense>): LicenseFamily[] {
  return familiesOf(lane.filter((member) => readLabel(member).kind === "combination"));
}

/** The SPDX leaf ids across some expressions; an unparseable one contributes none. */
function leavesOf(expressions: ReadonlyArray<string>): Set<string> {
  const ids = new Set<string>();

  for (const expression of expressions) {
    try {
      for (const id of leafIds(parseSpdx(expression) as ExpressionNode).ids) {
        ids.add(id);
      }
    } catch {
      /* nothing to compare */
    }
  }

  return ids;
}

/** The parsed expression, or null when it is not SPDX at all - defensive, never thrown. */
function parseNode(expression: string): ExpressionNode | null {
  try {
    return parseSpdx(expression) as ExpressionNode;
  } catch {
    return null;
  }
}

function sameLeaves(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  return a.size === b.size && [...a].every((id) => b.has(id));
}

/** Whether `choice` offers every one of `licences`, a licence of each family, and no other. */
function offersExactly(
  choice: ReadonlySet<string>,
  licences: ReadonlySet<string>,
  families: ReadonlyArray<LicenseFamily>,
): boolean {
  const offered = [...choice];

  return (
    [...licences].every((licence) => choice.has(licence)) &&
    families.every((family) => offered.some((licence) => isInFamily(licence, family))) &&
    offered.every(
      (licence) => licences.has(licence) || families.some((family) => isInFamily(licence, family)),
    )
  );
}

/**
 * Whether the declared claims, taken together, join exactly the licences of `choice`, each with its
 * exception, and one of each family. A claim that offers that very choice says nothing against it.
 */
function joinsChoice(
  declared: ReadonlyArray<CanonicalLicense>,
  families: ReadonlyArray<LicenseFamily>,
  choice: ReadonlyArray<string>,
): boolean {
  const offered = new Set(choice);
  const joined = new Set<string>();

  for (const claim of declared) {
    const node = parseNode(claim);
    const alternatives = node === null ? null : orLeaves(node);

    if (alternatives !== null && sameLeaves(new Set(alternatives), offered)) {
      continue;
    }

    const licences = node === null ? null : andLeaves(node);

    if (licences === null) {
      return false;
    }

    licences.forEach((licence) => joined.add(licence));
  }

  return joined.size + families.length === 0 || offersExactly(offered, joined, families);
}

/**
 * The entry records a choice the package offers, which a source joined with AND: the scan, or a
 * declared label such as `MIT/Apache-2.0`. It is disproved when the scan's leaves are not the
 * recorded choice, or when the declared side offers none of the recorded licences. Where the
 * declared side is the one that joins, or the only one that states a licence, it has to join
 * exactly the recorded ones.
 */
function dualLicenseChoice(
  rule: JustifiedExpression,
  signal: ObservedSignal,
): JustificationValidity {
  const node = parseNode(rule.expression);
  const choice = node === null ? null : orLeaves(node);

  if (choice === null) {
    return invalid(`the recorded "${rule.expression}" is not a choice`, rule.justification);
  }

  const chosen = leavesOf(choice);
  const scanned = leavesOf(preciseMembers(signal.intensive));
  const scannedFamilies = joinedFamiliesOf(signal.intensive);
  const isScanned = scanned.size + scannedFamilies.length > 0;

  if (isScanned && !offersExactly(chosen, scanned, scannedFamilies)) {
    return invalid(
      `the in-depth scan reads "${signal.intensive.join(", ")}", not the recorded choice`,
      rule.justification,
    );
  }

  const claims = preciseMembers(signal.registry);
  const families = joinedFamiliesOf(signal.registry);
  const declarationJoins = families.length > 0 || claims.some((claim) => claim.includes(" AND "));

  if ((!isScanned || declarationJoins) && !joinsChoice(claims, families, choice)) {
    return invalid(
      `the declared claim "${signal.registry.join(", ")}" does not join exactly the licences of ` +
        `the recorded "${rule.expression}"`,
      rule.justification,
    );
  }

  const declared = leavesOf(claims);

  if (declared.size > 0 && ![...chosen].some((id) => declared.has(id))) {
    return invalid(
      `the declared claim "${signal.registry.join(", ")}" offers none of the recorded licences`,
      rule.justification,
    );
  }

  return OK;
}

/**
 * The entry drops leaves the scan reported from files that do not govern the package. Once the scan
 * reports nothing outside the recorded expression there is nothing left to drop.
 */
function scanOverdetection(
  rule: JustifiedExpression,
  signal: ObservedSignal,
): JustificationValidity {
  const scanned = leavesOf(preciseMembers(signal.intensive));

  if (scanned.size === 0) {
    return OK;
  }

  const recorded = leavesOf([rule.expression]);
  const reportsMore =
    [...scanned].some((id) => !recorded.has(id)) ||
    joinedFamiliesOf(signal.intensive).some((family) => !coversFamily(rule.expression, family));

  return reportsMore
    ? OK
    : unnecessary(
        "the in-depth scan reports no licence outside the recorded expression",
        rule.justification,
      );
}

/**
 * The entry adopts the scan's reading, so the recorded expression has to account for every licence
 * the scan reads and every family it joins to one. One it does not cover disproves the adoption.
 */
function adoptsScanReading(
  rule: JustifiedExpression,
  signal: ObservedSignal,
): JustificationValidity {
  const unaccounted = [
    ...preciseMembers(signal.intensive).filter((member) => !accountsFor(rule.expression, member)),
    ...joinedFamiliesOf(signal.intensive).filter(
      (family) => !coversFamily(rule.expression, family),
    ),
  ];

  return unaccounted.length === 0
    ? OK
    : invalid(
        `the recorded expression does not account for the in-depth scan's "${unaccounted.join(", ")}"`,
        rule.justification,
      );
}

/**
 * True when keeping to `expression` also keeps to `claim`: joining the claim to it adds nothing.
 * `MIT` covers `Apache-2.0 OR MIT`, but not `Apache-2.0 AND MIT`.
 */
function covers(expression: CanonicalLicense, claim: CanonicalLicense): boolean {
  const canonical = (text: string): CanonicalLicense => canonicalizeExpression(asRawLicense(text));

  return canonical(`(${expression}) AND (${claim})`) === canonical(expression);
}

/**
 * The entry adopts the declared claim, which therefore has to still name every leaf it took, or the
 * family that leaf belongs to. In turn the expression has to cover the claim: a licence or a family
 * it leaves out is not the declared reading.
 */
function declaredMoreComplete(
  rule: JustifiedExpression,
  signal: ObservedSignal,
): JustificationValidity {
  const claims = preciseMembers(signal.registry);
  const families = familiesOf(signal.registry);
  const declared = leavesOf(claims);

  if (declared.size === 0 && families.length === 0) {
    return OK;
  }

  const claimText = `the declared claim "${signal.registry.join(", ")}"`;
  const dropped = [...leavesOf([rule.expression])].filter(
    (id) => !declared.has(id) && !families.some((family) => isInFamily(id, family)),
  );

  if (dropped.length > 0) {
    return invalid(`${claimText} no longer names ${dropped.join(", ")}`, rule.justification);
  }

  if (!claims.every((claim) => covers(rule.expression, claim))) {
    return invalid(
      `${claimText} requires more than the recorded "${rule.expression}"`,
      rule.justification,
    );
  }

  const leftOut = families.filter((family) => !coversFamily(rule.expression, family));

  return leftOut.length === 0
    ? OK
    : invalid(
        `${claimText} also states ${leftOut.join(", ")}, and the recorded "${rule.expression}" ` +
          "does not require a licence of that family",
        rule.justification,
      );
}

/**
 * The entry records both sides of an irreconcilable disagreement. Once the two sides read the same
 * licences there is no disagreement left to record - re-spelling is not disagreement, so the
 * comparison is on the leaves each side resolves to.
 */
function contradictoryClaims(
  rule: JustifiedExpression,
  signal: ObservedSignal,
): JustificationValidity {
  const declared = leavesOf(preciseMembers(signal.registry));
  const scanned = leavesOf(preciseMembers(signal.intensive));

  if (declared.size === 0 || scanned.size === 0) {
    return OK;
  }

  return sameLeaves(declared, scanned)
    ? unnecessary(
        "the declared claim and the in-depth scan now agree on the same licences",
        rule.justification,
      )
    : OK;
}

/**
 * The entry supplies an expression no source stated. A source that now states one is evidence a
 * person has to read, whether or not it agrees with what was researched.
 */
function licenseNotFound(rule: JustifiedExpression, signal: ObservedSignal): JustificationValidity {
  const stated = [...preciseMembers(signal.registry), ...preciseMembers(signal.intensive)];

  return stated.length === 0
    ? OK
    : invalid(`detection now states "${stated.join(", ")}"`, rule.justification);
}

/**
 * The lane a justification about the in-depth scan speaks for that reports nothing, or undefined.
 * Mirrors the schema rule rejecting a `false` record for such a lane: a lane left out of `detected`
 * and silent at run time says the same.
 */
function silentLaneOfScanClaim(
  justification: Justification,
  signal: ObservedSignal,
): DetectedSource | undefined {
  const lanes = JUSTIFICATION_LANES[justification];

  return lanes.includes("intensive") ? lanes.find((lane) => signal[lane].length === 0) : undefined;
}

/**
 * Whether an entry's stated justification still holds against the partitioned signal.
 *
 * Pure, and the single authority on what each justification value asserts: the gate reads it for
 * the failing outcome, maintainer tooling for the unnecessary one.
 */
export function justificationValidity(
  rule: JustifiedExpression,
  signal: ObservedSignal,
): JustificationValidity {
  const silent = silentLaneOfScanClaim(rule.justification, signal);

  if (silent !== undefined) {
    return invalid(
      `the ${silent} source reports nothing for it to speak about`,
      rule.justification,
    );
  }

  switch (rule.justification) {
    case "contradictory-claims-recorded":
      return contradictoryClaims(rule, signal);
    case "declared-more-complete":
      return declaredMoreComplete(rule, signal);
    case "dual-license-choice":
      return dualLicenseChoice(rule, signal);
    case "license-not-found":
      return licenseNotFound(rule, signal);
    case "scan-found-additional-content":
    case "scan-more-precise":
      return adoptsScanReading(rule, signal);
    case "scan-overdetection":
      return scanOverdetection(rule, signal);
  }
}
