/** Weighs the in-depth source scan of a package against its declared and registry claims. */
import parse from "spdx-expression-parse";
import satisfies from "spdx-satisfies";

import {
  compareCodeUnits,
  conjunctionOf,
  type CanonicalLicense,
  type LicenseClaim,
  type LicenseFamily,
  type LicenseFinding,
} from "../model/dependencies";
import {
  canonicalizeExpression,
  conjunctionLabel,
  elect,
  isCopyleft,
  type ExpressionNode,
} from "../normalize/expression";
import { expressionInFamily } from "../normalize/family";
import { readLabel } from "../normalize/label";
import { electedOf, isBareConnective } from "./claims";
import { partsOf, type LabelPart } from "./labelParts";

/** True if a parseable SPDX expression elects a copyleft branch (defensive). */
function expressionIsCopyleft(expression: CanonicalLicense): boolean {
  try {
    return isCopyleft(elect(parse(expression) as ExpressionNode));
  } catch {
    return false;
  }
}

/**
 * The quick-check comparands for the senior assessment: every DISTINCT non-scancode claim, deduped
 * by (kind, raw) exactly like findingFromClaims, with bare connective artifacts and empty raws
 * dropped - they are tokenization noise, never a license statement to agree or disagree with.
 */
function quickCheckClaims(claims: ReadonlyArray<LicenseClaim>): LicenseClaim[] {
  const seen = new Set<string>();
  const distinct: LicenseClaim[] = [];

  for (const c of claims) {
    if (c.source === "scancode") {
      continue;
    }

    if (c.raw.trim() === "" || isBareConnective(c.raw)) {
      continue;
    }

    const key = `${c.kind}\0${c.raw}`;

    if (!seen.has(key)) {
      seen.add(key);
      distinct.push(c);
    }
  }

  return distinct;
}

/**
 * True when one part of a quick-check claim AGREES with the precise in-depth expression. A precise
 * member P agrees iff canonicalize(P) === canonicalize(S) (spelling-blind equality, the first
 * check) or satisfies(P, [S]) holds - satisfies is wrapped defensively for the spdx-satisfies
 * allowlist edge (a compound S throws for the AND/OR operators alike): ANY throw = disagree, fail
 * closed, so a compound assessment can only agree via the canonical-equality check. P and S are two
 * independent spellings of the same underlying claim (a registry's declared metadata, ScanCode's
 * in-depth read), so comparing them canonicalized means a boolean-algebra reordering never
 * manufactures a conflict the raw claims themselves would not have. The satisfies() call stays on
 * the raw pair deliberately: it already treats an OR expression as a set of alternatives
 * independent of operand order, so canonicalizing first would not change its verdict, only add
 * redundant work. An imprecise family agrees iff every leaf of S is in the family. A
 * genuinely-unknown claim with a non-empty raw DISAGREES: a garbage/proprietary declaration
 * contradicted by a precise assessment must become a visible conflict, never be silently decided in
 * either direction.
 */
function agreesWithAssessment(reading: LabelPart, assessed: CanonicalLicense): boolean {
  if (reading.kind === "license") {
    if (canonicalizeExpression(reading.expression) === canonicalizeExpression(assessed)) {
      return true;
    }

    try {
      return satisfies(reading.expression, [assessed]);
    } catch {
      return false; // compound/unparseable allowlist entry → fail closed
    }
  }

  if (reading.kind === "family") {
    return expressionInFamily(assessed, reading.family);
  }

  return false; // genuinely-unknown non-empty claim: a human must look
}

/**
 * The disagreeing-member label carried on the conflict marker: normalized where precise, the family
 * token where imprecise, the trimmed raw otherwise - the most faithful reviewable value each claim
 * can offer.
 */
function disagreeingLabel(claim: LicenseClaim, part: LabelPart): string {
  switch (part.kind) {
    case "license":
      return conjunctionLabel({ ...part, families: [] });
    case "family":
      return part.family;
    case "unrecognized":
      return claim.raw.trim();
  }
}

/**
 * The in-depth answer is PRECISE: agreement is tested against every quick-check comparand; zero
 * comparands is vacuous agreement. ALL agree → the assessed expression becomes the finding
 * (elected, source "scancode", confidence "exact"). ANY disagree → the base finding STANDS in full
 * with the conflict marker attached, its members deduped and sorted for determinism.
 */
function assessPrecise(
  assessed: CanonicalLicense,
  claims: ReadonlyArray<LicenseClaim>,
  base: LicenseFinding,
): LicenseFinding {
  const disagreeing = quickCheckClaims(claims).flatMap((claim) =>
    partsOf(readLabel(claim.raw))
      .filter((part) => !agreesWithAssessment(part, assessed))
      .map((part) => disagreeingLabel(claim, part)),
  );

  if (disagreeing.length > 0) {
    const members = [...new Set(disagreeing)].sort(compareCodeUnits);

    return {
      ...base,
      conflict: { kind: "scancode", assessed, disagreeing: members },
    };
  }

  // Canonicalize explicitly rather than trusting the scancode claim's raw to already be canonical:
  // the invariant belongs HERE, at finding formation - election.ts/cache.ts already canonicalize
  // before a scancode claim ever exists, but a finding must never depend on a caller's own
  // diligence to stay a model invariant.
  const expression = canonicalizeExpression(assessed);
  const node = parse(expression) as ExpressionNode;

  return {
    expression,
    elected: electedOf(node),
    source: "scancode",
    confidence: "exact",
  };
}

/**
 * The in-depth answer is IMPRECISE (a bare family): it never upgrades anything. A copyleft license
 * the quick check states precisely is a conflict when it is out-of-family. Everything else stands
 * unchanged: the family is already a part of the base finding and is judged there, including beside
 * a permissive license.
 */
function assessImprecise(family: LicenseFamily, base: LicenseFinding): LicenseFinding {
  const { expression } = conjunctionOf(base);

  if (
    expression !== null &&
    expressionIsCopyleft(expression) &&
    !expressionInFamily(expression, family)
  ) {
    return {
      ...base,
      conflict: {
        kind: "scancode",
        assessed: family,
        disagreeing: [expression],
      },
    };
  }

  return base;
}

/**
 * Apply the ScanCode SENIOR ASSESSMENT to a package's base finding. The model: the in-depth result
 * outranks the quick check (declared metadata, registry answers) where they agree - the finding
 * becomes the assessed expression - and a disagreement is surfaced as a first-class conflict marker
 * on the UNCHANGED base finding, never absorbed in either direction. Overrides stay on top: this
 * runs BEFORE resolveOverride, and an APPLIED override (the human's decision) clears the marker
 * because the marker lives on the base finding only.
 *
 * Steps:
 *   1. No scancode claim → base returned unchanged (same reference): a repository with no ScanCode
 *      results behaves byte-identically to one where this function does not exist.
 *   2. The scancode raw normalizes PRECISE → {@link assessPrecise}.
 *   3. The scancode raw normalizes IMPRECISE → {@link assessImprecise}.
 *   4. The scancode raw joins a family to other names → base unchanged, since it already holds
 *      every part and adopting the precise one would drop the family.
 *   5. The scancode raw is genuinely unknown (the election rejects these before a claim exists) →
 *      base unchanged, defensively.
 *
 * Pure function of (claims, base finding) ONLY - no mode flag, no cache handle, no clock: an
 * offline check run replays the identical claims from the committed cache and reproduces the
 * identical finding byte-for-byte, so an intensive generate and a later check never diverge.
 */
export function applyScancodeAssessment(
  claims: ReadonlyArray<LicenseClaim>,
  base: LicenseFinding,
): LicenseFinding {
  const scancode = claims.find((c) => c.source === "scancode");

  if (scancode === undefined) {
    return base;
  }

  const reading = readLabel(scancode.raw);

  switch (reading.kind) {
    case "license":
      return assessPrecise(reading.expression, claims, base);
    case "family":
      return assessImprecise(reading.family, base);
    case "combination":
    case "unrecognized":
      return base;
  }
}
