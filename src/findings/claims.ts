/**
 * Combines the license claims of one package into its license finding. Pure functions, and no input
 * makes them throw: a claim that names no license is recorded, never dropped.
 */
import parse from "spdx-expression-parse";

import {
  asRawLicense,
  compareCodeUnits,
  conjunctionOf,
  type CanonicalLicense,
  type LicenseClaim,
  type LicenseFamily,
  type LicenseFinding,
  type ScopeTaxonomy,
} from "../model/dependencies";
import {
  canonicalizeExpression,
  covers,
  elect,
  renderNode,
  type ExpressionNode,
} from "../normalize/expression";
import { COULD_BE_COPYLEFT_FAMILIES, coversFamily } from "../normalize/family";
import { readLabel, type LabelReading } from "../normalize/label";
import { partsOf, type LabelPart } from "./labelParts";

/**
 * Bare SPDX CONNECTIVE tokens. syft tokenizes a compound license ("GPL-2.0-only AND MIT") into
 * SEPARATE component license entries - INCLUDING the bare connective words "AND"/"OR"/"WITH". Those
 * are SYNTAX artifacts, not licenses: they neither normalize nor identify anything, so they must be
 * dropped before claim processing (never an unrecognized token, never leaving the license unknown
 * as a whole). Case-insensitive, exact-token only (a real license like "AND-1.0"
 * - hypothetical - would not be a bare "AND"). (Full OR/AND expression RECONSTRUCTION is out of
 * scope; we only drop the bare connectives so they stop polluting the OS render.)
 */
const SPDX_CONNECTIVES: ReadonlySet<string> = new Set(["and", "or", "with"]);

/** True when a raw claim is a bare connective syntax artifact. */
export function isBareConnective(raw: string): boolean {
  return SPDX_CONNECTIVES.has(raw.trim().toLowerCase());
}

const UNKNOWN_FINDING: LicenseFinding = {
  expression: null,
  elected: null,
  source: "generator",
  confidence: "none",
};

/**
 * Combine a package's claims into one finding. Claims are deduped by (kind, raw) - duplicates
 * within one component's licenses[] array (e.g. ["MIT","MIT"]) must not become "MIT AND MIT".
 * Distinct normalized expressions AND-combine (conservative: all asserted obligations apply).
 *
 * A claim that is not recognized as a license leaves the package's license unknown as a whole, with
 * the known parts kept and the label recorded beside them. A system package (scope `os`) keeps the
 * finding of its known parts, and its labels are only shown.
 */
export function findingFromClaims(
  claims: ReadonlyArray<LicenseClaim>,
  scope: ScopeTaxonomy = "app",
): LicenseFinding {
  const seen = new Set<string>();
  const distinct: LicenseClaim[] = [];

  for (const c of claims) {
    // Drop bare connective syntax artifacts ("AND"/"OR"/"WITH") - they are syft compound-license
    // tokenization noise, never a license claim.
    if (isBareConnective(c.raw)) {
      continue;
    }

    const key = `${c.kind}\0${c.raw}`; // NUL-joined: no concatenation ambiguity

    if (!seen.has(key)) {
      seen.add(key);
      distinct.push(c);
    }
  }

  if (distinct.length === 0) {
    return UNKNOWN_FINDING;
  }

  const readings = distinct.map((c) => readLabel(c.raw));
  // An imprecise family is its own present-but-needs-clarify lane, never an "unrecognized token".
  // Pair each unrecognized claim with its trimmed raw so the finding can surface the faithful
  // token.
  const unknownTokens = distinct
    .map((c, i) => ({ raw: c.raw.trim(), reading: readings[i]! }))
    .filter(({ reading }) => reading.kind === "unrecognized")
    .map(({ raw }) => raw)
    .filter((raw) => raw !== "");

  const known = combineKnown(readings.flatMap(partsOf));

  if (unknownTokens.length === 0 || known === UNKNOWN_FINDING) {
    return known;
  }

  const unrecognizedTokens = [...new Set(unknownTokens)].sort(compareCodeUnits);

  return scope === "os"
    ? { ...known, unrecognizedTokens }
    : { ...unknownAsAWhole(known), unrecognizedTokens };
}

/** The finding of a package whose license is more than what `known` holds. */
function unknownAsAWhole(known: LicenseFinding): LicenseFinding {
  const { expression } = conjunctionOf(known);

  return {
    ...known,
    expression: null,
    elected: null,
    confidence: "none",
    ...(expression === null ? {} : { preciseExpression: expression }),
  };
}

/** The distinct families the labels name without a version, sorted. */
export function familiesNamedBy(readings: ReadonlyArray<LabelReading>): LicenseFamily[] {
  const families = readings
    .flatMap(partsOf)
    .flatMap((part) => (part.kind === "family" ? [part.family] : []));

  return [...new Set(families)].sort(compareCodeUnits);
}

/**
 * The distinct families the claims offer instead of a license, sorted. A claim offers none when the
 * others require its license anyway: `MIT` beside `MIT or BSD` leaves no choice.
 */
function alternativeFamiliesOf(
  licenses: ReadonlyArray<Extract<LabelPart, { kind: "license" }>>,
): LicenseFamily[] {
  const required = licenses
    .filter(({ alternativeFamilies }) => alternativeFamilies === undefined)
    .map(({ expression }) => expression);
  const requiredLicense =
    required.length === 0 ? null : combinePrecise(required, "exact").expression;
  const offered = licenses
    .filter(({ expression }) => requiredLicense === null || !covers(requiredLicense, expression))
    .flatMap(({ alternativeFamilies = [] }) => alternativeFamilies);

  return [...new Set(offered)].sort(compareCodeUnits);
}

/**
 * Combine every KNOWN part the claims state into one finding: the precise expressions joined by
 * AND, plus each imprecise family they do not cover. A bare `GPL` beside `GPL-3.0-only` states the
 * same license less precisely. The result is the same for every claim order. Unrecognized parts are
 * skipped; without a known part the result is UNKNOWN_FINDING itself.
 */
function combineKnown(parts: ReadonlyArray<LabelPart>): LicenseFinding {
  const licenses = parts.filter((r) => r.kind === "license");
  const preciseExpressions = licenses.map((r) => r.expression);
  const confidence = licenses.some((r) => r.statedAs === "name") ? "named" : "exact";
  const alternativeFamilies = alternativeFamiliesOf(licenses);
  const offered = alternativeFamilies.length === 0 ? {} : { alternativeFamilies };
  const precise =
    preciseExpressions.length === 0
      ? undefined
      : { ...combinePrecise(preciseExpressions, confidence), ...offered };
  const expression = precise?.expression ?? null;
  const families = familiesNamedBy(parts).filter(
    (family) => expression === null || !coversFamily(expression, family),
  );
  const impreciseFamily = leadingFamily(families);

  if (impreciseFamily === undefined) {
    return precise ?? UNKNOWN_FINDING;
  }

  return {
    expression: null,
    elected: null,
    source: "generator",
    confidence: "imprecise",
    impreciseFamily,
    ...(families.length > 1 ? { impreciseFamilies: families } : {}),
    ...(expression !== null ? { preciseExpression: expression } : {}),
    ...offered,
  };
}

/**
 * The family that leads a finding, out of its sorted families: the first that could be copyleft, so
 * AGPL before any other, else the first.
 */
function leadingFamily(families: readonly LicenseFamily[]): LicenseFamily | undefined {
  return families.find((family) => COULD_BE_COPYLEFT_FAMILIES.has(family)) ?? families[0];
}

/**
 * The elected branch of a canonical node, rendered and re-minted through {@link
 * canonicalizeExpression} - the sole CanonicalLicense mint - so `elected` carries the same resolved
 * canonical state as `expression`. Idempotent on an already-canonical rendering.
 */
export function electedOf(node: ExpressionNode): CanonicalLicense {
  return canonicalizeExpression(asRawLicense(renderNode(elect(node))));
}

/** AND-combine the precise (already-canonical) claim expressions into one finding. */
function combinePrecise(
  preciseExpressions: ReadonlyArray<CanonicalLicense>,
  confidence: "exact" | "named",
): LicenseFinding {
  // Dedupe expressions: an spdx-id claim and a name claim may normalize to the same expression.
  const expressions = [...new Set(preciseExpressions)];

  let node = parse(expressions[0]!) as ExpressionNode;

  if (expressions.length > 1) {
    for (const next of expressions.slice(1)) {
      node = {
        left: node,
        conjunction: "and",
        right: parse(next) as ExpressionNode,
      };
    }
  }

  // Canonicalize the combined expression HERE, at formation, so finding.expression is a MODEL
  // invariant rather than a property of which claims happened to combine - never distribute, per
  // canonicalizeExpression's own contract: idempotent, round-trip safe, conservative
  // (flatten/dedupe/absorb/sort only). Each claim expression is already canonical; the AND-join of
  // several is re-canonicalized so the combined form is flattened/sorted too. `elected` is
  // re-derived from the CANONICAL node so it never names a branch an absorption dissolved out of
  // `expression`.
  const expression = canonicalizeExpression(asRawLicense(renderNode(node)));
  const canonicalNode = parse(expression) as ExpressionNode;

  return {
    expression,
    elected: electedOf(canonicalNode),
    source: "generator",
    confidence,
  };
}
