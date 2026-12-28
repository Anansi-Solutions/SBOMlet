/**
 * Applies a license override to a package: a project `[[clarify]]` entry, else a shipped one, and
 * only while the lanes still report what the entry recorded.
 */
import parse from "spdx-expression-parse";
import satisfies from "spdx-satisfies";

import { canonicalizeExpression, leafIds, type ExpressionNode } from "../normalize/expression";
import { expressionInFamily } from "../normalize/family";
import { readLabel } from "../normalize/label";
import { matchesPackage } from "../selectors/match";
import { electedOf, familiesNamedBy } from "./claims";
import { expressionAgainst, partsOf, type LabelPart } from "./labelParts";
import { DETECTED_LANES, type DetectedSignal, type ObservedSignal } from "./signals";
import type {
  CanonicalLicense,
  LicenseFinding,
  PackageEntry,
  RawLicense,
  StaleOverride,
} from "../model/dependencies";

/**
 * Inline structural type for project clarify rules - no import from policy/ (the validated policy
 * is structurally compatible). `expression` is a canonical SPDX expression: the policy schema
 * validates and canonicalizes it eagerly before evaluation. `detected` is the staleness
 * precondition; the selector is the same one {@link matchesPackage} reads everywhere else.
 */
export interface ClarifyInput {
  name?: string;
  pattern?: string;
  version?: string | readonly string[];
  detected: DetectedSignal;
  expression: CanonicalLicense;
}

/**
 * The shipped TOOL-LEVEL override set's input shape, structurally compatible with
 * BUILTIN_OVERRIDES. Identical to a project clarify entry by design: the shipped defaults and a
 * consumer's own entries run through one preconditioned-override mechanism, not two.
 */
export type BuiltinOverrideInput = ClarifyInput;

/** Case- and whitespace-folded form of a RAW value - the raw-label comparison key. */
function rawFold(value: RawLicense): string {
  return value.trim().toLowerCase();
}

/** Case-insensitive, trimmed equality of a recorded RAW value against any signal member. */
function signalMatches(signal: ReadonlyArray<RawLicense>, recorded: RawLicense): boolean {
  const want = rawFold(recorded);

  return signal.some((s) => rawFold(s) === want);
}

/**
 * {@link signalMatches} plus canonical set-equality: a recorded value matches a signal member when
 * their canonical forms are `===` (so a boolean-algebra re-spelling of the same set - `MIT AND
 * CC0-1.0` read back as `CC0-1.0 AND MIT`, a duplicated conjunct, an absorbable branch - never
 * counts as a divergence) OR their raw folds are equal (so a non-SPDX registry label that
 * canonicalizeExpression passes through verbatim, `" bsd "` against `"BSD"`, still reconciles). The
 * comparison is `===` on {@link CanonicalLicense} values - never string-operated: canonicalization
 * normalizes id casing as well as structure, so a canonical form is genuinely case-invariant. The
 * fold stays on the RAW inputs, where case/whitespace folding belongs.
 */
function signalMatchesCanonical(signal: ReadonlyArray<RawLicense>, recorded: RawLicense): boolean {
  const wantCanonical = canonicalizeExpression(recorded);
  const wantRaw = rawFold(recorded);

  return signal.some((s) => canonicalizeExpression(s) === wantCanonical || rawFold(s) === wantRaw);
}

/**
 * Fail-closed staleness guard: the first member of the observed signal that is not itself recorded
 * in `detected` and carries a PRECISE license the asserted `expression` does not account for, or
 * undefined when none does.
 *
 * Matching the recorded detections alone is fail-OPEN - a lingering obsolete label (`BSD`) sitting
 * beside a co-present new precise copyleft claim (`GPL-3.0-only`) would license the copyleft out
 * during a relicense, the exact masking this guard exists to prevent. The sweep runs over the UNION
 * signal so a claim source that belongs to neither lane is covered too, and skips the recorded
 * values under the same canonicalization the lane checks use, so a re-spelling of a recorded value
 * is not swept as if it were something new.
 *
 * Each swept member is re-derived through the normalizer, and every part it states has to be
 * accounted for. A precise one the assertion does not account for makes the override stale. So does
 * an IMPRECISE one whose family the entry never recorded and the assertion is no part of: a bare
 * `AGPL` appended beside a still-matching recorded `MIT` names an obligation the assertion answers
 * for nowhere, and sweeping past it is how an appended copyleft gets absorbed. Recording the
 * family, under any label that names it, is what tells the two apart - a recorded `BSD` label
 * upgraded by an assertion of `BSD-3-Clause` is the ordinary disambiguation, passed over by the
 * family check exactly as it is by the recorded-value check above. A member the normalizer reads as
 * no license AND no family - a proprietary/UNLICENSED marker, or any other genuinely-unknown claim
 * - is unaccounted too: it is not one of the recorded values, and it names an obligation a
 * permissive assertion answers for nowhere, so licensing it out would mask exactly the kind of
 * claim that leaves the un-overridden finding unknown as a whole.
 */
function unaccountedMember(
  signal: ReadonlyArray<RawLicense>,
  recorded: ReadonlyArray<RawLicense>,
  expression: CanonicalLicense,
): RawLicense | undefined {
  // A member is already-recorded when it matches a recorded value by canonical set-equality (=== on
  // the CanonicalLicense, never string-operated) OR by raw fold (a non-SPDX label
  // canonicalizeExpression passes through verbatim - `" bsd "` against `"BSD"` - reconciled on the
  // raw side where folding belongs).
  const recordedCanonical = new Set(recorded.map((value) => canonicalizeExpression(value)));
  const recordedRaw = new Set(recorded.map(rawFold));
  const recordedFamilies = new Set(familiesNamedBy(recorded.map(readLabel)));
  const isRecorded = (value: RawLicense): boolean =>
    recordedCanonical.has(canonicalizeExpression(value)) || recordedRaw.has(rawFold(value));

  const isAccounted = (part: LabelPart): boolean => {
    switch (part.kind) {
      case "license":
        return accountsFor(expression, expressionAgainst(part, expression));
      // A family is accounted only when the entry recorded it or the assertion falls within it;
      // otherwise the appended family obligation is unaccounted.
      case "family":
        return recordedFamilies.has(part.family) || expressionInFamily(expression, part.family);
      // No license and no family: a proprietary/UNLICENSED marker or other genuinely-unknown claim
      // not recorded in `detected`. It contradicts a permissive assertion - fail closed.
      case "unrecognized":
        return false;
    }
  };

  for (const member of signal) {
    if (isRecorded(member)) {
      continue;
    }

    if (!partsOf(readLabel(member)).every(isAccounted)) {
      return member;
    }
  }

  return undefined;
}

/**
 * True when the asserted expression accounts for an observed precise license.
 *
 * spdx-satisfies answers this directly whenever the assertion can be an allowlist entry. An
 * assertion carrying an AND cannot be one, so its conjuncts are compared as ids instead: `MIT AND
 * CC-BY-3.0` accounts for an observed `MIT` while a `GPL-3.0-only` that appeared beside it is still
 * unaccounted for. Any throw leaves the license unaccounted for - fail closed.
 */
export function accountsFor(expression: string, precise: string): boolean {
  try {
    return satisfies(precise, [expression]);
  } catch {
    /* an AND assertion cannot be an allowlist entry - compare its conjuncts below */
  }

  try {
    const asserted = new Set(leafIds(parse(expression) as ExpressionNode).ids);

    return leafIds(parse(precise) as ExpressionNode).ids.every((id) => asserted.has(id));
  } catch {
    return false; // unparseable against the assertion → fail closed
  }
}

/**
 * True when the un-overridden finding ALREADY carries a precise expression that SATISFIES the
 * asserted override expression (the redundancy path). When the registry upgrades an imprecise label
 * to the exact precise license the override asserts (PyPI now reports ipython/ipykernel/
 * jupyter-core as the precise "BSD-3-Clause" a recorded "BSD" was disambiguating TO), the override
 * has nothing to do: the observed precise finding already satisfies the assertion, so it is
 * REDUNDANT - not stale, not applied - and the observed finding stands unchanged. This is
 * fail-safe: a base that does NOT satisfy the assertion (a real relicense to MIT/GPL) is NOT
 * redundant and falls through to the stale-fail path. spdx-satisfies is defensive - any throw is
 * treated as NOT satisfying (fail closed).
 */
function baseSatisfiesAssertion(base: LicenseFinding, expression: string): boolean {
  if (base.expression === null) {
    return false;
  } // imprecise/unknown: not redundant

  try {
    return satisfies(base.expression, [expression]);
  } catch {
    return false; // unparseable against the assertion → not redundant, fail closed
  }
}

/** Build the override finding from a validated canonical SPDX expression. */
function overrideFinding(
  expression: CanonicalLicense,
  overrideRule: string | undefined,
): LicenseFinding {
  const node = parse(expression) as ExpressionNode;

  return {
    expression,
    elected: electedOf(node),
    source: "override",
    confidence: "exact",
    ...(overrideRule !== undefined ? { overrideRule } : {}),
  };
}

/** Attach a stale-override marker to the un-overridden finding. */
function withStaleOverride(base: LicenseFinding, stale: StaleOverride): LicenseFinding {
  return { ...base, staleOverride: stale };
}

/** The recorded detections, for the guard that sweeps everything the entry did NOT write down. */
function recordedValues(detected: DetectedSignal): RawLicense[] {
  return DETECTED_LANES.map((lane) => detected[lane]).filter(
    (value): value is RawLicense => typeof value === "string",
  );
}

/**
 * The first recorded lane that no longer reports what the override wrote down, or undefined when
 * every one of them still does.
 *
 * A recorded value holds while that lane - and only that lane - still carries it, compared through
 * {@link signalMatchesCanonical} so a boolean-algebra re-spelling of the same license set is not a
 * divergence. A recorded `false` holds only while the lane reports nothing, and a lane that reports
 * nothing can never satisfy a recorded value: an override whose evidence has disappeared is stale,
 * never a vacuous match.
 */
function firstUnmetDetection(
  detected: DetectedSignal,
  signal: ObservedSignal,
): Omit<StaleOverride, "level"> | undefined {
  for (const source of DETECTED_LANES) {
    const expected = detected[source];

    if (expected === undefined) {
      continue;
    }

    const observed = signal[source];
    const met =
      expected === false ? observed.length === 0 : signalMatchesCanonical(observed, expected);

    if (!met) {
      return { source, expected, observed };
    }
  }

  return undefined;
}

/** Where in the observed signal an unaccounted license was reported, for the stale message. */
function laneOf(member: RawLicense, signal: ObservedSignal): StaleOverride["source"] {
  if (signalMatches(signal.registry, member)) {
    return "registry";
  }

  return signalMatches(signal.intensive, member) ? "intensive" : "observed";
}

/**
 * Apply one preconditioned override to a package, given its un-overridden finding and observed
 * signal. Returns the override finding when the precondition holds, the UNCHANGED base finding when
 * the override has become redundant, and a stale-marked finding otherwise.
 *
 * The decision on the observed signal S and the asserted expression E:
 *
 *   IF every recorded detection still holds ({@link firstUnmetDetection}):
 *     IF S carries a precise license E does not account for ({@link unaccountedMember})
 *        → STALE → fail closed [the relicense-metadata-lag mask].
 *     ELSE → APPLY E [normal disambiguation].
 *   ELSE (a recorded detection diverged):
 *     IF a recorded VALUE diverged and the observed finding already carries a precise expression
 *        that SATISFIES E → REDUNDANT: do NOT apply, do NOT fail - let the precise observed finding
 *        stand unchanged [the source upgraded its imprecise label to the exact license the override
 *        asserts, so there is nothing left to disambiguate].
 *     ELSE → STALE → fail closed [genuine drift: relicensed to a different or non-satisfying
 *        license, or still ambiguous-but-different].
 *
 * A recorded `false` proven wrong is always STALE, never redundant: the override asserted that a
 * source says nothing, and a source that has started speaking is new evidence a person must read,
 * whether or not it happens to agree.
 *
 * Fail-safe: the only non-failing path on a divergence is the co-equal/satisfying precise
 * observation. A relicense to anything that does not satisfy E still fails.
 */
function applyOverride(
  detected: DetectedSignal,
  expression: CanonicalLicense,
  overrideRule: string | undefined,
  level: StaleOverride["level"],
  base: LicenseFinding,
  signal: ObservedSignal,
): LicenseFinding {
  const unmet = firstUnmetDetection(detected, signal);

  if (unmet === undefined) {
    const unaccounted = unaccountedMember(signal.union, recordedValues(detected), expression);

    if (unaccounted === undefined) {
      return overrideFinding(expression, overrideRule);
    }

    return withStaleOverride(base, {
      level,
      source: laneOf(unaccounted, signal),
      observed: signal.union,
      unaccounted,
    });
  }

  if (unmet.expected !== false && baseSatisfiesAssertion(base, expression)) {
    return base;
  }

  return withStaleOverride(base, { level, ...unmet });
}

/** First override (project clarify, then tool-level builtin) for a package, and what it decided. */
interface ResolvedOverride {
  finding: LicenseFinding;
  /** True when the deciding entry recorded the intensive lane, either as a value or as `false`. */
  coversIntensive: boolean;
}

export function resolveOverride(
  entry: PackageEntry,
  clarify: ReadonlyArray<ClarifyInput>,
  builtins: ReadonlyArray<BuiltinOverrideInput>,
  base: LicenseFinding,
  signal: ObservedSignal,
  usedClarifyIndices: Set<number>,
): ResolvedOverride | undefined {
  // Project clarify FIRST (project-wins-on-conflict).
  const clarifyIndex = clarify.findIndex((rule) => matchesPackage(rule, entry));

  if (clarifyIndex !== -1) {
    usedClarifyIndices.add(clarifyIndex);
    const rule = clarify[clarifyIndex] as ClarifyInput;

    return {
      /**
       * A project clarify keeps its clarify[i] citation in evaluate, so it carries no rule id here.
       */
      finding: applyOverride(rule.detected, rule.expression, undefined, "clarify", base, signal),
      coversIntensive: "intensive" in rule.detected,
    };
  }

  // Tool-level builtin set, version-agnostic (overrides survive bumps).
  const builtinIndex = builtins.findIndex((o) => matchesPackage(o, entry));

  if (builtinIndex !== -1) {
    const o = builtins[builtinIndex] as BuiltinOverrideInput;

    return {
      finding: applyOverride(
        o.detected,
        o.expression,
        `override:builtin[${builtinIndex}]`,
        "builtin",
        base,
        signal,
      ),
      coversIntensive: "intensive" in o.detected,
    };
  }

  return undefined;
}
