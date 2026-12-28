/**
 * Attaches a license finding to every package of the model. Pure functions: no I/O, no logging
 * - the CLI owns stderr.
 */
import {
  conjunctionOf,
  type CanonicalDependencies,
  type CrossImageClaimDivergence,
  type LicenseFinding,
  type PackageEntry,
} from "../model/dependencies";
import { applyScancodeAssessment } from "./assessment";
import { findingFromClaims } from "./claims";
import { resolveOverride, type BuiltinOverrideInput, type ClarifyInput } from "./overrides";
import { observedExpressions, observedSignalBySource } from "./signals";

export interface AnnotatedFindings {
  model: CanonicalDependencies;
  usedClarifyIndices: ReadonlySet<number>;
}

/**
 * Overlay a cross-image claim divergence recorded at merge time onto a finding with no ScanCode
 * conflict yet - a ScanCode disagreement always keeps the slot. No-op (same reference) otherwise.
 */
function withCrossImageConflict(
  divergence: CrossImageClaimDivergence | undefined,
  finding: LicenseFinding,
): LicenseFinding {
  if (divergence === undefined || finding.conflict !== undefined) {
    return finding;
  }

  return { ...finding, conflict: divergence };
}

/**
 * Carry an unsettled ScanCode disagreement onto an applied override's finding.
 *
 * An override settles the disagreement only when it recorded what the intensive lane reports: that
 * is the entry stating which side of the disagreement the maintainer stands behind. An entry that
 * recorded the registry lane alone says nothing about the scan, so the disagreement stays on the
 * finding and the gate keeps asking for a decision.
 */
function withUnsettledConflict(
  base: LicenseFinding,
  finding: LicenseFinding,
  coversIntensive: boolean,
): LicenseFinding {
  if (coversIntensive || finding.conflict !== undefined || base.conflict?.kind !== "scancode") {
    return finding;
  }

  return { ...finding, conflict: base.conflict };
}

/**
 * Attach a LicenseFinding to every package (including the zero-claim population - expression null).
 * The two-level, staleness-guarded override chain runs in precedence order: project clarify FIRST
 * (project-wins), then the shipped tool-level builtins. An override applies ONLY while every lane
 * its `detected` table records still reports what was written down; a divergence does NOT apply the
 * assertion and instead marks the finding stale so the engine fails the gate loudly. A tool-level
 * override that decides carries a distinct override:builtin[i] citation; a project clarify keeps
 * its clarify[i] citation via the engine. Returns new entries via object spread - the input model
 * is never mutated. Pure: no I/O, never throws on a stale override.
 */
export function annotateFindings(
  model: CanonicalDependencies,
  clarify: ReadonlyArray<ClarifyInput>,
  builtins: ReadonlyArray<BuiltinOverrideInput> = [],
): AnnotatedFindings {
  const usedClarifyIndices = new Set<number>();

  const packages = model.packages.map((rawEntry: PackageEntry): PackageEntry => {
    // dockerClaimDivergence is a merge-time-only carrier (see PackageEntry): folded into
    // finding.conflict below and never left standing on the returned entry.
    const { dockerClaimDivergence, ...entry } = rawEntry;
    const unrefinedBase = findingFromClaims(entry.licenseClaims, entry.scope);

    // The ScanCode assessment runs BEFORE overrides (clarify/builtin decide last).
    const scancodeAssessed = applyScancodeAssessment(entry.licenseClaims, unrefinedBase);

    // Cross-image divergence overlays LAST so a later scancode/registry stage can never mask it
    // - it only ever ADDS the marker when scancode did not already claim the conflict slot.
    const base = withCrossImageConflict(dockerClaimDivergence, scancodeAssessed);

    const signal = observedSignalBySource(entry.licenseClaims, base);
    const resolved = resolveOverride(entry, clarify, builtins, base, signal, usedClarifyIndices);
    const overridden =
      resolved === undefined
        ? undefined
        : withUnsettledConflict(base, resolved.finding, resolved.coversIntensive);
    const finding = overridden ?? base;

    // Deny terminal over overrides: preserve the PRE-OVERRIDE observed expression whenever an
    // override REWROTE it (overridden has a different expression than the un-overridden base). The
    // deny terminal in evaluate consults this so a denied observed license can never be licensed
    // back in.
    const observedPart = conjunctionOf(base).expression;
    const rewroteExpression =
      overridden !== undefined &&
      observedPart !== null &&
      conjunctionOf(overridden).expression !== observedPart;

    // Deny needs every claim as it was stated - independent of observedExpression above; both feed
    // deny.
    const observed = observedExpressions(entry.licenseClaims);

    return {
      ...entry,
      finding: {
        ...finding,
        ...(rewroteExpression ? { observedExpression: observedPart } : {}),
        ...(observed.length > 0 ? { observedExpressions: observed } : {}),
      },
    };
  });

  return { model: { packages }, usedClarifyIndices };
}
