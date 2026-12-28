/**
 * What each lane reports for a package before any override: the declared and registry claims, and
 * the in-depth source scan. An override records these values and applies only while they hold.
 */
import {
  asRawLicense,
  compareCodeUnits,
  conjunctionOf,
  type CanonicalLicense,
  type LicenseClaim,
  type LicenseClaimSource,
  type LicenseFamily,
  type LicenseFinding,
  type RawLicense,
} from "../model/dependencies";
import { coversFamily } from "../normalize/family";
import { normalizeRaw } from "../normalize/label/reader";
import { familiesNamedBy } from "./claims";

/**
 * What each producing lane reported for a package, as an override records it. The counterpart of
 * {@link ObservedSignal}: the two name the same lanes, and an override applies only while each lane
 * it records still reports what is written here.
 */
export interface DetectedSignal {
  /**
   * The collector metadata and registry enrichment lane, as a raw recorded source label; `false`
   * records that it reports nothing.
   */
  registry?: RawLicense | false;
  /**
   * The intensive source scan, as a raw recorded source label; `false` records that it reports
   * nothing.
   */
  intensive?: RawLicense | false;
}

/** The lanes an override records, checked in this order so a reported divergence is stable. */
export const DETECTED_LANES = ["registry", "intensive"] as const;

/**
 * The lanes a license claim can come from. The registry lane is the quick answer: what the
 * collector read from package metadata, plus what registry enrichment added. The intensive lane is
 * the source scan. The reserved claim sources sit in neither lane and surface only in the union.
 */
const REGISTRY_CLAIM_SOURCES: ReadonlySet<LicenseClaimSource> = new Set(["generator", "registry"]);

const INTENSIVE_CLAIM_SOURCES: ReadonlySet<LicenseClaimSource> = new Set(["scancode"]);

/** A package's PRE-OVERRIDE observed signal, per producing lane and as a whole. */
export interface ObservedSignal {
  /** Members the collector metadata and registry enrichment produced. */
  registry: readonly RawLicense[];
  /** Members the intensive source scan produced. */
  intensive: readonly RawLicense[];
  /**
   * Every member, whichever lane produced it. Mixes the raw claim values with the derived imprecise
   * family labels; both are raw-domain tokens, compared case-insensitively.
   */
  union: readonly RawLicense[];
}

/** Trimmed, non-empty raw claim values. */
function rawSignalValues(claims: ReadonlyArray<LicenseClaim>): RawLicense[] {
  return claims
    .map((c) => c.raw.trim())
    .filter((raw) => raw !== "")
    .map(asRawLicense);
}

/** True when this claim on its own normalizes to the family token. */
function yieldsFamily(claim: LicenseClaim, family: LicenseFamily): boolean {
  const result = normalizeRaw(claim.raw);

  return result.imprecise === true && result.impreciseFamily === family;
}

/** One lane's view: its own claims, plus each family token a claim of that lane yields. */
function laneSignal(
  claims: ReadonlyArray<LicenseClaim>,
  sources: ReadonlySet<LicenseClaimSource>,
  families: readonly LicenseFamily[],
): RawLicense[] {
  const lane = claims.filter((c) => sources.has(c.source));
  const signal = new Set(rawSignalValues(lane));

  for (const family of families) {
    if (lane.some((c) => yieldsFamily(c, family))) {
      signal.add(asRawLicense(family));
    }
  }

  return [...signal].sort(compareCodeUnits);
}

/**
 * The families a finding combined from the claims stands for: those it holds, and those a claim
 * names and its precise licenses cover. An assessed or overridden finding covers none, because it
 * replaced what the claims said.
 */
function familiesBehind(
  claims: ReadonlyArray<LicenseClaim>,
  finding: LicenseFinding,
): readonly LicenseFamily[] {
  const { expression, families } = conjunctionOf(finding);

  if (finding.source !== "generator" || expression === null) {
    return families;
  }

  const covered = familiesNamedBy(claims.map((c) => normalizeRaw(c.raw))).filter((family) =>
    coversFamily(expression, family),
  );

  return [...new Set([...families, ...covered])];
}

/**
 * The set of normalized raw claim strings (each claim's trimmed raw value) UNION the family tokens
 * behind the un-overridden finding, split by the lane that produced each member. Each recorded
 * detection is compared against the lane view that would produce it; the UNION carries the members
 * no lane owns, and is what the fail-closed guard sweeps. Each view is sorted, so a message that
 * lists it never depends on the claim order.
 */
export function observedSignalBySource(
  claims: ReadonlyArray<LicenseClaim>,
  baseFinding: LicenseFinding,
): ObservedSignal {
  const families = familiesBehind(claims, baseFinding);
  const union = new Set([...rawSignalValues(claims), ...families.map(asRawLicense)]);

  return {
    registry: laneSignal(claims, REGISTRY_CLAIM_SOURCES, families),
    intensive: laneSignal(claims, INTENSIVE_CLAIM_SOURCES, families),
    union: [...union].sort(compareCodeUnits),
  };
}

/**
 * Every observed per-claim normalized PRECISE expression. Runs normalizeRaw over each claim and
 * collects the non-null precise results, deduped and sorted by compareCodeUnits. Genuinely-unknown
 * and imprecise-family claims contribute nothing (no precise license to deny). The deny terminal
 * consults this set so a denied claim is seen however the claims combine. Empty → caller omits the
 * field.
 */
export function observedExpressions(
  claims: ReadonlyArray<LicenseClaim>,
): readonly CanonicalLicense[] {
  const seen = new Set<CanonicalLicense>();

  for (const c of claims) {
    const precise = normalizeRaw(c.raw).expression;

    if (precise !== null) {
      seen.add(precise);
    }
  }

  return [...seen].sort(compareCodeUnits);
}
