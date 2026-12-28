import { canon } from "./brandTestSupport";
import type { LicenseFamily, LicenseFinding } from "../src/model/dependencies";

/**
 * A finding with a precise part and families beside it, `families` sorted.
 */
export function mixedFinding(precise: string, families: readonly LicenseFamily[]): LicenseFinding {
  return {
    expression: null,
    elected: null,
    source: "generator",
    confidence: "imprecise",
    impreciseFamily: families[0],
    ...(families.length > 1 ? { impreciseFamilies: families } : {}),
    preciseExpression: canon(precise),
    observedExpressions: [canon(precise)],
  };
}
