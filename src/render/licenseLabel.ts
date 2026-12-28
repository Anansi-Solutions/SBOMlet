import { conjunctionOf, type PackageEntry } from "../model/dependencies";
import { canonicalizeExpression, conjunctionLabel } from "../normalize/expression";

/**
 * A package's license as both rendered documents spell it, so the two never disagree: every part of
 * its finding, the precise one canonicalized and each family marked ("MPL-2.0 AND GPL
 * (imprecise)"), or "unknown" when the finding holds none. A package without a finding shows its
 * declared labels.
 */
export function licenseLabelOf(pkg: PackageEntry): string {
  if (pkg.finding !== undefined) {
    const { expression, families } = conjunctionOf(pkg.finding);

    return conjunctionLabel({
      expression: expression === null ? null : canonicalizeExpression(expression),
      families,
    });
  }

  // Claims that differ only in kind or source are kept apart in the model, so labels repeat.
  return pkg.licenseClaims.length === 0
    ? "unknown"
    : [...new Set(pkg.licenseClaims.map((claim) => claim.raw))].join(", ");
}
