/**
 * Unknown-license predicate shared by both rendered documents - THIRD_PARTY_LICENSES.md's counts
 * block and THIRD_PARTY_NOTICES.md's unknown-packages section - so the two can never disagree on
 * which packages count as unknown.
 */

import parseSpdx from "spdx-expression-parse";

import { allLeavesAreRefs, type ExpressionNode } from "../normalize/expression";
import type { PackageEntry } from "../model/dependencies";

/**
 * Unknown-license predicate: a finding with a null expression, an expression composed entirely of
 * LicenseRef-/DocumentRef- leaves, or - pre-annotation - no finding and zero claims. An imprecise
 * finding is present, not unknown, so it is excluded. A known license beside an unrecognized label
 * leaves the package's license unknown as a whole, so that package counts. Which OR branch was
 * elected plays no part: one known license anywhere in the expression makes the package known.
 */
export function isUnknownLicense(pkg: PackageEntry): boolean {
  const finding = pkg.finding;

  if (finding !== undefined) {
    if (finding.confidence === "imprecise") {
      return false;
    }

    if (finding.expression === null) {
      return true;
    }

    return isRefOnly(finding.expression);
  }

  return pkg.licenseClaims.length === 0;
}

/**
 * True when an expression is composed ENTIRELY of LicenseRef-/DocumentRef- leaves. The catch is
 * defensive: a finding's expression parses by construction, and report generation must not crash.
 */
function isRefOnly(expression: string): boolean {
  try {
    return allLeavesAreRefs(parseSpdx(expression) as ExpressionNode);
  } catch {
    return false;
  }
}
