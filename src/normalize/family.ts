/**
 * The AUTHORITATIVE could-be-copyleft imprecise-family token set, and the tests of whether an SPDX
 * id or expression belongs to an imprecise family.
 *
 * An imprecise finding carries a bare family TOKEN (the string "GPL", "BSD", "Apache" - see
 * AMBIGUOUS_FAMILY in label/reader.ts), never a parseable SPDX expression. To decide whether an
 * imprecise family could be masking a copyleft obligation, the policy engine matches that token
 * against THIS literal set.
 *
 * WHY a dedicated set and NOT COPYLEFT_FAMILY: COPYLEFT_FAMILY (copyleft.ts) is a ReadonlyMap keyed
 * by EXACT SPDX IDs ("GPL-3.0" → "GNU", "AGPL-3.0-only" → "GNU", …). `COPYLEFT_FAMILY.get("GPL")`
 * returns UNDEFINED - a bare family token is not an SPDX id. Routing the could-be-copyleft decision
 * through COPYLEFT_FAMILY would therefore silently classify EVERY bare-GPL/AGPL/LGPL imprecise
 * token as permissive (undefined → "not copyleft"), masking a real copyleft obligation.
 * copyleft.ts's docstring also explicitly forbids runtime family/prefix expansion of its map. So
 * this is a SEPARATE, small, enumerated literal token set.
 *
 * MEMBERSHIP: the strong-copyleft GNU-family tokens (GPL/AGPL/LGPL) plus EUPL. A bare "GPL" could
 * be any GPL variant (all copyleft); likewise "AGPL"/"LGPL". "EUPL" is strong copyleft too. An
 * imprecise finding with one of these families is flagged-for-review (a warn, never a silent pass)
 * so a maintainer disambiguates it via a `[[clarify]]` override.
 *
 * DELIBERATE EXCLUSIONS:
 * - Permissive families ("BSD", "Apache", "MIT") are the explicitly NON-gating lane and are absent
 *   - they get a non-gating default:imprecise status.
 * - The weak-copyleft family tokens ("MPL", "EPL", "CDDL") are NOT included in this plan: no
 *   producing path emits a bare MPL/EPL/CDDL imprecise token (the imprecise findings this phase
 *   produces are the BSD/Apache permissive labels and the bare GPL-family copyleft labels), so
 *   adding speculative tokens would be untested dead data. The precise weak-copyleft ids are
 *   already gated by COPYLEFT_FAMILY on the EXPRESSION path, which an imprecise finding never
 *   reaches.
 *
 * The set is asserted member-by-member in the tests so a typo cannot silently drop a copyleft
 * family (mirrors copyleft.ts's literal-reviewable-data idiom).
 */

import parse from "spdx-expression-parse";

import { everyAlternativeHolds, leafIds, type ExpressionNode } from "./expression";
import type { CanonicalLicense, LicenseFamily } from "../model/dependencies";

/** Bare imprecise family TOKENS that could carry a copyleft obligation. */
export const COULD_BE_COPYLEFT_FAMILIES: ReadonlySet<LicenseFamily> = new Set([
  "GPL",
  "AGPL",
  "LGPL",
  "EUPL",
]);

/**
 * True when a precise license id belongs to an imprecise family (leaf === family, OR leaf starts
 * with `family + "-"` - e.g. family "BSD" matches leaf "BSD-3-Clause" but NEVER "0BSD", and family
 * "GPL" matches "GPL-3.0-only" but NEVER "LGPL-2.1-only": a bare character-prefix match without the
 * "-" boundary would wrongly accept an unrelated or a narrower/wider copyleft family).
 */
export function isInFamily(id: string, family: LicenseFamily): boolean {
  return id === family || id.startsWith(`${family}-`);
}

/**
 * True when every alternative the expression offers holds a license of the family. `MIT OR
 * GPL-2.0-only` does not cover GPL: electing MIT would leave out a license another claim states.
 */
export function coversFamily(expression: CanonicalLicense, family: LicenseFamily): boolean {
  try {
    return everyAlternativeHolds(parse(expression) as ExpressionNode, (id) =>
      isInFamily(id, family),
    );
  } catch {
    return false; // unparseable: the family stays a part of its own
  }
}

/**
 * True when a PRECISE SPDX expression's every leaf id is consistent with an imprecise family
 * ({@link isInFamily}); a single out-of-family leaf is enough to reject. An expression that does
 * not parse is treated as inconsistent, never as a crash or a silent pass.
 */
export function expressionInFamily(expression: string, family: LicenseFamily): boolean {
  try {
    return leafIds(parse(expression) as ExpressionNode).ids.every((id) => isInFamily(id, family));
  } catch {
    return false; // unparseable against the family check → fail closed
  }
}
