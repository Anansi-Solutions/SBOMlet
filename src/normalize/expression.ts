/**
 * SPDX expression AST walker: render, copyleft avoidance, branch election.
 *
 * Election (see docs/glossary.md#election) is the OR operator's own meaning - it lets the consumer
 * pick whichever branch they want to rely on. `elect()` below makes that pick deterministic;
 * `isCopyleft` and the deny walk ask the mirror question, whether an electable branch avoids the
 * obligation or the deny rule. No library exposes "which OR branch passed" - spdx-satisfies cannot
 * test individual branches and throws on expression-valued allowlists - so branch semantics over
 * the parsed AST are owned here. Copyleft membership is an exact Set lookup on parsed leaf ids
 * only; no substring or prefix matching on license ids anywhere.
 *
 * Pure functions, no I/O, no logging - the CLI owns stderr. Inputs are structurally-typed parse
 * output; the only spdx-expression-parse import here is the parser itself (isCompoundClaim), cast
 * straight to this file's own ExpressionNode shape - the library's internal types stay unused.
 */
import parseSpdx from "spdx-expression-parse";

import {
  asRawLicense,
  asSpdxLicenseLeaf,
  compareCodeUnits,
  impreciseFamilyLabel,
  type CanonicalLicense,
  type LicenseFamily,
  type RawLicense,
  type SpdxLicenseLeaf,
} from "../model/dependencies";
import { COPYLEFT_IDS } from "./copyleft";
import {
  CANONICAL_EXCEPTION_ID,
  CANONICAL_LICENSE_ID,
  DEPRECATED_ID_RENAME,
  DEPRECATED_ID_SUCCESSOR,
} from "./spdxCasing";

export type ExpressionNode =
  | { license: string; plus?: true; exception?: string }
  | { left: ExpressionNode; conjunction: "or" | "and"; right: ExpressionNode };

/**
 * A parsed leaf: `id[+][ WITH exception]`, shared by {@link renderNode} and canonicalization below.
 */
type Leaf = Extract<ExpressionNode, { license: string }>;

/** Leaf rendering: `id[+][ WITH exception]` - the one leaf format, never duplicated. */
function renderLeaf(leaf: Leaf): string {
  const plus = leaf.plus ? "+" : "";
  const withPart = leaf.exception ? ` WITH ${leaf.exception}` : "";

  return `${leaf.license}${plus}${withPart}`;
}

/**
 * Canonical rendering: leaf = `id[+][ WITH exception]`; compound child operands are parenthesized,
 * the top level is not.
 */
export function renderNode(node: ExpressionNode): string {
  if ("license" in node) {
    return renderLeaf(node);
  }

  const operand = (child: ExpressionNode): string =>
    "license" in child ? renderLeaf(child) : `(${renderNode(child)})`;
  const conj = node.conjunction === "or" ? "OR" : "AND";

  return `${operand(node.left)} ${conj} ${operand(node.right)}`;
}

/**
 * True when every alternative the expression offers holds a license whose base id matches, so no
 * choice avoids one: an AND needs one matching side, an OR needs both.
 */
export function everyAlternativeHolds(
  node: ExpressionNode,
  matches: (id: string) => boolean,
): boolean {
  if ("license" in node) {
    return matches(node.license);
  }

  const left = everyAlternativeHolds(node.left, matches);
  const right = everyAlternativeHolds(node.right, matches);

  return node.conjunction === "and" ? left || right : left && right;
}

/**
 * A finding is copyleft if its expression cannot avoid a copyleft branch. Leaves match by exact id
 * (exception does not clear copyleft; a `plus` leaf matches via its base id).
 */
export function isCopyleft(node: ExpressionNode): boolean {
  return everyAlternativeHolds(node, (id) => COPYLEFT_IDS.has(asSpdxLicenseLeaf(id)));
}

/**
 * What a node still requires once the leaves `isSettled` selects are dealt with, or undefined when
 * nothing is left. A choice that offers a settled license is settled by it.
 */
export function withoutLicenses(
  node: ExpressionNode,
  isSettled: (leaf: ExpressionNode) => boolean,
): ExpressionNode | undefined {
  if ("license" in node) {
    return isSettled(node) ? undefined : node;
  }

  const left = withoutLicenses(node.left, isSettled);
  const right = withoutLicenses(node.right, isSettled);

  if (left !== undefined && right !== undefined) {
    return { left, conjunction: node.conjunction, right };
  }

  return node.conjunction === "or" ? undefined : (left ?? right);
}

/** Every leaf of the tree as written, a `WITH` exception included. */
export function leafTexts(node: ExpressionNode): string[] {
  return "license" in node
    ? [renderLeaf(node)]
    : [...leafTexts(node.left), ...leafTexts(node.right)];
}

/** Every copyleft leaf in the tree, by exact COPYLEFT_IDS membership; other leaves are omitted. */
function copyleftLeaves(node: ExpressionNode): Leaf[] {
  if ("license" in node) {
    return COPYLEFT_IDS.has(asSpdxLicenseLeaf(node.license)) ? [node] : [];
  }

  return [...copyleftLeaves(node.left), ...copyleftLeaves(node.right)];
}

/**
 * License ids of every copyleft leaf in the tree: the obligations a suppression decision must
 * verify against the workspace's own license. A `plus` leaf reports its base id (same convention as
 * isCopyleft).
 */
export function copyleftLeafIds(node: ExpressionNode): SpdxLicenseLeaf[] {
  return copyleftLeaves(node).map((leaf) => asSpdxLicenseLeaf(leaf.license));
}

/** Every copyleft leaf in the tree as written, a `WITH` exception included. */
export function copyleftLeafTexts(node: ExpressionNode): string[] {
  return copyleftLeaves(node).map(renderLeaf);
}

/**
 * Every leaf of the tree, decomposed for the notices appendix: `ids` collects each leaf's base
 * license id (a `plus` leaf reports its base id - the copyleftLeafIds convention); `exceptions`
 * collects WITH exception names separately, because spdx-license-list covers licenses, not
 * exceptions - the renderer flags them. No dedup, no sort: callers own set semantics and ordering.
 */
export function leafIds(node: ExpressionNode): {
  ids: string[];
  exceptions: string[];
} {
  if ("license" in node) {
    return {
      ids: [node.license],
      exceptions: node.exception ? [node.exception] : [],
    };
  }

  const left = leafIds(node.left);
  const right = leafIds(node.right);

  return {
    ids: [...left.ids, ...right.ids],
    exceptions: [...left.exceptions, ...right.exceptions],
  };
}

/**
 * True if any leaf is a LicenseRef-/DocumentRef- reference. This is SPDX grammar syntax detection
 * (anchored prefix per spec), not license-id matching.
 */
export function hasRefLeaf(node: ExpressionNode): boolean {
  if ("license" in node) {
    return node.license.startsWith("LicenseRef-") || node.license.startsWith("DocumentRef-");
  }

  return hasRefLeaf(node.left) || hasRefLeaf(node.right);
}

/**
 * True when EVERY leaf is a LicenseRef-/DocumentRef- reference - distinct from hasRefLeaf's
 * ANY-leaf check.
 */
export function allLeavesAreRefs(node: ExpressionNode): boolean {
  if ("license" in node) {
    return hasRefLeaf(node);
  }

  return allLeavesAreRefs(node.left) && allLeavesAreRefs(node.right);
}

/**
 * Deterministic elected branch: AND keeps both sides (all obligations apply);
 * OR prefers, in order: (a) the non-copyleft branch, (b) among equals the branch with no
 * LicenseRef-/DocumentRef- leaves, (c) code-unit-lexicographic rendered string. WITH leaves are
 * elected as a unit - the exception is never stripped. Order-independent by construction.
 */
export function elect(node: ExpressionNode): ExpressionNode {
  if ("license" in node) {
    return node;
  }

  const left = elect(node.left);
  const right = elect(node.right);

  if (node.conjunction === "and") {
    return { left, conjunction: "and", right };
  }

  const leftCopyleft = isCopyleft(left);
  const rightCopyleft = isCopyleft(right);

  if (leftCopyleft !== rightCopyleft) {
    return leftCopyleft ? right : left;
  }

  const leftRef = hasRefLeaf(left);
  const rightRef = hasRefLeaf(right);

  if (leftRef !== rightRef) {
    return leftRef ? right : left;
  }

  return compareCodeUnits(renderNode(left), renderNode(right)) <= 0 ? left : right;
}

/** Rendered leaves of a tree that joins them all by `conjunction`, sorted; null for any other. */
function leavesJoinedBy(conjunction: "and" | "or", node: ExpressionNode): SpdxLicenseLeaf[] | null {
  const leaves: SpdxLicenseLeaf[] = [];
  const walk = (n: ExpressionNode): boolean => {
    if ("license" in n) {
      leaves.push(asSpdxLicenseLeaf(renderNode(n)));
      return true;
    }

    return n.conjunction === conjunction && walk(n.left) && walk(n.right);
  };

  return walk(node) ? leaves.sort(compareCodeUnits) : null;
}

/**
 * Rendered leaves of a pure-OR tree, sorted compareCodeUnits - the decomposition primitive for
 * spdx-satisfies allowlists (its entries must be single ids, optionally WITH). Returns null the
 * moment ANY "and" conjunction appears anywhere in the tree.
 */
export function orLeaves(node: ExpressionNode): SpdxLicenseLeaf[] | null {
  return leavesJoinedBy("or", node);
}

/** Rendered leaves of a pure-AND tree, sorted compareCodeUnits; null when it offers any choice. */
export function andLeaves(node: ExpressionNode): SpdxLicenseLeaf[] | null {
  return leavesJoinedBy("and", node);
}

/**
 * True when `text` parses as a valid SPDX expression carrying an AND/OR conjunction at any level. A
 * free-form label ("Dual License"), a single license ID or an unparseable string return false.
 */
export function isCompoundClaim(text: string): boolean {
  try {
    return "conjunction" in (parseSpdx(text) as ExpressionNode);
  } catch {
    return false;
  }
}

/** `text` in parentheses when it offers a choice at its top level, so an AND can follow it. */
function asConjunct(text: string): string {
  try {
    const node = parseSpdx(text) as ExpressionNode;

    return "conjunction" in node && node.conjunction === "or" ? `(${text})` : text;
  } catch {
    return text;
  }
}

/**
 * A license as a reader sees it, all its parts joined: `MPL-2.0 AND GPL (imprecise)`, or "unknown"
 * without any. Families offered as a choice follow, as in `MIT (imprecise alternative: BSD)`, then
 * labels that were not recognized, as in `GPL-2.0-only (+ tok, tok)`. Not an SPDX expression as
 * soon as it names a family or a label.
 */
export function conjunctionLabel(license: {
  readonly expression: string | null;
  readonly families: readonly LicenseFamily[];
  readonly alternativeFamilies?: readonly LicenseFamily[];
  readonly unrecognizedLabels?: readonly string[];
}): string {
  const { expression, families, alternativeFamilies = [], unrecognizedLabels = [] } = license;
  const labels = families.map(impreciseFamilyLabel);
  const alternatives = alternativeFamilies.length > 1 ? "alternatives" : "alternative";
  const offered =
    alternativeFamilies.length > 0
      ? ` (imprecise ${alternatives}: ${alternativeFamilies.join(", ")})`
      : "";
  const unrecognized = unrecognizedLabels.length > 0 ? ` (+ ${unrecognizedLabels.join(", ")})` : "";
  const suffix = `${offered}${unrecognized}`;

  if (expression === null) {
    return `${labels.length === 0 ? "unknown" : labels.join(" AND ")}${suffix}`;
  }

  const known =
    labels.length === 0 ? expression : [asConjunct(expression), ...labels].join(" AND ");

  return `${known}${suffix}`;
}

/**
 * Canonicalization's own shape: a leaf is {@link Leaf}; a compound is an n-ary set of same-operator
 * siblings rather than one binary split, so FLATTEN and the set-wide laws below operate on a whole
 * group at once. A canonical node never nests same-operator compounds - {@link canonicalizeNode}
 * flattens them away on construction - so any compound member is always the OPPOSITE operator of
 * its parent set.
 */
type CanonicalNode = Leaf | { op: "and" | "or"; items: CanonicalNode[] };

/**
 * Bare serialization of a canonical node - no outer parens, a compound member parenthesized only
 * when embedded in its parent's join (the one case a canonical tree ever nests a compound, since
 * FLATTEN already ruled out same-operator nesting). Doubles as the structural-equality key for
 * dedupe/absorption below and the sort key for COMMUTATIVITY, mirroring {@link elect}'s existing
 * rendered-string tie-break.
 */
function serializeCanonical(node: CanonicalNode): string {
  if ("license" in node) {
    return renderLeaf(node);
  }

  const operand = (child: CanonicalNode): string =>
    "license" in child ? renderLeaf(child) : `(${serializeCanonical(child)})`;
  const conj = node.op === "or" ? "OR" : "AND";

  return node.items.map(operand).join(` ${conj} `);
}

/**
 * ABSORPTION, both directions, applied simultaneously against the original set so dropping one
 * member never starves another: an AND-sibling `(X OR ...)` is dropped when one of its OR-branches
 * structurally equals another AND-sibling (`A AND (A OR B)` -> `A`); the mirror OR-sibling
 * `(X AND ...)` is dropped when one of its AND-conjuncts structurally equals another OR-sibling (`A
 * OR (A AND B)` -> `A`, the textbook law: choosing A alone already satisfies the OR).
 */
function absorb(op: "and" | "or", items: CanonicalNode[]): CanonicalNode[] {
  const oppositeOp = op === "and" ? "or" : "and";
  const digests = items.map(serializeCanonical);

  return items.filter((item, index) => {
    if ("license" in item || item.op !== oppositeOp) {
      return true;
    }

    const siblingDigests = digests.filter((_, i) => i !== index);

    return !item.items.some((member) => siblingDigests.includes(serializeCanonical(member)));
  });
}

/**
 * Builds one canonical AND/OR level from its already-canonical children: IDEMPOTENCE (dedupe by
 * structural digest, first occurrence wins), then {@link absorb}, then COMMUTATIVITY (sort by
 * rendered form via {@link compareCodeUnits}). A set reduced to one member collapses to that member
 * bare - the recursive base case that lets a whole expression serialize without redundant parens.
 */
function buildSet(op: "and" | "or", rawItems: CanonicalNode[]): CanonicalNode {
  const deduped = new Map<string, CanonicalNode>();

  for (const item of rawItems) {
    const digest = serializeCanonical(item);

    if (!deduped.has(digest)) {
      deduped.set(digest, item);
    }
  }

  const items = absorb(op, [...deduped.values()]).sort((a, b) =>
    compareCodeUnits(serializeCanonical(a), serializeCanonical(b)),
  );

  return items.length === 1 ? items[0]! : { op, items };
}

/**
 * One leaf with its license id and exception in their registered SPDX casing, and a deprecated id
 * in its current spelling: `GPL-3.0` reads as `GPL-3.0-only`, `GPL-2.0+` as `GPL-2.0-or-later`,
 * `GPL-2.0-with-classpath-exception` as `GPL-2.0-only WITH Classpath-exception-2.0`,
 * `BSD-2-Clause-NetBSD` as `BSD-2-Clause`.
 */
function canonicalLeafId(leaf: Leaf): Leaf {
  const registered = CANONICAL_LICENSE_ID.get(leaf.license.toLowerCase()) ?? leaf.license;
  const license = DEPRECATED_ID_RENAME.get(registered) ?? registered;
  const exception =
    leaf.exception && (CANONICAL_EXCEPTION_ID.get(leaf.exception.toLowerCase()) ?? leaf.exception);
  const successor = DEPRECATED_ID_SUCCESSOR.get(license);

  if (!successor || (exception && successor.exception)) {
    return exception ? { ...leaf, license, exception } : { ...leaf, license };
  }

  const current = `${successor.base}-${leaf.plus ? "or-later" : "only"}`;
  const currentException = exception ?? successor.exception;

  return currentException
    ? { license: current, exception: currentException }
    : { license: current };
}

/**
 * Canonicalizes one parsed node bottom-up: a leaf takes its {@link canonicalLeafId} spelling; a
 * compound FLATTENs any same-operator child into its own item set (`A AND (B AND C)` becomes one
 * AND over {A, B, C}) before {@link buildSet} applies dedupe, absorption, and sort. Conservative by
 * construction: FLATTEN, IDEMPOTENCE, ABSORPTION, COMMUTATIVITY only, never distribution or any
 * other cross-operator rewrite.
 */
function canonicalizeNode(node: ExpressionNode): CanonicalNode {
  if ("license" in node) {
    return canonicalLeafId(node);
  }

  const op = node.conjunction;
  const items: CanonicalNode[] = [];

  for (const child of [canonicalizeNode(node.left), canonicalizeNode(node.right)]) {
    if (!("license" in child) && child.op === op) {
      items.push(...child.items);
    } else {
      items.push(child);
    }
  }

  return buildSet(op, items);
}

/**
 * Simplifies a noisy SPDX expression - ScanCode's boolean-algebra redundancy is the motivating
 * case - by the conservative laws in {@link canonicalizeNode}: flatten, dedupe, absorb, and sort,
 * never distribute. Idempotent (canonicalizing the output again is a no-op) and round-trip safe
 * (the output always reparses). Unparseable input is returned UNCHANGED - this never throws and
 * never guesses, the honest-residual posture the rest of this module follows. A comparison built on
 * this output is spelling-blind under reordering, duplication, and absorption noise, but never
 * under re-factoring - `(A OR B) AND (A OR C)` and `A OR (B AND C)` stay distinct - so that
 * direction fails safe as a visible conflict instead of a silently-accepted rewrite.
 *
 * This is the sole mint of {@link CanonicalLicense}: it accepts raw or already-canonical text and
 * yields the canonical state when the input parses, passing unparseable input through verbatim (the
 * honest-residual posture above), so no other boundary needs to fabricate one. Idempotent, so a
 * CanonicalLicense passed back in is returned unchanged.
 */
export function canonicalizeExpression(text: RawLicense | CanonicalLicense): CanonicalLicense {
  let parsed: ExpressionNode;

  try {
    parsed = parseSpdx(text) as ExpressionNode;
  } catch {
    return text as CanonicalLicense;
  }

  return serializeCanonical(canonicalizeNode(parsed)) as CanonicalLicense;
}

/**
 * True when keeping to `expression` also keeps to `claim`: joining the claim to it adds nothing.
 * `MIT` covers `Apache-2.0 OR MIT`, but not `Apache-2.0 AND MIT`.
 */
export function covers(expression: CanonicalLicense, claim: CanonicalLicense): boolean {
  const joined = canonicalizeExpression(asRawLicense(`(${expression}) AND (${claim})`));

  return joined === canonicalizeExpression(expression);
}
