/**
 * Reads one license label: raw text → SPDX expression, license family, both, or neither.
 *
 * Steps per label: raw → exact SPDX parse → this project's own names → web address →
 * imprecise-family intercept → literal fixups → SPDX's license names → use-restriction and hedge
 * guards → the names of the other sources, in the order of NAME_SOURCES → names joined by `and`,
 * `or` or a mark, each read by the steps before → one more name after a `with` → unknown. A label
 * that states an exception has the license before its `with` read by the same steps. Every step is
 * an exact lookup; none picks a license that is only close to the label.
 *
 * License strings are third-party-controlled data. Hostile or malformed input reads as unknown
 * - the run never crashes (skip-don't-throw).
 *
 * Pure functions: no I/O, no logging - the CLI owns stderr.
 */
import parse from "spdx-expression-parse";

import {
  asRawLicense,
  compareCodeUnits,
  type CanonicalLicense,
  type LicenseFamily,
  type RawLicense,
} from "../../model/dependencies";
import { canonicalizeExpression, renderNode, type ExpressionNode } from "../expression";
import { expressionInFamily } from "../family";
import { FAMILY_NAME } from "./familyName";
import { hedgesResemblance, namesNoLicense, namesSomethingElse } from "./labelGuards";
import {
  expressionOperators,
  joinedLicenses,
  joinedWithName,
  type JoinedLicenses,
} from "./joinedNames";
import { isWebAddress, licenseAtAddress, licensePageOfLegalCode } from "./licenseAddress";
import { type LicenseMention, mentionFinder, wordsOf } from "./licenseMentions";
import {
  excludedNameOf,
  foldLicenseName,
  foldWithCommas,
  isHedgedName,
  ownNameOf,
  publishedNameOf,
} from "./licenseNames";
import {
  holdsListMark,
  isExceptionId,
  registeredExceptionNamedBy,
  statesException,
} from "./statedException";
import { GRANT_WORDS, withoutTrailingZeros } from "./version";

/**
 * The most characters a license name may have. The longest published one has 89; anything past this
 * bound is license text or junk. License texts are read elsewhere: attached files as evidence, a
 * package's own files by the deep scan.
 */
const MAX_LABEL_LENGTH = 500;

/** The most characters an SPDX expression may have: room for some 200 licenses. */
const MAX_EXPRESSION_LENGTH = 5_000;

/**
 * The key a registry or manifest writes before a license: PyPI's `License :: OSI Approved ::`,
 * `license:`, `license=`, `SPDX-License-Identifier:`.
 */
const REGISTRY_KEY =
  /^(?:license\s*::\s*(?:osi approved\s*::\s*)?|(?:license|spdx-license-identifier)\s*[:=]\s*)/i;

/** The word `license` at the end of a name, as in `BSD License (3-clause)`. */
const TRAILING_LICENSE_WORD = /\blicen[cs]e\s*$/i;

/** A word that qualifies a license name: `version`, `v2.0`, `3 clause`, `only`, `or later`, `+`. */
const QUALIFIER = new RegExp(
  `${GRANT_WORDS.source}|\\bv?\\d+(?:\\.\\d+)*(?:[\\s-]?clause\\b)?|\\b(?:version|v)\\b|[+-]`,
  "gi",
);

/** Spelled-out GNU family words, keyed to the short family name they stand for. */
const SPELLED_GNU_FAMILY: ReadonlyMap<string, string> = new Map([
  ["affero", "agpl"],
  ["lesser", "lgpl"],
  ["library", "lgpl"],
]);

/**
 * A version a label or id states: `v2`, `2.0`, `3-Clause`, or a dotted number glued to a word, as
 * in `AFLv2.1`. A four-digit year is not one, nor is the 11 of `X11`.
 */
const STATED_VERSION = /(?:\bv?|(?<=[a-z_])v?(?=\d{1,2}\.\d))(\d{1,2}(?:\.\d+)*)\b/gi;

/** A grant of later versions: `GPLv2+`, `2.0-or-later`, `v2 or any later version`. */
const OR_LATER_GRANT = /\w\+|\bor[\s-]+(?:any[\s-]+)?(?:later|greater)\b/i;

/**
 * An exception no registered id names: words that end in `exception` and any version, or one word.
 */
const UNREGISTERED_EXCEPTION = /^(?:.*\bexceptions?\b[\s\-v]*(?:version\s*)?[\d.]*|\W*\w+\W*)$/i;

/** The most words a hedged label or the text after a `with` may have; longer is prose. */
const MAX_PHRASE_WORDS = 40;

/** The connector that sets a label's exception apart from its license: `with`, `w/`. */
const EXCEPTION_CONNECTOR = /\bwith\b|\bw\//i;

/** A family name with a hedge and nothing more: `BSD-style`, `the GPL-like License`. */
const HEDGED_FAMILY = /^(?:(?:the|an?)\s+)?[a-z]+[\s-](?:like|style)(?:\s+licen[cs]e)?$/i;

/** Imprecise families a hedged label may resolve to, keyed by short family name. */
const HEDGEABLE_FAMILY: ReadonlyMap<string, LicenseFamily> = new Map([
  ["agpl", "AGPL"],
  ["apache", "Apache"],
  ["bsd", "BSD"],
  ["eupl", "EUPL"],
  ["gpl", "GPL"],
  ["lgpl", "LGPL"],
]);

/**
 * License FAMILY labels with no clause count or version, which could mean several licenses: `BSD`,
 * `Apache Software License`. They become the imprecise family, never one of its licenses. The key
 * is the label folded by {@link foldWithCommas}, so `The BSD Licence` is `bsd`; the value is the
 * family token carried on the finding.
 *
 * The GNU families and the EUPL are copyleft, so the policy engine sends them to the
 * could-be-copyleft review lane (COULD_BE_COPYLEFT_FAMILIES). Labels that carry a version ("Apache
 * License, Version 2.0") are deliberately ABSENT: they name one license.
 */
export const AMBIGUOUS_FAMILY: ReadonlyMap<string, LicenseFamily> = new Map([
  ["bsd", "BSD"],
  ["apache", "Apache"],
  ["apache software", "Apache"],
  ["gpl", "GPL"],
  ["agpl", "AGPL"],
  ["lgpl", "LGPL"],
  // Spelled-out GNU family names, in the folded form that drops "license" or "licence". Real Maven
  // POMs carry exactly these labels.
  ["gnu general public", "GPL"],
  ["gnu lesser general public", "LGPL"],
  ["gnu lesser public", "LGPL"],
  ["gnu library or lesser general public", "LGPL"],
  ["gnu affero general public", "AGPL"],
  ["eupl", "EUPL"],
]);

/** The folded key of a bare BSD name and one number: `BSD 2`, `BSD License (2.0)`. */
const BSD_WITH_NUMBER = /^bsd(?: license)? (?:(\() )?\d+(?:\.\d+)*(?: \))?$/;

/**
 * True for a BSD label whose number is written as a version, with a `v`, a dot or parentheses:
 * `BSD 2.0`, `BSD v2`, `BSD (2)`. It is no clause count: "BSD License 2.0" is an old name of the
 * 3-clause license. The bare number of `BSD 2` is one.
 */
function statesBsdVersion(label: string): boolean {
  const [numbered, parenthesis] = BSD_WITH_NUMBER.exec(foldLicenseName(label)) ?? [];

  return numbered !== undefined && (parenthesis !== undefined || /v|\.\d/i.test(label));
}

/** The imprecise family `label` names and nothing more, or undefined. */
function bareFamilyOf(label: string): LicenseFamily | undefined {
  return statesBsdVersion(label) ? "BSD" : AMBIGUOUS_FAMILY.get(foldWithCommas(label));
}

/**
 * Labels that name one SPDX expression exactly but that no published name table lists, keyed by the
 * case-folded trimmed label: MySQL's Universal FOSS exception label. A label {@link
 * publishedNameOf} resolves never belongs here, nor does a family-ambiguous one.
 */
export const PRECISE_LABEL_FIXUP: ReadonlyMap<string, string> = new Map([
  [
    "the gnu general public license, v2 with universal foss exception, v1.0",
    "GPL-2.0-only WITH Universal-FOSS-exception-1.0",
  ],
]);

/** The short family names `text` states: `MIT/GPLv2` states mit and gpl. */
function statedFamilies(text: string): ReadonlySet<string> {
  return new Set(
    Array.from(text.matchAll(FAMILY_NAME), ([, name = ""]) => {
      const short = name.toLowerCase();

      return SPELLED_GNU_FAMILY.get(short) ?? short;
    }),
  );
}

/**
 * The terms a label or SPDX expression states about its license: family names, versions with
 * trailing `.0` dropped, and an or-later grant. `GPLv2+` states gpl, 2, or-later.
 */
export function statedTerms(text: string): ReadonlySet<string> {
  const unglued = text.replace(FAMILY_NAME, "$1 ");
  const versions = Array.from(
    unglued.matchAll(STATED_VERSION),
    ([, version = ""]) => `v${withoutTrailingZeros(version)}`,
  );
  const orLater = OR_LATER_GRANT.test(text) ? ["or-later"] : [];

  return new Set([...statedFamilies(text), ...versions, ...orLater]);
}

/**
 * True when `license` keeps every term `label` states. A dropped family (`MIT/GPL` read as
 * GPL-3.0-or-later), version, or or-later grant fails.
 */
export function keepsStatedTerms(label: string, license: string): boolean {
  const kept = statedTerms(license);

  return [...statedTerms(label)].every((term) => kept.has(term));
}

/** The license and family names a text holds. */
const mentionsIn = mentionFinder(AMBIGUOUS_FAMILY);

/** True when `text` holds the name of a license or family other than `family` and its licenses. */
function namesLicenseBeside(text: string, family?: LicenseFamily): boolean {
  const isWithinFamily = (mention: LicenseMention): boolean =>
    family !== undefined &&
    (mention.expression === undefined
      ? mention.family === family
      : expressionInFamily(mention.expression, family));

  return (
    wordsOf(text).length > MAX_PHRASE_WORDS ||
    mentionsIn(text).some((mention) => !isWithinFamily(mention))
  );
}

/**
 * A hedged label is the one imprecise family it names (`BSD-like`), else unknown: `MIT-like`,
 * `BSD-like and CC0`, `CC0 BSD-like`. The AMPAS of the published `AMPAS BSD-Style License` is no
 * second license.
 */
function hedgedResult(label: string): NormalizeResult {
  const [family, ...others] = statedFamilies(label);
  const imprecise =
    others.length === 0 && family !== undefined ? HEDGEABLE_FAMILY.get(family) : undefined;
  const hidesLicense =
    namesSomethingElse(label) || (!isHedgedName(label) && namesLicenseBeside(label, imprecise));

  return hidesLicense ? UNKNOWN_RESULT : familyResult(imprecise);
}

/** `text` without the one pair of parentheses that holds all of it. */
function withoutEnclosingPair(text: string): string {
  return text.replace(/^\(([^()]*)\)$/, "$1");
}

/**
 * The registered exception `phrase` names. Words that name a license, such as `Qt GPL`, are an
 * exception only as an exact id or with the word `exception`.
 */
function attachedException(phrase: string): string | undefined {
  const isException =
    /\bexceptions?\b/i.test(phrase) || isExceptionId(phrase) || !namesLicenseBeside(phrase);

  return isException ? registeredExceptionNamedBy(phrase) : undefined;
}

/** The two sides of the `with` of a label, or undefined when it has none. */
function splitAtException(label: string): readonly [license: string, phrase: string] | undefined {
  const connector = EXCEPTION_CONNECTOR.exec(label);

  if (connector === null) {
    return undefined;
  }

  const license = label.slice(0, connector.index).trimEnd();
  const phrase = label
    .slice(connector.index + connector[0].length)
    .trim()
    .replace(/\.$/, "");

  // The parentheses of `GPL 2 (with Classpath exception)` hold the phrase and are no part of it.
  return license.endsWith("(") && phrase.endsWith(")")
    ? [license.slice(0, -1), phrase.slice(0, -1)]
    : [license, phrase];
}

/**
 * The result for a label that attaches an exception to a license: the license named before the
 * `with`, `WITH` the one registered exception id the words after it name. `GPL 2.0 with Classpath
 * Exception` is `GPL-2.0-only WITH Classpath-exception-2.0`. An exception that names no single
 * registered id leaves only the family of the license. Text that is more than an exception, such as
 * `Classpath Exception and CC0`, leaves the label unknown.
 */
function withStatedException(label: string): NormalizeResult {
  const [licensePart, phrase] = splitAtException(withoutEnclosingPair(label)) ?? ["", ""];
  const read = byName(licensePart) ?? UNKNOWN_RESULT;
  const license = read.expression === null ? undefined : singleLicense(read.expression);
  const exception = attachedException(phrase);

  if (license === undefined) {
    const isException = exception !== undefined || onlyStatesException(phrase);

    return read.imprecise && isException ? read : UNKNOWN_RESULT;
  }

  if (exception === undefined) {
    return withUnregisteredException(license.license, phrase);
  }

  const text = renderNode({ ...license, exception });
  const joined = exactExpression(text); // a LicenseRef takes no exception

  return joined !== undefined && keepsStatedTerms(label, text)
    ? { ...joined, source: "named" }
    : UNKNOWN_RESULT;
}

/**
 * The result for a license with a phrase that names no registered exception. Some licenses carry
 * their exception in their own id: `MPL 2.0 with no copyleft exception` is
 * `MPL-2.0-no-copyleft-exception`. Any other exception leaves the license's family, if it has one.
 */
function withUnregisteredException(license: string, phrase: string): NormalizeResult {
  const isOneName = statesException(phrase) && !holdsListMark(phrase);
  const combined = isOneName ? publishedNameOf(`${license} ${phrase}`) : undefined;

  if (combined !== undefined) {
    return { expression: combined.expression, source: "named" };
  }

  return onlyStatesException(phrase) ? hedgedResult(license) : UNKNOWN_RESULT;
}

/** True for the words of an exception and nothing more: `linking exception`, `CPE`; not `CC0`. */
function onlyStatesException(phrase: string): boolean {
  return (
    UNREGISTERED_EXCEPTION.test(phrase) &&
    !holdsListMark(phrase) &&
    !namesSomethingElse(phrase) &&
    !namesLicenseBeside(phrase)
  );
}

/** The one license `expression` names, without any exception; undefined for a compound one. */
function singleLicense(expression: string): { license: string; plus?: true } | undefined {
  let node: ExpressionNode;

  try {
    node = parse(canonicalizeExpression(asRawLicense(expression))) as ExpressionNode;
  } catch {
    return undefined;
  }

  if (!("license" in node)) {
    return undefined;
  }

  return node.plus ? { license: node.license, plus: true } : { license: node.license };
}

/** The parts of a label that joins names, one of them at least a family; all of them apply. */
export interface CombinedParts {
  /** The precise licenses joined by AND; null when every name is a family. */
  readonly expression: CanonicalLicense | null;
  /** Distinct and sorted; two at least when `expression` is null. */
  readonly families: readonly LicenseFamily[];
}

/**
 * Result of normalizing one raw license string. An imprecise result carries `imprecise: true` +
 * `impreciseFamily` with `expression` null: an ambiguous family label is present-but-imprecise,
 * never a guessed precise id and never silently unknown.
 */
export interface NormalizeResult {
  expression: CanonicalLicense | null;
  /**
   * How the expression was reached: "generator" is the raw value itself (or unknown), "named" a
   * lookup of the license name the raw value spells.
   */
  source: "generator" | "named";
  imprecise?: true;
  impreciseFamily?: LicenseFamily;
  /** Families the label offers as a choice beside `expression`, distinct and sorted. */
  alternativeFamilies?: readonly LicenseFamily[];
  /** Set for a label that joins a family to other names; `expression` is then null. */
  combination?: CombinedParts;
}

const UNKNOWN_RESULT: NormalizeResult = { expression: null, source: "generator" };

/** The result for a label that names only `family`; unknown when there is none. */
function familyResult(family: LicenseFamily | undefined): NormalizeResult {
  return family === undefined
    ? UNKNOWN_RESULT
    : { expression: null, source: "generator", imprecise: true, impreciseFamily: family };
}

/** `text` read as an SPDX expression, or undefined when it is none. */
function exactExpression(text: string): NormalizeResult | undefined {
  try {
    parse(text);
  } catch {
    return undefined;
  }

  return { expression: canonicalizeExpression(asRawLicense(text)), source: "generator" };
}

/**
 * The license a web address names, in its path or by a published list's entry for the page or, for
 * a legal code page, for its license page; else unknown.
 */
function byAddress(address: string): NormalizeResult {
  const page = licensePageOfLegalCode(address) ?? address;
  const expression =
    licenseAtAddress(address) ?? (publishedNameOf(address) ?? publishedNameOf(page))?.expression;

  return expression === undefined ? UNKNOWN_RESULT : { expression, source: "named" };
}

/** The license this project's own list gives the label, or undefined when it is not on it. */
function byOwnName(label: string): NormalizeResult | undefined {
  const own = ownNameOf(label);

  return own === undefined ? undefined : { expression: own.expression, source: "named" };
}

/**
 * What a part of a label says as an SPDX expression, an own name or a published name. Undefined for
 * an expression whose canonical form has lost an operator: `GPL-3.0 and MIT or MIT` is MIT, but
 * beside other text it has to be read as the licenses it joins.
 */
function byName(label: string): NormalizeResult | undefined {
  const trimmed = label.trim();
  const exact = exactExpression(trimmed);

  if (exact?.expression) {
    const canonical = expressionOperators(exact.expression);

    return expressionOperators(trimmed).length === canonical.length ? exact : undefined;
  }

  return byOwnName(trimmed) ?? byPublishedName(trimmed);
}

/**
 * What the published data and the guards say about `label`, or undefined when neither knows it.
 * SPDX assigns the ids, so its names outrank the guards; the names of the other sources do not.
 */
function byPublishedName(label: string): NormalizeResult | undefined {
  const trimmed = label.trim();

  if (isWebAddress(trimmed)) {
    return byAddress(trimmed);
  }

  // A bare family is present but imprecise: never a clause count it lacks, never unknown.
  const family = bareFamilyOf(trimmed);

  if (family !== undefined) {
    return familyResult(family);
  }

  const lowerCased = trimmed.toLowerCase();
  const fixup = PRECISE_LABEL_FIXUP.get(lowerCased);

  if (fixup !== undefined) {
    return { expression: canonicalizeExpression(asRawLicense(fixup)), source: "named" };
  }

  const published = publishedNameOf(trimmed);

  if (published?.source === "spdx") {
    return { expression: published.expression, source: "named" };
  }

  if (namesNoLicense(trimmed)) {
    return UNKNOWN_RESULT;
  }

  if (hedgesResemblance(trimmed)) {
    return hedgedResult(trimmed);
  }

  if (statesException(trimmed)) {
    return undefined;
  }

  if (published !== undefined) {
    return { expression: published.expression, source: "named" };
  }

  const excluded = excludedNameOf(trimmed);

  return excluded === undefined ? undefined : familyResult(excluded.family);
}

/** True for text made only of version, clause-count and grant words: `v2 or later`, `3 clause`. */
function onlyQualifies(text: string): boolean {
  return /[\w+]/.test(text) && text.replace(QUALIFIER, "").trim() === "";
}

/** True when `licensed` is a precise license outside the imprecise family `hedged` is. */
function namesOutside(licensed: NormalizeResult, hedged: NormalizeResult): boolean {
  return (
    licensed.expression !== null &&
    hedged.impreciseFamily !== undefined &&
    !expressionInFamily(licensed.expression, hedged.impreciseFamily)
  );
}

/**
 * The reading two halves of a label share: the license or imprecise family both name, unknown when
 * they name two licenses or a family and a license outside it, or undefined when either names none.
 */
function agreedReading(nameText: string, otherText: string): NormalizeResult | undefined {
  const name = byName(nameText);
  const other = byName(otherText);

  if (name?.expression && other?.expression) {
    return name.expression === other.expression ? { ...name, source: "named" } : UNKNOWN_RESULT;
  }

  if (name && other && (namesOutside(name, other) || namesOutside(other, name))) {
    return UNKNOWN_RESULT;
  }

  return name?.imprecise && name.impreciseFamily === other?.impreciseFamily ? name : undefined;
}

/**
 * The reading of a label that ends in a parenthetical, or undefined when the parenthetical does not
 * settle it:
 *
 * - `GPL 2.0 (or later)`: a qualifier is read as part of the name;
 * - `BSD License (3-clause)`: else as part of the name without its final `license`;
 * - `Mozilla Public License 2.0 (MPL 2.0)`: both halves name one license, or one imprecise family;
 * - `MIT (CMU)`: the halves name two licenses, so the label is unknown.
 */
function withParenthetical(label: string): NormalizeResult | undefined {
  const open = label.lastIndexOf("(");

  if (open < 1 || !label.endsWith(")")) {
    return undefined;
  }

  if (statesBsdVersion(label)) {
    return familyResult("BSD");
  }

  const nameText = label.slice(0, open);
  const parentheticalText = label.slice(open + 1, -1);

  if (onlyQualifies(parentheticalText)) {
    const qualified = [nameText, nameText.replace(TRAILING_LICENSE_WORD, "")]
      .map((name) => byName(`${name} ${parentheticalText}`))
      .find((reading) => reading?.expression);

    return qualified && { ...qualified, source: "named" };
  }

  return agreedReading(nameText, parentheticalText);
}

/**
 * The reading of a name followed by a web address, `MIT License: https://…` or `MIT <https://…>`,
 * when both name a license; undefined otherwise.
 */
function withAddress(label: string): NormalizeResult | undefined {
  const start = label.search(/https?:\/\//i);

  if (start < 1) {
    return undefined;
  }

  const isBracketed = label[start - 1] === "<" && label.endsWith(">");
  const nameText = label.slice(0, isBracketed ? start - 1 : start).trim();
  const address = isBracketed ? label.slice(start, -1) : label.slice(start);

  return isWebAddress(address) ? agreedReading(nameText.replace(/:$/, ""), address) : undefined;
}

/**
 * The reading of `name`, no SPDX expression, as one license name by every step but this project's
 * own list. A name past the label bound is unknown.
 */
export function readWithoutOwnName(name: string): NormalizeResult {
  if (name.length > MAX_LABEL_LENGTH) {
    return UNKNOWN_RESULT;
  }

  return (
    withParenthetical(name) ??
    withAddress(name) ??
    byPublishedName(name) ??
    (statesException(name) ? withStatedException(name) : UNKNOWN_RESULT)
  );
}

/** The reading of `name` as one license name or SPDX expression, by every step in order. */
function readWhole(name: string): NormalizeResult {
  return exactExpression(name) ?? byOwnName(name) ?? readWithoutOwnName(name);
}

/**
 * The reading of `name` as one of several joined names. A license whose exception names no
 * registered id is unknown here: its family alone would leave out what the label says of it.
 */
function readAmongOthers(name: string): NormalizeResult {
  const reading = readWhole(name);

  return reading.imprecise && statesException(name) ? UNKNOWN_RESULT : reading;
}

/** The result for names that are joined by one operator. */
function joinedResult({ licenses, families, operator }: JoinedLicenses): NormalizeResult {
  const text = licenses.map((license) => `(${license})`).join(` ${operator} `);
  const expression = text === "" ? null : canonicalizeExpression(asRawLicense(text));

  if (families.length === 0) {
    return { expression, source: "named" };
  }

  const distinct = [...new Set(families)].sort(compareCodeUnits);

  if (operator === "OR") {
    // Families alone leave nothing that can be judged.
    return expression === null
      ? UNKNOWN_RESULT
      : { expression, source: "named", alternativeFamilies: distinct };
  }

  return expression === null && distinct.length === 1
    ? familyResult(distinct[0])
    : { ...UNKNOWN_RESULT, combination: { expression, families: distinct } };
}

/**
 * What a label of joined names states: `MIT and Apache 2.0` and `MIT/Apache-2.0` are `Apache-2.0
 * AND MIT`, `MIT/BSD` is MIT and the BSD family, and `MIT or BSD` is MIT with that family as an
 * alternative. Unknown when {@link joinedLicenses} finds none, or for a choice of families only.
 */
export function readJoinedNames(label: string): NormalizeResult {
  const joined =
    label.length > MAX_LABEL_LENGTH
      ? undefined
      : joinedLicenses(withoutEnclosingPair(label), readAmongOthers);

  return joined === undefined ? UNKNOWN_RESULT : joinedResult(joined);
}

/**
 * True when `text` can be one license name: it holds no `with`, and a family it only resembles has
 * nothing beside it. `BSD-style parts` says more than `BSD-style`.
 */
function mayBeOneName(text: string): boolean {
  const saysMore =
    hedgesResemblance(text) && !HEDGED_FAMILY.test(text) && readWhole(text).imprecise === true;

  return !EXCEPTION_CONNECTOR.test(text) && !saysMore;
}

/**
 * What a label states whose `with` stands before the name of a license or family. Both sides apply:
 * `Apache 2.0 with GPL` is Apache-2.0 and the GPL family. Unknown when the text after the `with` is
 * anything more than that name, or the text before it is no name or offers a choice.
 */
function readLicenseAfterWith(label: string): NormalizeResult {
  const [before, after] = splitAtException(withoutEnclosingPair(label)) ?? ["", ""];
  // The comma of `Apache 2.0, with GPL` belongs to the `with`.
  const joined = mayBeOneName(after)
    ? joinedWithName(before.replace(/,$/, ""), after, readAmongOthers)
    : undefined;

  return joined === undefined ? UNKNOWN_RESULT : joinedResult(joined);
}

/** True when `result` states a license or a family. */
function isRead(result: NormalizeResult): boolean {
  return (
    result.expression !== null || result.imprecise === true || result.combination !== undefined
  );
}

/**
 * Normalize one raw license string: what its name says, else the license and exception it states,
 * else the licenses and families it joins by a word or a mark, else unknown. A registry key before
 * the name is ignored. `[[clarify]]` is the escape hatch.
 *
 * Every non-null result is CANONICAL: the resolved text flows through {@link
 * canonicalizeExpression} before it leaves, so there is no intermediate verbatim-normalized state
 * - a compound claim exits flattened/deduped/absorbed/sorted, a single id verbatim. Callers
 * therefore receive the single resolved-and-canonical license state directly.
 */
export function normalizeRaw(raw: RawLicense): NormalizeResult {
  const label = raw.trim();

  if (label === "" || label.length > MAX_EXPRESSION_LENGTH) {
    return UNKNOWN_RESULT;
  }

  if (label.length > MAX_LABEL_LENGTH) {
    return exactExpression(label) ?? UNKNOWN_RESULT;
  }

  const name = label.replace(REGISTRY_KEY, "");
  const whole = readWhole(name);
  const joined = isRead(whole) ? whole : readJoinedNames(name);
  const result = isRead(joined) ? joined : readLicenseAfterWith(name);

  // An id behind a registry key is not the raw value itself.
  return name !== label && result.expression !== null && result.source === "generator"
    ? { ...result, source: "named" }
    : result;
}
