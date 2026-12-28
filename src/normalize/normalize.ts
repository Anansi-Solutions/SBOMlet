/**
 * Raw license claim → LicenseFinding with mandatory provenance.
 *
 * Pipeline per claim: raw → exact SPDX parse → this project's own names → web address →
 * imprecise-family intercept → literal fixups → lists → SPDX's license names → use-restriction and
 * hedge guards → the names of the other sources, in the order of NAME_SOURCES → names joined by
 * `and` or `or`, each read by the steps before → unknown. A label that states an exception has the
 * license before its `with` read by the same steps. Every step is an exact lookup; none picks a
 * license that is only close to the label.
 *
 * License strings are third-party-controlled data. Hostile or malformed input degrades to an
 * unknown finding - the run never crashes (skip-don't-throw).
 *
 * Pure functions: no I/O, no logging - the CLI owns stderr.
 */
import parse from "spdx-expression-parse";
import satisfies from "spdx-satisfies";

import {
  asRawLicense,
  compareCodeUnits,
  type CanonicalDependencies,
  type CanonicalLicense,
  type CrossImageClaimDivergence,
  type LicenseClaim,
  type LicenseClaimSource,
  type LicenseFamily,
  type LicenseFinding,
  type PackageEntry,
  type RawLicense,
  type ScopeTaxonomy,
  type StaleOverride,
} from "../model/dependencies";
import { COULD_BE_COPYLEFT_FAMILIES } from "../policy/engine/copyleftFamily";
import { matchesPackage } from "../policy/engine/match";
import {
  canonicalizeExpression,
  elect,
  isCopyleft,
  leafIds,
  renderNode,
  type ExpressionNode,
} from "./expression";
import { FAMILY_NAME } from "./familyName";
import { hedgesResemblance, namesNoLicense, namesSomethingElse } from "./labelGuards";
import { isWebAddress, licenseAtAddress, licensePageOfLegalCode } from "./licenseAddress";
import {
  excludedNameOf,
  foldLicenseName,
  isHedgedName,
  ownNameOf,
  publishedNameOf,
} from "./licenseNames";
import { holdsListMark, registeredExceptionNamedBy, statesException } from "./statedException";
import { withoutTrailingZeros } from "./version";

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
const QUALIFIER =
  /\bor[\s-]+(?:any[\s-]+)?later\b|\bv?\d+(?:\.\d+)*(?:[\s-]?clause\b)?|\b(?:version|v|only)\b|[+-]/gi;

/**
 * A mark that separates the licenses of a list, `MIT; ISC`; not a colon of or before an address.
 */
const LIST_SEPARATOR = /[,;]|:(?!\/\/|\s*https?:\/\/)/;

/** A word that joins two license names, `MIT and Apache 2.0`; the group keeps it in a split. */
const CONNECTIVE = /\s(and|or)\s/i;

/** The most licenses a label may join by `and` or `or`. */
const MAX_JOINED_NAMES = 8;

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

/** The most words a phrase beside a license is searched for other licenses; longer is prose. */
const MAX_PHRASE_WORDS = 40;

/** The connector that sets a label's exception apart from its license: `with`, `w/`. */
const EXCEPTION_CONNECTOR = /\bwith\b|\bw\//i;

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
 * is the label folded by {@link foldLicenseName}, so `The BSD Licence` is `bsd`; the value is the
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
  return statesBsdVersion(label) ? "BSD" : AMBIGUOUS_FAMILY.get(foldLicenseName(label));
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

/**
 * Bare SPDX CONNECTIVE tokens. syft tokenizes a compound license ("GPL-2.0-only AND MIT") into
 * SEPARATE component license entries - INCLUDING the bare connective words "AND"/"OR"/"WITH". Those
 * are SYNTAX artifacts, not licenses: they neither normalize nor identify anything, so they must be
 * dropped before claim processing (never an unrecognized token, never forcing the all-or-nothing
 * unknown collapse). Case-insensitive, exact-token only (a real license like "AND-1.0"
 * - hypothetical - would not be a bare "AND"). (Full OR/AND expression RECONSTRUCTION is out of
 * scope; we only drop the bare connectives so they stop polluting the OS render.)
 */
const SPDX_CONNECTIVES: ReadonlySet<string> = new Set(["and", "or", "with"]);

/** True when a raw claim is a bare connective syntax artifact. */
function isBareConnective(raw: string): boolean {
  return SPDX_CONNECTIVES.has(raw.trim().toLowerCase());
}

/**
 * True when a raw value is a list of licenses - it has separators and every part between them is
 * independently license-like (parses or is a published name). Such lists must never reach the name
 * lookup, where "MIT, CMU" spells MIT-CMU. A comma inside a single license name ("Apache License,
 * Version 2.0") is not a list: its parts ("Version 2.0") are not license-like.
 */
function isLicenseList(value: string): boolean {
  if (!LIST_SEPARATOR.test(value)) {
    return false;
  }

  return value.split(LIST_SEPARATOR).every((part) => {
    const candidate = part.trim();

    if (candidate === "") {
      return false;
    }

    try {
      parse(candidate);
      return true;
    } catch {
      /* not an exact id/expression */
    }

    return publishedNameOf(candidate) !== undefined;
  });
}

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

/** What `text` is in the names alone, whatever the guards say of it, or undefined for no name. */
function listedReading(text: string): NormalizeResult | undefined {
  const family = bareFamilyOf(text);
  const excluded = excludedNameOf(text);

  if (family !== undefined || excluded !== undefined) {
    return familyResult(family ?? excluded?.family);
  }

  const expression = (ownNameOf(text) ?? publishedNameOf(text))?.expression;

  return expression === undefined ? exactExpression(text) : { expression, source: "named" };
}

/** True when `reading` is `family` or a license of it. */
function isWithinFamily(reading: NormalizeResult, family: LicenseFamily): boolean {
  return reading.expression === null
    ? reading.impreciseFamily === family
    : expressionInFamily(reading.expression, family);
}

/**
 * True when some words of `text` in a row name a license or family, other than `family` and its
 * licenses: `foo CC0 exception` does. The longest name at each word counts, so the GPL inside the
 * full name of the AGPL is no other license.
 */
function namesLicenseBeside(text: string, family?: LicenseFamily): boolean {
  const words = text.split(/[\s\-_,;:()"']+/).filter((word) => word !== "");

  if (words.length > MAX_PHRASE_WORDS || /\b(?:LicenseRef|DocumentRef)-/i.test(text)) {
    return true;
  }

  let start = 0;

  while (start < words.length) {
    const from = start;
    const ends = words.slice(from).map((_, at) => words.length - at);
    const readings = ends.map((end) => listedReading(words.slice(from, end).join(" ")));
    const longest = readings.findIndex((reading) => reading !== undefined);
    const reading = readings[longest];

    if (reading !== undefined && (family === undefined || !isWithinFamily(reading, family))) {
      return true;
    }

    start = ends[longest] ?? start + 1;
  }

  return false;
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

/** The two sides of the `with` of a label, or undefined when it has none. */
function splitAtException(label: string): readonly [license: string, phrase: string] | undefined {
  const connector = EXCEPTION_CONNECTOR.exec(label);

  if (connector === null) {
    return undefined;
  }

  const license = label.slice(0, connector.index).trimEnd();
  const phrase = label.slice(connector.index + connector[0].length).trim();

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
  const [licensePart, phrase] = splitAtException(label) ?? ["", ""];

  if (holdsListMark(phrase)) {
    return UNKNOWN_RESULT;
  }

  const read = byName(licensePart) ?? UNKNOWN_RESULT;
  const license = read.expression === null ? undefined : singleLicense(read.expression);
  const exception = registeredExceptionNamedBy(phrase);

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
  const combined = statesException(phrase) ? publishedNameOf(`${license} ${phrase}`) : undefined;

  if (combined !== undefined) {
    return { expression: combined.expression, source: "named" };
  }

  return onlyStatesException(phrase) ? hedgedResult(license) : UNKNOWN_RESULT;
}

/** True for the words of an exception and nothing more: `linking exception`, `CPE`; not `CC0`. */
function onlyStatesException(phrase: string): boolean {
  return (
    UNREGISTERED_EXCEPTION.test(phrase) &&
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

/** What a part of a label says as an SPDX expression, an own name or a published name. */
function byName(label: string): NormalizeResult | undefined {
  const trimmed = label.trim();

  return exactExpression(trimmed) ?? byOwnName(trimmed) ?? byPublishedName(trimmed);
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

  if (isLicenseList(trimmed)) {
    return UNKNOWN_RESULT;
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

/** True when every parenthesis `text` opens is closed in it, and the other way round. */
function closesParentheses(text: string): boolean {
  let open = 0;

  for (const mark of text.replace(/[^()]/g, "")) {
    open += mark === "(" ? 1 : -1;

    if (open < 0) {
      return false;
    }
  }

  return open === 0;
}

/**
 * The expression a label of license names joined by one word states: `MIT and Apache 2.0` is
 * `Apache-2.0 AND MIT`. Unknown when it mixes `and` with `or`, or when a part is no precise license
 * on its own.
 */
export function readJoinedNames(label: string): NormalizeResult {
  if (label.length > MAX_LABEL_LENGTH) {
    return UNKNOWN_RESULT;
  }

  const pieces = label.replace(/^\(([^()]*)\)$/, "$1").split(CONNECTIVE);
  const names = pieces.filter((_, at) => at % 2 === 0);
  const connectives = new Set(pieces.filter((_, at) => at % 2 === 1).map((w) => w.toUpperCase()));
  const [connective, ...others] = connectives;

  if (connective === undefined || others.length > 0 || names.length > MAX_JOINED_NAMES) {
    return UNKNOWN_RESULT;
  }

  if (!names.every(closesParentheses)) {
    return UNKNOWN_RESULT;
  }

  // Without its final comma, `MIT, CMU,` is the list it is, not the name MIT-CMU.
  const licenses = names.map((name) => readWhole(name.trim().replace(/[\s,;:]+$/, "")).expression);

  if (licenses.includes(null)) {
    return UNKNOWN_RESULT;
  }

  const joined = licenses.map((license) => `(${license})`).join(` ${connective} `);

  return { expression: canonicalizeExpression(asRawLicense(joined)), source: "named" };
}

/**
 * Normalize one raw license string: what its name says, else the license and exception it states,
 * else the licenses it joins by `and` or `or`, else unknown. A registry key before the name is
 * ignored. `[[clarify]]` is the escape hatch.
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
  const isRead = whole.expression !== null || whole.imprecise === true;
  const result = isRead ? whole : readJoinedNames(name);

  // An id behind a registry key is not the raw value itself.
  return name !== label && result.expression !== null && result.source === "generator"
    ? { ...result, source: "named" }
    : result;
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
 * Distinct normalized expressions AND-combine (conservative: all asserted obligations apply); any
 * non-normalizable claim makes the whole finding unknown - partial knowledge must not hide an
 * obligation.
 *
 * SCOPE-AWARE EXCEPTION: for the NON-GATING `os` scope ONLY, a claim set that mixes ≥1 normalizable
 * SPDX member with ≥1 genuinely-unknown ("none") token is NOT forced to unknown. Instead the
 * finding is built from the normalizable members and the unparseable tokens are surfaced on
 * `unrecognizedTokens` for review/rendering - the known GPL/BSD obligation is shown rather than
 * hidden, and the os scope is non-gating so this is safe. Every NON-os scope keeps the strict
 * all-or-nothing → unknown invariant.
 */
function findingFromClaims(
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

  const results = distinct.map((c) => normalizeRaw(c.raw));
  // A genuinely-unknown claim is expression null AND not imprecise (an imprecise family is its own
  // present-but-needs-clarify lane, never an "unrecognized token"). Pair each genuinely-unknown
  // result with its trimmed raw so the os-partial path can surface the faithful token.
  const unknownTokens = distinct
    .map((c, i) => ({ raw: c.raw.trim(), result: results[i]! }))
    .filter(({ result }) => result.expression === null && result.imprecise !== true)
    .map(({ raw }) => raw)
    .filter((raw) => raw !== "");

  if (unknownTokens.length > 0) {
    const hasNormalizable = results.some((r) => r.expression !== null);
    const hasImprecise = results.some((r) => r.imprecise === true);

    // os-scope partial: build the KNOWN signal (precise OR imprecise) and surface the rest.
    // Requires ≥1 KNOWN member - a precise license OR an imprecise copyleft/permissive family, so
    // the could-be-copyleft review hint survives rather than flattening to plain unknown. An os
    // package with ZERO known members (only public-domain/custom/hash) stays unknown (nothing to
    // stand on) - exactly the app-scope behavior.
    if (scope === "os" && (hasNormalizable || hasImprecise)) {
      const surfaced = [...new Set(unknownTokens)].sort(compareCodeUnits);

      return { ...combineKnown(results), unrecognizedTokens: surfaced };
    }

    // Every non-os scope (and os with zero known members): conservative all-or-nothing - a
    // genuinely-unknown claim makes the whole finding unknown so partial knowledge can never hide
    // an obligation.
    return UNKNOWN_FINDING;
  }

  return combineKnown(results);
}

/**
 * Combine the KNOWN (normalizable + imprecise) signal of a result set into one finding, applying
 * copyleft dominance. Genuinely-unknown results (expression null AND not imprecise) are inert here
 * - they are filtered out of `preciseResults` and ignored by electImpreciseFamily - so this is safe
 * to call with a result set that still contains the os-partial surfaced tokens.
 *
 * A copyleft signal - precise OR imprecise - must dominate a permissive sibling, never be discarded
 * by a "first imprecise wins" short-circuit (which downgraded a hard copyleft gate to a non-gating
 * warn and made the could-be-copyleft lane claim-order-dependent):
 *   1. If a PRECISE copyleft id is present, AND-combine ALL precise claims into a copyleft finding
 *      (the precise copyleft survives; permissive imprecise siblings are dropped - they cannot
 *      weaken a known copyleft obligation).
 *   2. Else if any imprecise family is present, the finding is imprecise - preferring a
 *      COULD_BE_COPYLEFT family over a permissive one regardless of claim order, so the
 *      could-be-copyleft review lane is reached order-independently.
 *   3. Else AND-combine the (all-permissive) precise claims.
 */
function combineKnown(results: ReadonlyArray<NormalizeResult>): LicenseFinding {
  const preciseExpressions = results
    .map((r) => r.expression)
    .filter((expression): expression is CanonicalLicense => expression !== null);
  const confidence = results.some((r) => r.source === "named") ? "named" : "exact";
  const hasPreciseCopyleft = preciseExpressions.some(expressionIsCopyleft);

  if (hasPreciseCopyleft) {
    return combinePrecise(preciseExpressions, confidence);
  }

  const impreciseFamily = electImpreciseFamily(results);

  if (impreciseFamily !== undefined) {
    return {
      expression: null,
      elected: null,
      source: "generator",
      confidence: "imprecise",
      impreciseFamily,
    };
  }

  return combinePrecise(preciseExpressions, confidence);
}

/** True if a parseable SPDX expression elects a copyleft branch (defensive). */
function expressionIsCopyleft(expression: CanonicalLicense): boolean {
  try {
    return isCopyleft(elect(parse(expression) as ExpressionNode));
  } catch {
    return false;
  }
}

/**
 * Pick the dominant imprecise family across results: a COULD_BE_COPYLEFT family (GPL/AGPL/LGPL)
 * wins over a permissive one regardless of claim order, so two conflicting imprecise families route
 * to the could-be-copyleft review lane deterministically. Returns undefined when no imprecise
 * family is present.
 */
function electImpreciseFamily(results: ReadonlyArray<NormalizeResult>): LicenseFamily | undefined {
  let permissive: LicenseFamily | undefined;

  for (const r of results) {
    if (r.imprecise !== true || r.impreciseFamily === undefined) {
      continue;
    }

    if (COULD_BE_COPYLEFT_FAMILIES.has(r.impreciseFamily)) {
      return r.impreciseFamily; // copyleft family dominates
    }

    permissive ??= r.impreciseFamily;
  }

  return permissive;
}

/**
 * The elected branch of a canonical node, rendered and re-minted through {@link
 * canonicalizeExpression} - the sole CanonicalLicense mint - so `elected` carries the same resolved
 * canonical state as `expression`. Idempotent on an already-canonical rendering.
 */
function electedOf(node: ExpressionNode): CanonicalLicense {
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

export interface AnnotatedFindings {
  model: CanonicalDependencies;
  usedClarifyIndices: ReadonlySet<number>;
}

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
   * Every member, whichever lane produced it. Mixes the raw claim values with the derived
   * impreciseFamily label; both are raw-domain tokens, compared case-insensitively.
   */
  union: readonly RawLicense[];
}

/** Trimmed, non-empty raw claim values, in claim order. */
function rawSignalValues(claims: ReadonlyArray<LicenseClaim>): RawLicense[] {
  return claims
    .map((c) => c.raw.trim())
    .filter((raw) => raw !== "")
    .map(asRawLicense);
}

/** True when this claim on its own normalizes to the family token the finding carries. */
function yieldsFamily(claim: LicenseClaim, family: LicenseFamily): boolean {
  const result = normalizeRaw(claim.raw);

  return result.imprecise === true && result.impreciseFamily === family;
}

/** One lane's view: its own claims, plus the family token when a claim of that lane yields it. */
function laneSignal(
  claims: ReadonlyArray<LicenseClaim>,
  sources: ReadonlySet<LicenseClaimSource>,
  family: LicenseFamily | undefined,
): RawLicense[] {
  const lane = claims.filter((c) => sources.has(c.source));
  const signal = new Set(rawSignalValues(lane));

  if (family !== undefined && lane.some((c) => yieldsFamily(c, family))) {
    signal.add(asRawLicense(family));
  }

  return [...signal];
}

/**
 * The set of normalized raw claim strings (each claim's trimmed raw value) UNION the un-overridden
 * finding's impreciseFamily token, split by the lane that produced each member. Each recorded
 * detection is compared against the lane view that would produce it; the UNION carries the members
 * no lane owns, and is what the fail-closed guard sweeps.
 */
export function observedSignalBySource(
  claims: ReadonlyArray<LicenseClaim>,
  baseFinding: LicenseFinding,
): ObservedSignal {
  const family = baseFinding.impreciseFamily;
  const union = new Set(rawSignalValues(claims));

  if (family !== undefined) {
    union.add(asRawLicense(family));
  }

  return {
    registry: laneSignal(claims, REGISTRY_CLAIM_SOURCES, family),
    intensive: laneSignal(claims, INTENSIVE_CLAIM_SOURCES, family),
    union: [...union],
  };
}

/**
 * Every observed per-claim normalized PRECISE expression. Runs normalizeRaw over each claim and
 * collects the non-null precise results, deduped and sorted by compareCodeUnits. Genuinely-unknown
 * and imprecise-family claims contribute nothing (no precise license to deny). The deny terminal
 * consults this set so a denied member is seen even when combineKnown elects an imprecise family /
 * collapses to unknown and drops it from the combined expression. Empty → caller omits the field.
 */
function observedExpressions(claims: ReadonlyArray<LicenseClaim>): readonly CanonicalLicense[] {
  const seen = new Set<CanonicalLicense>();

  for (const c of claims) {
    const precise = normalizeRaw(c.raw).expression;

    if (precise !== null) {
      seen.add(precise);
    }
  }

  return [...seen].sort(compareCodeUnits);
}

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
 * Each swept member is re-derived through the normalizer. A precise one the assertion does not
 * account for makes the override stale. So does an IMPRECISE one whose family the entry never
 * recorded and the assertion is no part of: a bare `AGPL` appended beside a still-matching recorded
 * `MIT` names an obligation the assertion answers for nowhere, and sweeping past it is how an
 * appended copyleft gets absorbed. Recording the family is what tells the two apart - a recorded
 * `BSD` label upgraded by an assertion of `BSD-3-Clause` is the ordinary disambiguation, passed
 * over by the family check exactly as it is by the recorded-value check above. A member the
 * normalizer reads as no license AND no family - a proprietary/UNLICENSED marker, or any other
 * genuinely-unknown claim - is unaccounted too: it is not one of the recorded values, and it names
 * an obligation a permissive assertion answers for nowhere, so licensing it out would mask exactly
 * the kind of claim the base combiner poisons the whole finding to unknown on.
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
  const isRecorded = (value: RawLicense): boolean =>
    recordedCanonical.has(canonicalizeExpression(value)) || recordedRaw.has(rawFold(value));

  for (const member of signal) {
    if (isRecorded(member)) {
      continue;
    }

    const read = normalizeRaw(member);

    if (read.expression === null) {
      const family = read.impreciseFamily;

      // No family at all: a proprietary/UNLICENSED marker or other genuinely-unknown claim not
      // recorded in `detected`. It contradicts a permissive assertion - fail closed.
      if (family === undefined) {
        return member;
      }

      // A family label is accounted only when the entry recorded that family or the assertion falls
      // within it; otherwise the appended family obligation is unaccounted.
      if (!isRecorded(asRawLicense(family)) && !expressionInFamily(expression, family)) {
        return member;
      }

      continue;
    }

    if (!accountsFor(expression, read.expression)) {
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

/** The lanes an override records, checked in this order so a reported divergence is stable. */
export const DETECTED_LANES = ["registry", "intensive"] as const;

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

function resolveOverride(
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

/**
 * True when every leaf id of a parsed precise SPDX expression is consistent with an imprecise
 * family (leaf === family, OR leaf starts with `family + "-"` - e.g. family "BSD" matches leaf
 * "BSD-3-Clause" but NEVER "0BSD", and family "GPL" matches "GPL-3.0-only" but NEVER
 * "LGPL-2.1-only": a bare character-prefix match without the "-" boundary would wrongly accept an
 * unrelated or a narrower/wider copyleft family). Any leaf that fails the check makes the whole
 * expression inconsistent - a single out-of-family leaf in a compound expression is enough to
 * reject (fail closed, mirroring signalContradicts/baseSatisfiesAssertion's posture: every member
 * must agree, not just some).
 */
function everyLeafInFamily(node: ExpressionNode, family: LicenseFamily): boolean {
  const { ids } = leafIds(node);

  return ids.every((id) => id === family || id.startsWith(`${family}-`));
}

/**
 * True when a PRECISE SPDX expression's every leaf id is consistent with an imprecise family
 * ({@link everyLeafInFamily}). Parsing an already-normalized expression should never throw, but the
 * walk is wrapped defensively anyway - the stale-override fail-closed idiom
 * (baseSatisfiesAssertion, signalContradicts): ANY throw is treated as inconsistent, never as a
 * crash, never a silent pass.
 */
function expressionInFamily(expression: string, family: LicenseFamily): boolean {
  try {
    return everyLeafInFamily(parse(expression) as ExpressionNode, family);
  } catch {
    return false; // unparseable against the family check → fail closed
  }
}

/**
 * The quick-check comparands for the senior assessment: every DISTINCT non-scancode claim, deduped
 * by (kind, raw) exactly like findingFromClaims, with bare connective artifacts and empty raws
 * dropped - they are tokenization noise, never a license statement to agree or disagree with.
 */
function quickCheckClaims(claims: ReadonlyArray<LicenseClaim>): LicenseClaim[] {
  const seen = new Set<string>();
  const distinct: LicenseClaim[] = [];

  for (const c of claims) {
    if (c.source === "scancode") {
      continue;
    }

    if (c.raw.trim() === "" || isBareConnective(c.raw)) {
      continue;
    }

    const key = `${c.kind}\0${c.raw}`;

    if (!seen.has(key)) {
      seen.add(key);
      distinct.push(c);
    }
  }

  return distinct;
}

/**
 * True when one quick-check claim AGREES with the precise in-depth expression. A precise member P
 * agrees iff canonicalize(P) === canonicalize(S) (spelling-blind equality, the first check) or
 * satisfies(P, [S]) holds - satisfies is wrapped defensively for the spdx-satisfies allowlist edge
 * (a compound S throws for the AND/OR operators alike): ANY throw = disagree, fail closed, so a
 * compound assessment can only agree via the canonical-equality check. P and S are two independent
 * spellings of the same underlying claim (a registry's declared metadata, ScanCode's in-depth
 * read), so comparing them canonicalized means a boolean-algebra reordering never manufactures a
 * conflict the raw claims themselves would not have. The satisfies() call stays on the raw pair
 * deliberately: it already treats an OR expression as a set of alternatives independent of operand
 * order, so canonicalizing first would not change its verdict, only add redundant work. An
 * imprecise family agrees iff every leaf of S is in the family. A genuinely-unknown claim with a
 * non-empty raw DISAGREES: a garbage/proprietary declaration contradicted by a precise assessment
 * must become a visible conflict, never be silently decided in either direction.
 */
function claimAgreesWithAssessment(claim: LicenseClaim, assessed: CanonicalLicense): boolean {
  const result = normalizeRaw(claim.raw);

  if (result.expression !== null) {
    if (canonicalizeExpression(result.expression) === canonicalizeExpression(assessed)) {
      return true;
    }

    try {
      return satisfies(result.expression, [assessed]);
    } catch {
      return false; // compound/unparseable allowlist entry → fail closed
    }
  }

  if (result.imprecise === true && result.impreciseFamily !== undefined) {
    return expressionInFamily(assessed, result.impreciseFamily);
  }

  return false; // genuinely-unknown non-empty claim: a human must look
}

/**
 * The disagreeing-member label carried on the conflict marker: normalized where precise, the family
 * token where imprecise, the trimmed raw otherwise - the most faithful reviewable value each claim
 * can offer.
 */
function disagreeingLabel(claim: LicenseClaim): string {
  const result = normalizeRaw(claim.raw);

  if (result.expression !== null) {
    return result.expression;
  }

  if (result.imprecise === true && result.impreciseFamily !== undefined) {
    return result.impreciseFamily;
  }

  return claim.raw.trim();
}

/**
 * The in-depth answer is PRECISE: agreement is tested against every quick-check comparand; zero
 * comparands is vacuous agreement. ALL agree → the assessed expression becomes the finding
 * (elected, source "scancode", confidence "exact"). ANY disagree → the base finding STANDS in full
 * with the conflict marker attached, its members deduped and sorted for determinism.
 */
function assessPrecise(
  assessed: CanonicalLicense,
  claims: ReadonlyArray<LicenseClaim>,
  base: LicenseFinding,
): LicenseFinding {
  const disagreeing = quickCheckClaims(claims)
    .filter((c) => !claimAgreesWithAssessment(c, assessed))
    .map(disagreeingLabel);

  if (disagreeing.length > 0) {
    const members = [...new Set(disagreeing)].sort(compareCodeUnits);

    return {
      ...base,
      conflict: { kind: "scancode", assessed, disagreeing: members },
    };
  }

  // Canonicalize explicitly rather than trusting the scancode claim's raw to already be canonical:
  // the invariant belongs HERE, at finding formation - election.ts/cache.ts already canonicalize
  // before a scancode claim ever exists, but a finding must never depend on a caller's own
  // diligence to stay a model invariant.
  const expression = canonicalizeExpression(assessed);
  const node = parse(expression) as ExpressionNode;

  return {
    expression,
    elected: electedOf(node),
    source: "scancode",
    confidence: "exact",
  };
}

/**
 * The in-depth answer is IMPRECISE (a bare family): it never upgrades anything. A precise base
 * whose leaves are out-of-family is a conflict (fail closed - a disagreement in any direction is
 * surfaced); everything else stands unchanged, including an out-of-family imprecise base (nothing
 * precise on either side to weigh).
 */
function assessImprecise(family: LicenseFamily, base: LicenseFinding): LicenseFinding {
  if (base.expression !== null && !expressionInFamily(base.expression, family)) {
    return {
      ...base,
      conflict: {
        kind: "scancode",
        assessed: family,
        disagreeing: [base.expression],
      },
    };
  }

  return base;
}

/**
 * Apply the ScanCode SENIOR ASSESSMENT to a package's base finding. The model: the in-depth result
 * outranks the quick check (declared metadata, registry answers) where they agree - the finding
 * becomes the assessed expression - and a disagreement is surfaced as a first-class conflict marker
 * on the UNCHANGED base finding, never absorbed in either direction. Overrides stay on top: this
 * runs BEFORE resolveOverride, and an APPLIED override (the human's decision) clears the marker
 * because the marker lives on the base finding only.
 *
 * Steps:
 *   1. No scancode claim → base returned unchanged (same reference): a repository with no ScanCode
 *      results behaves byte-identically to one where this function does not exist.
 *   2. The scancode raw normalizes PRECISE → {@link assessPrecise}.
 *   3. The scancode raw normalizes IMPRECISE → {@link assessImprecise}.
 *   4. The scancode raw is genuinely unknown (the election rejects these before a claim exists) →
 *      base unchanged, defensively.
 *
 * Pure function of (claims, base finding) ONLY - no mode flag, no cache handle, no clock: an
 * offline check run replays the identical claims from the committed cache and reproduces the
 * identical finding byte-for-byte, so an intensive generate and a later check never diverge.
 */
export function applyScancodeAssessment(
  claims: ReadonlyArray<LicenseClaim>,
  base: LicenseFinding,
): LicenseFinding {
  const scancode = claims.find((c) => c.source === "scancode");

  if (scancode === undefined) {
    return base;
  }

  const result = normalizeRaw(scancode.raw);

  if (result.expression !== null) {
    return assessPrecise(result.expression, claims, base);
  }

  if (result.imprecise === true && result.impreciseFamily !== undefined) {
    return assessImprecise(result.impreciseFamily, base);
  }

  return base;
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
    const rewroteExpression =
      overridden !== undefined &&
      base.expression !== null &&
      overridden.expression !== base.expression;

    // Deny needs every observed claim, not only the combined expression combineKnown may collapse
    // - independent of observedExpression above; both feed deny.
    const observed = observedExpressions(entry.licenseClaims);

    return {
      ...entry,
      finding: {
        ...finding,
        ...(rewroteExpression ? { observedExpression: base.expression! } : {}),
        ...(observed.length > 0 ? { observedExpressions: observed } : {}),
      },
    };
  });

  return { model: { packages }, usedClarifyIndices };
}
