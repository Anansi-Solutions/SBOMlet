/**
 * Splits a label that joins license names, `MIT and Apache 2.0` or `MIT/Apache-2.0`, and says how
 * they are joined. The word `or` offers a choice; the word `and` and the marks `,` `;` `&` `/` say
 * that every license applies, the reading that drops no obligation. So does `with` before a license
 * name.
 */
import { isWebAddress } from "./licenseAddress";
import { VERSION_AHEAD } from "./version";
import type { CanonicalLicense, LicenseFamily } from "../../model/dependencies";

/** The operator that joins two licenses. */
type Operator = "AND" | "OR";

/** The licenses and families a label joins, in its order, and the operator that joins them all. */
export interface JoinedLicenses {
  licenses: readonly CanonicalLicense[];
  families: readonly LicenseFamily[];
  operator: Operator;
}

/** What one name says on its own: a license, a family, or neither. */
interface NameReading {
  expression: CanonicalLicense | null;
  impreciseFamily?: LicenseFamily;
  /** `generator` when the name already is an SPDX expression. */
  source: string;
}

type ReadName = (name: string) => NameReading;

/** The most licenses a label may join. */
const MAX_JOINED_NAMES = 8;

/** The most parts a label is cut into: a listed name may hold connectives of its own. */
const MAX_PARTS = 16;

/**
 * A comma or semicolon between two names. A comma before a version (`MPL, version 2`) or an
 * exception joins none, one before a clause count (`MIT, 3-clause BSD`) does. The comma of
 * `MIT, and ISC` belongs to the word after it.
 */
const LIST_MARK = new RegExp(
  `(?:;|,(?!${VERSION_AHEAD.source}(?![\\s-]*clause)|\\s*(?:with\\b|w/)))(?!\\s+(?:and|or)\\s)`,
);

/** What joins two license names: a mark, or the word `and` or `or`. */
const CONNECTIVE = new RegExp(
  [
    LIST_MARK.source,
    "&",
    "[,;:]?\\s+(?:and|or)\\s",
    "(?<!\\bw)/", // not the slash of `w/`
  ].join("|"),
  "gi",
);

/** Dots that cut a list off, `...` or `…`: some of its names are not in the label. */
const ELLIPSIS = /…|\.\s*\./;

/** A web address in a text, without the marks that follow it. */
const ADDRESS = /https?:\/\/\S*[^\s,;]/gi;

/** An operator of an SPDX expression; the `or` of `PS-or-PDF-font-exception` is none. */
const EXPRESSION_OPERATOR = /(?<![\w.-])(?:and|or)(?![\w.-])/gi;

/** The words `and` and `or` of an SPDX expression. */
export function expressionOperators(expression: string): string[] {
  return expression.match(EXPRESSION_OPERATOR) ?? [];
}

/** The operator `connective` states: only the word `or` offers a choice. */
function operatorOf(connective: string): Operator {
  return /\bor\b/i.test(connective) ? "OR" : "AND";
}

/** A connective of a label: where it stands, and what it says of the names beside it. */
interface Cut {
  start: number;
  end: number;
  operator: Operator;
}

/** The connectives of `text` outside web addresses, in order. */
function cutsOf(text: string): Cut[] {
  const addresses = Array.from(text.matchAll(ADDRESS), ({ 0: address, index }) => ({
    start: index,
    end: index + address.length,
  }));

  return Array.from(text.matchAll(CONNECTIVE), ({ 0: connective, index }) => ({
    start: index,
    end: index + connective.length,
    operator: operatorOf(connective),
  })).filter(({ start: cut }) => !addresses.some(({ start, end }) => start <= cut && cut < end));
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
 * The operators between the licenses one run of parts names. Those of an SPDX expression are read
 * off the label, because its canonical form has lost the `or` of `MIT or MIT`. A listed name with
 * one license has none, whatever words it holds, and an address states its own expression.
 */
function operatorsWithin(run: string, license: CanonicalLicense, source: string): Operator[] {
  if (isWebAddress(run)) {
    return [];
  }

  const stated = source === "generator" ? run : license;

  return expressionOperators(stated).map(operatorOf);
}

/** The licenses and families of a text, and every operator between them. */
interface Reading {
  licenses: readonly CanonicalLicense[];
  families: readonly LicenseFamily[];
  operators: Operator[];
}

/** The reading of one run of parts as one name, or undefined when it names no license or family. */
function readingOf(run: string, read: ReadName): Reading | undefined {
  if (!closesParentheses(run)) {
    return undefined;
  }

  const { expression, source, impreciseFamily } = read(run);

  if (expression === null) {
    return impreciseFamily === undefined
      ? undefined
      : { licenses: [], families: [impreciseFamily], operators: [] };
  }

  return {
    licenses: [expression],
    families: [],
    operators: operatorsWithin(run, expression, source),
  };
}

/** `reading` and then `next`, joined by `operator`. */
function joinedTo(reading: Reading, operator: Operator, next: Reading): Reading {
  return {
    licenses: [...reading.licenses, ...next.licenses],
    families: [...reading.families, ...next.families],
    operators: [...reading.operators, operator, ...next.operators],
  };
}

/** Those of `readings` with the fewest names, one of each set of names and operators. */
function fewestOf(readings: readonly Reading[]): Reading[] {
  const fewest = Math.min(...readings.map(({ operators }) => operators.length));
  const keyOf = ({ licenses, families, operators }: Reading): string => {
    const ids = licenses.flatMap((license) => license.split(/[()]| (?:AND|OR) /));

    return [ids, families, operators]
      .map((all: readonly string[]) => [...new Set(all)].sort().join())
      .join("\0");
  };

  return [
    ...new Map(
      readings
        .filter(({ operators }) => operators.length === fewest)
        .map((reading) => [keyOf(reading), reading]),
    ).values(),
  ];
}

/**
 * The readings of `text` with the fewest names, of all ways to put its parts together into names:
 * `Zlib and Libpng License/CC0` is that listed name and CC0, not three licenses. Several when they
 * tie on different licenses or families, none when some part belongs to no name.
 */
function fewestNames(text: string, read: ReadName): Reading[] {
  const cuts = cutsOf(text);

  if (cuts.length >= MAX_PARTS) {
    return [];
  }

  const starts = [0, ...cuts.map(({ end }) => end)];
  const ends = [...cuts.map(({ start }) => start), text.length];
  const isEmpty = starts.map((start, nth) => text.slice(start, ends[nth]).trim() === "");
  /** The best readings of the parts up to each one. */
  const best: Reading[][] = [];

  for (const [last, end] of ends.entries()) {
    const readings = starts.slice(0, last + 1).flatMap((start, first): Reading[] => {
      // A connective at the edge of a name joins nothing: `MIT,, ISC` lacks a name.
      if (isEmpty[first] || isEmpty[last] || best[first - 1]?.length === 0) {
        return [];
      }

      const name = readingOf(text.slice(start, end).trim(), read);
      const before = cuts[first - 1];

      if (name === undefined || before === undefined) {
        return name === undefined ? [] : [name];
      }

      return best[first - 1]!.map((reading) => joinedTo(reading, before.operator, name));
    });

    best.push(fewestOf(readings));
  }

  return best.at(-1)!;
}

/** The one reading of `text`, or undefined when it has none or several, or is a list cut off. */
function soleReading(text: string, read: ReadName): Reading | undefined {
  const [reading, ...tied] = ELLIPSIS.test(text.replace(ADDRESS, ""))
    ? []
    : fewestNames(text, read);

  return tied.length === 0 ? reading : undefined;
}

/** The names of `reading` when one operator joins them all and there are at most eight. */
function joinedByOneOperator({
  licenses,
  families,
  operators,
}: Reading): JoinedLicenses | undefined {
  const [operator, ...others] = new Set(operators);

  // Eight names have seven operators between them.
  return operator === undefined || others.length > 0 || operators.length >= MAX_JOINED_NAMES
    ? undefined
    : { licenses, families, operator };
}

/**
 * The licenses and families `label` joins, each read by `read`. Undefined when it joins none, joins
 * more than eight, is a list cut off by dots, says both that all apply and that one is chosen, can
 * be grouped into different names, or has a part that names no license or family or leaves a
 * parenthesis open.
 */
export function joinedLicenses(label: string, read: ReadName): JoinedLicenses | undefined {
  const reading = soleReading(label, read);

  return reading && joinedByOneOperator(reading);
}

/**
 * The names of `text`, one or several that all apply, together with the one name `added` is.
 * Undefined when either side is anything else.
 */
export function joinedWithName(
  text: string,
  added: string,
  read: ReadName,
): JoinedLicenses | undefined {
  const reading = soleReading(text, read);
  const name = ELLIPSIS.test(added.replace(ADDRESS, "")) ? undefined : readingOf(added, read);

  return reading === undefined || name === undefined || name.operators.length > 0
    ? undefined
    : joinedByOneOperator(joinedTo(reading, "AND", name));
}
