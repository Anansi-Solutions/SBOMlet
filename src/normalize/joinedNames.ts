/**
 * Splits a label that joins license names, `MIT and Apache 2.0` or `MIT/Apache-2.0`, and says how
 * they are joined. The word `or` offers a choice; the word `and` and the marks `,` `;` `&` `/` say
 * that every license applies, the reading that drops no obligation.
 */
import { type CanonicalLicense } from "../model/dependencies";
import { isWebAddress } from "./licenseAddress";
import { VERSION_AHEAD } from "./version";

/** The operator that joins two licenses. */
type Operator = "AND" | "OR";

/** The licenses a label joins, in its order, and the operator that joins them all. */
export interface JoinedLicenses {
  licenses: readonly CanonicalLicense[];
  operator: Operator;
}

/** Reads one name on its own; null when it is no precise license. */
type ReadLicense = (name: string) => CanonicalLicense | null;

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

/** A web address in a text, without the marks that follow it. */
const ADDRESS = /https?:\/\/\S*[^\s,;]/gi;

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
    operator: /\bor\b/i.test(connective) ? ("OR" as const) : ("AND" as const),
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
 * The operators `expression` states. The words of `MIT or Apache-2.0` make it a valid expression,
 * yet they count as much as those of `MIT or Apache 2.0`; an address states its own expression.
 */
function operatorsIn(expression: CanonicalLicense): Operator[] {
  return Array.from(expression.matchAll(/ (AND|OR) /g), ([, operator]) => operator as Operator);
}

/** The licenses of a text, and every operator between them. */
interface Reading {
  licenses: readonly CanonicalLicense[];
  operators: readonly Operator[];
}

/** The reading of one run of parts as one name, or undefined when it names no precise license. */
function readingOf(run: string, read: ReadLicense): Reading | undefined {
  const license = closesParentheses(run) ? read(run) : null;

  return license === null
    ? undefined
    : { licenses: [license], operators: isWebAddress(run) ? [] : operatorsIn(license) };
}

/** `reading` followed by `next`, joined by `operator`; `next` alone where nothing precedes it. */
function joinedTo(
  reading: Reading | undefined,
  operator: Operator | undefined,
  next: Reading,
): Reading {
  return reading === undefined || operator === undefined
    ? next
    : {
        licenses: [...reading.licenses, ...next.licenses],
        operators: [...reading.operators, operator, ...next.operators],
      };
}

/**
 * The reading of `text` with the fewest licenses, of all ways to put its parts together into names:
 * `Zlib and Libpng License/CC0` is that listed name and CC0, not three licenses. Undefined when
 * some part belongs to no name.
 */
function fewestLicenses(text: string, read: ReadLicense): Reading | undefined {
  const cuts = cutsOf(text);

  if (cuts.length >= MAX_PARTS) {
    return undefined;
  }

  const starts = [0, ...cuts.map(({ end }) => end)];
  const ends = [...cuts.map(({ start }) => start), text.length];
  const isEmpty = starts.map((start, nth) => text.slice(start, ends[nth]).trim() === "");
  /** The best reading of the parts up to each one. */
  const best: Array<Reading | undefined> = [];

  for (const [last, end] of ends.entries()) {
    const readings = starts.slice(0, last + 1).flatMap((start, first): Reading[] => {
      const before = best[first - 1];

      // A connective at the edge of a name joins nothing: `MIT,, ISC` lacks a name.
      if (isEmpty[first] || isEmpty[last] || (first > 0 && before === undefined)) {
        return [];
      }

      const name = readingOf(text.slice(start, end).trim(), read);

      return name === undefined ? [] : [joinedTo(before, cuts[first - 1]?.operator, name)];
    });

    best.push(readings.sort((a, b) => a.operators.length - b.operators.length)[0]);
  }

  return best.at(-1);
}

/**
 * The licenses `label` joins, each read by `read`. Undefined when it joins none, joins more than
 * eight, says both that all apply and that one is chosen, or has a part that names no precise
 * license or leaves a parenthesis open.
 */
export function joinedLicenses(label: string, read: ReadLicense): JoinedLicenses | undefined {
  const { licenses, operators } = fewestLicenses(label, read) ?? { licenses: [], operators: [] };
  const [operator, ...others] = new Set(operators);

  // Eight names have seven operators between them.
  return operator === undefined || others.length > 0 || operators.length >= MAX_JOINED_NAMES
    ? undefined
    : { licenses, operator };
}
