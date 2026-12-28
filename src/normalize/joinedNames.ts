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

/**
 * A comma or semicolon between two names. A comma before a version (`MPL, version 2`) or an
 * exception joins none, one before a clause count (`MIT, 3-clause BSD`) does. The comma of
 * `MIT, and ISC` belongs to the word after it.
 */
const LIST_MARK = new RegExp(
  `(?:;|,(?!${VERSION_AHEAD.source}(?![\\s-]*clause)|\\s*(?:with\\b|w/)))(?!\\s+(?:and|or)\\s)`,
  "gi",
);

/** What joins two license names, the loosest first: `MIT/X11, ISC` is `MIT/X11` and `ISC`. */
const CONNECTIVES: readonly RegExp[] = [
  LIST_MARK,
  /&/g,
  /[,;:]?\s+(?:and|or)\s/gi,
  /(?<!\bw)\//gi, // not the slash of `w/`
];

/** A web address in a text, without the marks that follow it. */
const ADDRESS = /https?:\/\/\S*[^\s,;]/gi;

/** The parts `connective` sets apart in `text`, outside web addresses, and what it says of them. */
function splitAt(text: string, connective: RegExp): { parts: string[]; operators: Operator[] } {
  const addresses = Array.from(text.matchAll(ADDRESS), ({ 0: address, index }) => ({
    start: index,
    end: index + address.length,
  }));
  const cuts = Array.from(text.matchAll(connective)).filter(
    ({ index }) => !addresses.some(({ start, end }) => start <= index && index < end),
  );
  const starts = [0, ...cuts.map(({ 0: cut, index }) => index + cut.length)];

  return {
    parts: starts.map((start, nth) => text.slice(start, cuts[nth]?.index).trim()),
    operators: cuts.map(([cut]) => (/\bor\b/i.test(cut) ? "OR" : "AND")),
  };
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
interface Found {
  licenses: CanonicalLicense[];
  operators: Operator[];
}

/**
 * The licenses of `text`: the one it names as a whole, else those of the parts its loosest
 * connective sets apart. Undefined when a part names no license or there are too many parts.
 */
function licensesIn(
  text: string,
  read: ReadLicense,
  connectives: readonly RegExp[] = CONNECTIVES,
): Found | undefined {
  const whole = closesParentheses(text) ? read(text) : null;

  if (whole !== null) {
    return { licenses: [whole], operators: isWebAddress(text) ? [] : operatorsIn(whole) };
  }

  const loosest = connectives.findIndex((one) => splitAt(text, one).parts.length > 1);

  if (loosest === -1) {
    return undefined;
  }

  const { parts, operators } = splitAt(text, connectives[loosest]!);
  const found: Found = { licenses: [], operators };

  for (const part of parts) {
    const inPart = licensesIn(part, read, connectives.slice(loosest + 1));

    if (inPart === undefined || found.operators.length >= MAX_JOINED_NAMES) {
      return undefined;
    }

    found.licenses.push(...inPart.licenses);
    found.operators.push(...inPart.operators);
  }

  return found;
}

/**
 * The licenses `label` joins, each read by `read`. Undefined when it joins none, joins more than
 * eight, says both that all apply and that one is chosen, or has a part that names no precise
 * license or leaves a parenthesis open.
 */
export function joinedLicenses(label: string, read: ReadLicense): JoinedLicenses | undefined {
  const { licenses, operators } = licensesIn(label.trim(), read) ?? { licenses: [], operators: [] };
  const [operator, ...others] = new Set(operators);

  // Eight names have seven operators between them.
  return operator === undefined || others.length > 0 || operators.length >= MAX_JOINED_NAMES
    ? undefined
    : { licenses, operator };
}
