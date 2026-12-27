/**
 * Labels whose words rule out reading them as the license they mention.
 *
 * Every pattern is linear in the label's length: a label is third-party text.
 */

/** A web address in angle brackets, `<https://…>`; its brackets compare nothing. */
const BRACKETED_ADDRESS = /<https?:\/\/[^\s<>=≤≥≠]+>/gi;

/**
 * True when `label` holds a comparison mark: `GPL (>= 2.0)` and `GPL (!= 3.0)` state a range of
 * versions, not a license, and `MIT -> see LICENSE` points elsewhere.
 */
function comparesVersions(label: string): boolean {
  return /[<>=≤≥≠]/.test(label.replace(BRACKETED_ADDRESS, ""));
}

/**
 * npm's "UNLICENSED" (any spelling) means proprietary, "SEE LICENSE IN <file>" is a pointer, and a
 * proprietary, commercial, or Commons Clause marker restricts whatever license it rides on. `*`,
 * `?` and `~` hedge a label: `MIT*` is a guess from the license text. The Python Software
 * Foundation is an organization, whatever stands between its words or around them; only with the
 * word `License` is it a license name.
 */
const NO_LICENSE_NAMED = [
  /\bunlicen[cs]ed\b/i,
  /^see licen[cs]e in /i,
  /\bproprietary\b/i,
  /\b(?:non)?commercial\b/i,
  /\bcommons[\s-]*clause\b/i,
  /^[\W_]*(?:the[\W_]+)?python[\W_]+software[\W_]+foundation[\W_]*$/i,
  /[*?~]/,
];

/**
 * True when `label` must stay unknown although it may mention a license. The published names record
 * neither restrictions nor hedges, and ORT's read `UNLICENSED` as the Unlicense.
 */
export function namesNoLicense(label: string): boolean {
  return NO_LICENSE_NAMED.some((re) => re.test(label)) || comparesVersions(label);
}

/**
 * A hedge saying the text only resembles the license it names, in its suffix or parenthetical form:
 * `X-like`, `X-style`, `X-Modified`, `X (modified)`, or the words `custom` and `variant`. A hedge
 * outranks a clause count or version (`BSD-3-Clause-Modified` is the BSD family). A leading
 * `Modified` is no hedge: "Modified BSD" is a registered name of BSD-3-Clause.
 */
const RESEMBLANCE_HEDGE =
  /[\s-](?:like|style)\b|-modified\b|\(\s*modified\s*\)|\bcustom\b|\bvariant\b/i;

/**
 * A word or mark that sets something else beside a name: `and`, `with`, `;`, `/`. Neither the `or`
 * of `or later` nor the comma before a version does.
 */
const ADDITION =
  /\s(?:and|plus|with)\s|\sor\s(?!(?:any\s)?later\b)|\s\+\s|[;&/]|,(?!\s*(?:v|version\s)?\d)/i;

/** True when `label` names one thing and then another: `BSD-style and CC0`. */
export function namesSomethingElse(label: string): boolean {
  return ADDITION.test(label.replace(/https?:\/\/\S*/gi, ""));
}

/** True when `label` says its text only resembles the license it names. */
export function hedgesResemblance(label: string): boolean {
  return RESEMBLANCE_HEDGE.test(label);
}
