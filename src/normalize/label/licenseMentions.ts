/**
 * Finds the license and family names that stand anywhere in a text: the CC0 of `foo CC0 exception`,
 * the SSPL of `BSD-like [SSPL]`. A mention shows that a text is about another license; it never
 * resolves a label.
 */
import { asRawLicense, type CanonicalLicense, type LicenseFamily } from "../../model/dependencies";
import { canonicalizeExpression } from "../expression";
import { CANONICAL_LICENSE_ID } from "../spdxCasing";
import { EXCLUDED_NAMES } from "./excludedLicenseNames";
import { FAMILY_NAME } from "./familyName";
import { isWebAddress } from "./licenseAddress";
import { LICENSE_NAME_TABLE, OWN_NAMES } from "./licenseNames";
import { withoutTrailingZeros } from "./version";

/** What a mentioned name stands for; neither field is set when the name leaves that open. */
export interface LicenseMention {
  expression?: CanonicalLicense;
  family?: LicenseFamily;
}

/** One word of the listed names, with the words that can follow it. */
interface NameNode {
  next: Map<string, NameNode>;
  /** Set when a listed name ends with this word. */
  mention?: LicenseMention;
}

/** What stands between two words: any character but a letter, a digit or the dot of a version. */
const WORD_BREAK = /(?:[^\p{L}\p{N}.]|(?<!\d)\.|\.(?!\d))+/u;

/** A version, with or without its `v`. */
const VERSION = /^v?(\d+(?:\.\d+)*)$/;

/** The start of a license id outside the SPDX list. */
const LICENSE_REFERENCE = /(?<![a-z\d])(?:LicenseRef|DocumentRef)-/i;

/** The words of `text`: `GPLv2.0-only` is gpl, 2 and only. */
export function wordsOf(text: string): string[] {
  const words = text
    .toLowerCase()
    .replace(FAMILY_NAME, "$1 ")
    .split(WORD_BREAK)
    .filter((word) => word !== "")
    .map((word) => withoutTrailingZeros(VERSION.exec(word)?.[1] ?? word));
  const isVersionMarker = (word: string, at: number): boolean =>
    /^v(?:ersion)?$/.test(word) && /^\d/.test(words[at + 1] ?? "");

  return words
    .filter((word, at) => !isVersionMarker(word, at))
    .map((word) => (word === "licence" ? "license" : word));
}

/** Every listed name but the web addresses, with what it stands for. */
function listedNames(): Array<readonly [name: string, mention: LicenseMention]> {
  return [
    ...Array.from(OWN_NAMES, ([key, own]) => [own.needsLicenseWord ? own.name : key, own] as const),
    ...LICENSE_NAME_TABLE.published,
    ...EXCLUDED_NAMES.map(({ name, family }) => [name, { family }] as const),
    ...Array.from(
      CANONICAL_LICENSE_ID.values(),
      (id) => [id, { expression: canonicalizeExpression(asRawLicense(id)) }] as const,
    ),
  ].filter(([name]) => !isWebAddress(name));
}

/**
 * The names of `entries` as a tree of words. Of two entries with the same words the first counts.
 */
function treeOf(entries: Iterable<readonly [name: string, mention: LicenseMention]>): NameNode {
  const root: NameNode = { next: new Map() };

  for (const [name, mention] of entries) {
    let node = root;

    for (const word of wordsOf(name)) {
      const next = node.next.get(word) ?? { next: new Map<string, NameNode>() };

      node.next.set(word, next);
      node = next;
    }

    node.mention ??= mention;
  }

  return root;
}

/** The longest name of `tree` that starts at the word `start`, and the word after it. */
function longestNameAt(
  tree: NameNode,
  words: readonly string[],
  start: number,
): { mention?: LicenseMention; end: number } {
  let longest: { mention?: LicenseMention; end: number } = { end: start + 1 };
  let node = tree.next.get(words[start] ?? "");

  for (let end = start + 1; node !== undefined; end++) {
    if (node.mention !== undefined) {
      longest = { mention: node.mention, end };
    }

    node = node.next.get(words[end] ?? "");
  }

  return longest;
}

/**
 * A function that gives the names a text mentions: the listed ones and those of `families`. The
 * longest name at each word counts, so the GPL inside the full name of the AGPL is no mention.
 */
export function mentionFinder(
  families: ReadonlyMap<string, LicenseFamily>,
): (text: string) => LicenseMention[] {
  const tree = treeOf([
    ...Array.from(families, ([name, family]) => [name, { family }] as const),
    ...listedNames(),
  ]);

  return (text) => {
    const words = wordsOf(text);
    const mentions: LicenseMention[] = LICENSE_REFERENCE.test(text) ? [{}] : [];

    for (let start = 0; start < words.length; ) {
      const { mention, end } = longestNameAt(tree, words, start);

      mentions.push(...(mention === undefined ? [] : [mention]));
      start = end;
    }

    return mentions;
  };
}
