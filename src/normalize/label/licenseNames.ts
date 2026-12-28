/**
 * Resolves a declared license name ("Apache License 2.0") to the SPDX expression that registers it,
 * by exact lookup in the few names this project adds and in those SPDX, ScanCode LicenseDB and the
 * OSS Review Toolkit (ORT) publish. A name in none of them has no entry: nothing here matches part
 * of a label or picks the closest one.
 */
import { asRawLicense, type CanonicalLicense } from "../../model/dependencies";
import {
  NO_LICENSE_TARGET,
  ORT_LICENSE_NAMES,
  SCANCODE_LICENSE_NAMES,
} from "../../policy/compat/data";
import { canonicalizeExpression } from "../expression";
import { DEPRECATED_ID_SUCCESSOR, DEPRECATED_IDS_KEPT } from "../spdxCasing";
import { EXCLUDED_NAMES, type ExcludedName } from "./excludedLicenseNames";
import { FAMILY_NAME } from "./familyName";
import { hedgesResemblance, namesNoLicense } from "./labelGuards";
import { addressKey, isWebAddress } from "./licenseAddress";
import { NAME_SOURCES, type NameSource } from "./nameSources";
import { OWN_LICENSE_NAMES } from "./ownLicenseNames";
import { stemOfOnlyVersion } from "./registeredVersions";
import { SPDX_LICENSE_NAMES } from "./spdxLicenseList";
import { statesException } from "./statedException";
import { GRANT_WORDS, VERSION_AHEAD, withoutTrailingZeros } from "./version";

/** Characters that only separate words; a dot between two digits belongs to a version. */
const SEPARATORS = /(?:[\s\-_"'“”‘’]|(?<!\d)\.|\.(?!\d))+/g;

/** Marks that can set two licenses apart: `MIT (CMU)` and `MIT; CMU` are not MIT-CMU. */
const DIVIDERS = /[();:,]/g;

/**
 * A comma that is only a pause: before a version or grant, `GPL, version 2, or later`, or before
 * the word that joins two others, `Zlib, and Libpng License`.
 */
const PAUSE = new RegExp(
  `,(?=${VERSION_AHEAD.source}|[\\s-]*(?:${GRANT_WORDS.source})|\\s+(?:and|or)\\s)`,
  "g",
);

/** A comma among the words of {@link foldWithCommas}. */
const COMMA_WORD = /(?:^| ),(?= |$)/g;

/**
 * `version` or `v` standing before a number, or `v` glued to one: `version 2.0`, `v 2.0`, `v2.0`.
 */
const VERSION_MARKER = /\b(?:version |v ?)(?=\d)/g;

/** A number or dotted version: `3`, `3.0`, `1.0.5`. */
const VERSION_NUMBER = /\d+(?:\.\d+)*/g;

/** A grant of later versions, however worded: `or later versions`, `or any later version`. */
const LATER_GRANT = /(?<![^ ])or (?:any )?later(?: versions?)?(?![^ ])/g;

/** A `+` that ends a name and stands apart from the version number before it: `2 +`. */
const DETACHED_PLUS = /(?<=\d) \+$/;

/** `key`, its words separated by one space, without the dividers that stand around the whole. */
function withoutOuterDividers(key: string): string {
  const words = key.split(" ");
  const isDivider = (word: string | undefined): boolean =>
    word !== undefined && word.length === 1 && "();:,".includes(word);
  let start = 0;
  let end = words.length;

  while (isDivider(words[start])) {
    start++;
  }

  // The parenthesis that ends `Sun PPP License (2000)` closes one inside the name.
  while (end > start && isDivider(words[end - 1]) && (start > 0 || words[end - 1] !== ")")) {
    end--;
  }

  return words.slice(start, end).join(" ");
}

/**
 * The key of {@link foldLicenseName} with each comma that is no pause as a word.
 */
export function foldWithCommas(name: string): string {
  const spaced = name
    .toLowerCase()
    .replace(PAUSE, " ")
    .replace(FAMILY_NAME, "$1 ")
    .replace(DIVIDERS, " $& ")
    .replace(SEPARATORS, " ")
    .trim();

  return withoutOuterDividers(spaced)
    .replace(/(?<![^ ])licence(?![^ ])/g, "license")
    .replace(/^the (?=.)/, "")
    .replace(/^gnu (?=[al]?gpl(?: |$))/, "")
    .replace(/(?<=.) license$/, "")
    .replace(LATER_GRANT, "or later")
    .replace(DETACHED_PLUS, "+")
    .replace(VERSION_MARKER, "")
    .replace(VERSION_NUMBER, withoutTrailingZeros);
}

/**
 * The key two spellings of one license name share.
 *
 * Case is ignored, and a run of separators is one space: `BSD-3-Clause` and `BSD 3 Clause` are one
 * key. Also dropped, as carrying no meaning:
 *
 * - a leading `the`: `The Unlicense` is `Unlicense`;
 * - a leading `GNU` before `GPL`, `LGPL` or `AGPL`: `GNU GPL v2` is `GPL v2`;
 * - a trailing `license` or `licence`: `ISC License` is `ISC`;
 * - the `version` or `v` before a number: `Apache License, Version 2.0` is `Apache License 2.0`;
 * - the `.0` a version ends in: `GPL 3.0` is `GPL 3`.
 *
 * A grant of later versions is written `or later`: `GPL 2 or any later version` is `GPL 2 or
 * later`. A `+` ending the name joins the version number before it: `GPL 2 +` is `GPL 2+`.
 *
 * `licence` anywhere else is respelled `license`, and a number glued to a family name is set apart
 * (`GPLv3` is `GPL v3`). Every other character is part of the key, so `GPL 2.0+`, `MIT*` and
 * `MIT (CMU)` equal no name written without the mark; only a parenthesis, `;` or `:` around the
 * whole name is dropped. Commas are dropped too, and {@link isSpelledLike} compares them.
 */
export function foldLicenseName(name: string): string {
  return foldWithCommas(name).replace(COMMA_WORD, "").trim();
}

/**
 * True when `label` has the words of `listed`, and a comma only where `listed` has one, so
 * `Intel, BSD` is not the listed `Intel BSD`. A comma that is a pause counts in neither.
 */
function isSpelledLike(label: string, listed: string): boolean {
  const listedWords = foldWithCommas(listed).split(" ");
  let at = 0;

  for (const word of foldWithCommas(label).split(" ")) {
    if (word !== "," && listedWords[at] === ",") {
      at++;
    }

    if (listedWords[at] !== word) {
      return false;
    }

    at++;
  }

  return true;
}

/** The key `label` is listed under: its address key for a web address, else its folded name. */
function lookupKey(label: string): string {
  return addressKey(label.trim()) ?? foldLicenseName(label);
}

/** One published name of a license, with the expression it stands for. */
export interface PublishedName {
  source: NameSource;
  name: string;
  expression: CanonicalLicense;
}

function namesOf(
  source: "spdx" | "scancode",
  namesById: Iterable<readonly [id: string, names: readonly string[]]>,
): PublishedName[] {
  return Array.from(namesById).flatMap(([id, names]) =>
    // A deprecated id without a successor has no current expression to resolve a name to.
    DEPRECATED_IDS_KEPT.has(id)
      ? []
      : names.map((name) => ({
          source,
          name,
          expression: canonicalizeExpression(asRawLicense(id)),
        })),
  );
}

/** True for a deprecated id that joins a license and an exception: `GPL-2.0-with-GCC-exception`. */
function joinsException(id: string): boolean {
  return DEPRECATED_ID_SUCCESSOR.get(id)?.exception !== undefined;
}

/** False for a name the guards or the stated-exception step take before the names below SPDX's. */
function isReachable(name: string): boolean {
  return !namesNoLicense(name) && !hedgesResemblance(name) && !statesException(name);
}

/**
 * The names a license with a single version, 1.0, has without it: the id's stem and the SPDX name
 * less the version. `CC0` and `Boost Software License` can mean no other version.
 */
function versionlessNames(): PublishedName[] {
  return Array.from(SPDX_LICENSE_NAMES).flatMap(([id, name]): PublishedName[] => {
    const stem = stemOfOnlyVersion(id);

    if (stem === undefined) {
      return [];
    }

    const words = foldLicenseName(name).split(" ");
    const withoutVersion = words.filter((word) => word !== "1").join(" ");
    const names = words.includes("1") ? [stem, withoutVersion] : [stem];

    return names.map((versionless) => ({
      source: "versionless",
      name: versionless,
      expression: canonicalizeExpression(asRawLicense(id)),
    }));
  });
}

/** ORT's names, without those it maps to no license or to one outside the SPDX license list. */
function ortNames(): PublishedName[] {
  return Array.from(ORT_LICENSE_NAMES)
    .filter(([, target]) => target !== NO_LICENSE_TARGET && !target.includes("LicenseRef-"))
    .map(([name, target]) => ({
      source: "ort",
      name,
      expression: canonicalizeExpression(asRawLicense(target)),
    }));
}

/**
 * Every published name before exclusions: SPDX ids and names, ScanCode's names, SPDX's without
 * their version, and ORT's names.
 *
 * An SPDX name is listed whatever words it holds (`Good Luck With That Public License`). A
 * deprecated id that joins an exception, or another source's name that states one, is left out:
 * spelled with spaces, `GPL-2.0 with GCC exception` does not say which registered GCC exception is
 * meant. So is another source's name a guard stops before any lookup (`CMU Style`, `UNLICENSED`),
 * which could never resolve.
 */
export const PUBLISHED_NAMES: readonly PublishedName[] = [
  ...namesOf(
    "spdx",
    Array.from(
      SPDX_LICENSE_NAMES,
      ([id, name]) => [id, joinsException(id) ? [name] : [id, name]] as const,
    ),
  ),
  ...namesOf(
    "scancode",
    Array.from(SCANCODE_LICENSE_NAMES, ([id, names]) => [id, names.filter(isReachable)] as const),
  ),
  ...[...versionlessNames(), ...ortNames()].filter(({ name }) => isReachable(name)),
];

/** The lookup table, and the keys left out of it because their names disagree. */
export interface LicenseNameTable {
  /** The published name each key resolves to: that of the most authoritative source having it. */
  published: ReadonlyMap<string, PublishedName>;
  /**
   * Keys that the names of the sources above ORT, or ORT's where none of those has the key, give
   * different expressions; these resolve to nothing.
   */
  contested: ReadonlyMap<string, readonly PublishedName[]>;
  /** ORT names whose key another source resolves to another expression, which stands. */
  overruled: readonly PublishedName[];
  /** Every name a key of `published` is listed under with the expression it resolves to. */
  spellings: ReadonlyMap<string, readonly string[]>;
}

/** `items` in lists by the key {@link lookupKey} gives their name, each list in their order. */
function byLookupKey<Item>(
  items: Iterable<Item>,
  nameOf: (item: Item) => string,
): ReadonlyMap<string, readonly Item[]> {
  const grouped = new Map<string, Item[]>();

  for (const item of items) {
    const key = lookupKey(nameOf(item));

    grouped.set(key, [...(grouped.get(key) ?? []), item]);
  }

  return grouped;
}

/** Index `names` by {@link lookupKey}, leaving out the `excluded` ones. */
export function buildLicenseNameTable(
  names: readonly PublishedName[],
  excluded: readonly ExcludedName[],
): LicenseNameTable {
  const entryKey = (entry: { source: string; name: string; expression: string }): string =>
    [entry.source, entry.name, entry.expression].join("\0");
  const excludedEntries = new Set(excluded.map(entryKey));
  const namesByKey = byLookupKey(
    names.filter((published) => !excludedEntries.has(entryKey(published))),
    ({ name }) => name,
  );

  const published = new Map<string, PublishedName>();
  const contested = new Map<string, readonly PublishedName[]>();
  const overruled: PublishedName[] = [];
  const spellings = new Map<string, readonly string[]>();

  for (const [key, same] of namesByKey) {
    const ranked = NAME_SOURCES.flatMap((source) => same.filter((name) => name.source === source));
    const aboveOrt = ranked.filter(({ source }) => source !== "ort");
    const deciding = aboveOrt.length > 0 ? aboveOrt : ranked;
    const [preferred] = deciding;

    if (new Set(deciding.map(({ expression }) => expression)).size > 1) {
      contested.set(key, same);
    } else if (preferred !== undefined) {
      published.set(key, preferred);
      overruled.push(...ranked.filter(({ expression }) => expression !== preferred.expression));
      spellings.set(
        key,
        ranked
          .filter(({ expression }) => expression === preferred.expression)
          .map(({ name }) => name),
      );
    }
  }

  return { published, contested, overruled, spellings };
}

export const LICENSE_NAME_TABLE: LicenseNameTable = buildLicenseNameTable(
  PUBLISHED_NAMES,
  EXCLUDED_NAMES,
);

/** True when `label`, whose key a list has under `names`, is written like one of them. */
function spellsOneOf(label: string, names: readonly string[]): boolean {
  return isWebAddress(label.trim()) || names.some((name) => isSpelledLike(label, name));
}

/** The exclusions by key, those of one key in the order they are listed. */
const EXCLUDED_BY_KEY: ReadonlyMap<string, readonly ExcludedName[]> = byLookupKey(
  EXCLUDED_NAMES,
  ({ name }) => name,
);

/** A name of this project's own, with the expression it stands for. */
interface OwnName {
  name: string;
  expression: CanonicalLicense;
  needsLicenseWord?: true;
}

/** The names this project adds, by the key they are looked up by. */
export const OWN_NAMES: ReadonlyMap<string, OwnName> = new Map(
  OWN_LICENSE_NAMES.map(({ name, id, needsLicenseWord }) => [
    lookupKey(name),
    { name, expression: canonicalizeExpression(asRawLicense(id)), needsLicenseWord },
  ]),
);

/** The name of this project's own that `label` spells, or undefined when it has none. */
export function ownNameOf(label: string): OwnName | undefined {
  const own = OWN_NAMES.get(lookupKey(label));

  if (own === undefined || !spellsOneOf(label, [own.name])) {
    return undefined;
  }

  return own.needsLicenseWord && !/licen[cs]e/i.test(label) ? undefined : own;
}

/** The published name `label` spells, or undefined when no license publishes that name. */
export function publishedNameOf(label: string): PublishedName | undefined {
  const key = lookupKey(label);

  return spellsOneOf(label, LICENSE_NAME_TABLE.spellings.get(key) ?? [])
    ? LICENSE_NAME_TABLE.published.get(key)
    : undefined;
}

/** The published names a hedge keeps out of the table, such as `AMPAS BSD-Style License`. */
const HEDGED_NAMES: ReadonlyMap<string, readonly string[]> = byLookupKey(
  [...[...SCANCODE_LICENSE_NAMES.values()].flat(), ...ORT_LICENSE_NAMES.keys()].filter(
    hedgesResemblance,
  ),
  (name) => name,
);

/** True when `label`, hedge included, is the published name of one license. */
export function isHedgedName(label: string): boolean {
  return spellsOneOf(label, HEDGED_NAMES.get(lookupKey(label)) ?? []);
}

/** The name left out of the table that `label` spells, unless another source's name settles it. */
export function excludedNameOf(label: string): ExcludedName | undefined {
  return publishedNameOf(label)
    ? undefined
    : EXCLUDED_BY_KEY.get(lookupKey(label))?.find(({ name }) => spellsOneOf(label, [name]));
}
