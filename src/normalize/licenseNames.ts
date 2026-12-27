/**
 * Resolves a declared license name ("Apache License 2.0") to the SPDX expression that registers it,
 * by exact lookup in the names SPDX, ScanCode LicenseDB and the OSS Review Toolkit (ORT) publish. A
 * name none of them publishes has no entry: nothing here matches part of a label or picks the
 * closest one.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { asRawLicense, type CanonicalLicense } from "../model/dependencies";
import {
  NO_LICENSE_TARGET,
  ORT_LICENSE_NAMES,
  SCANCODE_LICENSE_NAMES,
} from "../policy/compat/data";
import { EXCLUDED_NAMES, type ExcludedName } from "./excludedLicenseNames";
import { canonicalizeExpression } from "./expression";
import { FAMILY_NAME } from "./familyName";
import { hedgesResemblance, namesNoLicense } from "./labelGuards";
import { DEPRECATED_ID_SUCCESSOR, DEPRECATED_IDS_KEPT } from "./spdxCasing";
import { NAME_SOURCES, type NameSource } from "./nameSources";
import { statesException } from "./statedException";
import { withoutTrailingZeros } from "./version";

/** The SPDX license list: each id with its official name. */
const SPDX_LICENSE_LIST_FILE = join(
  import.meta.dir,
  "..",
  "..",
  "node_modules",
  "spdx-license-list",
  "spdx.json",
);

/** Characters that only separate words; a dot between two digits belongs to a version. */
const SEPARATORS = /(?:[\s\-_,"'“”‘’]|(?<!\d)\.|\.(?!\d))+/g;

/** Marks that can set two licenses apart: `MIT (CMU)` and `MIT; CMU` are not MIT-CMU. */
const DIVIDERS = /[();:]/g;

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
    word !== undefined && word.length === 1 && "();:".includes(word);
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
 * The key two spellings of one license name share.
 *
 * Case is ignored, and a run of separators is one space: `BSD-3-Clause` and `BSD 3 Clause` are one
 * key. Also dropped, as carrying no meaning:
 *
 * - a leading `the`: `The Unlicense` is `Unlicense`;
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
 * whole name is dropped.
 */
export function foldLicenseName(name: string): string {
  const spaced = name
    .toLowerCase()
    .replace(FAMILY_NAME, "$1 ")
    .replace(DIVIDERS, " $& ")
    .replace(SEPARATORS, " ")
    .trim();

  return withoutOuterDividers(spaced)
    .replace(/(?<![^ ])licence(?![^ ])/g, "license")
    .replace(/^the (?=.)/, "")
    .replace(/(?<=.) license$/, "")
    .replace(LATER_GRANT, "or later")
    .replace(DETACHED_PLUS, "+")
    .replace(VERSION_MARKER, "")
    .replace(VERSION_NUMBER, withoutTrailingZeros);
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

/** False for a name the guards or the stated-exception step take before ScanCode's and ORT's. */
function isReachable(name: string): boolean {
  return !namesNoLicense(name) && !hedgesResemblance(name) && !statesException(name);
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

/** Read an id→name map from the parsed spdx.json, whose every entry must carry a name. */
export function narrowSpdxLicenseNames(raw: unknown): ReadonlyMap<string, string> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("spdx-license-list/spdx.json: expected a JSON object at the document root");
  }

  return new Map(
    Object.entries(raw).map(([id, license]: [string, unknown]) => {
      const name =
        typeof license === "object" && license !== null && "name" in license && license.name;

      if (typeof name !== "string" || name.trim() === "") {
        throw new Error(`spdx-license-list/spdx.json: "${id}" has no name`);
      }

      return [id, name];
    }),
  );
}

/** SPDX license id → the license's name in the SPDX license list. */
export const SPDX_LICENSE_NAMES: ReadonlyMap<string, string> = narrowSpdxLicenseNames(
  JSON.parse(readFileSync(SPDX_LICENSE_LIST_FILE, "utf8")),
);

/**
 * Every published name before exclusions: SPDX ids and names, then ScanCode's and ORT's names.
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
  ...ortNames().filter(({ name }) => isReachable(name)),
];

/** The lookup table, and the keys left out of it because their names disagree. */
export interface LicenseNameTable {
  /** The published name each key resolves to: that of the most authoritative source having it. */
  published: ReadonlyMap<string, PublishedName>;
  /**
   * Keys that SPDX's and ScanCode's names, or ORT's where neither has the key, give different
   * expressions; these resolve to nothing.
   */
  contested: ReadonlyMap<string, readonly PublishedName[]>;
  /** ORT names whose key SPDX or ScanCode resolves to another expression, which stands. */
  overruled: readonly PublishedName[];
}

/** Index `names` by folded key, leaving out the `excluded` ones. */
export function buildLicenseNameTable(
  names: readonly PublishedName[],
  excluded: readonly ExcludedName[],
): LicenseNameTable {
  const entryKey = (entry: { source: string; name: string; expression: string }): string =>
    [entry.source, entry.name, entry.expression].join("\0");
  const excludedEntries = new Set(excluded.map(entryKey));
  const namesByKey = new Map<string, PublishedName[]>();

  for (const published of names) {
    if (!excludedEntries.has(entryKey(published))) {
      const key = foldLicenseName(published.name);

      namesByKey.set(key, [...(namesByKey.get(key) ?? []), published]);
    }
  }

  const published = new Map<string, PublishedName>();
  const contested = new Map<string, readonly PublishedName[]>();
  const overruled: PublishedName[] = [];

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
    }
  }

  return { published, contested, overruled };
}

export const LICENSE_NAME_TABLE: LicenseNameTable = buildLicenseNameTable(
  PUBLISHED_NAMES,
  EXCLUDED_NAMES,
);

/** The exclusion each key belongs to; the first listed one when several names fold to it. */
const EXCLUDED_BY_KEY: ReadonlyMap<string, ExcludedName> = new Map(
  [...EXCLUDED_NAMES].reverse().map((excluded) => [foldLicenseName(excluded.name), excluded]),
);

/** The published name `label` spells, or undefined when no license publishes that name. */
export function publishedNameOf(label: string): PublishedName | undefined {
  return LICENSE_NAME_TABLE.published.get(foldLicenseName(label));
}

/** The name left out of the table that `label` spells, unless another source's name settles it. */
export function excludedNameOf(label: string): ExcludedName | undefined {
  return publishedNameOf(label) ? undefined : EXCLUDED_BY_KEY.get(foldLicenseName(label));
}
