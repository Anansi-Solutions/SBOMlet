/**
 * Resolves a declared license name ("Apache License 2.0") to the SPDX expression that registers it,
 * by exact lookup in the names SPDX and ScanCode LicenseDB publish. A name neither publishes has no
 * entry: nothing here matches part of a label or picks the closest one.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { asRawLicense, type CanonicalLicense } from "../model/dependencies";
import { SCANCODE_LICENSE_NAMES } from "../policy/compat/data";
import { canonicalizeExpression } from "./expression";
import { FAMILY_NAME } from "./familyName";
import { DEPRECATED_IDS_KEPT } from "./spdxCasing";
import { statesException } from "./statedException";

/** Read from disk, never imported, for the reason spdxCasing.ts gives for its own lists. */
const SPDX_LICENSE_LIST_FILE = join(
  import.meta.dir,
  "..",
  "..",
  "node_modules",
  "spdx-license-list",
  "spdx.json",
);

/** Characters that only separate words; a dot between two digits belongs to a version. */
const SEPARATORS = /(?:[\s\-_,()"'“”‘’:;]|(?<!\d)\.|\.(?!\d))+/g;

/**
 * `version` or `v` standing before a number, or `v` glued to one: `version 2.0`, `v 2.0`, `v2.0`.
 */
const VERSION_MARKER = /\b(?:version |v ?)(?=\d)/g;

/** The `.0` a version may be written without: `3.0` is `3`, but `1.0.5` stays as it is. */
const TRAILING_ZEROS = /(?<=\d)(?:\.0)+(?![\d.])/g;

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
 * `licence` anywhere else is respelled `license`, and a number glued to a family name is set apart
 * (`GPLv3` is `GPL v3`). Every other character is part of the key, so `GPL 2.0+`, `GPL (>= 2.0)`
 * and `MIT*` equal no name written without the mark.
 */
export function foldLicenseName(name: string): string {
  return name
    .toLowerCase()
    .replace(FAMILY_NAME, "$1 ")
    .replace(SEPARATORS, " ")
    .trim()
    .replace(/(?<![^ ])licence(?![^ ])/g, "license")
    .replace(/^the (?=.)/, "")
    .replace(/(?<=.) license$/, "")
    .replace(VERSION_MARKER, "")
    .replace(TRAILING_ZEROS, "");
}

/** One published name of a license, with the expression it stands for. */
export interface PublishedName {
  /**
   * Who gives the license this name. SPDX assigns the ids, so its names are authoritative;
   * ScanCode's are its curators' descriptions of a license text.
   */
  source: "spdx" | "scancode";
  name: string;
  expression: CanonicalLicense;
}

/** A published name left out of the table, and why. */
export interface ExcludedName {
  source: PublishedName["source"];
  name: string;
  /** The expression the source gives the name. */
  expression: string;
  reason: string;
}

/** Published names that would resolve a label to a license it does not identify. */
export const EXCLUDED_NAMES: readonly ExcludedName[] = [
  // One name, two licenses: the name SPDX itself registers wins.
  {
    source: "scancode",
    name: "X11 License",
    expression: "ICU",
    reason: "SPDX registers this name for X11",
  },
  {
    source: "scancode",
    name: "FSF-Unlimited",
    expression: "FSFULLR",
    reason: "SPDX registers this name for FSFUL",
  },
  {
    source: "scancode",
    name: "OpenSSL License",
    expression: "OpenSSL-standalone",
    reason: "SPDX registers this name for OpenSSL",
  },
  {
    source: "scancode",
    name: "Python Software Foundation License v2",
    expression: "Python-2.0",
    reason: "SPDX registers this name for PSF-2.0",
  },
  // The name states a term the expression drops.
  {
    source: "scancode",
    name: "Brian Gladman Dual BSD-GPL",
    expression: "Brian-Gladman-3-Clause",
    reason: "drops the GPL alternative",
  },
  // The name fits several licenses.
  {
    source: "scancode",
    name: "Berkeley Software License Agreement",
    expression: "BSD-4.3TAHOE",
    reason: "reads as the BSD family, with no clause count",
  },
  {
    source: "scancode",
    name: "Brian Gladman License",
    expression: "Brian-Gladman-2-Clause",
    reason: "a 3-clause version is registered too",
  },
  {
    source: "scancode",
    name: "Norwegian Licence for Open Government Data",
    expression: "NLOD-1.0",
    reason: "version 2.0 is registered too",
  },
  {
    source: "scancode",
    name: "Regexp License",
    expression: "Spencer-86",
    reason: "the 1994 and 1999 versions are registered too",
  },
  {
    source: "scancode",
    name: "Henry Spencer Regexp License",
    expression: "Spencer-94",
    reason: "the 1986 and 1999 versions are registered too",
  },
];

function namesOf(
  source: PublishedName["source"],
  namesById: Iterable<readonly [id: string, names: readonly string[]]>,
): PublishedName[] {
  return Array.from(namesById).flatMap(([id, names]) =>
    // A deprecated id without a successor has no current expression to resolve a name to.
    DEPRECATED_IDS_KEPT.has(id)
      ? []
      : names
          .filter((name) => !statesException(name))
          .map((name) => ({
            source,
            name,
            expression: canonicalizeExpression(asRawLicense(id)),
          })),
  );
}

const SPDX_LICENSES = JSON.parse(readFileSync(SPDX_LICENSE_LIST_FILE, "utf8")) as Record<
  string,
  { name: string }
>;

/**
 * Every published name before exclusions: SPDX ids and names, then ScanCode's names. Those that
 * state an exception are left out, since spelled in words they rarely say which registered
 * exception is meant.
 */
export const PUBLISHED_NAMES: readonly PublishedName[] = [
  ...namesOf(
    "spdx",
    Object.entries(SPDX_LICENSES).map(([id, { name }]) => [id, [id, name]] as const),
  ),
  ...namesOf("scancode", SCANCODE_LICENSE_NAMES),
];

/** The lookup table, and the keys left out of it because their names disagree. */
export interface LicenseNameTable {
  /** The published name each key resolves to: SPDX's own when both lists have the key. */
  published: ReadonlyMap<string, PublishedName>;
  /** Keys whose names stand for different expressions; these resolve to nothing. */
  contested: ReadonlyMap<string, readonly PublishedName[]>;
}

/** Index `names` by folded key, leaving out the `excluded` ones. */
export function buildLicenseNameTable(
  names: readonly PublishedName[],
  excluded: readonly ExcludedName[],
): LicenseNameTable {
  const namesByKey = new Map<string, PublishedName[]>();

  for (const published of names) {
    const isExcluded = excluded.some(
      ({ source, name, expression }) =>
        source === published.source &&
        name === published.name &&
        expression === String(published.expression),
    );

    if (!isExcluded) {
      const key = foldLicenseName(published.name);

      namesByKey.set(key, [...(namesByKey.get(key) ?? []), published]);
    }
  }

  const published = new Map<string, PublishedName>();
  const contested = new Map<string, readonly PublishedName[]>();

  for (const [key, same] of namesByKey) {
    const [preferred] = [...same.filter(({ source }) => source === "spdx"), ...same];

    if (new Set(same.map(({ expression }) => expression)).size > 1) {
      contested.set(key, same);
    } else if (preferred !== undefined) {
      published.set(key, preferred);
    }
  }

  return { published, contested };
}

export const LICENSE_NAME_TABLE: LicenseNameTable = buildLicenseNameTable(
  PUBLISHED_NAMES,
  EXCLUDED_NAMES,
);

/** The published name `label` spells, or undefined when no license publishes that name. */
export function publishedNameOf(label: string): PublishedName | undefined {
  return LICENSE_NAME_TABLE.published.get(foldLicenseName(label));
}
