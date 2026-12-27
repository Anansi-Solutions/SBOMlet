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
import { DEPRECATED_IDS_KEPT } from "./spdxCasing";

/** Read from disk, never imported, for the reason spdxCasing.ts gives for its own lists. */
const SPDX_LICENSE_LIST_FILE = join(
  import.meta.dir,
  "..",
  "..",
  "node_modules",
  "spdx-license-list",
  "spdx.json",
);

/** A word, number or dotted version with any `+`; or a hedge mark, which is never dropped. */
const NAME_TOKEN = /[\p{L}\p{N}]+(?:\.\p{N}+)*\+*|[+*?~]/gu;

/**
 * `version` or `v` standing before a number, or `v` glued to one: `version 2.0`, `v 2.0`, `v2.0`.
 */
const VERSION_MARKER = /\b(?:version |v ?)(?=\d)/g;

/**
 * The key two spellings of one license name share.
 *
 * Case is ignored, and a run of spaces and punctuation is one separator: `BSD-3-Clause` and
 * `BSD 3 Clause` are one key. A `+`, a version's dots, and the hedge marks `*`, `?` and `~` are
 * kept, so `GPL 2.0+` is not `GPL 2.0`, and `MIT*` is not `MIT`. Dropped as carrying no meaning:
 *
 * - a leading `the`: `The Unlicense` is `Unlicense`;
 * - a trailing `license` or `licence`: `ISC License` is `ISC`;
 * - the `version` or `v` before a number: `Apache License, Version 2.0` is `Apache License 2.0`.
 *
 * `licence` anywhere else is respelled `license`. Numbers are never padded or shortened: `GPL 2` is
 * not `GPL 2.0`.
 */
export function foldLicenseName(name: string): string {
  const words = Array.from(name.toLowerCase().matchAll(NAME_TOKEN), ([token]) =>
    token === "licence" ? "license" : token,
  );

  return words
    .join(" ")
    .replace(/^the (?=.)/, "")
    .replace(/(?<=.) license$/, "")
    .replace(VERSION_MARKER, "");
}

/** One published name of a license, with the expression it stands for. */
export interface PublishedName {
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
  // The name states a term the expression drops.
  {
    source: "scancode",
    name: "GPL 2.0 or later with GCC LInking exception",
    expression: "GPL-2.0-only WITH GCC-exception-2.0",
    reason: "drops the or-later grant",
  },
  {
    source: "scancode",
    name: "GPL 2.0 or later with GCC Runtime Library exception",
    expression: "GPL-2.0-only WITH GCC-exception-2.0",
    reason: "drops the or-later grant",
  },
  {
    source: "scancode",
    name: "Brian Gladman Dual BSD-GPL",
    expression: "Brian-Gladman-3-Clause",
    reason: "drops the GPL alternative",
  },
  // The name fits several licenses.
  {
    source: "spdx",
    name: "GPL-2.0-with-GCC-exception",
    expression: "GPL-2.0-only WITH GCC-exception-2.0",
    reason: "spelled with spaces, it does not say which GCC exception version is meant",
  },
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
      : names.map((name) => ({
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

/** Every published name before exclusions: SPDX ids and names, then ScanCode's names. */
export const PUBLISHED_NAMES: readonly PublishedName[] = [
  ...namesOf(
    "spdx",
    Object.entries(SPDX_LICENSES).map(([id, { name }]) => [id, [id, name]] as const),
  ),
  ...namesOf("scancode", SCANCODE_LICENSE_NAMES),
];

/** The lookup table, and the keys left out of it because their names disagree. */
export interface LicenseNameTable {
  expressionByKey: ReadonlyMap<string, CanonicalLicense>;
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

  const agrees = ([first, ...rest]: readonly PublishedName[]): boolean =>
    rest.every(({ expression }) => expression === first?.expression);
  const entries = [...namesByKey];

  return {
    expressionByKey: new Map(
      entries.filter(([, same]) => agrees(same)).map(([key, [first]]) => [key, first!.expression]),
    ),
    contested: new Map(entries.filter(([, same]) => !agrees(same))),
  };
}

export const LICENSE_NAME_TABLE: LicenseNameTable = buildLicenseNameTable(
  PUBLISHED_NAMES,
  EXCLUDED_NAMES,
);

/**
 * The SPDX expression registered under `name`, or undefined when no license publishes that name.
 */
export function licenseNamed(name: string): CanonicalLicense | undefined {
  return LICENSE_NAME_TABLE.expressionByKey.get(foldLicenseName(name));
}
