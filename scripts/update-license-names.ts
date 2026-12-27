/**
 * Maintainer-only update for the vendored ScanCode license names.
 *
 * Run via `task license-names:update`. Reads the committed ScanCode LicenseDB index, downloads the
 * per-license JSON of every entry that carries a registered SPDX license id, and writes the names
 * of each license to scancode-license-names.json plus its section of PROVENANCE.md. Nothing is
 * written unless every download validates.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { narrowScancodeLicenseNames } from "../src/policy/compat/data";
import { CANONICAL_LICENSE_ID } from "../src/normalize/spdxCasing";
import {
  fetchVerbatim,
  LICENSE_NAMES_HEADING,
  sha256Hex,
  type ProvenanceEntry,
} from "./update-compat-data";

const LICENSEDB_URL = "https://scancode-licensedb.aboutcode.org";
const CONCURRENT_DOWNLOADS = 4;

const COMPAT_DIR = join(import.meta.dir, "..", "src", "policy", "compat");
const INDEX_PATH = join(COMPAT_DIR, "scancode-licensedb-index.json");
const NAMES_PATH = join(COMPAT_DIR, "scancode-license-names.json");
const PROVENANCE_PATH = join(COMPAT_DIR, "PROVENANCE.md");

/** A LicenseDB key becomes a URL path segment, so only the characters LicenseDB uses pass. */
const LICENSE_KEY_SHAPE = /^[a-z0-9][a-z0-9._+-]*$/;

const compareCodeUnits = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

const REGISTERED_LICENSE_IDS: ReadonlySet<string> = new Set(CANONICAL_LICENSE_ID.values());

/** A LicenseDB entry whose license has a registered SPDX id. */
export interface RegisteredLicense {
  readonly licenseKey: string;
  readonly spdxId: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The current index entries naming a registered SPDX license id. Exceptions and `LicenseRef-` ids
 * are not registered licenses, and a deprecated record is one ScanCode has replaced.
 */
export function registeredLicensesOf(index: unknown): readonly RegisteredLicense[] {
  if (!Array.isArray(index)) {
    throw new Error("scancode-licensedb-index.json: expected a JSON array at the document root");
  }

  return index.flatMap((entry: unknown): RegisteredLicense[] => {
    const licenseKey = isPlainObject(entry) ? entry["license_key"] : undefined;
    const spdxId = isPlainObject(entry) ? entry["spdx_license_key"] : undefined;

    if (isPlainObject(entry) && entry["is_deprecated"] === true) {
      return [];
    }

    if (typeof spdxId !== "string" || !REGISTERED_LICENSE_IDS.has(spdxId)) {
      return [];
    }

    if (typeof licenseKey !== "string" || !LICENSE_KEY_SHAPE.test(licenseKey)) {
      throw new Error(
        `scancode-licensedb-index.json: unexpected license_key ${JSON.stringify(licenseKey)}`,
      );
    }

    return [{ licenseKey, spdxId }];
  });
}

/** The `name` and `short_name` of one downloaded license, checked against its index entry. */
export function licenseNamesOf(downloaded: unknown, expected: RegisteredLicense): string[] {
  const { licenseKey, spdxId } = expected;

  if (
    !isPlainObject(downloaded) ||
    downloaded["key"] !== licenseKey ||
    downloaded["spdx_license_key"] !== spdxId
  ) {
    throw new Error(`${licenseKey}.json: does not describe ${spdxId} as the index does`);
  }

  return ["name", "short_name"].map((field) => {
    const value = downloaded[field];

    if (typeof value !== "string" || value.trim() === "") {
      throw new Error(`${licenseKey}.json: missing or empty "${field}"`);
    }

    return value.trim();
  });
}

/** The vendored file's text: SPDX ids in code-unit order, each with its distinct names sorted. */
export function renderLicenseNames(namesById: ReadonlyMap<string, readonly string[]>): string {
  const sorted = [...namesById]
    .sort(([a], [b]) => compareCodeUnits(a, b))
    .map(([id, names]) => [id, [...new Set(names)].sort(compareCodeUnits)] as const);

  return `${JSON.stringify(Object.fromEntries(sorted), null, 2)}\n`;
}

/** PROVENANCE.md with its license-names section, always the last one, replaced or appended. */
export function withLicenseNamesProvenance(
  provenance: string,
  entry: Omit<ProvenanceEntry, "upstreamTimestamp">,
): string {
  const [otherSections = ""] = provenance.split(LICENSE_NAMES_HEADING);

  return `${otherSections.trimEnd()}

${LICENSE_NAMES_HEADING}

- **Retrieval URL:** ${entry.retrievalUrl}, one request per entry of
  scancode-licensedb-index.json that carries a registered SPDX license id
- **Retrieval timestamp:** ${entry.retrievedAt}
- **sha256:** \`${entry.sha256}\` (of the derived file)
- **Data license:** Creative Commons Attribution 4.0 International
  (CC-BY-4.0), as stated at https://scancode-licensedb.aboutcode.org/help.html
- **Attribution:** ScanCode LicenseDB, part of the AboutCode project
  (https://scancode-licensedb.aboutcode.org/).
- **Modifications:** derived - only the \`name\` and \`short_name\` fields are
  kept, grouped by SPDX id, deduplicated and sorted.

The names ScanCode records for each SPDX license id. SBOMlet resolves a
declared license name to its SPDX id through them. Update the file with the
maintainer-only \`license-names:update\` task.
`;
}

/** Download every license's names, a few at a time. */
async function downloadNames(
  licenses: readonly RegisteredLicense[],
): Promise<ReadonlyMap<string, readonly string[]>> {
  const namesById = new Map<string, readonly string[]>();
  const queue = [...licenses];

  const drainQueue = async (): Promise<void> => {
    for (let license = queue.shift(); license !== undefined; license = queue.shift()) {
      const { text } = await fetchVerbatim(`${LICENSEDB_URL}/${license.licenseKey}.json`);
      const names = licenseNamesOf(JSON.parse(text), license);

      namesById.set(license.spdxId, [...(namesById.get(license.spdxId) ?? []), ...names]);
    }
  };

  await Promise.all(Array.from({ length: CONCURRENT_DOWNLOADS }, drainQueue));

  return namesById;
}

async function main(): Promise<void> {
  const licenses = registeredLicensesOf(JSON.parse(readFileSync(INDEX_PATH, "utf8")));

  console.log(`downloading the names of ${licenses.length} licenses from ${LICENSEDB_URL}...`);

  const text = renderLicenseNames(await downloadNames(licenses));

  narrowScancodeLicenseNames(JSON.parse(text), "downloaded license names");

  if (text === readFileSync(NAMES_PATH, "utf8")) {
    console.log("scancode-license-names.json is already up to date");

    return;
  }

  const provenance = withLicenseNamesProvenance(readFileSync(PROVENANCE_PATH, "utf8"), {
    retrievalUrl: `${LICENSEDB_URL}/<license_key>.json`,
    retrievedAt: new Date().toISOString(),
    sha256: await sha256Hex(text),
  });

  writeFileSync(NAMES_PATH, text);
  writeFileSync(PROVENANCE_PATH, provenance);
  console.log("wrote scancode-license-names.json and PROVENANCE.md");
  console.log(
    "Run the full suite now. A name that resolves to two licenses fails the license-name table " +
      "tests: review it by hand and record the outcome in src/normalize/licenseNames.ts.",
  );
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
