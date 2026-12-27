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
  assertWithinSizeGate,
  fetchVerbatim,
  LICENSE_NAMES_HEADING,
  sha256Hex,
  SIZE_GATES,
  type ProvenanceEntry,
} from "./update-compat-data";

const LICENSEDB_URL = "https://scancode-licensedb.aboutcode.org";
const CONCURRENT_DOWNLOADS = 4;

const COMPAT_DIR = join(import.meta.dir, "..", "src", "policy", "compat");
const INDEX_PATH = join(COMPAT_DIR, "scancode-licensedb-index.json");
const NAMES_PATH = join(COMPAT_DIR, "scancode-license-names.json");
const PROVENANCE_PATH = join(COMPAT_DIR, "PROVENANCE.md");

/** Over twice the longest name on record; anything longer is not a name. */
const MAX_NAME_LENGTH = 200;

/** The pauses, in milliseconds, before a failed download is tried again. */
const RETRY_PAUSES = [1000, 2000, 4000];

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

/** The JSON value of one downloaded license file; upstream can answer with an HTML page and 200. */
export function parseLicense(text: string, { licenseKey }: RegisteredLicense): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(
      `${licenseKey}.json: not JSON, starts with ${JSON.stringify(text.slice(0, 40))}`,
    );
  }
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

    if (value.length > MAX_NAME_LENGTH || /\p{Cc}/u.test(value)) {
      throw new Error(
        `${licenseKey}.json: "${field}" has a control character or over ${MAX_NAME_LENGTH} characters`,
      );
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

const INDEX_RETRIEVAL_TIMESTAMP =
  /^## scancode-licensedb-index\.json$[^]*?^- \*\*Retrieval timestamp:\*\* (\S+)$/m;

/** PROVENANCE.md with its license-names section, always the last one, replaced or appended. */
export function withLicenseNamesProvenance(
  provenance: string,
  entry: Omit<ProvenanceEntry, "upstreamTimestamp">,
): string {
  const [otherSections = ""] = provenance.split(LICENSE_NAMES_HEADING);
  const indexRetrievedAt = INDEX_RETRIEVAL_TIMESTAMP.exec(otherSections)?.[1];

  if (indexRetrievedAt === undefined) {
    throw new Error("PROVENANCE.md: no retrieval timestamp for scancode-licensedb-index.json");
  }

  return `${otherSections.trimEnd()}

${LICENSE_NAMES_HEADING}

- **Retrieval URL:** ${entry.retrievalUrl}, one request per entry of
  scancode-licensedb-index.json that carries a registered SPDX license id
- **Retrieval timestamp:** ${entry.retrievedAt}
- **Index retrieval timestamp:** ${indexRetrievedAt} (of the
  scancode-licensedb-index.json that listed the licenses)
- **sha256:** \`${entry.sha256}\` (of the derived file)
- **Data license:** Creative Commons Attribution 4.0 International
  (CC-BY-4.0), as stated at https://scancode-licensedb.aboutcode.org/help.html
- **Attribution:** ScanCode LicenseDB, part of the AboutCode project
  (https://scancode-licensedb.aboutcode.org/).
- **Modifications:** derived - only the \`name\` and \`short_name\` fields are
  kept, grouped by SPDX id, deduplicated and sorted; records ScanCode marks
  deprecated are left out.

The names ScanCode records for each SPDX license id. SBOMlet resolves a
declared license name to its SPDX id through them. Update the file with the
maintainer-only \`license-names:update\` task.
`;
}

/** The result of `attempt`, tried again after each of {@link RETRY_PAUSES} while it fails. */
export async function withRetries<T>(
  attempt: () => Promise<T>,
  pause: (ms: number) => Promise<void>,
): Promise<T> {
  for (const ms of RETRY_PAUSES) {
    try {
      return await attempt();
    } catch {
      await pause(ms);
    }
  }

  return attempt();
}

/** Download every license's names, a few at a time. */
async function downloadNames(
  licenses: readonly RegisteredLicense[],
): Promise<ReadonlyMap<string, readonly string[]>> {
  const namesById = new Map<string, readonly string[]>();
  const queue = [...licenses];

  const drainQueue = async (): Promise<void> => {
    for (let license = queue.shift(); license !== undefined; license = queue.shift()) {
      const url = `${LICENSEDB_URL}/${license.licenseKey}.json`;
      const { text } = await withRetries(() => fetchVerbatim(url), Bun.sleep);
      const names = licenseNamesOf(parseLicense(text, license), license);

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

  assertWithinSizeGate(Buffer.byteLength(text, "utf8"), SIZE_GATES.licenseNames);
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
      "tests: review it by hand and record the outcome in src/normalize/excludedLicenseNames.ts.",
  );
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
