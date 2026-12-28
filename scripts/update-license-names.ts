/**
 * Maintainer-only update for the vendored license names of ScanCode and the OSS Review Toolkit.
 *
 * Run via `task license-names:update`. Reads the committed ScanCode LicenseDB index, downloads the
 * per-license JSON of every entry that carries a registered SPDX license id, and writes the names
 * of each license to scancode-license-names.json. Then converts the two name mappings the OSS
 * Review Toolkit (ORT) keeps, read at a pinned commit, into ort-license-names.json. Each file has
 * its section of PROVENANCE.md. Nothing is written unless every download validates.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

import {
  narrowOrtLicenseNames,
  narrowScancodeLicenseNames,
} from "../src/normalize/label/data/publishedNames";
import { CANONICAL_LICENSE_ID } from "../src/normalize/spdxCasing";
import {
  ORT_URLS,
  parseOrtMapping,
  renderOrtLicenseNames,
  withOrtNamesProvenance,
} from "./ort-license-names";
import {
  assertWithinSizeGate,
  fetchVerbatim,
  LICENSE_NAMES_HEADING,
  sha256Hex,
  SIZE_GATES,
  type ProvenanceEntry,
  withProvenanceSection,
} from "./update-compat-data";

const LICENSEDB_URL = "https://scancode-licensedb.aboutcode.org";
const CONCURRENT_DOWNLOADS = 4;

const COMPAT_DIR = join(import.meta.dir, "..", "src", "policy", "compat");
const NAMES_DIR = join(import.meta.dir, "..", "src", "normalize", "label", "data");
const INDEX_PATH = join(COMPAT_DIR, "scancode-licensedb-index.json");
const NAMES_PATH = join(NAMES_DIR, "scancode-license-names.json");
const ORT_NAMES_PATH = join(NAMES_DIR, "ort-license-names.json");
const ORT_LICENSE_PATH = join(NAMES_DIR, "ort-LICENSE.txt");
const ORT_NOTICE_PATH = join(NAMES_DIR, "ort-NOTICE.txt");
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

/** PROVENANCE.md with its section on the ScanCode names replaced or appended. */
export function withLicenseNamesProvenance(
  provenance: string,
  entry: Omit<ProvenanceEntry, "upstreamTimestamp">,
): string {
  const indexRetrievedAt = INDEX_RETRIEVAL_TIMESTAMP.exec(provenance)?.[1];

  if (indexRetrievedAt === undefined) {
    throw new Error("PROVENANCE.md: no retrieval timestamp for scancode-licensedb-index.json");
  }

  return withProvenanceSection(
    provenance,
    LICENSE_NAMES_HEADING,
    `- **Retrieval URL:** ${entry.retrievalUrl}, one request per entry of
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
`,
  );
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

/** The ScanCode names file's text, downloaded and validated. */
async function downloadScancodeNames(): Promise<string> {
  const licenses = registeredLicensesOf(JSON.parse(readFileSync(INDEX_PATH, "utf8")));

  console.log(`downloading the names of ${licenses.length} licenses from ${LICENSEDB_URL}...`);

  const text = renderLicenseNames(await downloadNames(licenses));

  assertWithinSizeGate(Buffer.byteLength(text, "utf8"), SIZE_GATES.licenseNames);
  narrowScancodeLicenseNames(JSON.parse(text), "downloaded license names");

  return text;
}

/** The ORT names file's text, downloaded and validated, with upstream's license and notice. */
async function downloadOrtNames(): Promise<{ names: string; license: string; notice: string }> {
  const textAt = async (url: string): Promise<string> =>
    (await withRetries(() => fetchVerbatim(url), Bun.sleep)).text;

  console.log(`downloading ${ORT_URLS.declared} and ${ORT_URLS.simple}...`);

  const names = renderOrtLicenseNames([
    ...parseOrtMapping(await textAt(ORT_URLS.declared), "declared-license-mapping.yml"),
    ...parseOrtMapping(await textAt(ORT_URLS.simple), "simple-license-mapping.yml"),
  ]);
  const license = await textAt(ORT_URLS.license);
  const notice = await textAt(ORT_URLS.notice);

  assertWithinSizeGate(Buffer.byteLength(names, "utf8"), SIZE_GATES.ortNames);
  assertWithinSizeGate(Buffer.byteLength(license, "utf8"), SIZE_GATES.ortLicense);
  assertWithinSizeGate(Buffer.byteLength(notice, "utf8"), SIZE_GATES.ortNotice);
  narrowOrtLicenseNames(JSON.parse(names), "downloaded ORT license names");

  if (!license.includes("Apache License") || !notice.includes("Copyright (C)")) {
    throw new Error("the ORT LICENSE or NOTICE file is not the expected text");
  }

  return { names, license, notice };
}

/** True when the file at `path` is missing or holds other text. */
function differs(path: string, text: string): boolean {
  return !existsSync(path) || readFileSync(path, "utf8") !== text;
}

async function main(): Promise<void> {
  const scancodeNames = await downloadScancodeNames();
  const ort = await downloadOrtNames();
  const retrievedAt = new Date().toISOString();
  let provenance = readFileSync(PROVENANCE_PATH, "utf8");

  if (differs(NAMES_PATH, scancodeNames)) {
    provenance = withLicenseNamesProvenance(provenance, {
      retrievalUrl: `${LICENSEDB_URL}/<license_key>.json`,
      retrievedAt,
      sha256: await sha256Hex(scancodeNames),
    });
  }

  if (
    differs(ORT_NAMES_PATH, ort.names) ||
    differs(ORT_LICENSE_PATH, ort.license) ||
    differs(ORT_NOTICE_PATH, ort.notice)
  ) {
    provenance = withOrtNamesProvenance(provenance, {
      retrievedAt,
      sha256: await sha256Hex(ort.names),
      licenseSha256: await sha256Hex(ort.license),
      noticeSha256: await sha256Hex(ort.notice),
    });
  }

  const changed = (
    [
      [NAMES_PATH, scancodeNames],
      [ORT_NAMES_PATH, ort.names],
      [ORT_LICENSE_PATH, ort.license],
      [ORT_NOTICE_PATH, ort.notice],
      [PROVENANCE_PATH, provenance],
    ] as const
  ).filter(([path, text]) => differs(path, text));

  if (changed.length === 0) {
    console.log("the vendored license names are already up to date");

    return;
  }

  for (const [path, text] of changed) {
    writeFileSync(path, text);
    console.log(`wrote ${basename(path)}`);
  }

  console.log(
    "Run the full suite now. A name that resolves to two licenses fails the license-name table " +
      "tests: review it by hand and record the outcome in src/normalize/label/excludedLicenseNames.ts.",
  );
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
