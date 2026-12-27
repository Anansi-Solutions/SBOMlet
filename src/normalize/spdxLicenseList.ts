/** The names and addresses the SPDX license list, as the `spdx-license-list` package, records. */
import { readFileSync } from "node:fs";
import { join } from "node:path";

const SPDX_LICENSE_LIST_FILE = join(
  import.meta.dir,
  "..",
  "..",
  "node_modules",
  "spdx-license-list",
  "spdx.json",
);

/** The `field` of one license in spdx.json, or undefined when it has none. */
function fieldOf(license: unknown, field: string): unknown {
  return typeof license === "object" && license !== null
    ? (license as Record<string, unknown>)[field]
    : undefined;
}

/** The entries of the parsed spdx.json, keyed by license id. */
function licensesOf(raw: unknown): Array<[id: string, license: unknown]> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("spdx-license-list/spdx.json: expected a JSON object at the document root");
  }

  return Object.entries(raw);
}

/** Read an id→name map from the parsed spdx.json, whose every entry must carry a name. */
export function narrowSpdxLicenseNames(raw: unknown): ReadonlyMap<string, string> {
  return new Map(
    licensesOf(raw).map(([id, license]) => {
      const name = fieldOf(license, "name");

      if (typeof name !== "string" || name.trim() === "") {
        throw new Error(`spdx-license-list/spdx.json: "${id}" has no name`);
      }

      return [id, name];
    }),
  );
}

const rawList: unknown = JSON.parse(readFileSync(SPDX_LICENSE_LIST_FILE, "utf8"));

/** SPDX license id → the license's name in the SPDX license list. */
export const SPDX_LICENSE_NAMES: ReadonlyMap<string, string> = narrowSpdxLicenseNames(rawList);

/** SPDX license id → the web address recorded for it; a few licenses have none. */
export const SPDX_LICENSE_ADDRESSES: ReadonlyMap<string, string> = new Map(
  licensesOf(rawList).flatMap(([id, license]): Array<[string, string]> => {
    const url = fieldOf(license, "url");

    return typeof url === "string" ? [[id, url]] : [];
  }),
);
