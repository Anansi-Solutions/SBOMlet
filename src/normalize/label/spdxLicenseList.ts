/** The names the SPDX license list, as the `spdx-license-list` package, records. */
import { readFileSync } from "node:fs";
import { join } from "node:path";

const SPDX_LICENSE_LIST_FILE = join(
  import.meta.dir,
  "..",
  "..",
  "..",
  "node_modules",
  "spdx-license-list",
  "spdx.json",
);

/** Read an id→name map from the parsed spdx.json, whose every entry must carry a name. */
export function narrowSpdxLicenseNames(raw: unknown): ReadonlyMap<string, string> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("spdx-license-list/spdx.json: expected a JSON object at the document root");
  }

  return new Map(
    Object.entries(raw as Record<string, unknown>).map(([id, license]) => {
      const name =
        typeof license === "object" && license !== null
          ? (license as Record<string, unknown>)["name"]
          : undefined;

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
