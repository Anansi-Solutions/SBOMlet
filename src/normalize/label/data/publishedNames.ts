/**
 * The license names ScanCode LicenseDB and the OSS Review Toolkit (ORT) publish, read from the
 * vendored files beside this one. src/policy/compat/PROVENANCE.md records where they come from.
 *
 * Every narrow throws, naming the file and the offending key: a dropped entry would hide upstream
 * drift.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Narrow a parsed scancode-license-names.json into an spdx-id→names map. Every value must be a
 * non-empty array of non-blank strings.
 */
export function narrowScancodeLicenseNames(
  raw: unknown,
  sourceName = "scancode-license-names.json",
): ReadonlyMap<string, readonly string[]> {
  if (!isPlainObject(raw)) {
    throw new Error(`${sourceName}: expected a JSON object at the document root`);
  }

  return new Map(
    Object.entries(raw).map(([id, names]) => {
      if (
        !Array.isArray(names) ||
        names.length === 0 ||
        !names.every((name): name is string => typeof name === "string" && name.trim() !== "")
      ) {
        throw new Error(`${sourceName}: "${id}" is not a non-empty array of names`);
      }

      return [id, names];
    }),
  );
}

/** What ORT maps a label to that names no license, such as `OSI Approved`. */
export const NO_LICENSE_TARGET = "NONE";

/** Narrow a parsed ort-license-names.json into a name→expression map of non-blank strings. */
export function narrowOrtLicenseNames(
  raw: unknown,
  sourceName = "ort-license-names.json",
): ReadonlyMap<string, string> {
  if (!isPlainObject(raw)) {
    throw new Error(`${sourceName}: expected a JSON object at the document root`);
  }

  return new Map(
    Object.entries(raw).map(([name, expression]) => {
      if (name.trim() === "" || typeof expression !== "string" || expression.trim() === "") {
        throw new Error(`${sourceName}: "${name}" does not map a name to an expression`);
      }

      return [name, expression];
    }),
  );
}

const SCANCODE_NAMES_PATH = join(import.meta.dir, "scancode-license-names.json");
const ORT_NAMES_PATH = join(import.meta.dir, "ort-license-names.json");

const rawScancodeNames: unknown = JSON.parse(readFileSync(SCANCODE_NAMES_PATH, "utf8"));
const rawOrtNames: unknown = JSON.parse(readFileSync(ORT_NAMES_PATH, "utf8"));

/** SPDX license id → the names ScanCode LicenseDB records for that license. */
export const SCANCODE_LICENSE_NAMES: ReadonlyMap<string, readonly string[]> =
  narrowScancodeLicenseNames(rawScancodeNames);

/** Declared license name → the SPDX expression the OSS Review Toolkit maps it to. */
export const ORT_LICENSE_NAMES: ReadonlyMap<string, string> = narrowOrtLicenseNames(rawOrtNames);
