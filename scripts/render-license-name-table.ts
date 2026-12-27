/**
 * Maintainer-only: write src/policy/compat/license-name-table.json, the expression every folded
 * license name resolves to. Run via `task license-names:table` after a change to the published
 * names, the exclusions, or the folding; the diff is what the change does to labels. A name listed
 * under `scancode` resolves only a label that no guard in normalize.ts stops first.
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";

import { compareCodeUnits } from "../src/model/dependencies";
import {
  LICENSE_NAME_TABLE,
  type LicenseNameTable,
  type PublishedName,
} from "../src/normalize/licenseNames";

export const LICENSE_NAME_TABLE_PATH = join(
  import.meta.dir,
  "..",
  "src",
  "policy",
  "compat",
  "license-name-table.json",
);

/** The file's text: each list's keys in code-unit order, each with its expression. */
export function renderLicenseNameTable({ published }: LicenseNameTable): string {
  const expressionsFrom = (source: PublishedName["source"]): Record<string, string> =>
    Object.fromEntries(
      [...published]
        .filter(([, name]) => name.source === source)
        .sort(([a], [b]) => compareCodeUnits(a, b))
        .map(([key, { expression }]) => [key, expression]),
    );

  return `${JSON.stringify(
    { spdx: expressionsFrom("spdx"), scancode: expressionsFrom("scancode") },
    null,
    2,
  )}\n`;
}

if (import.meta.main) {
  writeFileSync(LICENSE_NAME_TABLE_PATH, renderLicenseNameTable(LICENSE_NAME_TABLE));
  console.log("wrote src/policy/compat/license-name-table.json");
}
