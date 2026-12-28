/**
 * Maintainer-only: write src/normalize/label/data/license-name-table.json, the expression every
 * folded license name resolves to. Run via `task license-names:table` after a change to the published
 * names, the exclusions, the guards, or the folding; the diff is what the change does to labels.
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";

import { compareCodeUnits } from "../src/model/dependencies";
import {
  LICENSE_NAME_TABLE,
  type LicenseNameTable,
  OWN_NAMES,
} from "../src/normalize/label/licenseNames";
import { NAME_SOURCES, type NameSource } from "../src/normalize/label/nameSources";

export const LICENSE_NAME_TABLE_PATH = join(
  import.meta.dir,
  "..",
  "src",
  "normalize",
  "label",
  "data",
  "license-name-table.json",
);

/** Each key's expression, the keys in code-unit order. */
function expressionsOf(
  names: Iterable<readonly [key: string, name: { expression: string }]>,
): Record<string, string> {
  return Object.fromEntries(
    [...names]
      .sort(([a], [b]) => compareCodeUnits(a, b))
      .map(([key, { expression }]) => [key, expression]),
  );
}

/** The file's text: this project's own names, then those of each published source. */
export function renderLicenseNameTable(
  { published }: LicenseNameTable,
  ownNames: typeof OWN_NAMES,
): string {
  const namesFrom = (source: NameSource): Record<string, string> =>
    expressionsOf([...published].filter(([, name]) => name.source === source));

  return `${JSON.stringify(
    {
      own: expressionsOf(ownNames),
      ...Object.fromEntries(NAME_SOURCES.map((source) => [source, namesFrom(source)])),
    },
    null,
    2,
  )}\n`;
}

if (import.meta.main) {
  writeFileSync(LICENSE_NAME_TABLE_PATH, renderLicenseNameTable(LICENSE_NAME_TABLE, OWN_NAMES));
  console.log("wrote src/normalize/label/data/license-name-table.json");
}
