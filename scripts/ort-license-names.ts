/**
 * Conversion of the license names the OSS Review Toolkit (ORT) publishes, two flat YAML mappings,
 * into the vendored ort-license-names.json. No I/O: update-license-names.ts downloads and writes.
 */
import parse from "spdx-expression-parse";

import { NO_LICENSE_TARGET } from "../src/normalize/label/data/publishedNames";
import { withProvenanceSection, type ProvenanceEntry } from "./update-compat-data";

/**
 * The upstream commit the mappings are read at. Move it to a newer one to take upstream changes:
 * the downloaded text, and so the vendored file, depends on nothing else.
 */
export const ORT_COMMIT = "80f87ff0523a8c706d2209a6b1c0685c42c32d67";

const ORT_URL = `https://raw.githubusercontent.com/oss-review-toolkit/ort/${ORT_COMMIT}`;
const MAPPING_DIR = `${ORT_URL}/utils/spdx-expression/src/main/resources`;

/** The two mappings, and the license and notice files Apache-2.0 asks to keep with them. */
export const ORT_URLS = {
  declared: `${MAPPING_DIR}/declared-license-mapping.yml`,
  simple: `${MAPPING_DIR}/simple-license-mapping.yml`,
  license: `${ORT_URL}/LICENSE`,
  notice: `${ORT_URL}/NOTICE`,
} as const;

const compareCodeUnits = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** A comment, a document marker, or nothing. */
const IGNORED_LINE = /^(?:#.*|---|)$/;

/** `"quoted name": expression` or `bare-name: expression`; the quoted form may hold escapes. */
const ENTRY_LINE = /^(?:("(?:[^"\\]|\\.)*")|([\w.+-]+)): ([\w.+() -]*[\w.+)])$/;

/** The name a quoted YAML key spells. JSON's escapes are the ones the mappings use. */
function unquoted(quoted: string, where: string): string {
  try {
    return JSON.parse(quoted) as string;
  } catch {
    throw new Error(`${where}: unsupported escape in ${quoted}`);
  }
}

/** Throw unless `target` is an SPDX expression or the mappings' own word for no license. */
function assertTarget(target: string, where: string): void {
  if (target === NO_LICENSE_TARGET) {
    return;
  }

  try {
    parse(target);
  } catch {
    throw new Error(`${where}: ${JSON.stringify(target)} is not an SPDX expression`);
  }
}

/**
 * The entries of one mapping. A run of whitespace in a name is one space.
 *
 * @throws when a line is neither a comment nor one flat `name: expression` entry.
 */
export function parseOrtMapping(text: string, fileName: string): Array<[string, string]> {
  return text.split("\n").flatMap((line, index): Array<[string, string]> => {
    if (IGNORED_LINE.test(line)) {
      return [];
    }

    const where = `${fileName}:${index + 1}`;
    const [, quoted, bare = "", target] = ENTRY_LINE.exec(line) ?? [];

    if (target === undefined) {
      throw new Error(`${where}: expected one "name: expression" entry, got ${line.slice(0, 80)}`);
    }

    const name = (quoted === undefined ? bare : unquoted(quoted, where))
      .replace(/\s+/g, " ")
      .trim();

    if (name === "") {
      throw new Error(`${where}: empty name`);
    }

    assertTarget(target, where);

    return [[name, target]];
  });
}

/**
 * The vendored file's text: names in code-unit order, each with the expression ORT gives it.
 *
 * @throws when one name has two expressions.
 */
export function renderOrtLicenseNames(entries: Iterable<readonly [string, string]>): string {
  const expressionByName = new Map<string, string>();

  for (const [name, expression] of entries) {
    const known = expressionByName.get(name) ?? expression;

    if (known !== expression) {
      throw new Error(`"${name}" maps to both ${known} and ${expression}`);
    }

    expressionByName.set(name, expression);
  }

  const sorted = [...expressionByName].sort(([a], [b]) => compareCodeUnits(a, b));

  return `${JSON.stringify(Object.fromEntries(sorted), null, 2)}\n`;
}

export const ORT_NAMES_HEADING = "## ort-license-names.json";

/** PROVENANCE.md with its section on the ORT names replaced or appended. */
export function withOrtNamesProvenance(
  provenance: string,
  entry: Pick<ProvenanceEntry, "retrievedAt" | "sha256"> & {
    licenseSha256: string;
    noticeSha256: string;
  },
): string {
  return withProvenanceSection(
    provenance,
    ORT_NAMES_HEADING,
    `- **Retrieval URLs:** two files at commit
  \`${ORT_COMMIT}\` of
  https://github.com/oss-review-toolkit/ort:
  - ${ORT_URLS.declared}
  - ${ORT_URLS.simple}
- **Retrieval timestamp:** ${entry.retrievedAt}
- **sha256:** \`${entry.sha256}\` (of the derived file)
- **Data license:** Apache License, Version 2.0 (Apache-2.0); the upstream
  license text is in ort-LICENSE.txt
  (sha256 \`${entry.licenseSha256}\`)
- **Copyright (verbatim, from the header of both files):** "Copyright (C) 2022
  The ORT Project Copyright Holders
  <https://github.com/oss-review-toolkit/ort/blob/main/NOTICE>"
- **Attribution notices:** the upstream NOTICE file is in ort-NOTICE.txt
  (sha256 \`${entry.noticeSha256}\`)
- **Modifications:** derived - converted from YAML to one JSON object, both
  files merged, whitespace inside a name collapsed, names sorted, comments
  dropped. The names SBOMlet does not use stay in the file:
  src/normalize/label/licenseNames.ts skips them by rule and
  src/normalize/label/excludedLicenseNames.ts lists the others, each with a reason.

The SPDX expression the OSS Review Toolkit maps each declared license name to.
The upstream commit is pinned in scripts/ort-license-names.ts; change it there,
then run the maintainer-only \`license-names:update\` task.
`,
  );
}
