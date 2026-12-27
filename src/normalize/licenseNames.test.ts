import { readFileSync } from "node:fs";
import { describe, expect, test } from "bun:test";

import parse from "spdx-expression-parse";

import {
  LICENSE_NAME_TABLE_PATH,
  renderLicenseNameTable,
} from "../../scripts/render-license-name-table";
import { asRawLicense, canon, widen } from "../../test/brandTestSupport";
import { EXCLUDED_NAMES } from "./excludedLicenseNames";
import { canonicalizeExpression } from "./expression";
import {
  buildLicenseNameTable,
  foldLicenseName,
  LICENSE_NAME_TABLE,
  narrowSpdxLicenseNames,
  PUBLISHED_NAMES,
  type PublishedName,
  publishedNameOf,
  SPDX_LICENSE_NAMES,
} from "./licenseNames";
import {
  AMBIGUOUS_FAMILY,
  DEBIAN_SHORTHAND,
  keepsStatedTerms,
  normalizeRaw,
  PRECISE_LABEL_FIXUP,
  statedTerms,
} from "./normalize";
import {
  CANONICAL_LICENSE_ID,
  DEPRECATED_ID_RENAME,
  DEPRECATED_ID_SUCCESSOR,
  DEPRECATED_IDS_KEPT,
} from "./spdxCasing";
import { statesException } from "./statedException";

describe("foldLicenseName", () => {
  test.each([
    ["Apache-2.0", "apache  2.0"],
    ["BSD 3-Clause", "BSD-3-Clause"],
    ["The Unlicense", "Unlicense"],
    ["ISC License", "ISC"],
    ["ISC Licence", "ISC"],
    ["Apache Licence 2.0", "Apache License 2.0"],
    ["Apache License, Version 2.0", "Apache License 2.0"],
    ["Eclipse Public License - v 2.0", "Eclipse Public License 2.0"],
    ["GNU General Public License v2.0 only", "GNU General Public License 2.0 only"],
    ['"MIT" License.', "MIT"],
    ["GPL 2", "GPL 2.0"],
    ["GPL-3", "GPL v3.0"],
    ["GPLv3", "GPL 3.0"],
    ["GPL3", "GPL 3.0"],
    ["LGPLv2.1", "LGPL 2.1"],
    ["GPLv2+", "GPL-2.0+"],
    ["(Apache License 2.0)", "Apache License 2.0"],
    ["MIT License;", "MIT"],
    ["Sun PPP License (2000)", "Sun PPP License(2000)"],
    ["GPL v2 or any later version", "GPL 2.0 or later"],
    ["GPL 2 or any later versions", "GPL 2 or later"],
    ["GPL 2 or later version", "GPL 2 or later"],
    ["GPL 2 or later versions", "GPL 2 or later"],
    ["GPL 2 or any later", "GPL 2 or later"],
    ["GPL 2.0 +", "GPL 2.0+"],
  ])("%p and %p are one name", (a, b) => {
    expect(foldLicenseName(a)).toBe(foldLicenseName(b));
  });

  test.each([
    ["GPL 2.0+", "GPL 2.0"],
    ["GPL 2.0", "GPL 20"],
    ["bzip2 1.0.5", "bzip2 1.5"],
    ["GPL 2.0", "GPL 2 0"],
    ["MIT*", "MIT"],
    ["MIT?", "MIT"],
    ["~MIT~", "MIT"],
    ["MIT-like", "MIT"],
    ["MIT (modified)", "MIT"],
    ["MIT (CMU)", "MIT CMU"],
    ["MIT; CMU", "MIT CMU"],
    ["MIT: CMU", "MIT CMU"],
    ["MIT) CMU", "MIT CMU"],
    ["Apache 2.0 + MIT", "Apache 2.0+ MIT"],
    ["PHP + Zend", "PHP+ Zend"],
    ["PHP +", "PHP+"],
    ["GPL 2 or latest", "GPL 2 or later"],
  ])("%p and %p are two names", (a, b) => {
    expect(foldLicenseName(a)).not.toBe(foldLicenseName(b));
  });

  test.each([">=", "<=", "<", ">", "=", "!=", "!", "^", "|", "/", "&", "≈", "≥", "≤", "≠", "\0"])(
    "the mark %p is part of the name",
    (mark) => {
      expect(foldLicenseName(`MIT ${mark}`)).not.toBe(foldLicenseName("MIT"));
      expect(foldLicenseName(`GPL (${mark} 2.0)`)).not.toBe(foldLicenseName("GPL (2.0)"));
    },
  );

  test("a label that is only a dropped word keeps it", () => {
    expect(foldLicenseName("License")).toBe("license");
    expect(foldLicenseName("The")).toBe("the");
  });
});

const EXCLUDED = new Set(EXCLUDED_NAMES.map(({ source, name }) => `${source}\0${name}`));
const LISTED_NAMES = PUBLISHED_NAMES.filter(
  ({ source, name }) => !EXCLUDED.has(`${source}\0${name}`),
);

describe("the license name table", () => {
  test("it is the committed license-name-table.json; run `task license-names:table` to update", () => {
    expect(renderLicenseNameTable(LICENSE_NAME_TABLE)).toBe(
      readFileSync(LICENSE_NAME_TABLE_PATH, "utf8"),
    );
  });

  test("every name in it resolves to its license when a package states it", () => {
    const unresolved = [...LICENSE_NAME_TABLE.published.values()].filter(
      ({ name, expression }) => normalizeRaw(asRawLicense(name)).expression !== expression,
    );

    expect(unresolved).toEqual([]);
  });

  test("no name stands for two licenses unless an exclusion settles it", () => {
    expect([...LICENSE_NAME_TABLE.contested]).toEqual([]);
  });

  test("every exclusion still names a published entry", () => {
    const published = new Set(
      PUBLISHED_NAMES.map(({ source, name, expression }) =>
        [source, name, widen(expression)].join("\0"),
      ),
    );

    expect(
      EXCLUDED_NAMES.filter(
        ({ source, name, expression }) => !published.has([source, name, expression].join("\0")),
      ),
    ).toEqual([]);
  });

  test("every target parses, is canonical, and names no replaceable deprecated id", () => {
    const deprecated = new Set([
      ...DEPRECATED_ID_SUCCESSOR.keys(),
      ...DEPRECATED_ID_RENAME.keys(),
      ...DEPRECATED_IDS_KEPT.keys(),
    ]);

    for (const { expression } of LICENSE_NAME_TABLE.published.values()) {
      const node = parse(expression);

      expect(widen(canonicalizeExpression(asRawLicense(expression)))).toBe(widen(expression));
      expect("license" in node && !deprecated.has(node.license)).toBe(true);
    }
  });

  test("only an official SPDX name or a current SPDX id may state an exception", () => {
    const official = new Set([
      ...SPDX_LICENSE_NAMES.values(),
      ...[...SPDX_LICENSE_NAMES.keys()].filter((id) => !DEPRECATED_ID_SUCCESSOR.has(id)),
    ]);
    const stating = [...LICENSE_NAME_TABLE.published].filter(([key]) => statesException(key));

    expect(stating.length).toBeGreaterThan(0);
    expect(
      stating.filter(([, { source, name }]) => source !== "spdx" || !official.has(name)),
    ).toEqual([]);
  });

  test("every imprecise-family label is written as the folded key it is looked up by", () => {
    const labels = [...AMBIGUOUS_FAMILY.keys()];

    expect(labels.map(foldLicenseName)).toEqual(labels);
  });

  test("no key is a label the imprecise-family intercept handles", () => {
    expect([...AMBIGUOUS_FAMILY.keys()].filter((label) => publishedNameOf(label))).toEqual([]);
  });

  test("no literal fixup repeats a name the table resolves", () => {
    const fixups = [...PRECISE_LABEL_FIXUP.keys(), ...DEBIAN_SHORTHAND.keys()];

    expect(fixups.filter((label) => publishedNameOf(label))).toEqual([]);
  });

  test("no name states a term that neither its SPDX id nor that id's SPDX name carries", () => {
    // The Library of "w/GCC Runtime Library exception" is the exception's word, not the LGPL.
    const licensePart = ({ name, expression }: PublishedName): string =>
      expression.includes(" WITH ") ? name.replace(/ w\/.*/, "") : name;

    expect(
      LISTED_NAMES.filter(
        (published) =>
          !keepsStatedTerms(
            licensePart(published),
            `${published.expression} ${SPDX_LICENSE_NAMES.get(published.expression) ?? ""}`,
          ),
      ),
    ).toEqual([]);
  });

  test("no ScanCode name leaves open which of several registered versions it means", () => {
    const withoutGrant = (id: string): string => id.replace(/-(?:only|or-later)$/, "");
    const withoutVersion = (id: string): string =>
      withoutGrant(id).replace(/-[1-9]\d*(?:\.\d+)*(?=-(?!Clause)|$)/g, "");
    const registeredIds = new Set(
      [...CANONICAL_LICENSE_ID.values()]
        .filter((id) => !DEPRECATED_ID_SUCCESSOR.has(id) && !DEPRECATED_ID_RENAME.has(id))
        .map(withoutGrant),
    );
    const hasSeveralVersions = (id: string): boolean =>
      [...registeredIds].filter((other) => withoutVersion(other) === withoutVersion(id)).length > 1;
    const spdxKeys = new Set(
      PUBLISHED_NAMES.filter(({ source }) => source === "spdx").map(({ name }) =>
        foldLicenseName(name),
      ),
    );
    const statesVersion = (name: string): boolean =>
      /\b\d{4}(?:\d{4})?\b/.test(name) || [...statedTerms(name)].some((term) => /^v\d/.test(term));

    expect(
      LISTED_NAMES.filter(
        ({ name, expression }) =>
          !spdxKeys.has(foldLicenseName(name)) &&
          !statesVersion(name) &&
          hasSeveralVersions(expression),
      ),
    ).toEqual([]);
  });

  test.each([[[]], [{ MIT: "MIT License" }], [{ MIT: {} }], [{ MIT: { name: " " } }]])(
    "a malformed SPDX license list is rejected: %p",
    (raw) => {
      expect(() => narrowSpdxLicenseNames(raw)).toThrow(/spdx\.json/);
    },
  );

  test("a name both lists publish is SPDX's, whichever comes first", () => {
    const names: PublishedName[] = [
      { source: "scancode", name: "Example", expression: canon("MIT") },
      { source: "spdx", name: "Example License", expression: canon("MIT") },
    ];

    expect(buildLicenseNameTable(names, []).published.get("example")?.source).toBe("spdx");
  });

  test("a contested name resolves to nothing rather than to either license", () => {
    const names: PublishedName[] = [
      { source: "spdx", name: "Example License", expression: canon("MIT") },
      { source: "scancode", name: "Example", expression: canon("ISC") },
    ];
    const contested = buildLicenseNameTable(names, []);

    expect(contested.published.size).toBe(0);
    expect([...contested.contested.keys()]).toEqual(["example"]);

    const settled = buildLicenseNameTable(names, [
      { source: "scancode", name: "Example", expression: "ISC", reason: "an example" },
    ]);

    expect(widen(settled.published.get("example")?.expression ?? null)).toBe("MIT");
    expect(settled.contested.size).toBe(0);
  });
});
