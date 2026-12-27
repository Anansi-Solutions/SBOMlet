import { describe, expect, test } from "bun:test";

import parse from "spdx-expression-parse";

import { asRawLicense, canon, widen } from "../../test/brandTestSupport";
import { canonicalizeExpression } from "./expression";
import {
  buildLicenseNameTable,
  EXCLUDED_NAMES,
  foldLicenseName,
  LICENSE_NAME_TABLE,
  PUBLISHED_NAMES,
  type PublishedName,
  publishedNameOf,
} from "./licenseNames";
import { AMBIGUOUS_FAMILY, DEBIAN_SHORTHAND, PRECISE_LABEL_FIXUP } from "./normalize";
import { DEPRECATED_ID_RENAME, DEPRECATED_ID_SUCCESSOR, DEPRECATED_IDS_KEPT } from "./spdxCasing";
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

describe("the license name table", () => {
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

  test("no key states an exception", () => {
    expect([...LICENSE_NAME_TABLE.published.keys()].filter(statesException)).toEqual([]);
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

  test("a name that states an or-later grant resolves to an expression that keeps it", () => {
    const excluded = new Set(EXCLUDED_NAMES.map(({ name }) => name));

    expect(
      PUBLISHED_NAMES.filter(
        ({ name, expression }) =>
          /\bor later\b/i.test(name) && !excluded.has(name) && !expression.includes("-or-later"),
      ),
    ).toEqual([]);
  });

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
