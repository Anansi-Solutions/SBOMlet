import { readFileSync } from "node:fs";
import { describe, expect, test } from "bun:test";

import parse from "spdx-expression-parse";

import {
  LICENSE_NAME_TABLE_PATH,
  renderLicenseNameTable,
} from "../../../scripts/render-license-name-table";
import { asRawLicense, canon, widen } from "../../../test/brandTestSupport";
import { canonicalizeExpression, type ExpressionNode, leafIds } from "../expression";
import { DEPRECATED_ID_RENAME, DEPRECATED_ID_SUCCESSOR, DEPRECATED_IDS_KEPT } from "../spdxCasing";
import {
  AMBIGUOUS_FAMILY,
  keepsStatedTerms,
  normalizeRaw,
  PRECISE_LABEL_FIXUP,
  readWithoutOwnName,
  statedTerms,
} from "./reader";
import { EXCLUDED_NAMES } from "./excludedLicenseNames";
import {
  buildLicenseNameTable,
  foldLicenseName,
  LICENSE_NAME_TABLE,
  PUBLISHED_NAMES,
  OWN_NAMES,
  ownNameOf,
  type PublishedName,
  publishedNameOf,
} from "./licenseNames";
import { OWN_LICENSE_NAMES } from "./ownLicenseNames";
import { hasOtherVersions, stemOfOnlyVersion } from "./registeredVersions";
import { narrowSpdxLicenseNames, SPDX_LICENSE_NAMES } from "./spdxLicenseList";
import { isWebAddress } from "./licenseAddress";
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
    ["GNU GPL 2+", "GPL 2+"],
    ["GNU GPLv3", "GPL v3"],
    ["The GNU AGPL v3", "AGPL v3"],
    ["GNU LGPL 2.1", "LGPL 2.1"],
    ["GNU LGPL", "LGPL"],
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
    ["GNU Free Documentation License", "Free Documentation License"],
    ["GNU GPLX", "GPLX"],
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
const LISTED = PUBLISHED_NAMES.filter(({ source, name }) => !EXCLUDED.has(`${source}\0${name}`));
const LISTED_ADDRESSES = LISTED.filter(({ name }) => isWebAddress(name));
const LISTED_NAMES = LISTED.filter(({ name }) => !isWebAddress(name));

/**
 * The license an address names when it is a versioned page its publisher keeps: the Apache
 * Software Foundation, Creative Commons or the Eclipse Foundation.
 */
function publishersLicenseAt(address: string): string | undefined {
  const page = address.replace(/^https?:\/\/(?:www\.)?/, "");
  const [, terms, version] =
    /^creativecommons\.org\/licenses\/([a-z-]+)\/(\d\.\d)\/?$/.exec(page) ?? [];
  const [, major, minor] =
    /^eclipse\.org\/legal\/(?:epl-v(\d)(\d)\.html|epl-(2)\.(0)\/?)$/
      .exec(page)
      ?.filter((group) => group !== undefined) ?? [];

  if (/^apache\.org\/licenses\/LICENSE-2\.0(?:\.html|\.txt)?$/.test(page)) {
    return "Apache-2.0";
  }

  if (/^creativecommons\.org\/publicdomain\/zero\/1\.0\/(?:legalcode)?$/.test(page)) {
    return "CC0-1.0";
  }

  if (terms !== undefined) {
    return `CC-${terms.toUpperCase()}-${version}`;
  }

  return major === undefined ? undefined : `EPL-${major}.${minor}`;
}

describe("the license name table", () => {
  test("it is the committed license-name-table.json; run `task license-names:table` to update", () => {
    expect(renderLicenseNameTable(LICENSE_NAME_TABLE, OWN_NAMES)).toBe(
      readFileSync(LICENSE_NAME_TABLE_PATH, "utf8"),
    );
  });

  test("every name in it resolves to its license when a package states it", () => {
    const unresolved = [...LICENSE_NAME_TABLE.published.values()].filter(
      ({ name, expression }) => normalizeRaw(asRawLicense(name)).expression !== expression,
    );

    expect(unresolved).toEqual([]);
  });

  test("a listed name or address that holds a connective is read whole, never as two names", () => {
    const joining = [...PUBLISHED_NAMES, ...OWN_NAMES.values()].filter(({ name }) =>
      /\s(?:and|or)\s|[/,;&]/i.test(name),
    );

    expect(joining.length).toBeGreaterThan(200);
    expect(
      joining.filter(
        ({ name }) =>
          normalizeRaw(asRawLicense(name)).expression !==
          ((ownNameOf(name) ?? publishedNameOf(name))?.expression ?? null),
      ),
    ).toEqual([]);
  });

  test.each([
    [", ", "AND"],
    ["; ", "AND"],
    [" & ", "AND"],
    ["/", "AND"],
    [" / ", "AND"],
    [" and ", "AND"],
    [", and ", "AND"],
    [" or ", "OR"],
    [", or ", "OR"],
  ])(
    "a listed name joined to CC0 by %p gives the licenses of the two, and no other",
    (by, operator) => {
      const names = [...LICENSE_NAME_TABLE.published.values(), ...OWN_NAMES.values()].filter(
        ({ name }) => !isWebAddress(name),
      );
      const results = names.flatMap(({ name, expression }) => {
        const both = canonicalizeExpression(asRawLicense(`(${expression}) ${operator} CC0-1.0`));
        // A comma before the word of a listed name says nothing more than the word.
        const spellings = new Set([name, name.replace(/(?<=\w) (?=(?:and|or) )/gi, ", ")]);

        return [...spellings]
          .flatMap((spelled) => [`${spelled}${by}CC0`, `CC0${by}${spelled}`])
          .map((label) => ({ label, both, ...normalizeRaw(asRawLicense(label)) }));
      });
      const joined = results.filter(({ expression }) => expression !== null);

      expect(joined.length).toBeGreaterThan(3_300);
      expect(joined.filter(({ expression, both }) => expression !== both)).toEqual([]);
      expect(results.filter(({ imprecise }) => imprecise === true)).toEqual([]);
    },
  );

  test("no name stands for two licenses unless an exclusion settles it", () => {
    expect([...LICENSE_NAME_TABLE.contested]).toEqual([]);
  });

  test("no ORT name disagrees with the license SPDX or ScanCode gives the same name", () => {
    expect(LICENSE_NAME_TABLE.overruled).toEqual([]);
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

  test("no excluded name resolves through another name of the same source", () => {
    expect(
      EXCLUDED_NAMES.filter(({ source, name }) => publishedNameOf(name)?.source === source),
    ).toEqual([]);
  });

  test("the Creative Commons terms a name states are those of its license", () => {
    const TERMS: ReadonlyArray<readonly [term: string, words: RegExp]> = [
      ["BY", /\battribution\b|\bby\b/i],
      ["NC", /\bnon-?\s?commercial\b|\bnc\b/i],
      ["ND", /\bno-?\s?deriv(?:ative)?s?\b|\bnd\b/i],
      ["SA", /\bshare-?\s?alike\b|\bsa\b/i],
    ];
    const termsOf = (text: string): string[] =>
      TERMS.filter(([, words]) => words.test(text)).map(([term]) => term);
    const isCreativeCommons = ({ name, expression }: PublishedName): boolean =>
      /^CC-(?:BY|NC|ND|SA)\b/.test(expression) || /\bcreative ?commons\b|^cc\b/i.test(name);
    const listed = LISTED.filter(isCreativeCommons);

    expect(listed.length).toBeGreaterThan(100);
    expect(
      listed.filter(({ name, expression }) => termsOf(name).join() !== termsOf(expression).join()),
    ).toEqual([]);
  });

  test("every target parses, is canonical, and names no replaceable deprecated id", () => {
    const deprecated = new Set([
      ...DEPRECATED_ID_SUCCESSOR.keys(),
      ...DEPRECATED_ID_RENAME.keys(),
      ...DEPRECATED_IDS_KEPT.keys(),
    ]);

    for (const { expression } of LICENSE_NAME_TABLE.published.values()) {
      const { ids } = leafIds(parse(expression) as ExpressionNode);

      expect(widen(canonicalizeExpression(asRawLicense(expression)))).toBe(widen(expression));
      expect(ids.filter((id) => deprecated.has(id))).toEqual([]);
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
    const fixups = [...PRECISE_LABEL_FIXUP.keys()];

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

  test("every listed address is a versioned page of the license's publisher", () => {
    const own = [...OWN_NAMES.values()].filter(({ name }) => isWebAddress(name));

    expect(LISTED_ADDRESSES.length).toBeGreaterThan(0);
    expect(own.length).toBeGreaterThan(0);
    expect(
      [...LISTED_ADDRESSES, ...own].filter(
        ({ name, expression }) => publishersLicenseAt(name) !== widen(expression),
      ),
    ).toEqual([]);
  });

  test("no name leaves out the or-later grant its license carries", () => {
    expect(
      LISTED_NAMES.filter(
        ({ name, expression }) =>
          expression.includes("-or-later") && !statedTerms(name).has("or-later"),
      ),
    ).toEqual([]);
  });

  test("no name below SPDX's leaves open which of several registered versions it means", () => {
    const spdxKeys = new Set(
      PUBLISHED_NAMES.filter(({ source }) => source === "spdx").map(({ name }) =>
        foldLicenseName(name),
      ),
    );
    const statesYear = (name: string): boolean => /\b\d{4}(?:\d{4})?\b/.test(name);
    const versionTerms = (text: string): string[] =>
      [...statedTerms(text)].filter((term) => /^v\d/.test(term));
    const statesVersion = (name: string, expression: string): boolean => {
      const { ids } = leafIds(parse(expression) as ExpressionNode);
      const stated = versionTerms(name);

      // Several licenses in one name each need their own version.
      return ids.length === 1
        ? stated.length > 0
        : ids
            .filter(hasOtherVersions)
            .every((id) => versionTerms(id).every((term) => stated.includes(term)));
    };

    // `afl2` is a spelling of the listed `afl2.0`.
    const versionedKeys = new Set(
      LISTED_NAMES.filter(({ name, expression }) => statesVersion(name, expression)).map(
        ({ name }) => foldLicenseName(name),
      ),
    );

    expect(
      LISTED_NAMES.filter(
        ({ name, expression }) =>
          !spdxKeys.has(foldLicenseName(name)) &&
          !statesYear(name) &&
          !versionedKeys.has(foldLicenseName(name)) &&
          leafIds(parse(expression) as ExpressionNode).ids.some(hasOtherVersions),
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

  test("an ORT name yields to the license another source gives the same name", () => {
    const names: PublishedName[] = [
      { source: "ort", name: "Example", expression: canon("ISC") },
      { source: "scancode", name: "Example License", expression: canon("MIT") },
    ];
    const { published, contested, overruled } = buildLicenseNameTable(names, []);

    expect(published.get("example")?.source).toBe("scancode");
    expect(contested.size).toBe(0);
    expect(overruled).toEqual([names[0]!]);
  });

  test("two ORT names for one key are contested when no other source has it", () => {
    const names: PublishedName[] = [
      { source: "ort", name: "Example", expression: canon("ISC") },
      { source: "ort", name: "Example License", expression: canon("MIT") },
    ];

    expect([...buildLicenseNameTable(names, []).contested.keys()]).toEqual(["example"]);
  });

  test("an ORT entry that names no license, or none SPDX registers, is not published", () => {
    const ort = PUBLISHED_NAMES.filter(({ source }) => source === "ort");

    expect(ort.length).toBeGreaterThan(300);
    expect(
      ort.filter(({ name }) => ["OSI Approved", "Public Domain", "UNLICENSED"].includes(name)),
    ).toEqual([]);
  });

  test.each([
    ["3-Clause BSD", "BSD-3-Clause"],
    ["New BSD License", "BSD-3-Clause"],
    ["Simplified BSD License", "BSD-2-Clause"],
    ["FreeBSD License", "BSD-2-Clause-Views"],
    ["Apache Software License - Version 2.0", "Apache-2.0"],
    ["CC0 1.0 Universal", "CC0-1.0"],
    ["GNU LGPL (GNU Lesser General Public License), V2.1 or later", "LGPL-2.1-or-later"],
    ["AFLv2.1", "AFL-2.1"],
    ["afl2", "AFL-2.0"],
    ["Python Software Foundation License", "PSF-2.0"],
    ["Python Software Foundation", "PSF-2.0"],
    ["The Python Software Foundation.", "PSF-2.0"],
    ["Python-Software-Foundation", "PSF-2.0"],
    ["Python_Software_Foundation", "PSF-2.0"],
    ["Python  Software  Foundation", "PSF-2.0"],
    ["Python\nSoftware\nFoundation", "PSF-2.0"],
    ["Python.Software.Foundation", "PSF-2.0"],
    ["(Python Software Foundation)", "PSF-2.0"],
    ["MIT -or- Apache License 2.0", "Apache-2.0 OR MIT"],
    ["https://www.eclipse.org/legal/epl-v20.html", "EPL-2.0"],
  ])("the ORT name %p is %p", (label, expression) => {
    const result = normalizeRaw(asRawLicense(label));

    expect(widen(result.expression)).toBe(expression);
    expect(result.source).toBe("named");
  });

  test.each([
    ["UNLICENSED", undefined],
    ["MIT-like", undefined],
    ["bouncy-license", undefined],
    ["jQuery license", undefined],
    ["Eclipse Distribution License", undefined],
    ["AL 2.0", undefined],
    ["AL-2.0", undefined],
    ["Eclipse Public License", undefined],
    ["http://www.gnu.org/copyleft/lesser.html", undefined],
    ["Creative Commons License Attribution-NoDerivs 3.0 Unported", undefined],
    ["Apache Software License", "Apache"],
  ] as const)("the ORT name %p stands for no license", (label, family) => {
    const { expression, impreciseFamily } = normalizeRaw(asRawLicense(label));

    expect(expression).toBeNull();
    expect(impreciseFamily).toBe(family);
  });
});

describe("a comma or semicolon in a label", () => {
  /** `name` with `mark` between two of its words, but not before a version or a grant. */
  const withMarkInside = (name: string, mark: string): string[] =>
    Array.from(
      name.matchAll(
        /(?<=\w)[ -](?=\w)(?!(?:v(?:ersion|\.)? ?)?\d+(?:\.\d+)*[a-z]?(?!\.?\w)|only\b|or[ -]later\b)/gi,
      ),
      ({ index }) => `${name.slice(0, index)}${mark} ${name.slice(index + 1)}`,
    );
  const listedNames = [...LISTED_NAMES, ...OWN_NAMES.values()].filter(
    ({ name }) => !isWebAddress(name),
  );

  test("no listed name without the mark is found by a label that has it", () => {
    const marked = listedNames
      .filter(({ name }) => !/[,;]/.test(name))
      .flatMap(({ name, expression }) =>
        [",", ";"].flatMap((mark) =>
          withMarkInside(name, mark).map((label) => ({ label, expression })),
        ),
      )
      // The comma before a word that joins two others is only a pause.
      .filter(({ label }) => !/, (?:and|or) /i.test(label));
    const found = marked.filter(({ label, expression }) =>
      [ownNameOf(label), publishedNameOf(label)].some((name) => name?.expression === expression),
    );

    expect(marked.length).toBeGreaterThan(9_000);
    expect(found).toEqual([]);
  });

  test("every listed name that has one resolves as it is listed", () => {
    const names = listedNames.filter(({ name }) => /[,;]/.test(name));

    expect(names.length).toBeGreaterThan(50);
    expect(
      names.filter(
        ({ name, expression }) => normalizeRaw(asRawLicense(name)).expression !== expression,
      ),
    ).toEqual([]);
  });

  test("every listed name that has one also resolves without it", () => {
    const names = listedNames.filter(({ name }) => name.includes(",") && !name.includes(";"));

    expect(
      names.filter(({ name, expression }) => {
        const label = asRawLicense(name.replaceAll(",", " "));

        return normalizeRaw(label).expression !== expression;
      }),
    ).toEqual([]);
  });

  test.each([
    ["Apache License, Version 2.0", "Apache-2.0"],
    ["Apache License Version 2.0", "Apache-2.0"],
    ["Apache License , Version 2.0", "Apache-2.0"],
    ["GNU General Public License, version 2", "GPL-2.0-only"],
    ["Mozilla Public License, v. 2.0", "MPL-2.0"],
    ["Mozilla Public License, v2.0", "MPL-2.0"],
    ["Mozilla Public License, 2.0", "MPL-2.0"],
    ["Functional Source License, Version 1.1, MIT Future License", "FSL-1.1-MIT"],
    ["Functional Source License, Version 1.1 MIT Future License", "FSL-1.1-MIT"],
    ["Functional Source License 1.1, MIT Future License", "FSL-1.1-MIT"],
    ["European Union Public Licence (EUPL, v.1.1)", "EUPL-1.1"],
    ["LaTeX Project Public License, v1.3c", "LPPL-1.3c"],
    ["BSD, 3-Clause", "BSD-3-Clause"],
    ["MIT License,", "MIT"],
    [",MIT License", "MIT"],
    ["GPL 2, or later", "GPL-2.0-or-later"],
    ["GPL v2, or later", "GPL-2.0-or-later"],
    ["LGPL 2.1, or any later version", "LGPL-2.1-or-later"],
    ["GNU Lesser General Public License, version 2.1, or later", "LGPL-2.1-or-later"],
    ["GPL 2, only", "GPL-2.0-only"],
    ["GPL, version 2, only", "GPL-2.0-only"],
    ["GPL 2, (or later)", "GPL-2.0-or-later"],
    ["Zlib, and Libpng License", "Zlib"],
    ["Common Development, and Distribution License 1.0", "CDDL-1.0"],
    ["GPL 2, or later with Classpath exception", "GPL-2.0-or-later WITH Classpath-exception-2.0"],
    ["GPL 2, or later, MIT", "GPL-2.0-or-later AND MIT"],
    ["MIT, GPL 2, only", "GPL-2.0-only AND MIT"],
  ])(
    "%p has its marks where the name has them, or a comma that is only a pause: %p",
    (label, expected) => {
      expect(widen(normalizeRaw(asRawLicense(label)).expression)).toBe(expected);
    },
  );

  test.each([
    "MIT, License",
    "MIT, No Attribution",
    "Mozilla Public, License 2.0",
    "Functional, Source License, Version 1.1, MIT Future License",
    "BSD, License",
    "GNU, General Public License",
    "Common Development; and Distribution License 1.0",
    "GPL 2; or later",
    "GPL 2; only",
    "GPL 2, or newer",
    "GPL-2.0, or (at your option) any later version",
    "MIT, or later",
    "MIT, only",
    "MPL 2.0, no copyleft exception",
    "Berkeley Software, License Agreement",
    "BSD, 4.3RENO",
  ])("%p has a mark no listed name has there, so it is unknown", (label) => {
    expect(normalizeRaw(asRawLicense(label))).toEqual({ expression: null, source: "generator" });
  });

  test.each(["Intel, BSD", "Intel; BSD"])("%p is two names, not the listed Intel BSD", (label) => {
    expect(normalizeRaw(asRawLicense(label)).combination).toEqual({
      expression: canon("Intel"),
      families: ["BSD"],
    });
  });
});

describe("the versions SPDX registers of one license", () => {
  test.each([
    ["MPL-2.0", true],
    ["GPL-2.0-only", true],
    ["LPPL-1.3c", true],
    ["bzip2-1.0.6", true],
    ["W3C", true],
    ["CC0-1.0", false],
    ["Elastic-2.0", false],
    ["BSD-3-Clause", false],
    ["MIT-0", false],
  ])("another version than %p: %p", (id, expected) => {
    expect(hasOtherVersions(id)).toBe(expected);
  });

  test.each([
    ["CC0-1.0", "CC0"],
    ["BlueOak-1.0.0", "BlueOak"],
    ["MPL-2.0", undefined],
    ["EPL-1.0", undefined],
    ["Elastic-2.0", undefined],
    ["BUSL-1.1", undefined],
    ["MIT", undefined],
  ])("%p without its only version is %p", (id, stem) => {
    expect(stemOfOnlyVersion(id)).toBe(stem);
  });

  test.each([
    ["CC0", "CC0-1.0"],
    ["CPL", "CPL-1.0"],
    ["UPL License", "UPL-1.0"],
    ["Common Public Attribution License", "CPAL-1.0"],
    ["Blue Oak Model License", "BlueOak-1.0.0"],
  ])("%p names the one version, %p", (label, expected) => {
    const result = normalizeRaw(asRawLicense(label));

    expect(widen(result.expression)).toBe(expected);
    expect(result.source).toBe("named");
  });

  test.each(["BSL", "Elastic License", "Business Source License", "NASA Open Source Agreement"])(
    "%p does not say which license or version it means",
    (label) => {
      expect(normalizeRaw(asRawLicense(label)).expression).toBeNull();
    },
  );
});

describe("the project's own license names", () => {
  test("no own name repeats an answer the rest of the steps already give", () => {
    expect(
      OWN_LICENSE_NAMES.filter(({ name }) => {
        const { expression, imprecise } = readWithoutOwnName(name);

        return expression !== null || imprecise === true;
      }),
    ).toEqual([]);
  });

  test("no two own names are spellings of one name", () => {
    const keys = OWN_LICENSE_NAMES.map(({ name }) => foldLicenseName(name));

    expect(keys).toEqual([...new Set(keys)]);
  });

  test("every own name gives the license for a stated reason, by a current SPDX id", () => {
    for (const { name, id, reason } of OWN_LICENSE_NAMES) {
      expect(normalizeRaw(asRawLicense(name))).toEqual({ expression: canon(id), source: "named" });
      expect(SPDX_LICENSE_NAMES.has(id)).toBe(true);
      expect(DEPRECATED_ID_SUCCESSOR.has(id) || DEPRECATED_ID_RENAME.has(id)).toBe(false);
      expect(DEPRECATED_IDS_KEPT.has(id)).toBe(false);
      expect(reason.trim()).not.toBe("");
    }
  });

  test("an own name counts whatever the guards say, but only as a whole", () => {
    expect(ownNameOf("PSFL")?.expression).toBe(canon("PSF-2.0"));
    expect(ownNameOf("the psfl license")?.expression).toBe(canon("PSF-2.0"));
    expect(ownNameOf("PSFL-like")).toBeUndefined();
  });

  test.each([
    ["https://creativecommons.org/licenses/by/4.0/legalcode", "CC-BY-4.0"],
    ["http://creativecommons.org/licenses/by-sa/3.0/legalcode", "CC-BY-SA-3.0"],
    ["https://creativecommons.org/licenses/by/4.0/legalcode.txt", "CC-BY-4.0"],
    ["https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode.de", "CC-BY-NC-SA-4.0"],
    ["https://creativecommons.org/licenses/by/4.0/legalcode.zh-hans", "CC-BY-4.0"],
    ["https://creativecommons.org/publicdomain/zero/1.0/legalcode", "CC0-1.0"],
    ["https://creativecommons.org/publicdomain/zero/1.0/legalcode.fr", "CC0-1.0"],
  ])("the legal code page %p is %p", (address, expected) => {
    expect(widen(normalizeRaw(asRawLicense(address)).expression)).toBe(expected);
  });

  test.each([
    "https://creativecommons.org/licenses/by/9.0/legalcode",
    "https://creativecommons.org/licenses/by/3.0/de/legalcode",
    "https://creativecommons.org/licenses/publicdomain/legalcode",
    "https://creativecommons.org/about/legalcode",
    "https://creativecommons.org/licenses/by/3.0/legalcode.de",
    "https://creativecommons.org/licenses/by/4.0/legalcode/extra",
    "https://example.com/licenses/by/4.0/legalcode",
  ])("%p is no listed legal code page, so it is unknown", (address) => {
    expect(normalizeRaw(asRawLicense(address)).expression).toBeNull();
  });

  test.each(["Go", "go", "The Go", "Golang", "Bouncy Castle", "The Bouncy Castle"])(
    "%p names a product, not its license",
    (label) => {
      expect(normalizeRaw(asRawLicense(label))).toEqual({ expression: null, source: "generator" });
    },
  );

  test.each([
    ["CC0", "CC0-1.0"],
    ["PSF", "PSF-2.0"],
    ["PSFL", "PSF-2.0"],
    ["PSF License Version 2", "PSF-2.0"],
    ["CPL", "CPL-1.0"],
    ["Boost", "BSL-1.0"],
    ["FreeBSD License", "BSD-2-Clause-Views"],
    ["Original BSD License", "BSD-4-Clause"],
    ["BSD-3-clause-Berkeley", "BSD-3-Clause"],
    ["zlib/libpng License", "Zlib"],
    ["Zlib / Libpng License", "Zlib"],
    ["License :: OSI Approved :: zlib/libpng License", "Zlib"],
    ["Zlib and Libpng License", "Zlib"],
    ["The zlib and libpng licence", "Zlib"],
    ["Zero-Clause BSD", "0BSD"],
    ['BSD 2-Clause "Simplified" or "FreeBSD" License', "BSD-2-Clause"],
    ["BSD 2-clause &quot;Simplified&quot; or &quot;FreeBSD&quot; License", "BSD-2-Clause"],
    ['BSD 2-clause \\"Simplified\\" or \\"FreeBSD\\" License', "BSD-2-Clause"],
    ["Affero General Public License v3", "AGPL-3.0-only"],
    ["Affero General Public License v3 or later", "AGPL-3.0-or-later"],
    ["https://www.eclipse.org/legal/epl-2.0/", "EPL-2.0"],
    ["http://eclipse.org/legal/epl-2.0", "EPL-2.0"],
    ["MIT X11 License", "X11"],
    ["MIT-X11", "X11"],
    ["MIT (X11)", "X11"],
    ["The MIT/X11 License", "X11"],
    ["Expat (MIT/X11)", "MIT"],
    ["Bouncy Castle Licence", "MIT"],
    ["Bouncy Castle License", "MIT"],
    ["Go License", "BSD-3-Clause"],
    ["The Go license", "BSD-3-Clause"],
    ["ASL 1.1", "Apache-1.1"],
    ["ASL 2.0", "Apache-2.0"],
    ["GFDL-NIV-1.3+", "GFDL-1.3-no-invariants-or-later"],
    ["Perl Artistic v2", "Artistic-2.0"],
    ["CeCILL-2.1 Free Software License Agreement (CECILL-2.1)", "CECILL-2.1"],
    [
      "License :: OSI Approved :: CeCILL-2.1 Free Software License Agreement (CECILL-2.1)",
      "CECILL-2.1",
    ],
    ["BSD License (3-clause)", "BSD-3-Clause"],
    ["BSD Licence (3 clause)", "BSD-3-Clause"],
    ["Python Software Foundation License Version 2", "PSF-2.0"],
    ["License :: OSI Approved :: Python Software Foundation License", "PSF-2.0"],
    ["Eclipse Distribution License - v 1.0", "BSD-3-Clause"],
    ["Eclipse Distribution License v. 1.0", "BSD-3-Clause"],
    ["Eclipse Distribution License v1.0", "BSD-3-Clause"],
    ["Eclipse Distribution License - Version 1.0", "BSD-3-Clause"],
    ["Eclipse Distribution License (EDL), Version 1.0", "BSD-3-Clause"],
    ["EDL 1.0", "BSD-3-Clause"],
    ["EDL-1.0", "BSD-3-Clause"],
    ["GENERAL PUBLIC LICENSE, version 3 (GPL-3.0)", "GPL-3.0-only"],
    ["Apache License Version 2.0, January 2004", "Apache-2.0"],
    ["Apache License\n  Version 2.0, January 2004", "Apache-2.0"],
    ["https://opensource.org/licenses/MIT", "MIT"],
    ["https://licenses.nuget.org/MIT", "MIT"],
    ["https://www.apache.org/licenses/LICENSE-2.0.html", "Apache-2.0"],
  ])("the common label %p is %p, whichever source has it", (label, expected) => {
    expect(widen(normalizeRaw(asRawLicense(label)).expression)).toBe(expected);
  });
});
