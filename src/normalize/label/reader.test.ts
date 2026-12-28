import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";

import { asRawLicense, canon, widen } from "../../../test/brandTestSupport";
import { CORPUS, type CorpusClass } from "../../../test/licenseLabelCorpus";
import { canonicalizeExpression } from "../expression";
import { CANONICAL_EXCEPTION_ID, DEPRECATED_IDS_KEPT } from "../spdxCasing";
import { EXCLUDED_NAMES } from "./excludedLicenseNames";
import { normalizeRaw, statedTerms, type NormalizeResult } from "./reader";
import { SPDX_LICENSE_NAMES } from "./spdxLicenseList";
import { registeredExceptionTerms } from "./statedException";
import type { LicenseFamily } from "../../model/dependencies";

/** The source normalizeRaw reports for a value of this class. */
const sourceOf = (klass: CorpusClass): NormalizeResult["source"] =>
  klass === "named" ? klass : "generator";

describe("normalizeRaw — live 33-value corpus", () => {
  test("corpus covers all 33 distinct live (kind, raw) values", () => {
    expect(CORPUS.length).toBe(33);
    expect(new Set(CORPUS.map(([raw, kind]) => `${kind}\0${raw}`)).size).toBe(33);
  });

  for (const [raw, , expected, klass] of CORPUS) {
    test(`"${raw}" → ${expected === null ? "unknown" : `"${expected}"`}`, () => {
      const result = normalizeRaw(asRawLicense(raw));

      expect(result.expression).toBe(expected === null ? null : canon(expected));
      expect(result.source).toBe(sourceOf(klass));
    });
  }
});

// ---------------------------------------------------------------------------
// Real-world free-text Maven license raws, verified byte-for-byte against the
// real public repo1.maven.org POMs (mysql-connector-j 9.5.0,
// jasperreports/-fonts 6.21.0, jcommon/jfreechart 1.0.23/1.0.19,
// juniversalchardet 2.5.0 — real public GAVs, sanctioned for this one use).
// A label that names a family without a version stays that family, and one that
// states a version and an exception keeps both.
// ---------------------------------------------------------------------------
describe("normalizeRaw — real-world Maven free-text raws (locked)", () => {
  test("mysql-connector-j's FOSS-exception GPLv2 label resolves to the PRECISE GPL-2.0-only WITH Universal-FOSS-exception-1.0", () => {
    const result = normalizeRaw(
      asRawLicense("The GNU General Public License, v2 with Universal FOSS Exception, v1.0"),
    );

    // The label states BOTH a version (v2) and an exception (Universal FOSS
    // Exception v1.0), and each has an exact SPDX spelling — the fixup maps
    // the whole label to it.
    expect(result).toEqual({
      expression: canon("GPL-2.0-only WITH Universal-FOSS-exception-1.0"),
      source: "named",
    });
  });

  test('bare "GNU Lesser General Public License" (jasperreports, jasperreports-fonts) is an IMPRECISE LGPL family — never a guessed version id', () => {
    const result = normalizeRaw(asRawLicense("GNU Lesser General Public License"));

    // The spelled-out family name carries no version, like the short "lgpl".
    expect(result).toEqual({
      expression: null,
      source: "generator",
      imprecise: true,
      impreciseFamily: "LGPL",
    });
  });

  test('the British-spelling "GNU Lesser General Public Licence" (jcommon, jfreechart) is the SAME imprecise LGPL family — never the GPL-3.0-or-later family flip', () => {
    const result = normalizeRaw(asRawLicense("GNU Lesser General Public Licence"));

    expect(result).toEqual({
      expression: null,
      source: "generator",
      imprecise: true,
      impreciseFamily: "LGPL",
    });
  });

  test.each([
    "License :: OSI Approved :: GNU Library or Lesser General Public License (LGPL)",
    "GNU Library or Lesser General Public License (LGPL)",
    "GNU Lesser Public License",
  ])("%p states no version, so it is the imprecise LGPL family", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: null,
      source: "generator",
      imprecise: true,
      impreciseFamily: "LGPL",
    });
  });

  test("the spelled-out GPL and AGPL family names (both spellings) are imprecise families too", () => {
    for (const [raw, family] of [
      ["GNU General Public License", "GPL"],
      ["GNU General Public Licence", "GPL"],
      ["GNU Affero General Public License", "AGPL"],
      ["GNU Affero General Public Licence", "AGPL"],
    ] as const) {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({
        expression: null,
        source: "generator",
        imprecise: true,
        impreciseFamily: family,
      });
    }
  });

  test('juniversalchardet\'s "Mozilla Public License Version 1.1" resolves PRECISELY to MPL-1.1', () => {
    const result = normalizeRaw(asRawLicense("Mozilla Public License Version 1.1"));

    expect(result).toEqual({ expression: canon("MPL-1.1"), source: "named" });
  });

  test('juniversalchardet\'s "GENERAL PUBLIC LICENSE, version 3 (GPL-3.0)" is GPL-3.0-only', () => {
    expect(normalizeRaw(asRawLicense("GENERAL PUBLIC LICENSE, version 3 (GPL-3.0)"))).toEqual({
      expression: canon("GPL-3.0-only"),
      source: "named",
    });
  });

  test("juniversalchardet's LGPL label names LGPL-3.0-only twice, in words and as an id", () => {
    const result = normalizeRaw(
      asRawLicense("GNU LESSER GENERAL PUBLIC LICENSE, version 3 (LGPL-3.0)"),
    );

    expect(result).toEqual({ expression: canon("LGPL-3.0-only"), source: "named" });
  });
});

describe("normalizeRaw — guards", () => {
  test("UNLICENSED is unknown and NEVER Unlicense", () => {
    const result = normalizeRaw(asRawLicense("UNLICENSED"));

    expect(result.expression).toBeNull();
    expect(result.expression).not.toBe("Unlicense");
  });

  test("SEE LICENSE IN … is unknown", () => {
    expect(normalizeRaw(asRawLicense("SEE LICENSE IN LICENSE.md")).expression).toBeNull();
  });

  test.each(["+", " + ", "++", "(", ")", ",", "+,+", "-", "."])(
    "the punctuation-only or broken label %p is unknown and never throws",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
    },
  );

  test("empty and whitespace input degrade to unknown without throwing", () => {
    expect(normalizeRaw(asRawLicense("")).expression).toBeNull();
    expect(normalizeRaw(asRawLicense("   ")).expression).toBeNull();
  });

  test.each([
    ["MIT, CMU", "MIT AND MIT-CMU"],
    ["MIT; CMU", "MIT AND MIT-CMU"],
    ["MIT: CMU", null],
    ["HPND, DOC", "DOC AND HPND"],
    ["HPND; DOC", "DOC AND HPND"],
  ])("the list %p is never the one license its words also spell, but %p", (raw, expected) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(expected);
  });
});

describe("normalizeRaw — nothing the label states is lost", () => {
  const UNKNOWN: NormalizeResult = { expression: null, source: "generator" };

  test.each([
    "MIT AND Commons-Clause",
    "Apache-2.0 WITH Commons-Clause",
    "MIT (non-commercial)",
    "MIT, non-commercial use only",
    "UNLICENCED",
    "UNLICENSED - proprietary",
    "Unlicensed, see LICENSE.txt",
  ])("a use-restriction rider or proprietary marker makes %p unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "GPL (>= 2.0)",
    "GPL >= 2.0",
    "GPL ≥ 2.0",
    "LGPL (>= 2.1)",
    "EUPL (>= 1.1)",
    "GPL (>= 3.0)",
    "AGPL (>= 3.0)",
    "LGPL (>= 3.0)",
    "GPL (< 3.0)",
    "GPL (> 3.0)",
    "GPL (<= 3.0)",
    "GPL (≤ 3.0)",
    "GPL (= 3.0)",
    "GPL (== 3.0)",
    "GPL (!= 3.0)",
    "GPL (≠ 3.0)",
    "GPL (>=v3)",
    "GPL (>= version 3)",
    "3.0 <= GPL",
    "GPL 3.0 >",
  ])("the version range %p is unknown, never one license of the range", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each(["MIT -> see LICENSE", "MIT => BUSL", "MIT = Expat", "MIT <2015>"])(
    "%p holds a comparison mark, so it is unknown even without a version",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
    },
  );

  test.each([
    ["MIT <https://opensource.org/licenses/MIT>", "MIT"],
    ["Apache License 2.0 <http://www.apache.org/licenses/LICENSE-2.0>", "Apache-2.0"],
    ["MIT License: https://opensource.org/licenses/MIT", "MIT"],
    ["MIT License : <https://opensource.org/license/mit/>", "MIT"],
    ["MIT License https://opensource.org/licenses/MIT", "MIT"],
    ["The MIT License (https://opensource.org/licenses/MIT)", "MIT"],
    ["license: CC BY 4.0 https://creativecommons.org/licenses/by/4.0/", "CC-BY-4.0"],
    ["PSFL: https://spdx.org/licenses/PSF-2.0.html", "PSF-2.0"],
  ])("the name and the address in %p both name %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    "MIT License: https://www.apache.org/licenses/LICENSE-2.0",
    "MIT <https://opensource.org/licenses/ISC>",
    "MIT (https://opensource.org/licenses/ISC)",
    "GPL-2.0-only https://spdx.org/licenses/GPL-2.0-or-later",
  ])("the name and the address in %p name two licenses, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "MIT License: https://example.com/LICENSE",
    "Example License: https://opensource.org/licenses/MIT",
    "GPL https://opensource.org/licenses/GPL-3.0",
    "MIT, non-commercial use only: https://opensource.org/licenses/MIT",
    "MIT-like https://opensource.org/licenses/MIT",
    "MIT < https://opensource.org/licenses/MIT",
    "MIT https://opensource.org/licenses/MIT https://opensource.org/licenses/MIT",
  ])("only one half of %p names a license, so it is not settled", (raw) => {
    expect(normalizeRaw(asRawLicense(raw)).expression).toBeNull();
  });

  test.each([
    ["GPL-2.0+", "GPL-2.0-or-later"],
    ["GPLv2+", "GPL-2.0-or-later"],
    ["GPL-3.0-or-later", "GPL-3.0-or-later"],
    ["GPL 3.0 or later", "GPL-3.0-or-later"],
  ])("the or-later grant %p is no version range", (raw, expected) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(expected);
  });

  test.each([
    ["GPLv2 with Classpath Exception", "GPL-2.0-only WITH Classpath-exception-2.0"],
    ["GPLv2 with the Classpath Exception", "GPL-2.0-only WITH Classpath-exception-2.0"],
    ["GPL-2.0-with-classpath", "GPL-2.0-only WITH Classpath-exception-2.0"],
    ["GPL-2.0 with classpath exception", "GPL-2.0-only WITH Classpath-exception-2.0"],
    ["Apache-2.0-with-LLVM-exception", "Apache-2.0 WITH LLVM-exception"],
    ["Apache 2.0 with LLVM exception", "Apache-2.0 WITH LLVM-exception"],
    ["GPL-2.0 with GCC exception 3.1", "GPL-2.0-only WITH GCC-exception-3.1"],
  ])("the exception %p states is the one registered exception id it names: %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    ["GPL 2.0 with Classpath exception", "GPL-2.0-with-classpath-exception"],
    ["GPL v2 with Classpath Exception", "GPL-2.0-with-classpath-exception"],
    [
      "GNU General Public License v2.0 with Classpath exception",
      "GPL-2.0-with-classpath-exception",
    ],
    ["GPL 2.0 with font exception", "GPL-2.0-with-font-exception"],
    ["GPL 3.0 with GCC exception 3.1", "GPL-3.0-with-GCC-exception"],
    ["GPL 3.0 with autoconf exception 3.0", "GPL-3.0-with-autoconf-exception"],
    ["GPL 2.0 with bison exception 2.2", "GPL-2.0-with-bison-exception"],
    ["Apache 2.0 with LLVM exception", "Apache-2.0 WITH LLVM-exception"],
    ["MPL 2.0 with no copyleft exception", "MPL-2.0-no-copyleft-exception"],
  ])("%p is the license its registered spelling %p is", (raw, registered) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canonicalizeExpression(asRawLicense(registered)),
      source: "named",
    });
  });

  test.each([
    ["GPL 2.0 with GCC exception", "GPL-2.0 with GCC exception"],
    ["GPL 3.0 with GCC exception", "GPL-3.0 with GCC exception"],
    ["GPL 2.0 with autoconf exception", "GPL-2.0 with autoconf exception"],
    ["GPL 3.0 with autoconf exception", "GPL-3.0 with autoconf exception"],
    ["GPL 2.0 with bison exception", "GPL-2.0 with bison exception"],
    ["GPL 2.0 with classpath exception", "GPL-2.0 with classpath exception"],
    ["GPL 3.0 with classpath exception", "GPL-3.0 with classpath exception"],
    ["GPL 2.0 with font exception", "GPL-2.0 with font exception"],
    ["Apache 2.0 with LLVM exception", "Apache-2.0-with-LLVM-exception"],
    ["MPL 2.0 with no copyleft exception", "MPL-2.0-with-no-copyleft-exception"],
  ])("%p and %p are read alike", (spaced, hyphenated) => {
    const result = normalizeRaw(asRawLicense(spaced));

    expect(result).toEqual(normalizeRaw(asRawLicense(hyphenated)));
    expect(result.expression ?? result.impreciseFamily).toBeTruthy();
  });

  test("a stated exception is attached to a license only the ORT names list", () => {
    expect(normalizeRaw(asRawLicense("GNU GPL v2 with Classpath exception"))).toEqual({
      expression: canon("GPL-2.0-only WITH Classpath-exception-2.0"),
      source: "named",
    });
  });

  test.each([
    ["GPL-2.0 with GCC exception", "GPL"],
    ["GPL-3.0 with GCC exception", "GPL"],
    ["GPL-2.0 with autoconf exception", "GPL"],
    ["GPL-3.0 with autoconf exception", "GPL"],
    ["GPL-2.0 with bison exception", "GPL"],
    ["BSD with advertising", "BSD"],
    ["GPL-2.0 with linking exception", "GPL"],
    ["LGPL-2.1-with-linking-exception", "LGPL"],
    ["GPL2 w/ CPE", "GPL"],
    ["GNU General Public License v3.0 w/Runtime Library exception", "GPL"],
    ["GPL with Classpath exception", "GPL"],
    ["Apache 2.0 with linking exception", "Apache"],
  ] as const)(
    "%p states an exception that names no single registered id, so it is the imprecise %p family",
    (raw, family) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({
        expression: null,
        source: "generator",
        imprecise: true,
        impreciseFamily: family,
      });
    },
  );

  test.each([
    ["GPL-2.0-with-GCC-exception", "GPL-2.0-only WITH GCC-exception-2.0"],
    ["GPL-3.0-with-GCC-exception", "GPL-3.0-only WITH GCC-exception-3.1"],
    ["GPL-2.0-with-autoconf-exception", "GPL-2.0-only WITH Autoconf-exception-2.0"],
    ["GPL-2.0-with-bison-exception", "GPL-2.0-only WITH Bison-exception-2.2"],
  ])("the deprecated id %p parses and is respelled %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "generator",
    });
  });

  test.each([
    "CDDL + GPLv2 with classpath exception",
    "MIT-0 with linking exception",
    "LicenseRef-Example with classpath exception",
  ])("%p states an exception that cannot be attached to one license, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test("every registered SPDX exception id names at least one word to match a label against", () => {
    const ids = JSON.parse(
      readFileSync(
        join(import.meta.dir, "..", "..", "..", "node_modules", "spdx-exceptions", "index.json"),
        "utf8",
      ),
    ) as string[];

    expect(ids.filter((id) => registeredExceptionTerms(id).words.length === 0)).toEqual([]);
  });

  test.each(["Dual MIT/GPL", "CDDL/GPLv2+CE"])(
    "%p names more than one family, so it is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
    },
  );

  test.each(["Eclipse Public License, EPL v2.0", "Lesser GPL, v2 or later"])(
    "%p states a version or or-later grant no listed name has, so it is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
    },
  );

  test.each([
    ["BSD-like", "BSD"],
    ["BSD-style", "BSD"],
    ["Apache-2.0 (modified)", "Apache"],
    ["BSD-3-Clause-Modified", "BSD"],
  ] as const)("the hedged label %p is the imprecise %p family", (raw, family) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: null,
      source: "generator",
      imprecise: true,
      impreciseFamily: family,
    });
  });

  test.each(["MIT-like", "Artistic-Custom-Text"])(
    "the hedged label %p names no imprecise family, so it is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
    },
  );

  test.each(["MIT*", "MIT?", "~MIT~"])("the punctuation hedge %p is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each(["MIT X11 variant", "GNU GPLv3-ish", "Redistributable, no modification permitted"])(
    "%p is close to a listed name but not one, so it is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
    },
  );

  test("a valid expression naming a commercial LicenseRef is kept exactly", () => {
    expect(
      widen(normalizeRaw(asRawLicense("GPL-3.0-only OR LicenseRef-Commercial")).expression),
    ).toBe("GPL-3.0-only OR LicenseRef-Commercial");
  });
});

describe("normalizeRaw — MIT and X11 named together", () => {
  test.each([
    "MIT X11 License",
    "MIT (X11)",
    "MIT/X11",
    "MIT X11",
    "MIT-X11",
    "MIT/X11 License",
    "MIT / X11",
    "X11 (MIT)",
    "X11/MIT",
    "MIT/X Consortium License",
  ])("%p is the X11 license", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon("X11"),
      source: "named",
    });
  });

  test.each(["Expat (MIT/X11)", "MIT/X11 (Expat)"])(
    "%p is the MIT text, which Expat names",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({
        expression: canon("MIT"),
        source: "named",
      });
    },
  );

  test('"MIT or X11" states a choice between the two', () => {
    expect(widen(normalizeRaw(asRawLicense("MIT or X11")).expression)).toBe("MIT OR X11");
  });

  test('"MIT-style X11" only resembles a license, so it is unknown', () => {
    expect(normalizeRaw(asRawLicense("MIT-style X11")).expression).toBeNull();
  });
});

describe("normalizeRaw — text after a stated exception", () => {
  const UNKNOWN: NormalizeResult = { expression: null, source: "generator" };
  const ALL_EXCEPTIONS = [...CANONICAL_EXCEPTION_ID.values()];
  // Autoconf-exception-generic-3.0 has the same words, so without its hyphens this name does not
  // say which is meant.
  const SHARED_NAME = "Autoconf-exception-generic";
  // Without its hyphens this id reads as the GPL and two more words.
  const LICENSE_LIKE_NAME = "GPL-CC-1.0";
  const EXCEPTIONS = ALL_EXCEPTIONS.filter((id) => ![SHARED_NAME, LICENSE_LIKE_NAME].includes(id));
  /** What may stand before an exception's name and says nothing about it. */
  const FILLERS = ["", "the ", "a ", "an "];
  const SECOND_LICENSES = [
    ["CC0", "CC0-1.0"],
    ["Boost", "BSL-1.0"],
    ["Ruby", "Ruby"],
    ["PSF", "PSF-2.0"],
    ["MIT", "MIT"],
    ["Zlib", "Zlib"],
  ] as const;

  test.each(EXCEPTIONS)("the words of %p name it, spelled with hyphens or spaces", (id) => {
    const spaced = id.replaceAll("-", " ");

    for (const spelled of [id, ...FILLERS.map((filler) => `${filler}${spaced}`)]) {
      expect(widen(normalizeRaw(asRawLicense(`GPL 2 with ${spelled}`)).expression)).toBe(
        `GPL-2.0-only WITH ${id}`,
      );
    }
  });

  test.each(EXCEPTIONS.flatMap((id) => FILLERS.map((filler) => [id, filler] as const)))(
    "a second license after %p is never dropped, with %p before it",
    (id, filler) => {
      const stated = `GPL 2 with ${filler}${id.replaceAll("-", " ")}`;

      for (const [name, license] of SECOND_LICENSES) {
        const both = canon(`GPL-2.0-only WITH ${id} AND ${license}`);
        const either = canon(`GPL-2.0-only WITH ${id} OR ${license}`);
        const read = (rest: string): NormalizeResult["expression"] =>
          normalizeRaw(asRawLicense(`${stated}${rest}`)).expression;

        expect(read(` or ${name}`)).toBe(either);
        expect(read(` and ${name}`)).toBe(both);

        for (const mark of [", ", ",", "; ", ";", " / ", "/", " & ", "&"]) {
          expect(read(`${mark}${name}`)).toBe(both);
        }

        for (const rest of [` plus ${name}`, ` (${name})`, ` + ${name}`]) {
          expect(normalizeRaw(asRawLicense(`${stated}${rest}`))).toEqual(UNKNOWN);
        }
      }
    },
  );

  test("a name two registered exceptions share stands for neither", () => {
    expect(normalizeRaw(asRawLicense("GPL 2 with Autoconf exception generic"))).toEqual(UNKNOWN);
  });

  test.each(ALL_EXCEPTIONS)("the exact id %p names itself, in any case", (id) => {
    for (const spelled of [id, id.toLowerCase(), id.toUpperCase()]) {
      expect(widen(normalizeRaw(asRawLicense(`GPL-3.0-or-later with ${spelled}`)).expression)).toBe(
        `GPL-3.0-or-later WITH ${id}`,
      );
    }
  });

  test.each(ALL_EXCEPTIONS)(
    "%p is not attached by words that name a license and no exception",
    (id) => {
      const { words, version } = registeredExceptionTerms(id);
      const namesLicense = words.some((_, from) =>
        words.some((__, to) => {
          const run = words.slice(from, to + 1).join(" ");
          const { expression, imprecise } = normalizeRaw(asRawLicense(run));

          return expression !== null || imprecise === true;
        }),
      );
      const spoken = [words.join(" "), [...words, version ?? ""].join(" ").trim()];
      const forms = [...spoken, ...spoken.map((form) => form.replaceAll(" ", "-"))];

      for (const form of forms.filter((f) => !CANONICAL_EXCEPTION_ID.has(f))) {
        const { expression } = normalizeRaw(asRawLicense(`GPL-3.0-or-later with ${form}`));

        expect(widen(expression) === `GPL-3.0-or-later WITH ${id}` && namesLicense).toBe(false);
      }
    },
  );

  test.each([
    "Apache 2.0 with GPL 3 linking",
    "MIT with GPL CC",
    "LGPL 3 with Qt GPL",
    "GPL 2 with cryptsetup OpenSSL",
  ])("%p names a license after its with, not an exception", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "GPLv2 with Classpath Exception, version 2.0",
    "GPLv2 with Classpath Exception, 2.0",
    "GPLv2 with Classpath Exception (v2.0)",
    "GPLv2 with Classpath Exception (version 2.0)",
    "GPLv2 with Classpath Exception v. 2.0",
    "GPLv2 (with Classpath Exception (v2.0))",
    "(GPLv2 with Classpath Exception)",
    "GPLv2 (with Classpath Exception).",
  ])("%p sets the version of the Classpath exception or the whole phrase off", (raw) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(
      "GPL-2.0-only WITH Classpath-exception-2.0",
    );
  });

  test.each([
    "GPL 2 with Classpath Exception, version 3.0",
    "GPL 2 with Classpath Exception (v3.0)",
    "GPL 2 with Classpath Exception, version 3.0, CC0",
    "GPL 2 with Classpath Exception (v3.0), CC0",
    "GPL 2 with linking exception, 3.0",
    "GPL 2 with linking exception (v3)",
    "GPL 2 with linking exception, version 2",
  ])("%p states a version no exception of that name has", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each(ALL_EXCEPTIONS)("a version set off never completes the name %p", (id) => {
    const { words, version } = registeredExceptionTerms(id);

    for (const [at, word] of words.entries()) {
      const others = words.filter((_, other) => other !== at).join(" ");

      for (const rest of [`, ${word}`, ` (v${word})`, `, version ${word}`]) {
        const phrase = `${others} exception${rest}`;
        const { expression } = normalizeRaw(asRawLicense(`GPL 2 with ${phrase}`));

        expect(word === version || widen(expression) !== `GPL-2.0-only WITH ${id}`).toBe(true);
      }
    }
  });

  test.each([
    "GPLv2 with the GNU Classpath Exception",
    "GPLv2 with a Classpath exception",
    "GPLv2 with a GNU Classpath Exception",
    "GPLv2 with Classpath Exceptions",
    "GPLv2 with Classpath Exception version 2.0",
    "GPLv2 with Classpath Exception v2.0",
    "GPLv2 with Classpath 2.0 Exception",
    "GPLv2 with Classpath Exception.",
    "GPLv2 with Classpath Exception License",
    "GPLv2 (with Classpath Exception)",
  ])("%p names the Classpath exception and nothing more", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon("GPL-2.0-only WITH Classpath-exception-2.0"),
      source: "named",
    });
  });

  /** The label a mark makes of two texts: `a, b`, `a (b)`, or `a b` for a space. */
  const markedWith = (mark: string, first: string, second: string): string =>
    mark === "(" ? `${first} (${second})` : `${first}${mark.trim()} ${second}`;
  /** The marks that join two names, and those that do not. */
  const JOINING_MARKS = [",", ";", "/", "&"];
  const MARKS = [...JOINING_MARKS, ":", ".", " ", "("];

  test.each([...CANONICAL_EXCEPTION_ID.values()])(
    "the words of %p apart from each other do not name it",
    (id) => {
      const { words } = registeredExceptionTerms(id);
      const unversioned = id.toLowerCase().replace(/-\d+\.\d+(?=-|$)/, "");

      const phrases = words.slice(1).flatMap((_, at) => {
        const before = words.slice(0, at + 1).join(" ");
        const after = words.slice(at + 1).join(" ");

        return MARKS.flatMap((mark) => [
          markedWith(mark, `${before} exception`, after),
          markedWith(mark, `${after} exception`, before),
        ]);
      });

      for (const phrase of phrases.filter((p) => p.replaceAll(" ", "-") !== unversioned)) {
        expect(normalizeRaw(asRawLicense(`GPL 2 with ${phrase}`))).toEqual(UNKNOWN);
      }
    },
  );

  test.each([...CANONICAL_EXCEPTION_ID.values()])(
    "no license beside %p is hidden, whatever mark sets it apart",
    (id) => {
      const seconds = [...SECOND_LICENSES.map(([name]) => name), "GPL-3.0", "LGPL-3.0"];

      const statements = ["GPL 2", "Apache 2.0", "MIT", "GPL"].flatMap((license) =>
        ["", "a "].map((filler) => `${license} with ${filler}${id.replaceAll("-", " ")}`),
      );

      /** The two licenses joined, or unknown where one of them is no precise license. */
      const joined = (stated: string, second: string): NormalizeResult => {
        const licenses = [stated, second].map(
          (name) => normalizeRaw(asRawLicense(name)).expression,
        );

        return licenses.includes(null)
          ? UNKNOWN
          : { expression: canon(licenses.join(" AND ")), source: "named" };
      };

      for (const stated of statements) {
        for (const second of [...seconds, "OpenSSL", "Apache 2.0"]) {
          for (const mark of MARKS) {
            expect(normalizeRaw(asRawLicense(markedWith(mark, stated, second)))).toEqual(
              JOINING_MARKS.includes(mark) ? joined(stated, second) : UNKNOWN,
            );
          }
        }
      }
    },
  );

  test.each([
    [
      "GPL 2 with Classpath Exception, CC0",
      "CC0-1.0 AND GPL-2.0-only WITH Classpath-exception-2.0",
    ],
    [
      "GPL 2 with Classpath Exception; CC0",
      "CC0-1.0 AND GPL-2.0-only WITH Classpath-exception-2.0",
    ],
    [
      "GPL 2 with Classpath Exception / CC0",
      "CC0-1.0 AND GPL-2.0-only WITH Classpath-exception-2.0",
    ],
    ["GPL 2 w/ Classpath Exception, CC0", "CC0-1.0 AND GPL-2.0-only WITH Classpath-exception-2.0"],
    [
      "GPL 2 with Classpath Exception, 2.0, CC0",
      "CC0-1.0 AND GPL-2.0-only WITH Classpath-exception-2.0",
    ],
    [
      "GPL 2 with Classpath Exception (v2.0), CC0",
      "CC0-1.0 AND GPL-2.0-only WITH Classpath-exception-2.0",
    ],
  ])("%p keeps the license after the exception: %p", (raw, expected) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(expected);
  });

  test.each([
    "GPL-2.0 with linking exception, GPL-3.0",
    "GPL-2.0 with linking exception / GPL-3.0",
    "GPL-2.0 with linking exception & CC0",
    "GPL2 w/ CPE, CC0",
    "LGPL-2.1 with linking exception, GPL-3.0",
    "Apache-2.0 with linking exception; LGPL-3.0",
    "MIT with linking exception, GPL-3.0",
    "GPL-2.0 with linking exception (GPL-3.0)",
    "GPL-2.0 with linking exception. GPL-3.0",
    "GPL-2.0 with linking exception\nGPL-3.0",
    "GPL-2.0 with linking exception GPL-3.0",
    "GPL 2 with linking source exception, GPL 3",
    "GPL 2 with font exception, PS or PDF",
    "GPL 2 with cryptsetup exception, OpenSSL",
  ])("%p is a list, not the name of one exception", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "GPL with Classpath exception and CC0",
    "Apache License with GPL 3 dependencies",
    "BSD with GPL parts",
    "Apache 2.0 with GPL LLVM exception",
    "GPL 2 with MIT Classpath exception",
    "GPL 2 with Apache 2.0 Classpath exception",
    "GPL 2 with foo CC0 exception",
    "GPL 2 with [CC0] exception",
    "GPL 2 with foo\u200bCC0\u200bexception",
    "Apache 2.0 with [SSPL] exception",
    "GPL 2 with foo LicenseRef-Example exception",
    "GPL 2 with OpenSSL exception",
  ])("%p names a second license or family after its with, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "GPL 2 with Classpath Exception as published by the FSF",
    "GPL 2 with Classpath Exception 木兰",
    "GPL 2 with CC0 and Classpath exception",
    "Apache 2.0 with foo exception and SSPL-1.0",
    "Apache 2.0 with foo exception, GPL 3",
    "Apache 2.0 with GPL 3 dependencies",
  ])("%p says more than an exception, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test('"an" before the name of an exception adds nothing', () => {
    const { expression } = normalizeRaw(asRawLicense("GPL 2 with an OCaml LGPL linking exception"));

    expect(widen(expression)).toBe("GPL-2.0-only WITH OCaml-LGPL-linking-exception");
  });

  test.each([
    "GPL 2 with no Classpath exception",
    "GPL 2 with special Classpath exception",
    "GPL 2 with the special Classpath exception",
    "GPL 2 with a special Classpath exception",
    "GPL 2 with an Oracle Classpath exception",
    "GPL 2 with a the Classpath exception",
    "GPL 2 with any Classpath exception",
  ])("%p does not name the registered exception, so only the family is known", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      ...UNKNOWN,
      imprecise: true,
      impreciseFamily: "GPL",
    });
  });

  test("an exception behind a comma belongs to the license right before it", () => {
    expect(
      widen(
        normalizeRaw(asRawLicense("GPL-2.0 and LGPL-2.1, with Classpath exception")).expression,
      ),
    ).toBe("GPL-2.0-only AND LGPL-2.1-only WITH Classpath-exception-2.0");
  });
});

describe("normalizeRaw — text after a hedged family", () => {
  const UNKNOWN: NormalizeResult = { expression: null, source: "generator" };

  test.each([
    "BSD-style + CC0",
    "BSD-style plus CC0",
    "BSD-like (CC0)",
    "CC0 (BSD-like)",
    "BSD style SSPL-1.0",
    "CC0 BSD-like",
    "BSD (modified) CC0",
    "AMPAS BSD-Style License SSPL",
    "BSD-like [SSPL]",
    "BSD-style.SSPL",
    "BSD-like SSPL+",
    "BSD-like|SSPL",
    "BSD-like\u200bSSPL",
    "BSD-like\u00a0SSPL",
  ])("%p names a second license, so it is not the BSD family", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    ["GPL 2 or later (modified)", "GPL"],
    ["GPL-style, version 2", "GPL"],
    ["BSD-style (see LICENSE)", "BSD"],
    ["BSD-like (BSD-3-Clause)", "BSD"],
    ["Affero General Public License v3 (modified)", "AGPL"],
    ["GNU Lesser General Public License v3 (modified)", "LGPL"],
    ["AMPAS BSD-Style License", "BSD"],
  ] as const)("%p names no other license than the %p family", (raw, family) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      ...UNKNOWN,
      imprecise: true,
      impreciseFamily: family,
    });
  });
});

describe("normalizeRaw — joined license names", () => {
  const UNKNOWN: NormalizeResult = { expression: null, source: "generator" };

  test.each([
    ["MIT and Apache 2.0", "Apache-2.0 AND MIT"],
    ["Apache 2.0 and MIT", "Apache-2.0 AND MIT"],
    ["MIT AND Apache 2.0", "Apache-2.0 AND MIT"],
    ["MIT\tand\nApache 2.0", "Apache-2.0 AND MIT"],
    ["License :: OSI Approved :: MIT License and Apache 2.0", "Apache-2.0 AND MIT"],
    ["GPLv2+ and LGPLv2+", "GPL-2.0-or-later AND LGPL-2.0-or-later"],
    ["GPL 2 or GPL 3", "GPL-2.0-only OR GPL-3.0-only"],
    ["MIT License or Apache License 2.0", "Apache-2.0 OR MIT"],
    ["MIT or BSD 3-Clause or Apache 2.0", "Apache-2.0 OR BSD-3-Clause OR MIT"],
    ["zlib and Boost", "BSL-1.0 AND Zlib"],
    ["zlib and libpng", "Libpng AND Zlib"],
    ["Zlib and Libpng License and MIT", "MIT AND Zlib"],
    ["MIT and Zlib and Libpng License", "MIT AND Zlib"],
    ["GPL 2 or later and MIT", "GPL-2.0-or-later AND MIT"],
    ["MIT or GPL 2 or later", "GPL-2.0-or-later OR MIT"],
    ["(MIT and Apache 2.0)", "Apache-2.0 AND MIT"],
    ["(MIT) or (Apache 2.0)", "Apache-2.0 OR MIT"],
    ["MIT and CMU License", "MIT AND MIT-CMU"],
    ["GPL 2 and LGPL 2.1 (or later)", "GPL-2.0-only AND LGPL-2.1-or-later"],
    ["MIT, and Apache 2.0", "Apache-2.0 AND MIT"],
    ["MIT, or Apache 2.0", "Apache-2.0 OR MIT"],
    ["MIT, CMU, and ISC License", "ISC AND MIT AND MIT-CMU"],
    ["MIT and Apache License, Version 2.0", "Apache-2.0 AND MIT"],
    ["MIT/X11 or Apache 2.0", "Apache-2.0 OR X11"],
    ["MIT or https://www.apache.org/licenses/LICENSE-2.0", "Apache-2.0 OR MIT"],
    [
      "Eclipse Public License 2.0 or GNU General Public License, version 2 with the GNU Classpath Exception",
      "EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0",
    ],
    [
      "https://licenses.nuget.org/MIT%20OR%20Apache-2.0 and BSD 3-Clause",
      "(Apache-2.0 OR MIT) AND BSD-3-Clause",
    ],
  ])("%p is %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    ["MIT and X11", "MIT AND X11"],
    ["MIT or MIT", "MIT"],
  ])("%p already is the SPDX expression %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "generator",
    });
  });

  test.each([
    ["Common Development and Distribution License 1.0", "CDDL-1.0"],
    ["Historical Permission Notice and Disclaimer", "HPND"],
    ["BSD with attribution and HPND disclaimer", "BSD-Attribution-HPND-disclaimer"],
    ["Boost Software License 1.0", "BSL-1.0"],
    ["GPL 2 or later", "GPL-2.0-or-later"],
    ["GPL v2 or any later version", "GPL-2.0-or-later"],
  ])("%p is the one license %p", (raw, expected) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(expected);
  });

  test('"GNU Library or Lesser General Public License (LGPL)" stays the LGPL family', () => {
    expect(
      normalizeRaw(asRawLicense("GNU Library or Lesser General Public License (LGPL)")),
    ).toEqual({ ...UNKNOWN, imprecise: true, impreciseFamily: "LGPL" });
  });

  test.each([
    "Common Development and Distribution License",
    "Creative Commons Attribution Non Commercial Share Alike 4.0",
    "LGPL 2.1 or (at your option) any later version",
    "GPL 2 or 3",
    "GPL 2 or newer",
  ])("%p names no single license and no two", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "Public Domain and MIT",
    "Artistic or GPL",
    "MIT-like and BSD-3-Clause",
    "MIT or Apache 2.0 for non-commercial use only",
    "MIT and proprietary",
    "MIT or see LICENSE",
    "MIT (X11 and ISC License)",
  ])("%p has a part that is no precise license, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "MIT and Apache 2.0 or GPL 2",
    "MIT, Apache 2.0 or GPL 2",
    "MIT, BSD-3-Clause, or Apache 2.0",
    "MIT/Apache-2.0 or GPL 2",
    "MIT or GPL 2, Apache 2.0",
    "MIT or ISC, Apache 2.0",
    "MIT -or- Apache License 2.0, ISC",
    "MIT or Apache-2.0 & GPL 2",
    "MIT and/or Apache 2.0",
    "MIT and / or Apache 2.0",
    "GPL-3.0 and MIT or MIT/Apache-2.0",
    "MIT/Apache-2.0 or MIT and GPL-3.0",
    "CC0/ISC or ISC",
    "ISC or ISC/CC0",
    "MIT or MIT/ISC",
    "(GPL-3.0 and MIT or MIT)/ISC",
    "(MIT)or(MIT), ISC",
    "ISC/GPL-3.0 and MIT or MIT (MIT License)",
    "GPL-3.0 and MIT or MIT (MIT License)/ISC",
    "ISC/GPL-3.0 and MIT or MIT",
    "GPL-3.0 and MIT or MIT/ISC",
    "ISC, GPL-3.0 AND MIT OR MIT",
    "ISC/(GPL-3.0 and MIT or MIT)",
    "ISC/MIT or MIT (MIT License)",
    "ISC/MIT License (MIT or MIT)",
    "ISC/MIT License (GPL-3.0 and MIT or MIT)",
    "ISC/MIT or MIT: https://opensource.org/licenses/MIT",
    "GPL-3.0 and MIT or MIT (MIT License)",
    "GPL-3.0 and MIT or MIT <https://opensource.org/licenses/MIT>",
    "MIT and GPL-2.0 or GPL-2.0 with the Classpath exception",
    "ISC/GPL-2.0 or GPL-2.0 with the Classpath exception",
  ])("%p says both that all apply and that one is chosen, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    ["MIT/Apache-2.0", "Apache-2.0 AND MIT"],
    ["MIT, Apache-2.0", "Apache-2.0 AND MIT"],
    ["MIT,Apache-2.0", "Apache-2.0 AND MIT"],
    ["MIT; Apache 2.0", "Apache-2.0 AND MIT"],
    ["MIT & Apache 2.0", "Apache-2.0 AND MIT"],
    ["MIT&Apache-2.0", "Apache-2.0 AND MIT"],
    ["Apache 2.0 / MIT", "Apache-2.0 AND MIT"],
    ["(MIT, Apache 2.0)", "Apache-2.0 AND MIT"],
    ["License :: MIT, Apache 2.0", "Apache-2.0 AND MIT"],
    ["MIT, X11", "MIT AND X11"],
    ["MIT, CMU", "MIT AND MIT-CMU"],
    ["Unlicense/MIT", "MIT AND Unlicense"],
    ["GPLv2+ / LGPLv2+", "GPL-2.0-or-later AND LGPL-2.0-or-later"],
    ["MPL 1.1/GPL 2.0/LGPL 2.1", "GPL-2.0-only AND LGPL-2.1-only AND MPL-1.1"],
    ["MIT, BSD-3-Clause and Apache 2.0", "Apache-2.0 AND BSD-3-Clause AND MIT"],
    ["MIT, 3-clause BSD", "BSD-3-Clause AND MIT"],
    ["Apache 2.0, 3-clause BSD", "Apache-2.0 AND BSD-3-Clause"],
    ["MIT, 0BSD", "0BSD AND MIT"],
    ["Apache License, Version 2.0, MIT License", "Apache-2.0 AND MIT"],
    ["MIT, LaTeX Project Public License, v1.3c", "LPPL-1.3c AND MIT"],
    ["MIT, https://www.apache.org/licenses/LICENSE-2.0", "Apache-2.0 AND MIT"],
    ["https://opensource.org/licenses/MIT, Apache 2.0", "Apache-2.0 AND MIT"],
    ["https://opensource.org/licenses/MIT; https://spdx.org/licenses/ISC", "ISC AND MIT"],
  ])("a mark between two names says both apply: %p is %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    ["MIT/X11, BSD-3-Clause", "BSD-3-Clause AND X11"],
    ["GPL 2 or later, MIT", "GPL-2.0-or-later AND MIT"],
    ["MIT, GPL 2 or later", "GPL-2.0-or-later AND MIT"],
    ["GPL v2 or any later version & MIT", "GPL-2.0-or-later AND MIT"],
    ["Zlib and Libpng License, MIT", "MIT AND Zlib"],
    ["MIT/X11 & Apache 2.0", "Apache-2.0 AND X11"],
    ["zlib/libpng License; MIT", "MIT AND Zlib"],
    ["Apache-2.0/MIT/X11", "Apache-2.0 AND X11"],
    ["MIT/X11/Apache-2.0", "Apache-2.0 AND X11"],
    ["Zlib and Libpng License/CC0", "CC0-1.0 AND Zlib"],
    ["CC0, Zlib, and Libpng License", "CC0-1.0 AND Zlib"],
    ["MIT, BSD-3-Clause, and Apache 2.0", "Apache-2.0 AND BSD-3-Clause AND MIT"],
    ["CC0/Zlib and Libpng License", "CC0-1.0 AND Zlib"],
    ["MIT/Zlib and Libpng License/CC0", "CC0-1.0 AND MIT AND Zlib"],
    ["GPL 2 or later/MIT", "GPL-2.0-or-later AND MIT"],
    ["MIT/X11 or MIT", "MIT OR X11"],
    ["X11/MIT or MIT", "MIT OR X11"],
    ["MIT or X11/MIT", "MIT OR X11"],
    ["MIT/X11 and ISC", "ISC AND X11"],
    ["ISC and zlib/libpng and MIT", "ISC AND MIT AND Zlib"],
    ["MIT/GPL 2 or later", "GPL-2.0-or-later AND MIT"],
  ])("a listed name with a connective stays whole beside any other: %p is %p", (raw, expected) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(expected);
  });

  test.each([
    "Unicode/ICU License",
    "CDDL/GPLv2+CE",
    "CDDL v1.1 / GPL v2 dual license",
    "Public Domain, MIT",
    "Dual MIT/GPL",
    "MIT/ISC-like",
    "MIT, UNLICENSED",
    "MIT, see LICENSE",
    "MIT/Apache-2.0 for non-commercial use only",
    "Apache-2.0 (MIT, ISC)",
    "MIT (see a/b)",
    "MIT &amp; Apache 2.0",
  ])("%p has a part that is no precise license on its own, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "CC-BY-SA 3.0/4.0",
    "GPL 2/3",
    "GPL 2, 3",
    "GPL-2.0/3.0",
    "BSD-2/3-Clause",
    "N/A",
    "MIT, N/A",
    "https://example.com/MIT/ISC",
    "https://opensource.org/licenses/MIT/ISC",
    "https://opensource.org/licenses/MIT,ISC",
    "https://opensource.org/licenses/MIT;https://opensource.org/licenses/ISC",
  ])("the mark in %p stands inside a version, an abbreviation or an address", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each(["MIT + Apache 2.0", "MIT+Apache-2.0", "MIT | Apache 2.0", "MIT: Apache 2.0"])(
    "%p has a mark that joins no names, so it is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
    },
  );

  test.each([
    "MIT OR (Apache-2.0",
    "(MIT and Apache 2.0",
    "MIT and Apache 2.0)",
    "(MIT and Apache 2.0) and (CC0",
  ])("%p leaves a parenthesis open, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    "and",
    "or",
    "MIT and",
    "and MIT",
    "MIT and and Apache 2.0",
    "/",
    ",",
    "& MIT",
    "/MIT",
    "MIT,, Apache 2.0",
    "MIT // Apache 2.0",
    "MIT, / Apache 2.0",
    "MIT & and Apache 2.0",
    "MIT, Apache 2.0,",
  ])("%p lacks a name beside a connective, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  describe("a license on both sides hides no other license and no other kind of connective", () => {
    const names = ["MIT", "ISC", "CC0", "ISC License", "Apache 2.0", "GPL 2 or later"];
    const marks = [", ", "; ", "/", " & ", " and ", ", and "];
    const connectives = [
      ...marks.map((text) => ({ text, operator: "AND" })),
      ...[" or ", ", or "].map((text) => ({ text, operator: "OR" })),
    ];
    const idOf = new Map(names.map((name) => [name, normalizeRaw(asRawLicense(name)).expression!]));

    test.each(names.flatMap((a) => names.map((b) => [a, b] as const)))("%s and %s", (a, b) => {
      const wrong = connectives.flatMap((first) =>
        connectives.flatMap((second) =>
          [
            [a, b, a],
            [a, b, b],
            [b, b, a],
          ].flatMap((parts) => {
            const label = [parts[0], first.text, parts[1], second.text, parts[2]].join("");
            const ids = parts.map((name) => idOf.get(name!)!);
            const expected =
              first.operator === second.operator
                ? canonicalizeExpression(asRawLicense(ids.join(` ${first.operator} `)))
                : null;
            const { expression, source } = normalizeRaw(asRawLicense(label));
            // SPDX itself says how `MIT and ISC or MIT` groups.
            const isExpression = expression !== null && source === "generator";

            return expression ===
              (isExpression ? canonicalizeExpression(asRawLicense(label)) : expected)
              ? []
              : [{ label, expression }];
          }),
        ),
      );

      expect(wrong).toEqual([]);
    });
  });

  test.each([
    ["MIT or MIT (MIT License)", "MIT"],
    ["ISC and MIT and MIT (MIT License)", "ISC AND MIT"],
    ["MIT OR ISC (ISC OR MIT)", "ISC OR MIT"],
    ["CC0 or MIT OR ISC (ISC OR MIT)", "CC0-1.0 OR ISC OR MIT"],
    [
      "GPL-2.0 or GPL-2.0 with the Classpath exception",
      "GPL-2.0-only OR GPL-2.0-only WITH Classpath-exception-2.0",
    ],
  ])(
    "an expression beside a second name or an exception keeps its operators: %p is %p",
    (raw, id) => {
      expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(id);
    },
  );

  test("a valid SPDX expression that mixes both words is grouped as SPDX says", () => {
    expect(widen(normalizeRaw(asRawLicense("MIT and ISC or MIT")).expression)).toBe("MIT");
  });

  test.each(["/", ", ", "; ", " & ", " and ", " or "])(
    "no license of an expression is hidden beside another name after %p",
    (by) => {
      const words = [" and ", " or ", " AND ", " OR "];
      const groups = [
        ["MIT", "MIT"],
        ["GPL-3.0", "MIT", "MIT"],
        ["MIT", "GPL-3.0", "MIT"],
        ["MIT", "MIT", "GPL-3.0"],
      ].flatMap(([first, ...rest]) =>
        rest.reduce<string[]>(
          (texts, id) => texts.flatMap((text) => words.map((word) => `${text}${word}${id}`)),
          [first!],
        ),
      );
      const parts = groups.flatMap((group) => [
        group,
        `(${group})`,
        `${group} (MIT License)`,
        `MIT License (${group})`,
        `${group}: https://opensource.org/licenses/MIT`,
        `${group} with the Classpath exception`,
      ]);
      const labels = parts.flatMap((part) => [
        part,
        `ISC License${by}${part}`,
        `${part}${by}ISC License`,
        `ISC${by}${part}`,
        `${part}${by}ISC`,
      ]);
      const hidden = labels.filter((label) => {
        const { expression, source } = normalizeRaw(asRawLicense(label));

        return (
          expression !== null &&
          source !== "generator" &&
          ["GPL-3.0", "ISC", "MIT"].some((id) => label.includes(id) && !expression.includes(id))
        );
      });

      expect(labels.length).toBeGreaterThan(1_500);
      expect(hidden).toEqual([]);
    },
  );

  test.each([
    "MIT, GPL-2.0, ...",
    "MIT, Apache-2.0...",
    "MIT/Apache-2.0...",
    "MIT, Apache-2.0, etc.",
    "MIT, Apache-2.0…",
    "MIT, …",
    "MIT, Apache-2.0, . . .",
    "MIT, ..., ISC",
    "MIT and Apache-2.0 ...",
    "MIT or Apache 2.0...",
    "(MIT, Apache-2.0, ...)",
  ])("%p is a list cut off, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test.each([
    ["MIT...", "MIT"],
    ["MIT ...", "MIT"],
    ["MIT, ...", "MIT"],
    ["Apache License 2.0...", "Apache-2.0"],
    ["MIT/X11...", "X11"],
    ["MIT…", null],
  ])("dots after the single name %p leave its reading, %p", (raw, expected) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(expected);
  });

  test("an exception after a list belongs to the last license", () => {
    expect(
      widen(normalizeRaw(asRawLicense("GPL 2, LGPL 2.1 with Classpath exception")).expression),
    ).toBe("GPL-2.0-only AND LGPL-2.1-only WITH Classpath-exception-2.0");
  });

  test("a label of eight names is read when they have sixteen parts, not when seventeen", () => {
    const threeParts =
      "Historical Permission Notice and Disclaimer - University of California, US export warning";
    const joined = (twoParts: number, others: readonly string[]): NormalizeResult =>
      normalizeRaw(
        asRawLicense(
          [...Array<string>(twoParts).fill("Zlib and Libpng License"), ...others].join("/"),
        ),
      );

    expect(widen(joined(6, ["MIT", threeParts]).expression)).toBe(
      "HPND-UC-export-US AND MIT AND Zlib",
    );
    expect(joined(7, [threeParts])).toEqual(UNKNOWN);
  });

  test.each([" and ", ", ", "/", "; ", " & "])(
    "eight names joined by %p are read, nine not",
    (by) => {
      const joined = (count: number): NormalizeResult =>
        normalizeRaw(asRawLicense(Array<string>(count).fill("MIT License").join(by)));

      expect(joined(8)).toEqual({ expression: canon("MIT"), source: "named" });
      expect(joined(9)).toEqual(UNKNOWN);
    },
  );

  test("a listed name that holds connectives counts as one of the eight", () => {
    const joined = (count: number): NormalizeResult =>
      normalizeRaw(
        asRawLicense(["CC0", ...Array<string>(count).fill("Zlib and Libpng License")].join("/")),
      );

    expect(widen(joined(7).expression)).toBe("CC0-1.0 AND Zlib");
    expect(joined(8)).toEqual(UNKNOWN);
  });

  test("eight names is the bound however they are joined", () => {
    const four = "MIT, ISC, Zlib, X11";

    expect(normalizeRaw(asRawLicense(`${four} and ${four}`)).expression).not.toBeNull();
    expect(normalizeRaw(asRawLicense(`${four} and ${four}/CC0`))).toEqual(UNKNOWN);
  });
});

describe("normalizeRaw — a family among joined names", () => {
  const UNKNOWN: NormalizeResult = { expression: null, source: "generator" };

  test.each<[string, string | null, LicenseFamily[]]>([
    ["BSD-style and SSPL-1.0", "SSPL-1.0", ["BSD"]],
    ["BSD-style, SSPL-1.0", "SSPL-1.0", ["BSD"]],
    ["BSD-style; CC0", "CC0-1.0", ["BSD"]],
    ["BSD-style/SSPL-1.0", "SSPL-1.0", ["BSD"]],
    ["BSD-style & CC0", "CC0-1.0", ["BSD"]],
    ["MIT and BSD", "MIT", ["BSD"]],
    ["(MIT and BSD)", "MIT", ["BSD"]],
    ["License :: OSI Approved :: BSD License, MIT", "MIT", ["BSD"]],
    ["MIT/BSD", "MIT", ["BSD"]],
    ["MIT/GPL", "MIT", ["GPL"]],
    ["LGPL/MIT", "MIT", ["LGPL"]],
    ["ISC/BSD License", "ISC", ["BSD"]],
    ["Intel, BSD", "Intel", ["BSD"]],
    ["MIT, BSD, (3)", "MIT", ["BSD"]],
    ["MIT, BSD, and Apache 2.0", "Apache-2.0 AND MIT", ["BSD"]],
    ["GNU Library or Lesser General Public License, MIT", "MIT", ["LGPL"]],
    ["GPL-3.0 and GPL", "GPL-3.0-only", ["GPL"]],
    ["BSD and GPL", null, ["BSD", "GPL"]],
    ["GPL, LGPL, BSD and GPL", null, ["BSD", "GPL", "LGPL"]],
  ])("%p states %p and the families %p", (raw, expression, families) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      ...UNKNOWN,
      combination: { expression: expression === null ? null : canon(expression), families },
    });
  });

  test("one family stated twice is that family", () => {
    expect(normalizeRaw(asRawLicense("BSD and BSD License"))).toEqual({
      ...UNKNOWN,
      imprecise: true,
      impreciseFamily: "BSD",
    });
  });

  test.each([
    "MIT and BSD or GPL",
    "MIT or BSD, GPL",
    "MIT and/or BSD",
    "BSD or GPL",
    "BSD,, MIT",
    "MIT, BSD, ...",
    "(MIT and BSD) and (GPL",
    "BSD with GPL parts",
    "BSD + MIT",
  ])("%p stays unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test("a family counts as one of the eight names", () => {
    const joined = (count: number): NormalizeResult =>
      normalizeRaw(asRawLicense(["MIT", ...Array<string>(count).fill("BSD")].join(", ")));

    expect(joined(7).combination?.families).toEqual(["BSD"]);
    expect(joined(8)).toEqual(UNKNOWN);
  });
});

describe("normalizeRaw — a family offered as a choice", () => {
  const UNKNOWN: NormalizeResult = { expression: null, source: "generator" };

  test.each<[string, string, LicenseFamily[]]>([
    ["BSD or Apache License, Version 2.0", "Apache-2.0", ["BSD"]],
    ["Apache-2.0 OR BSD", "Apache-2.0", ["BSD"]],
    ["(MIT or GPL)", "MIT", ["GPL"]],
    ["License :: OSI Approved :: MIT, or BSD License", "MIT", ["BSD"]],
    ["BSD-style or CC0", "CC0-1.0", ["BSD"]],
    ["MIT or GPL or ISC or BSD or BSD License", "ISC OR MIT", ["BSD", "GPL"]],
    ["GPL-3.0 or GPL", "GPL-3.0-only", ["GPL"]],
  ])("%p is %p with the alternatives %p", (raw, expression, alternativeFamilies) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expression),
      source: "named",
      alternativeFamilies,
    });
  });

  test.each([
    "BSD or GPL",
    "BSD or BSD License",
    "BSD or Custom License",
    "MIT or BSD and ISC",
    "MIT/BSD or ISC",
    "MIT and/or BSD",
    "MIT AND ISC or BSD",
    "MIT or BSD with GPL",
    "MIT or BSD, ...",
    "MIT or GPL 2 with linking exception",
  ])("%p stays unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });
});

describe("normalizeRaw — a license name after with", () => {
  const UNKNOWN: NormalizeResult = { expression: null, source: "generator" };

  test.each<[string, string | null, LicenseFamily[]]>([
    ["Apache 2.0 with GPL", "Apache-2.0", ["GPL"]],
    ["Apache 2.0 with AGPL", "Apache-2.0", ["AGPL"]],
    ["(Apache 2.0 with GPL)", "Apache-2.0", ["GPL"]],
    ["Apache 2.0 (with GPL)", "Apache-2.0", ["GPL"]],
    ["Apache 2.0, with GPL", "Apache-2.0", ["GPL"]],
    ["Apache 2.0 w/ GPL", "Apache-2.0", ["GPL"]],
    ["License :: OSI Approved :: Apache 2.0 with GPL.", "Apache-2.0", ["GPL"]],
    ["BSD 3-Clause with GPL", "BSD-3-Clause", ["GPL"]],
    ["BSD-style with CC0", "CC0-1.0", ["BSD"]],
    ["GPL with BSD License", null, ["BSD", "GPL"]],
    ["MIT with a BSD-style License", "MIT", ["BSD"]],
    ["MIT and Apache 2.0 with GPL", "Apache-2.0 AND MIT", ["GPL"]],
    ["MIT/BSD with GPL-3.0", "GPL-3.0-only AND MIT", ["BSD"]],
  ])("%p states %p and the families %p", (raw, expression, families) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      ...UNKNOWN,
      combination: { expression: expression === null ? null : canon(expression), families },
    });
  });

  test.each([
    ["GPL 2 with CC0", "CC0-1.0 AND GPL-2.0-only"],
    ["LGPL-2.1 with QPL-1.0-INRIA-2004", "LGPL-2.1-only AND QPL-1.0-INRIA-2004"],
    ["MIT with the Apache License, Version 2.0", "Apache-2.0 AND MIT"],
    ["MIT with MIT/X11", "MIT AND X11"],
  ])("%p states both licenses: %p", (raw, expression) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expression),
      source: "named",
    });
  });

  test.each([
    "MIT with GPL or Apache",
    "MIT with MIT OR Apache-2.0",
    "MIT with GPL and Apache",
    "MIT or ISC with GPL",
    "MIT OR ISC with GPL",
    "MIT with GPL, see LICENSE",
    "MIT with GPL, ISC",
    "MIT with GPL with BSD",
    "MIT with GPL...",
    "MIT with",
    "with GPL",
    "Custom License with GPL",
    "MIT with Custom License",
    "MIT with GPL parts",
    "GPL with BSD-style parts",
    "GPL with Classpath exception with MIT",
    "MIT with GPL exception",
  ])("%p stays unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual(UNKNOWN);
  });

  test("the name after with counts as one of the eight names", () => {
    const joined = (count: number): NormalizeResult =>
      normalizeRaw(asRawLicense(`${Array<string>(count).fill("MIT").join(", ")} with BSD`));

    expect(joined(7).combination?.families).toEqual(["BSD"]);
    expect(joined(8)).toEqual(UNKNOWN);
  });
});

describe("normalizeRaw — a web address", () => {
  test.each([
    ["https://spdx.org/licenses/MIT", "MIT"],
    ["https://spdx.org/licenses/MIT.html", "MIT"],
    ["https://spdx.org/licenses/Apache-2.0.json", "Apache-2.0"],
    ["spdx-license-identifier: https://spdx.org/licenses/ISC.txt", "ISC"],
    ["https://opensource.org/licenses/MIT", "MIT"],
    ["http://www.opensource.org/licenses/bsd-3-clause/", "BSD-3-Clause"],
    ["https://opensource.org/licenses/GPL-2.0", "GPL-2.0-only"],
    ["https://licenses.nuget.org/MIT", "MIT"],
    ["https://licenses.nuget.org/MIT%20OR%20Apache-2.0", "Apache-2.0 OR MIT"],
    ["https://licenses.nuget.org/GPL-2.0%2B", "GPL-2.0-or-later"],
    ["https://opensource.org/license/mit/", "MIT"],
    ["http://opensource.org/license/mit", "MIT"],
    ["https://opensource.org/license/BSD-3-Clause", "BSD-3-Clause"],
  ])("%p carries the license %p in its path", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    ["HTTPS://WWW.Apache.org/licenses/LICENSE-2.0.html", "Apache-2.0"],
    ["https://www.apache.org/licenses/LICENSE-2.0.txt", "Apache-2.0"],
    ["https://apache.org/licenses/LICENSE-2.0/", "Apache-2.0"],
    ["https://eclipse.org/legal/epl-v10.html", "EPL-1.0"],
    ["http://www.eclipse.org/legal/epl-v20", "EPL-2.0"],
    ["https://creativecommons.org/licenses/by/4.0/", "CC-BY-4.0"],
    ["http://creativecommons.org/licenses/by/4.0", "CC-BY-4.0"],
    ["http://www.creativecommons.org/licenses/by-nc-sa/3.0/", "CC-BY-NC-SA-3.0"],
    ["https://creativecommons.org/publicdomain/zero/1.0", "CC0-1.0"],
    ["https://creativecommons.org/publicdomain/zero/1.0/legalcode", "CC0-1.0"],
  ])("%p is a page the license's publisher keeps for %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    "https://www.isc.org/licenses/",
    "https://www.openssl.org/source/license.html",
    "https://fedoraproject.org/wiki/Licensing/MIT",
    "https://www.elastic.co/licensing/elastic-license",
    "http://svnkit.com/license.html",
    "http://www.cecill.info/licences/Licence_CeCILL_V2.1-en.txt",
    "http://creativecommons.org/licenses/publicdomain",
  ])("%p is a page that can change or cover several licenses, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
  });

  test.each([
    "https://www-apache.org/licenses/LICENSE-2.0",
    "https://creativecommons-org/licenses/by/4.0",
    "https://creativecommons.org/licenses/by,sa/4.0",
    "https://creativecommons.org/licenses/by/4.0.0",
    "https://creativecommons.org/licenses/by/v4.0",
    "https://mit",
    "https://mit/license",
  ])("the address %p only resembles a listed one, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
  });

  test.each([
    "https://www.gnu.org/licenses/old-licenses/gpl-2.0-standalone.html",
    "https://www.mozilla.org/MPL/2.0/",
    "https://spdx.org/licenses/Net-SNMP",
    "https://spdx.org/licenses/LicenseRef-Example",
    "https://spdx.org/licenses/",
    "https://spdx.org/licenses/MIT/terms",
    "https://opensource.org/licenses/mit-license.php",
    "https://opensource.org/license/apache-2-0",
    "https://spdx.org/licenses/(MIT)",
    "https://licenses.nuget.org/MIT%2",
    "https://licenses.nuget.org/MIT%20OR%20Example",
    "https://opensource.org.example.com/licenses/MIT",
    "https://example.com/licenses/MIT",
    "https://example.com/LICENSE",
    "https://raw.githubusercontent.com/example/example/main/MIT",
    "https://example.com/?url=https://spdx.org/licenses/MIT",
  ])("%p settles no license, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
  });
});

describe("normalizeRaw — a published license name", () => {
  test.each([
    ["AFLv2.1", ["v2.1"]],
    ["bsl1.0", ["v1"]],
    ["MIT/X11", ["mit"]],
    ["GPL version 3 or greater", ["gpl", "v3", "or-later"]],
  ])("%p states the terms %p", (label, terms) => {
    expect([...statedTerms(label)]).toEqual(terms);
  });

  test.each([
    ["MIT No Attribution", "MIT-0"],
    ["BSD Zero Clause License", "0BSD"],
    ["Eclipse Public License 2.0", "EPL-2.0"],
    ["Eclipse Public License - v 2.0", "EPL-2.0"],
    ["GNU General Public License v2.0 or later", "GPL-2.0-or-later"],
    ["GNU General Public License v3.0", "GPL-3.0-only"],
    ["GNU General Public License, Version 3", "GPL-3.0-only"],
    ["GPL 3.0", "GPL-3.0-only"],
    ["GNU GPL 2+", "GPL-2.0-or-later"],
    ["GNU GPL v3", "GPL-3.0-only"],
    ["GNU AGPL v3", "AGPL-3.0-only"],
    ["GNU LGPL v2", "LGPL-2.0-only"],
    ["GNU LGPL v2.1", "LGPL-2.1-only"],
    ["GPL 3", "GPL-3.0-only"],
    ["GPL-3", "GPL-3.0-only"],
    ["GPLv3", "GPL-3.0-only"],
    ["GPL3", "GPL-3.0-only"],
    ["GPLv2+", "GPL-2.0-or-later"],
    ["LGPLv2.1", "LGPL-2.1-only"],
    ["Python Software Foundation License v2", "PSF-2.0"],
    ["Python Software Foundation License 2.0", "PSF-2.0"],
    ["GNU Lesser General Public License v2.1 only", "LGPL-2.1-only"],
    ["Apache License 2.0", "Apache-2.0"],
    ["Apache Licence, Version 2.0", "Apache-2.0"],
    ["The MIT License", "MIT"],
    ["BSD 3-Clause License", "BSD-3-Clause"],
    ["CC BY-SA 4.0", "CC-BY-SA-4.0"],
    ["Creative Commons Attribution Non Commercial 4.0 International", "CC-BY-NC-4.0"],
  ])("%p is a name of %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    ["License :: OSI Approved :: MIT License", "MIT"],
    ["License :: OSI Approved :: GNU Affero General Public License v3", "AGPL-3.0-only"],
    ["License :: The Unlicense (Unlicense)", "Unlicense"],
    ["license: MIT", "MIT"],
    ["license=MIT", "MIT"],
    ['license = "Apache-2.0"', "Apache-2.0"],
    ["SPDX-License-Identifier: MIT OR Apache-2.0", "Apache-2.0 OR MIT"],
  ])("the registry key in %p is not part of the name %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test("a registry key does not hide what follows it", () => {
    const family = normalizeRaw(asRawLicense("License :: OSI Approved :: BSD License"));

    expect(family.impreciseFamily).toBe("BSD");

    for (const raw of [
      "License: UNLICENSED",
      "license=>=2",
      "License :: Other/Proprietary License",
    ]) {
      expect(normalizeRaw(asRawLicense(raw)).expression).toBeNull();
    }
  });

  test.each(["license:", "License :: OSI Approved ::", "SPDX-License-Identifier:"])(
    "the registry key %p with nothing after it is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
    },
  );

  test.each([
    ["MIT License (MIT)", "MIT"],
    ["The MIT License (MIT)", "MIT"],
    ["Mozilla Public License 2.0 (MPL 2.0)", "MPL-2.0"],
    ["GNU General Public License v3 (GPLv3)", "GPL-3.0-only"],
    ["GNU General Public License v3 or later (GPLv3+)", "GPL-3.0-or-later"],
    ["License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)", "LGPL-3.0-only"],
    ["Microsoft Reciprocal License (MS-RL)", "MS-RL"],
  ])("%p names %p twice", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each(["MIT (CMU)", "X11 (ISC)", "HPND (DOC)", "Apache License 2.0 (MIT)"])(
    "%p names two licenses, so it is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
    },
  );

  test.each([
    ["GPL 2.0 (or later)", "GPL-2.0-or-later"],
    ["GPL (version 2.0 or later)", "GPL-2.0-or-later"],
    ["GPL (v2 or any later version)", "GPL-2.0-or-later"],
    ["LGPL (v2.1 or any later version)", "LGPL-2.1-or-later"],
    ["GPL 2.0 (+)", "GPL-2.0-or-later"],
    ["LGPL 2.1 (+)", "LGPL-2.1-or-later"],
    ["GPL (2+)", "GPL-2.0-or-later"],
    ["GPL (2)", "GPL-2.0-only"],
    ["GNU General Public License v2.0 (only)", "GPL-2.0-only"],
    ["BSD (3 clause)", "BSD-3-Clause"],
    ["BSD (3-Clause)", "BSD-3-Clause"],
    ["License :: OSI Approved :: GPL (2)", "GPL-2.0-only"],
  ])(
    "the parenthetical in %p only qualifies the name, so it is read with it: %p",
    (raw, expected) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({
        expression: canon(expected),
        source: "named",
      });
    },
  );

  test.each([
    ["GPL v2 or any later version", "GPL-2.0-or-later"],
    ["GPL 2 or any later version", "GPL-2.0-or-later"],
    ["GNU General Public License v2 or any later version", "GPL-2.0-or-later"],
    ["GNU General Public License version 2 or any later version", "GPL-2.0-or-later"],
    ["GPL 2.0 +", "GPL-2.0-or-later"],
    ["GPL v2 or later", "GPL-2.0-or-later"],
    ["GPL 2.0 or later", "GPL-2.0-or-later"],
    ["GPL 2.0+", "GPL-2.0-or-later"],
    ["GPLv2+", "GPL-2.0-or-later"],
    ["MIT +no-false-attribs", "MITNFA"],
  ])("%p is looked up as %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test.each([
    "Apache 2.0 + MIT",
    "CDDL + GPLv2 with classpath exception",
    "GPL 2 + MIT",
    "GPL 2 or (at your option) any later version",
  ])("%p stays unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
  });

  test.each(["MIT (-)", "MIT ()", "GPL (2 or MIT)", "Apache License 2.0 (3)"])(
    "the parenthetical in %p is no qualifier of a listed name, so no lookup finds one",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw)).source).not.toBe("named");
    },
  );

  test.each([
    ["GNU General Public License (GPL)", "GPL"],
    ["GNU GPL", "GPL"],
    ["GNU LGPL", "LGPL"],
    ["GNU AGPL", "AGPL"],
    ["License :: OSI Approved :: GNU General Public License (GPL)", "GPL"],
    ["GNU Lesser General Public License (LGPL)", "LGPL"],
    ["Apache (modified)", "Apache"],
  ] as const)("%p names no more than the imprecise %p family", (raw, family) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: null,
      source: "generator",
      imprecise: true,
      impreciseFamily: family,
    });
  });

  test("a family beside another family or a precise id is not that family", () => {
    for (const raw of ["GNU General Public License (LGPL)", "BSD License (BSD-3-Clause)"]) {
      expect(normalizeRaw(asRawLicense(raw)).imprecise).toBeUndefined();
    }
  });

  test("a parenthetical that names no license is read with the rest of the label", () => {
    expect(widen(normalizeRaw(asRawLicense("Elastic License 2.0 (ELv2)")).expression)).toBe(
      "Elastic-2.0",
    );
    expect(
      normalizeRaw(asRawLicense("Apache License 2.0 (see the NOTICE file)")).expression,
    ).toBeNull();
  });

  test.each([
    ["(BSD)", "BSD"],
    ["GPL;", "GPL"],
  ] as const)("the marks around %p are no part of the name", (raw, family) => {
    expect(normalizeRaw(asRawLicense(raw)).impreciseFamily).toBe(family);
  });

  test.each([
    ["SIL Open Font License 1.1 with Reserved Font Name", "OFL-1.1-RFN"],
    ["BSD 2-Clause with views sentence", "BSD-2-Clause-Views"],
    ["BSD with attribution", "BSD-3-Clause-Attribution"],
    ["Good Luck With That Public License", "GLWTPL"],
    ["Mozilla Public License 2.0 (no copyleft exception)", "MPL-2.0-no-copyleft-exception"],
    [
      "GNU General Public License v2.0 w/Classpath exception",
      "GPL-2.0-only WITH Classpath-exception-2.0",
    ],
    [
      "GNU General Public License v2.0 w/GCC Runtime Library exception",
      "GPL-2.0-only WITH GCC-exception-2.0",
    ],
    [
      "GNU General Public License v3.0 w/GCC Runtime Library exception",
      "GPL-3.0-only WITH GCC-exception-3.1",
    ],
  ])("the official SPDX name %p resolves though it reads as an exception: %p", (raw, expected) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: canon(expected),
      source: "named",
    });
  });

  test("every official SPDX name in the table resolves, whatever guard its words would trip", () => {
    const excluded = new Set(
      EXCLUDED_NAMES.filter(({ source }) => source === "spdx").map(({ name }) => name),
    );
    const unresolved = [...SPDX_LICENSE_NAMES].filter(
      ([id, name]) =>
        !excluded.has(name) &&
        !DEPRECATED_IDS_KEPT.has(id) &&
        normalizeRaw(asRawLicense(name)).expression !== canonicalizeExpression(asRawLicense(id)),
    );

    expect(unresolved).toEqual([]);
  });

  test.each([
    ["CMU-Style", null],
    ["EFL MIT-Style License", null],
    ["X11-Style (OpenGL)", null],
    ["AMPAS BSD-Style License", "BSD"],
  ] as const)("a guard outranks the ScanCode name %p", (raw, family) => {
    const { expression, impreciseFamily } = normalizeRaw(asRawLicense(raw));

    expect(expression).toBeNull();
    expect(impreciseFamily).toBe(family ?? undefined);
  });

  test.each([
    "Free Software Foundation - Unlimited License",
    "Intel BSD - Export Control",
    "intel bsd export control",
    "bzip2 1.0.5",
    "bzip2 v1.0.5",
  ])("%p is a name the table leaves out, so it is unknown", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
  });

  test.each(["BSLA", "Berkeley Software License Agreement"])(
    "%p is left out of the table for reading as a bare family, so it is that imprecise family",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({
        expression: null,
        source: "generator",
        imprecise: true,
        impreciseFamily: "BSD",
      });
    },
  );

  test("a name SPDX registers outranks the use-restriction and hedge guards", () => {
    expect(widen(normalizeRaw(asRawLicense("CC BY-NC-ND 4.0")).expression)).toBe("CC-BY-NC-ND-4.0");
    expect(widen(normalizeRaw(asRawLicense("HPND sell variant")).expression)).toBe(
      "HPND-sell-variant",
    );
  });

  test("a ScanCode name no guard stops resolves", () => {
    expect(normalizeRaw(asRawLicense("CMU Computing Services License"))).toEqual({
      expression: canon("BSD-Attribution-HPND-disclaimer"),
      source: "named",
    });
  });

  test.each(["MIT!", "≈MIT"])("%p carries a mark no published name has, so no lookup", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
  });
});

// ---------------------------------------------------------------------------
// Imprecise family labels. An ambiguous family label is
// represented faithfully as the imprecise family — never guessed to a precise
// SPDX id and never silently dropped to unknown.
// ---------------------------------------------------------------------------

describe("normalizeRaw — imprecise family labels", () => {
  test('"BSD" is imprecise family "BSD" — never the BSD-2-Clause guess', () => {
    const result = normalizeRaw(asRawLicense("BSD"));

    expect(result.expression).toBeNull();
    expect(result.expression).not.toBe("BSD-2-Clause");
    expect(result.imprecise).toBe(true);
    expect(result.impreciseFamily).toBe("BSD");
  });

  test('"BSD License" is imprecise family "BSD" — never BSD-2-Clause, never null-unknown', () => {
    const result = normalizeRaw(asRawLicense("BSD License"));

    expect(result.expression).toBeNull();
    expect(result.imprecise).toBe(true);
    expect(result.impreciseFamily).toBe("BSD");
  });

  test.each([
    ["The BSD License", "BSD"],
    ["BSD Licence", "BSD"],
    ["BSD-License", "BSD"],
    ["Apache License", "Apache"],
    ["The Apache Software License", "Apache"],
    ["The GNU General Public License", "GPL"],
    ["GNU Lesser General Public", "LGPL"],
    ["The AGPL Licence", "AGPL"],
  ] as const)("%p spells the imprecise %p family", (raw, family) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: null,
      source: "generator",
      imprecise: true,
      impreciseFamily: family,
    });
  });

  test.each([
    "BSD 2.0",
    "BSD-2.0",
    "BSD2.0",
    "BSD v2",
    "BSDv2",
    "BSD v. 2",
    "BSD version 2",
    "BSD, Version 2",
    "BSD (2)",
    "BSD, (2)",
    "BSD,(3)",
    "BSD, License (3)",
    "BSD, License 2.0",
    "BSD License, (3)",
    "BSD (v2)",
    "BSD (2.0)",
    "BSD 2.0 License",
    "BSD License 2.0",
    "BSD License v2",
    "The BSD License, Version 2.0",
    "BSD 3.0",
    "BSD v3",
    "BSD License 3.0",
    "BSD License (3)",
  ])("the number in %p is written as a version, not a clause count", (raw) => {
    expect(normalizeRaw(asRawLicense(raw))).toEqual({
      expression: null,
      source: "generator",
      imprecise: true,
      impreciseFamily: "BSD",
    });
  });

  test.each([
    ["BSD 2", "BSD-2-Clause"],
    ["BSD2", "BSD-2-Clause"],
    ["BSD-3", "BSD-3-Clause"],
    ["BSD3", "BSD-3-Clause"],
    ["BSD 3 Clause", "BSD-3-Clause"],
    ["BSD (3-clause)", "BSD-3-Clause"],
    ["BSD (3 clause)", "BSD-3-Clause"],
    ["BSD License 3", "BSD-3-Clause"],
    ["(BSD 2)", "BSD-2-Clause"],
    ["BSD 4.3 RENO License", "BSD-4.3RENO"],
  ])("the number in %p is a clause count or part of an SPDX name: %p", (raw, expected) => {
    expect(widen(normalizeRaw(asRawLicense(raw)).expression)).toBe(expected);
  });

  test('"Apache Software License" (no version) is imprecise family "Apache", not a guessed Apache-2.0', () => {
    const result = normalizeRaw(asRawLicense("Apache Software License"));

    expect(result.expression).toBeNull();
    expect(result.expression).not.toBe("Apache-2.0");
    expect(result.imprecise).toBe(true);
    expect(result.impreciseFamily).toBe("Apache");
  });

  test('bare "Apache" (no version) is imprecise family "Apache"', () => {
    const result = normalizeRaw(asRawLicense("Apache"));

    expect(result.imprecise).toBe(true);
    expect(result.impreciseFamily).toBe("Apache");
  });

  test('a name with a version is NOT imprecise — "Apache License, Version 2.0" is Apache-2.0', () => {
    const result = normalizeRaw(asRawLicense("Apache License, Version 2.0"));

    expect(widen(result.expression)).toBe("Apache-2.0");
    expect(result.source).toBe("named");
    expect(result.imprecise).toBeUndefined();
    expect(result.impreciseFamily).toBeUndefined();
  });

  test("an exact id stays exact and never imprecise (MIT, Apache-2.0, BSD-2-Clause)", () => {
    for (const id of ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause"]) {
      const result = normalizeRaw(asRawLicense(id));

      expect(widen(result.expression)).toBe(id);
      expect(result.imprecise).toBeUndefined();
    }
  });

  test("imprecise is distinct from unknown — garbage stays unknown (no impreciseFamily)", () => {
    for (const garbage of ["", "   ", "total garbage xyz", "MIT,garbage"]) {
      const result = normalizeRaw(asRawLicense(garbage));

      expect(result.expression).toBeNull();
      expect(result.imprecise).toBeUndefined();
      expect(result.impreciseFamily).toBeUndefined();
    }
  });

  // The EUPL is copyleft, so its bare name must reach the review lane, never the
  // similarly spelled permissive UPL.
  test('"EUPL" is imprecise family "EUPL" — never the permissive UPL-1.0', () => {
    const result = normalizeRaw(asRawLicense("EUPL"));

    expect(result.expression).toBeNull();
    expect(result.expression).not.toBe("UPL-1.0");
    expect(result.imprecise).toBe(true);
    expect(result.impreciseFamily).toBe("EUPL");
  });

  test('"EUPL License" is also intercepted as imprecise family "EUPL"', () => {
    const result = normalizeRaw(asRawLicense("EUPL License"));

    expect(result.expression).toBeNull();
    expect(result.imprecise).toBe(true);
    expect(result.impreciseFamily).toBe("EUPL");
  });

  test('a precise "EUPL-1.2" is NOT imprecise — stays the exact copyleft id', () => {
    const result = normalizeRaw(asRawLicense("EUPL-1.2"));

    expect(widen(result.expression)).toBe("EUPL-1.2");
    expect(result.imprecise).toBeUndefined();
  });

  test.each(["MPL", "CDDL"])(
    "%p, a weak-copyleft family with several versions, is unknown",
    (raw) => {
      expect(normalizeRaw(asRawLicense(raw))).toEqual({ expression: null, source: "generator" });
    },
  );
});

describe("normalizeRaw — ISC-license suffix fix", () => {
  test('"ISC license" resolves to ISC (the suffix false-negative)', () => {
    expect(widen(normalizeRaw(asRawLicense("ISC license")).expression)).toBe("ISC");
  });

  test('"ISC License" (capitalized) also resolves to ISC', () => {
    expect(widen(normalizeRaw(asRawLicense("ISC License")).expression)).toBe("ISC");
  });

  test('bare "ISC" still resolves to ISC', () => {
    expect(widen(normalizeRaw(asRawLicense("ISC")).expression)).toBe("ISC");
  });
});

// ---------------------------------------------------------------------------
// Debian/DEP-5 copyright short-name → canonical SPDX normalization.
//
// syft fills ~98% of OS-package licenses, but Debian's machine-readable copyright
// (DEP-5) uses copyright shorthands ("Expat", "GPL-2+", "BSD-3-clause") that are
// NOT valid SPDX ids, so they render `unknown` after normalization. The vendored
// name lists and the project's own names hold these shorthands. Each matches the
// EXACT token, in any case — never a substring.
// ---------------------------------------------------------------------------

// [shorthand, expected SPDX id]. Every TARGET is validated against
// spdx-license-ids below — a typo'd target would silently re-create the unknown.
// [shorthand, expectedExpression, source]. The "+" forms with a NON-SPDX base
// ("GPL-2+", "LGPL-2+", "LGPL-3+", "GPL-3+") are mapped to the precise -or-later
// id; "LGPL-2.1" and "LGPL-2.1+" are deprecated but valid SPDX, so the exact-parse
// path keeps them (source "generator") and canonicalization respells them to the
// current -only / -or-later id. Every form renders a real license in the OS section.
const DEBIAN_SHORTHAND_CASES: ReadonlyArray<
  [shorthand: string, expected: string, source: "named" | "generator"]
> = [
  ["Expat", "MIT", "named"],
  ["GPL-2", "GPL-2.0-only", "named"],
  ["GPL-2+", "GPL-2.0-or-later", "named"],
  ["GPL-3", "GPL-3.0-only", "named"],
  ["GPL-3+", "GPL-3.0-or-later", "named"],
  ["LGPL-2", "LGPL-2.0-only", "named"],
  ["LGPL-2+", "LGPL-2.0-or-later", "named"],
  ["LGPL-2.1", "LGPL-2.1-only", "generator"],
  ["LGPL-2.1+", "LGPL-2.1-or-later", "generator"],
  ["LGPL-3", "LGPL-3.0-only", "named"],
  ["LGPL-3+", "LGPL-3.0-or-later", "named"],
  ["BSD-2-clause", "BSD-2-Clause", "named"],
  ["BSD-3-clause", "BSD-3-Clause", "named"],
  // ncurses' copyright file writes "MIT/X11" for the X11 license.
  ["MIT/X11", "X11", "named"],
];

describe("normalizeRaw — Debian/DEP-5 shorthand map", () => {
  for (const [shorthand, expected, source] of DEBIAN_SHORTHAND_CASES) {
    test(`"${shorthand}" → "${expected}"`, () => {
      const result = normalizeRaw(asRawLicense(shorthand));

      expect(widen(result.expression)).toBe(expected);
      expect(result.source).toBe(source);
      expect(result.imprecise).toBeUndefined();
    });
  }

  test("every Debian-shorthand TARGET is a real SPDX id (typo-proof)", () => {
    const dataDir = join(import.meta.dir, "..", "..", "..", "node_modules", "spdx-license-ids");
    const current = JSON.parse(readFileSync(join(dataDir, "index.json"), "utf8")) as string[];
    const deprecated = JSON.parse(
      readFileSync(join(dataDir, "deprecated.json"), "utf8"),
    ) as string[];
    const known = new Set([...current, ...deprecated]);
    // Strip a trailing "+" (the SPDX or-later operator) to recover the base id
    // that must exist in spdx-license-ids.
    const targets = DEBIAN_SHORTHAND_CASES.map(([, t]) => t.replace(/\+$/, ""));

    expect(targets.filter((t) => !known.has(t))).toEqual([]);
  });

  test("matching is case-insensitive on the exact token (Debian is inconsistent)", () => {
    // BSD-3-clause vs BSD-3-Clause: Debian uses lowercase-clause.
    expect(widen(normalizeRaw(asRawLicense("bsd-3-clause")).expression)).toBe("BSD-3-Clause");
    expect(widen(normalizeRaw(asRawLicense("EXPAT")).expression)).toBe("MIT");
    expect(widen(normalizeRaw(asRawLicense("gpl-2+")).expression)).toBe("GPL-2.0-or-later");
  });

  test("a custom name that merely CONTAINS a shorthand is not read as it", () => {
    // Bare "Expat" is a listed name, but a custom name that only starts with it
    // names another license text.
    expect(normalizeRaw(asRawLicense("Expat-ISC")).expression).toBeNull();
    expect(normalizeRaw(asRawLicense("Expat-UNM")).expression).toBeNull();
    expect(normalizeRaw(asRawLicense("Expat-ISC")).imprecise).toBeUndefined();
  });

  test("bare GPL/LGPL/AGPL stay IMPRECISE — a shorthand never collides with the family lane", () => {
    // The shorthands are all VERSIONED; bare family labels must still route
    // to the could-be-copyleft imprecise lane, never a guessed id.
    for (const fam of ["GPL", "LGPL", "AGPL"] as const) {
      const result = normalizeRaw(asRawLicense(fam));

      expect(result.expression).toBeNull();
      expect(result.imprecise).toBe(true);
      expect(result.impreciseFamily).toBe(fam);
    }
  });

  test("genuinely-unknown / non-SPDX Debian tokens the plan names STAY unknown (never guessed)", () => {
    // Tokens that name no license: custom, public-domain (no SPDX id),
    // sha256-hash fallbacks, and the bare connector token. No list
    // holds them.
    for (const token of [
      "custom",
      "public-domain",
      "Public Domain",
      "AND",
      "sha256:fd7e4aae7e7b05f217bcf2d02322825c360e66c52c4c2f1b28d784d6297a1c23",
    ]) {
      const result = normalizeRaw(asRawLicense(token));

      expect(result.expression).toBeNull();
    }
  });

  test("existing valid SPDX ids are unchanged — no shorthand collision regression", () => {
    // The shorthands must not shadow any valid SPDX id the corpus already emits.
    for (const [raw, , expected, klass] of CORPUS) {
      const result = normalizeRaw(asRawLicense(raw));

      expect(result.expression).toBe(expected === null ? null : canon(expected));
      expect(result.source).toBe(sourceOf(klass));
    }

    // And the canonical TARGETs themselves still parse as exact .
    expect(normalizeRaw(asRawLicense("GPL-2.0-only")).source).toBe("generator");
    expect(normalizeRaw(asRawLicense("MIT")).source).toBe("generator");
    expect(normalizeRaw(asRawLicense("BSD-3-Clause")).source).toBe("generator");
  });
});
