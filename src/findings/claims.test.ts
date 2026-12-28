import { describe, expect, test } from "bun:test";

import parse from "spdx-expression-parse";

import { asRawLicense, canon, widen } from "../../test/brandTestSupport";
import { CORPUS } from "../../test/licenseLabelCorpus";
import { claim, pkg, osPkg, modelOf } from "../../test/normalizeTestSupport";
import { conjunctionOf, type LicenseClaim } from "../model/dependencies";
import { annotateFindings } from "./annotate";
import type { ClarifyInput } from "./overrides";

describe("annotateFindings — license names as claims", () => {
  test("findings over the corpus carry the expected confidence", () => {
    const entries = CORPUS.map(([raw, kind], i) => pkg(`corpus-${i}`, "1.0.0", [claim(raw, kind)]));
    const { model } = annotateFindings(modelOf(...entries), []);

    for (const [i, [raw, , expected, klass]] of CORPUS.entries()) {
      const finding = model.packages[i]!.finding;

      expect(finding).toBeDefined();
      // annotateFindings canonicalizes the finding's expression at formation, so a compound claim
      // may reorder/absorb relative to CORPUS's as-written column - compare against the canonical
      // reading of the expected value, not the literal corpus text.
      expect(finding!.expression).toBe(expected === null ? null : canon(expected));
      expect(finding!.confidence).toBe(klass);
      if (expected === null) {
        expect(finding!.elected).toBeNull();
      } else {
        expect(finding!.elected).not.toBeNull();
      }

      void raw;
    }
  });

  test("juniversalchardet's three claims all resolve and combine into one expression", () => {
    const claims: LicenseClaim[] = [
      claim("Mozilla Public License Version 1.1", "name"),
      claim("GENERAL PUBLIC LICENSE, version 3 (GPL-3.0)", "name"),
      claim("GNU LESSER GENERAL PUBLIC LICENSE, version 3 (LGPL-3.0)", "name"),
    ];
    const { model } = annotateFindings(modelOf(pkg("juniversalchardet", "2.5.0", claims)), []);
    const finding = model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("GPL-3.0-only AND LGPL-3.0-only AND MPL-1.1");
  });

  test.each([
    [[claim("Apache License 2.0", "name")], "named"],
    [[claim("Apache License 2.0", "name"), claim("MIT")], "named"],
    [[claim("MIT"), claim("ISC")], "exact"],
  ] as const)("a finding is only as confident as its weakest claim", (claims, confidence) => {
    const { model } = annotateFindings(modelOf(pkg("by-name", "1.0.0", [...claims])), []);

    expect(model.packages[0]!.finding!.confidence).toBe(confidence);
  });
});

describe("annotateFindings — imprecise findings", () => {
  test("a single imprecise claim yields confidence imprecise + impreciseFamily, expression null", () => {
    const entry = pkg("jinja2-ish", "1.0.0", [claim("BSD License", "name")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(finding.confidence).toBe("imprecise");
    expect(finding.impreciseFamily).toBe("BSD");
    expect(finding.expression).toBeNull();
    expect(finding.elected).toBeNull();
  });

  test("an imprecise finding is distinct from an unknown finding", () => {
    const impreciseEntry = pkg("imp", "1.0.0", [claim("BSD", "name")]);
    const unknownEntry = pkg("unk", "1.0.0", [claim("Public Domain", "name")]);
    const { model } = annotateFindings(modelOf(impreciseEntry, unknownEntry), []);

    expect(model.packages[0]!.finding!.confidence).toBe("imprecise");
    expect(model.packages[0]!.finding!.impreciseFamily).toBe("BSD");
    expect(model.packages[1]!.finding!.confidence).toBe("none");
    expect(model.packages[1]!.finding!.impreciseFamily).toBeUndefined();
  });

  test("one precise + one imprecise claim degrades conservatively (never AND-ed into a fake expression)", () => {
    const entry = pkg("mixed", "1.0.0", [claim("MIT"), claim("BSD License", "name")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    // Conservative: the combined finding is at most as confident as its
    // weakest claim — imprecise, never "MIT AND BSD-2-Clause".
    expect(finding.expression).toBeNull();
    expect(finding.confidence).toBe("imprecise");
    expect(finding.impreciseFamily).toBe("BSD");
  });

  test("a clarify override on an imprecise package wins (precise expression, source override)", () => {
    const entry = pkg("jupyter-thing", "1.0.0", [claim("BSD", "name")]);
    const clarify: ClarifyInput[] = [
      {
        name: "jupyter-thing",
        detected: { registry: asRawLicense("BSD") },
        expression: canon("BSD-3-Clause"),
      },
    ];
    const { model } = annotateFindings(modelOf(entry), clarify);
    const finding = model.packages[0]!.finding!;

    expect(finding.source).toBe("override");
    expect(widen(finding.expression)).toBe("BSD-3-Clause");
    expect(finding.confidence).toBe("exact");
    expect(finding.impreciseFamily).toBeUndefined();
  });
});

describe("annotateFindings — claim combination (Pitfalls 7-8)", () => {
  test("duplicate identical claims collapse — never MIT AND MIT", () => {
    // buffer-crc32@0.2.13 live shape: two identical claims in one component.
    const entry = pkg("buffer-crc32", "0.2.13", [claim("MIT"), claim("MIT")]);
    const { model } = annotateFindings(modelOf(entry), []);

    expect(widen(model.packages[0]!.finding!.expression)).toBe("MIT");
  });

  test("distinct claims AND-combine conservatively, re-parse, and canonicalize", () => {
    const entry = pkg("two-claims", "1.0.0", [claim("MIT"), claim("Apache-2.0")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const expression = model.packages[0]!.finding!.expression;

    // Canonical (compareCodeUnits-sorted) reading of the AND-combine, not claim insertion order -
    // the model invariant every finding.expression carries at formation.
    expect(widen(expression)).toBe("Apache-2.0 AND MIT");
    expect(() => parse(expression!)).not.toThrow();
  });

  test("one normalizable + one garbage claim → unknown as a whole", () => {
    // Partial knowledge must not hide an obligation.
    const entry = pkg("mixed", "1.0.0", [claim("MIT"), claim("total garbage xyz", "name")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(finding.expression).toBeNull();
    expect(finding.elected).toBeNull();
    expect(finding.confidence).toBe("none");
  });
});

// ===========================================================================
// A copyleft signal — precise OR imprecise — must never be dropped for a
// permissive sibling in findingFromClaims, whatever the claim order: the
// finding keeps both.
// ===========================================================================

describe("findingFromClaims — copyleft dominates a permissive sibling (C2/W2)", () => {
  test("C2: imprecise Apache + precise AGPL-3.0-only → both preserved", () => {
    const entry = pkg("mixed", "1.0.0", [
      claim("Apache", "name"),
      claim("AGPL-3.0-only", "spdx-id"),
    ]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(conjunctionOf(finding)).toEqual({
      expression: canon("AGPL-3.0-only"),
      families: ["Apache"],
      unrecognizedLabels: [],
    });
  });

  test("C2: imprecise BSD + precise GPL-3.0-only → both preserved", () => {
    const entry = pkg("mixed", "1.0.0", [claim("BSD", "name"), claim("GPL-3.0-only", "spdx-id")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(conjunctionOf(finding)).toEqual({
      expression: canon("GPL-3.0-only"),
      families: ["BSD"],
      unrecognizedLabels: [],
    });
  });

  test("W2: two imprecise families, copyleft wins regardless of order — [BSD, GPL]", () => {
    const entry = pkg("two-imprecise", "1.0.0", [
      claim("BSD License", "name"),
      claim("GPL", "name"),
    ]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(finding.confidence).toBe("imprecise");
    expect(finding.impreciseFamily).toBe("GPL");
  });

  test("W2: two imprecise families, copyleft wins regardless of order — [GPL, BSD] (order-flipped)", () => {
    const entry = pkg("two-imprecise", "1.0.0", [
      claim("GPL", "name"),
      claim("BSD License", "name"),
    ]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(finding.confidence).toBe("imprecise");
    expect(finding.impreciseFamily).toBe("GPL");
  });

  test("regression: precise permissive + imprecise permissive still degrades to imprecise (line 449 intact)", () => {
    const entry = pkg("mixed", "1.0.0", [claim("MIT"), claim("BSD License", "name")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(finding.expression).toBeNull();
    expect(finding.confidence).toBe("imprecise");
    expect(finding.impreciseFamily).toBe("BSD");
  });
});

describe("annotateFindings — coverage, immutability, election", () => {
  test("every package gets a finding, including zero-claim packages", () => {
    const entry = pkg("no-claims", "1.0.0", []);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding;

    expect(finding).toBeDefined();
    expect(finding!.expression).toBeNull();
    expect(finding!.confidence).toBe("none");
  });

  test("input model is never mutated — entries are cloned", () => {
    const entry = pkg("immutable", "1.0.0", [claim("MIT")]);
    const input = modelOf(entry);
    const { model } = annotateFindings(input, []);

    expect("finding" in entry).toBe(false);
    expect(model.packages[0]).not.toBe(entry);
    expect(model.packages[0]!.finding).toBeDefined();
  });

  test("elected branch is recorded — expression is canonicalized", () => {
    const entry = pkg("dompurify", "3.1.6", [claim("(MPL-2.0 OR Apache-2.0)", "expression")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    // Canonical: compareCodeUnits-sorted, outer redundant parens dropped.
    expect(widen(finding.expression)).toBe("Apache-2.0 OR MPL-2.0");
    expect(widen(finding.elected)).toBe("Apache-2.0");
  });
});

describe("annotateFindings — OS packages render real licenses for mapped shorthands", () => {
  test("an Expat-sole OS package lifts from unknown to MIT", () => {
    // Mirrors apt / libz3-4 in the committed docker.sbom.json.
    const entry = pkg("apt", "2.6.1", [claim("Expat", "name")]);
    const { model } = annotateFindings(modelOf(entry), []);
    const finding = model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("MIT");
    expect(widen(finding.elected)).toBe("MIT");
    expect(finding.confidence).toBe("named");
  });

  test("a MIT/X11 OS package (ncurses) lifts from unknown to X11", () => {
    const entry = pkg("libtinfo6", "6.4-4", [claim("MIT/X11", "name")]);
    const { model } = annotateFindings(modelOf(entry), []);

    expect(widen(model.packages[0]!.finding!.expression)).toBe("X11");
  });

  test("a real coreutils-style GPL OS package renders a real copyleft license", () => {
    // Debian DEP-5 "GPL-3+" shorthand → the precise GPL-3.0-or-later copyleft id.
    const entry = pkg("coreutils", "9.1-1", [claim("GPL-3+", "name")]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("GPL-3.0-or-later");
  });

  test("a BSD OS package renders a real permissive license", () => {
    const entry = pkg("libbsd0", "0.11", [claim("BSD-3-clause", "name")]);

    expect(widen(annotateFindings(modelOf(entry), []).model.packages[0]!.finding!.expression)).toBe(
      "BSD-3-Clause",
    );
  });

  test("a BSD sibling next to a genuinely-unknown token stays unknown as a whole", () => {
    // libmd-style: BSD ids + a bare "AND"/"Public Domain" split keeps it unknown.
    const entry = pkg("aom-libs", "3.13.1", [
      claim("BSD-2-Clause", "spdx-id"),
      claim("AND", "name"),
      claim("custom", "name"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    // "custom" is genuinely unknown, so the known license is not the whole one.
    expect(finding.expression).toBeNull();
    expect(finding.confidence).toBe("none");
  });

  test("a proper CycloneDX expression claim is ingested whole, not split (multi-token finding)", () => {
    // syft emits real multi-license deb packages as a single `expression` claim
    // (SbomExpressionClaim, tried first in licenseClaimsOf). It must normalize as
    // one expression — never split into name tokens that force the row unknown.
    const entry = pkg("font-pkg", "1.0", [claim("FTL OR GPL-2.0-or-later", "expression")]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("FTL OR GPL-2.0-or-later");
    expect(finding.elected).not.toBeNull();
  });
});

// ===========================================================================
// The os-partial finding: for the NON-GATING os scope ONLY, a claim set that
// mixes normalizable SPDX members with genuinely-unknown (none) tokens is the
// finding of the KNOWN licenses with the unrecognized remainder beside it. In
// app scope (gating) the same parts are kept, and the finding as a whole stays
// unknown.
//
// SAFETY:
//  - partial finding applies ONLY to scope === "os".
//  - in app/dev/prod (gating) scopes the finding as a whole stays unknown; the
//    known license and the token are recorded beside it.
//  - an imprecise sibling (not a "none" token) is NOT an unrecognized token —
//    it routes through the existing imprecise lane, never the os-partial lane.
//  - a partial finding NEVER turns an app-scope would-be-unknown into a clean
//    license (no gate weakening).
// ===========================================================================

describe("findingFromClaims — os-scope partial finding", () => {
  test("HEADLINE: os [GPL-2.0-only, BSD-3-Clause, public-domain] → expression of the known two + unrecognizedTokens", () => {
    const entry = osPkg("os-partial", "1.0", [
      claim("GPL-2.0-only", "spdx-id"),
      claim("BSD-3-Clause", "spdx-id"),
      claim("public-domain", "name"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    // Canonical (compareCodeUnits-sorted) AND-combine, not claim insertion order.
    expect(widen(finding.expression)).toBe("BSD-3-Clause AND GPL-2.0-only");
    expect(finding.elected).not.toBeNull();
    expect(finding.unrecognizedTokens).toEqual(["public-domain"]);
    // The known copyleft member survives — the finding is NOT unknown.
    expect(finding.confidence).not.toBe("none");
  });

  test("unrecognizedTokens are sorted + deduped (deterministic)", () => {
    // "custom" and "public-domain" are genuinely non-SPDX (normalizeRaw → null,
    // not imprecise); "MIT" is the known member. The dup "public-domain"
    // collapses; the surfaced set sorts by compareCodeUnits ("c" < "p").
    const entry = osPkg("os-many", "1.0", [
      claim("MIT", "spdx-id"),
      claim("public-domain", "name"),
      claim("custom", "name"),
      claim("public-domain", "name"), // dup
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("MIT");
    expect(finding.unrecognizedTokens).toEqual(["custom", "public-domain"]);
  });

  test("os ZERO-normalizable (only public-domain) stays unknown (expression null)", () => {
    const entry = osPkg("os-none", "1.0", [
      claim("public-domain", "name"),
      claim("custom", "name"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(finding.expression).toBeNull();
    expect(finding.confidence).toBe("none");
  });

  test("app-scope [GPL-2.0-only, custom] stays unknown as a whole and keeps the known license", () => {
    const entry = pkg("app-mixed", "1.0", [
      claim("GPL-2.0-only", "spdx-id"),
      claim("custom", "name"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(finding.expression).toBeNull();
    expect(finding.confidence).toBe("none");
    expect(widen(finding.preciseExpression!)).toBe("GPL-2.0-only");
    expect(finding.unrecognizedTokens).toEqual(["custom"]);
  });

  test("app-scope [MIT, custom] never becomes a clean MIT", () => {
    const entry = pkg("app-mit-custom", "1.0", [claim("MIT", "spdx-id"), claim("custom", "name")]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(finding.expression).toBeNull();
    expect(finding.confidence).toBe("none");
    expect(widen(finding.preciseExpression!)).toBe("MIT");
    expect(finding.unrecognizedTokens).toEqual(["custom"]);
  });

  test("os all-normalizable (no unknown token) → no unrecognizedTokens field", () => {
    const entry = osPkg("os-clean", "1.0", [
      claim("MIT", "spdx-id"),
      claim("BSD-3-Clause", "spdx-id"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    // Canonical (compareCodeUnits-sorted) AND-combine, not claim insertion order.
    expect(widen(finding.expression)).toBe("BSD-3-Clause AND MIT");
    expect(finding.unrecognizedTokens).toBeUndefined();
  });

  test("os [MIT, BSD-License-imprecise] is NOT os-partial — imprecise lane unchanged (no unrecognizedTokens)", () => {
    // An imprecise family is not a "none" token: it keeps the existing imprecise
    // behavior even in os scope, never the os-partial surfacing.
    const entry = osPkg("os-imprecise", "1.0", [
      claim("MIT", "spdx-id"),
      claim("BSD License", "name"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(finding.confidence).toBe("imprecise");
    expect(finding.impreciseFamily).toBe("BSD");
    expect(finding.unrecognizedTokens).toBeUndefined();
  });

  test("os partial preserves the RAW unknown token verbatim (not a normalized form)", () => {
    const entry = osPkg("os-raw", "1.0", [
      claim("MIT", "spdx-id"),
      claim("  Weird Custom Name  ", "name"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("MIT");
    // trimmed but otherwise verbatim.
    expect(finding.unrecognizedTokens).toEqual(["Weird Custom Name"]);
  });

  // #3 + #10: syft tokenizes a compound license ("GPL-2.0-only AND MIT") into
  // SEPARATE entries INCLUDING the bare connective tokens "AND"/"OR"/"WITH".
  // Those are SYNTAX artifacts, not licenses — they must be filtered out of
  // unrecognizedTokens (case-insensitive) and must never count as a claim.
  test("#3/#10: a bare 'AND' connective token is filtered from unrecognizedTokens (os scope)", () => {
    const entry = osPkg("os-connective", "1.0", [
      claim("GPL-2.0-only", "spdx-id"),
      claim("AND", "name"),
      claim("MIT", "spdx-id"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    // The two real licenses combine; "AND" is NOT surfaced as an unknown token.
    expect(finding.unrecognizedTokens ?? []).not.toContain("AND");
    expect(widen(finding.expression)).toBe("GPL-2.0-only AND MIT");
  });

  test("#3/#10: bare OR/WITH/and (any case) are all filtered, a real custom token survives", () => {
    const entry = osPkg("os-connectives", "1.0", [
      claim("MIT", "spdx-id"),
      claim("OR", "name"),
      claim("with", "name"),
      claim("And", "name"),
      claim("public-domain", "name"),
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;
    const tokens = finding.unrecognizedTokens ?? [];

    for (const connective of ["OR", "with", "And", "AND", "WITH"]) {
      expect(tokens).not.toContain(connective);
    }

    // The genuinely-unknown token still surfaces.
    expect(tokens).toContain("public-domain");
  });

  test("#3/#10: a connective token does NOT leave the finding unknown (it is not a claim)", () => {
    // [MIT, AND] in OS scope: "AND" is a syntax artifact, not an unknown claim,
    // so the finding is the clean MIT — NOT unknown, NOT os-partial.
    const entry = osPkg("os-mit-and", "1.0", [claim("MIT", "spdx-id"), claim("AND", "name")]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("MIT");
    expect(finding.unrecognizedTokens).toBeUndefined();
  });

  test("#3/#10: a connective token in APP scope does not force unknown either", () => {
    const entry = pkg("app-mit-and", "1.0", [claim("MIT", "spdx-id"), claim("AND", "name")]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(widen(finding.expression)).toBe("MIT");
    expect(finding.confidence).not.toBe("none");
  });

  // #2: an os claim set of [imprecise-copyleft-family, genuinely-unknown] with
  // NO precise member must carry the impreciseFamily onto the finding so the
  // could-be-copyleft review hint survives (not silently flattened to plain
  // unknown). It is an imprecise os-partial: family carried + token surfaced.
  test("#2: os [GPL-family-imprecise, custom] carries impreciseFamily + surfaces the unknown token", () => {
    const entry = osPkg("os-imprecise-partial", "1.0", [
      claim("GPL", "name"), // imprecise copyleft family
      claim("some-custom-token", "name"), // genuinely unknown
    ]);
    const finding = annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;

    expect(finding.confidence).toBe("imprecise");
    expect(finding.impreciseFamily).toBe("GPL");
    expect(finding.unrecognizedTokens).toEqual(["some-custom-token"]);
  });
});
