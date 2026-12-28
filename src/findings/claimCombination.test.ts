import { describe, expect, test } from "bun:test";

import parse from "spdx-expression-parse";

import { widen, asRawLicense, canon } from "../../test/brandTestSupport";
import {
  FAMILY_LABELS,
  LABEL_PAIRS,
  LABEL_TRIPLES,
  ordersOf,
  PRECISE_LABELS,
  UNKNOWN_LABELS,
} from "../../test/generatedClaimSets";
import { claim, modelOf, osPkg, pkg } from "../../test/normalizeTestSupport";
import {
  conjunctionOf,
  type LicenseClaim,
  type LicenseFamily,
  type LicenseFinding,
} from "../model/dependencies";
import { leafIds, type ExpressionNode } from "../normalize/expression";
import { annotateFindings } from "./annotate";
import type { ClarifyInput } from "./overrides";

function findingOf(claims: readonly LicenseClaim[], isSystemPackage = false): LicenseFinding {
  const entry = (isSystemPackage ? osPkg : pkg)("demo", "1.0.0", [...claims]);

  return annotateFindings(modelOf(entry), []).model.packages[0]!.finding!;
}

const scanned = (raw: string): LicenseClaim => ({ ...claim(raw), source: "scancode" });

describe("claims of one package - every part is kept, in every order", () => {
  const ROWS: [string[], string | null, LicenseFamily[], LicenseFamily][] = [
    [["MPL-2.0", "GPL"], "MPL-2.0", ["GPL"], "GPL"],
    [["GPL-2.0-only", "AGPL"], "GPL-2.0-only", ["AGPL"], "AGPL"],
    [["GPL", "AGPL"], null, ["AGPL", "GPL"], "AGPL"],
    [["MIT", "BSD"], "MIT", ["BSD"], "BSD"],
    [["GPL-3.0-only", "BSD"], "GPL-3.0-only", ["BSD"], "BSD"],
    [["SSPL-1.0", "BSD"], "SSPL-1.0", ["BSD"], "BSD"],
    [["Apache", "LGPL", "BSD"], null, ["Apache", "BSD", "LGPL"], "LGPL"],
    [["MIT OR GPL-3.0-only", "BSD"], "GPL-3.0-only OR MIT", ["BSD"], "BSD"],
  ];

  test.each(ROWS)("%j", (raws, expression, families, leading) => {
    for (const order of ordersOf(raws)) {
      const finding = findingOf(order.map((raw) => claim(raw)));
      const parts = conjunctionOf(finding);

      expect(widen(parts.expression)).toBe(expression);
      expect(parts.families).toEqual(families);
      expect(finding.impreciseFamily).toBe(leading);
      expect(finding.confidence).toBe("imprecise");
      expect(finding.expression).toBeNull();
    }
  });
});

describe("claims of one package - a family its precise license belongs to", () => {
  test.each([
    ["GPL-3.0-only", "GPL"],
    ["BSD-3-Clause", "BSD"],
    ["BSD-3-Clause", "BSD License"],
    ["Apache-2.0", "Apache"],
    ["LGPL-2.1-or-later", "LGPL"],
    ["AGPL-3.0-only", "AGPL"],
    ["GPL-2.0-only AND MIT", "GPL"],
    ["GPL-2.0-only OR GPL-3.0-only", "GPL"],
    ["BSD-2-Clause OR BSD-3-Clause", "BSD"],
    ["(MIT AND GPL-2.0-only) OR GPL-3.0-only", "GPL"],
  ])("%s covers %s", (precise, label) => {
    const alone = findingOf([claim(precise)]);

    expect(findingOf([claim(precise), claim(label)])).toEqual(alone);
    expect(findingOf([claim(label), claim(precise)])).toEqual(alone);
  });

  test.each<[string, LicenseFamily]>([
    ["LGPL-2.1-only", "GPL"],
    ["AGPL-3.0-only", "GPL"],
    ["GPL-2.0-only", "AGPL"],
    ["GPL-2.0-only", "LGPL"],
    ["0BSD", "BSD"],
    ["MIT OR GPL-2.0-only", "GPL"],
    ["Apache-2.0 OR BSD-3-Clause", "BSD"],
    ["MIT OR (GPL-2.0-only AND Apache-2.0)", "GPL"],
  ])("%s does not cover %s", (precise, family) => {
    for (const order of ordersOf([precise, family])) {
      expect(conjunctionOf(findingOf(order.map((raw) => claim(raw))))).toEqual({
        expression: canon(precise),
        families: [family],
        unrecognizedLabels: [],
      });
    }
  });

  test("a license the combined expression no longer names covers nothing", () => {
    for (const order of ordersOf(["MIT", "MIT OR GPL-2.0-only", "GPL"])) {
      expect(conjunctionOf(findingOf(order.map((raw) => claim(raw))))).toEqual({
        expression: canon("MIT"),
        families: ["GPL"],
        unrecognizedLabels: [],
      });
    }
  });

  test("only the covered family is left out", () => {
    for (const order of ordersOf(["GPL-3.0-only", "GPL", "BSD"])) {
      expect(conjunctionOf(findingOf(order.map((raw) => claim(raw))))).toEqual({
        expression: canon("GPL-3.0-only"),
        families: ["BSD"],
        unrecognizedLabels: [],
      });
    }
  });
});

describe("claims of one package - a known license beside an unrecognized label", () => {
  test("an application package keeps the license, the family and the label", () => {
    for (const order of ordersOf(["MIT", "GPL", "Custom License", "Other Terms"])) {
      const finding = findingOf(order.map((raw) => claim(raw)));

      expect(conjunctionOf(finding)).toEqual({
        expression: canon("MIT"),
        families: ["GPL"],
        unrecognizedLabels: ["Custom License", "Other Terms"],
      });
      expect(finding.confidence).toBe("none");
      expect(finding.expression).toBeNull();
      expect(finding.elected).toBeNull();
    }
  });

  test("a label with no known license beside it is unknown, in every scope", () => {
    for (const isSystemPackage of [false, true]) {
      expect(findingOf([claim("Custom License")], isSystemPackage)).toEqual({
        expression: null,
        elected: null,
        source: "generator",
        confidence: "none",
      });
    }
  });

  test("a clarification still has to account for the label", () => {
    const clarified = (registry: string): LicenseFinding =>
      annotateFindings(
        modelOf(pkg("demo", "1.0.0", [claim("GPL-3.0-only"), claim("Custom License")])),
        [
          {
            name: "demo",
            detected: { registry: asRawLicense(registry) },
            expression: canon("GPL-3.0-only"),
          },
        ],
      ).model.packages[0]!.finding!;

    expect(clarified("GPL-3.0-only").staleOverride?.unaccounted).toBe("Custom License");
    expect(widen(clarified("Custom License").expression)).toBe("GPL-3.0-only");
  });
});

describe("claims of one package - generated sets", () => {
  const SETS = [...LABEL_PAIRS, ...LABEL_TRIPLES];

  const leavesOf = (expression: string | null | undefined): string[] =>
    expression ? leafIds(parse(expression) as ExpressionNode).ids.sort() : [];
  const statedIn = (set: readonly string[], pool: readonly string[]): string[] =>
    set.filter((raw) => pool.includes(raw)).sort();
  const statedLicenses = (set: readonly string[]): string[] =>
    statedIn(set, PRECISE_LABELS).flatMap(leavesOf).sort();
  const PRECISE_IN_FAMILY: Partial<Record<LicenseFamily, string>> = {
    Apache: "Apache-2.0",
    BSD: "BSD-2-Clause OR BSD-3-Clause",
    GPL: "GPL-3.0-only",
    LGPL: "LGPL-2.1-only",
  };
  const uncoveredFamiliesIn = (set: readonly string[]): LicenseFamily[] =>
    FAMILY_LABELS.filter(
      (family) => set.includes(family) && !set.includes(PRECISE_IN_FAMILY[family] ?? ""),
    );

  test("the pool gives 120 pairs and 560 triples", () => {
    expect([LABEL_PAIRS.length, LABEL_TRIPLES.length]).toEqual([120, 560]);
  });

  test.each([false, true])("the order never changes the finding (system package: %p)", (isOs) => {
    for (const set of SETS) {
      const [first, ...others] = ordersOf(set).map((order) =>
        findingOf(
          order.map((raw) => claim(raw)),
          isOs,
        ),
      );

      for (const other of others) {
        expect(other).toEqual(first!);
      }
    }
  });

  test("a system package's finding holds exactly the parts its claims state", () => {
    for (const set of SETS) {
      const finding = findingOf(
        set.map((raw) => claim(raw)),
        true,
      );
      const { expression, families } = conjunctionOf(finding);
      const known = set.some((raw) => !UNKNOWN_LABELS.includes(raw));

      expect(leavesOf(expression)).toEqual(statedLicenses(set));
      expect([...families]).toEqual(uncoveredFamiliesIn(set));
      expect([...(finding.unrecognizedTokens ?? [])]).toEqual(
        known ? statedIn(set, UNKNOWN_LABELS) : [],
      );
    }
  });

  test("an application package's finding holds the same parts as a system package's", () => {
    for (const set of SETS) {
      const claims = set.map((raw) => claim(raw));
      const finding = findingOf(claims);

      expect(conjunctionOf(finding)).toEqual(conjunctionOf(findingOf(claims, true)));

      if (set.some((raw) => UNKNOWN_LABELS.includes(raw))) {
        expect(finding.confidence).toBe("none");
        expect(finding.expression).toBeNull();
      }

      expect((finding.observedExpressions ?? []).flatMap(leavesOf).sort()).toEqual(
        statedLicenses(set),
      );
    }
  });

  test("an expression is the whole license: it parses, and no family stands beside it", () => {
    for (const set of SETS) {
      const finding = findingOf(
        set.map((raw) => claim(raw)),
        true,
      );

      if (finding.expression !== null) {
        expect(() => parse(finding.expression!)).not.toThrow();
        expect(conjunctionOf(finding).families).toEqual([]);
      }
    }
  });
});

describe("a label that joins names - the same parts as separate claims", () => {
  const SETS = [...LABEL_PAIRS, ...LABEL_TRIPLES].filter((set) =>
    set.every((raw) => !UNKNOWN_LABELS.includes(raw)),
  );
  /** A choice inside a joined label says both that all apply and that one is chosen. */
  const mixesConnectives = (set: readonly string[]): boolean =>
    set.some((raw) => raw.includes(" OR "));

  test.each([" and ", ", ", "/", "; ", " & "])("joined by %p", (by) => {
    const joined = SETS.filter((set) => !mixesConnectives(set));

    expect(joined.length).toBe(286);

    for (const set of joined) {
      for (const isOs of [false, true]) {
        const separate = findingOf(
          set.map((raw) => claim(raw)),
          isOs,
        );
        const finding = findingOf([claim(set.join(by))], isOs);

        expect(conjunctionOf(finding)).toEqual(conjunctionOf(separate));
        expect(finding.elected).toBe(separate.elected);
        expect(finding.impreciseFamily).toBe(separate.impreciseFamily);
      }
    }
  });

  test("joined by with", () => {
    for (const [first, second] of LABEL_PAIRS) {
      if ([first, second].some((raw) => raw!.includes(" ") || UNKNOWN_LABELS.includes(raw!))) {
        continue;
      }

      expect(conjunctionOf(findingOf([claim(`${first} with ${second}`)]))).toEqual(
        conjunctionOf(findingOf([claim(first!), claim(second!)])),
      );
    }
  });

  test("a family beside a choice is unrecognized, because the label mixes both connectives", () => {
    const refused = SETS.filter(
      (set) => mixesConnectives(set) && set.some((raw) => FAMILY_LABELS.some((f) => f === raw)),
    );

    expect(refused.length).toBeGreaterThan(0);

    for (const set of refused) {
      expect(findingOf([claim(set.join(" and "))]).confidence).toBe("none");
      expect(conjunctionOf(findingOf([claim(set.join(" and "))])).expression).toBeNull();
    }
  });
});

describe("a clarification of a package with a precise license and a family", () => {
  const annotated = (
    claims: LicenseClaim[],
    detected: ClarifyInput["detected"],
    expression: string,
  ): LicenseFinding =>
    annotateFindings(modelOf(pkg("demo", "1.0.0", claims)), [
      { name: "demo", detected, expression: canon(expression) },
    ]).model.packages[0]!.finding!;

  test.each([
    ["MPL-2.0", "GPL", "GPL-2.0-only AND MPL-2.0"],
    ["BSD License", "GPL-3.0-only", "BSD-3-Clause AND GPL-3.0-only"],
    ["MIT", "BSD License", "BSD-3-Clause AND MIT"],
  ])("applies when it records both claims: %s and %s", (registry, intensive, expression) => {
    const finding = annotated(
      [claim(registry), scanned(intensive)],
      { registry: asRawLicense(registry), intensive: asRawLicense(intensive) },
      expression,
    );

    expect(finding.staleOverride).toBeUndefined();
    expect(finding.conflict).toBeUndefined();
    expect(widen(finding.expression)).toBe(expression);
    expect(finding.source).toBe("override");
  });

  test.each([
    ["MPL-2.0", "GPL"],
    ["GPL-3.0-only", "BSD"],
  ])("is stale when it records %s and misses %s", (recorded, missed) => {
    const finding = annotated(
      [claim(recorded), claim(missed)],
      { registry: asRawLicense(recorded) },
      recorded,
    );

    expect(finding.staleOverride?.unaccounted).toBe(asRawLicense(missed));
    expect(conjunctionOf(finding).families).toEqual([missed as LicenseFamily]);
  });

  test.each([
    ["a recorded value is gone", "ISC", "MIT"],
    ["a license is unaccounted for", "MIT", "MIT"],
  ])(
    "is stale with the observed values sorted, whatever the claim order: %s",
    (_, recorded, expression) => {
      for (const order of ordersOf(["MIT", "GPL-3.0-only", "EUPL-1.2"])) {
        const stale = annotated(
          order.map((raw) => claim(raw)),
          { registry: asRawLicense(recorded) },
          expression,
        ).staleOverride;

        expect(stale?.observed).toEqual(["EUPL-1.2", "GPL-3.0-only", "MIT"]);
        expect(stale?.unaccounted).toBe(recorded === "MIT" ? "EUPL-1.2" : undefined);
      }
    },
  );

  test.each([
    [["BSD-3-Clause", "BSD License"], "BSD", "BSD-3-Clause"],
    [["BSD-3-Clause", "MIT", "BSD License"], "BSD", "BSD-3-Clause AND MIT"],
    [["GPL-3.0-only", "GPL"], "GPL-3.0-only", "GPL-3.0-only"],
    [["GPL-3.0-only", "GPL"], "GPL", "GPL-3.0-only"],
  ])("applies to %j, whose family is covered, when it records %s", (raws, recorded, expression) => {
    const finding = annotated(
      raws.map((raw) => claim(raw)),
      { registry: asRawLicense(recorded) },
      expression,
    );

    expect(finding.staleOverride).toBeUndefined();
    expect(finding.source).toBe("override");
    expect(widen(finding.expression)).toBe(expression);
  });

  test("a rewritten precise part stays visible to the deny rules", () => {
    const finding = annotated(
      [claim("BUSL-1.1"), scanned("BSD")],
      { registry: asRawLicense("BUSL-1.1"), intensive: asRawLicense("BSD") },
      "MIT",
    );

    expect(finding.observedExpression).toBe(canon("BUSL-1.1"));
  });
});

describe("a family that a label offers as a choice", () => {
  test("is kept beside the license, which stays the expression", () => {
    const finding = findingOf([claim("MIT or BSD"), claim("ISC")]);

    expect(widen(finding.expression)).toBe("ISC AND MIT");
    expect(finding.alternativeFamilies).toEqual(["BSD"]);
    expect(conjunctionOf(finding).families).toEqual([]);
  });

  test("is no alternative when another claim requires the license alone", () => {
    const finding = findingOf([claim("MIT or BSD"), claim("MIT")]);

    expect(widen(finding.expression)).toBe("MIT");
    expect(finding.alternativeFamilies).toBeUndefined();
  });

  test("a family that another claim states still applies", () => {
    const finding = findingOf([claim("MIT or BSD"), claim("GPL")]);

    expect(conjunctionOf(finding).families).toEqual(["GPL"]);
    expect(finding.alternativeFamilies).toEqual(["BSD"]);
  });

  test("stays beside a label that is not recognized", () => {
    const finding = findingOf([claim("MIT or BSD"), claim("custom")]);

    expect(finding.confidence).toBe("none");
    expect(finding.alternativeFamilies).toEqual(["BSD"]);
  });

  test("a scan agrees with the license only, and a conflict names the alternative", () => {
    const agreed = findingOf([claim("MIT or BSD"), scanned("MIT")]);
    const { conflict } = findingOf([claim("MIT or BSD"), scanned("BSD-3-Clause")]);

    expect(widen(agreed.expression)).toBe("MIT");
    expect(agreed.conflict).toBeUndefined();
    expect(conflict).toMatchObject({ disagreeing: ["MIT (imprecise alternative: BSD)"] });
  });

  test("an unrecorded one is accounted for by a license of the family", () => {
    const beside = (expression: string): LicenseFinding =>
      annotateFindings(modelOf(pkg("demo", "1.0.0", [claim("ISC"), claim("MIT or BSD")])), [
        {
          name: "demo",
          detected: { registry: asRawLicense("ISC") },
          expression: canon(expression),
        },
      ]).model.packages[0]!.finding!;

    expect(beside("MIT").staleOverride).toBeUndefined();
    expect(beside("BSD-3-Clause").staleOverride).toBeUndefined();
    expect(beside("ISC").staleOverride?.unaccounted).toBe("MIT or BSD");
  });
});

describe("a clarification that records a label joining a license and a family", () => {
  const LABEL = "MIT and BSD";
  const annotated = (recorded: string, expression: string): LicenseFinding =>
    annotateFindings(modelOf(pkg("demo", "1.0.0", [claim(LABEL)])), [
      {
        name: "demo",
        detected: { registry: asRawLicense(recorded) },
        expression: canon(expression),
      },
    ]).model.packages[0]!.finding!;

  test("matches the label as the source wrote it", () => {
    const finding = annotated(LABEL, "BSD-3-Clause AND MIT");

    expect(finding.staleOverride).toBeUndefined();
    expect(widen(finding.expression)).toBe("BSD-3-Clause AND MIT");
  });

  test("that records only the family has to account for the license beside it", () => {
    expect(annotated("BSD", "BSD-3-Clause AND MIT").staleOverride).toBeUndefined();
    expect(annotated("BSD", "BSD-3-Clause").staleOverride?.unaccounted).toBe(LABEL);
  });

  test("that records another label is stale when it accounts for one part only", () => {
    const beside = (expression: string): LicenseFinding =>
      annotateFindings(modelOf(pkg("demo", "1.0.0", [claim("ISC"), claim("MIT and GPL")])), [
        {
          name: "demo",
          detected: { registry: asRawLicense("ISC") },
          expression: canon(expression),
        },
      ]).model.packages[0]!.finding!;

    expect(beside("ISC AND MIT").staleOverride?.unaccounted).toBe("GPL");
  });
});

describe("a source scan beside a mixed quick check", () => {
  test("a scan of one part conflicts with the other part of a joined label", () => {
    expect(findingOf([claim("MIT and BSD"), scanned("MIT")]).conflict).toEqual(
      findingOf([claim("MIT"), claim("BSD"), scanned("MIT")]).conflict!,
    );
  });

  test("a scan that joins a license and a family replaces nothing", () => {
    const finding = findingOf([claim("MIT"), scanned("MIT and BSD")]);

    expect(finding.conflict).toBeUndefined();
    expect(conjunctionOf(finding).families).toEqual(["BSD"]);
  });

  test("a precise scan that matches the family still conflicts with the other license", () => {
    const finding = findingOf([claim("MPL-2.0"), claim("GPL"), scanned("GPL-3.0-only")]);

    expect(finding.conflict).toEqual({
      kind: "scancode",
      assessed: "GPL-3.0-only",
      disagreeing: ["MPL-2.0"],
    });
  });

  test("a scan that names only a family conflicts with a copyleft license outside it", () => {
    expect(findingOf([claim("GPL-3.0-only"), scanned("Apache")]).conflict).toBeDefined();
    expect(findingOf([claim("GPL-3.0-only"), scanned("GPL")]).conflict).toBeUndefined();
  });

  test("a scan that names only a family stands beside a permissive license", () => {
    const finding = findingOf([claim("MIT"), scanned("BSD")]);

    expect(finding.conflict).toBeUndefined();
    expect(conjunctionOf(finding)).toEqual({
      expression: canon("MIT"),
      families: ["BSD"],
      unrecognizedLabels: [],
    });
  });
});
