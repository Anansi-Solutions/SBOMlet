import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";

import { npmIntroductions } from "../collectors/npmProvenance";
import { poetryIntroductions } from "../collectors/poetryProvenance";
import {
  comparePackages,
  toSortedDependenciesJson,
  type CanonicalDependencies,
  type DependencyIntroduction,
  type PackageEntry,
} from "../model/dependencies";
import {
  asRawLicense,
  asPurl,
  widen,
  asTargetIdentity,
  type Purl,
} from "../../test/brandTestSupport";
import { assertDependencyGraphCoverage, targetsWithDependencyGraph } from "./dependencyGraphs";
import { mergeSboms, mergeSbomsWithIntake, purlSetOf, sanitizeEvidenceText } from "./merge";

const TARGET = asTargetIdentity("libraries/iframe-rpc");
const SYNTHETIC_TARGET = asTargetIdentity("apps/synthetic");

function loadFixture(name: string): unknown {
  return JSON.parse(
    readFileSync(join(import.meta.dir, "..", "..", "test", "fixtures", name), "utf-8"),
  );
}

const volatileDoc = loadFixture("volatile-retained.json");
const trimmedDoc = loadFixture("iframe-rpc-trimmed.json");
const shapesDoc = loadFixture("license-shapes.json");
const pluginFullDoc = loadFixture("plugin-full.json");
const pluginProdDoc = loadFixture("plugin-prod.json");
const poetryGroupsDoc = loadFixture("poetry-groups.json");

function shapesByPurl(): Map<string, PackageEntry> {
  const model = mergeSboms([{ sbom: shapesDoc, targetIdentity: SYNTHETIC_TARGET }]);

  return new Map(model.packages.map((p) => [p.purl, p]));
}

describe("mergeSboms — volatile field immunity", () => {
  test("a doc RETAINING serialNumber/timestamp/annotations yields a model containing none of their values", () => {
    const json = toSortedDependenciesJson(
      mergeSboms([{ sbom: volatileDoc, targetIdentity: TARGET }]),
    );

    // serialNumber UUID substring
    expect(json.includes("3e671687")).toBe(false);
    // metadata.timestamp AND annotations[].timestamp share this date prefix
    expect(json.includes("2026-06-10")).toBe(false);
    // annotations[].text prose date (the hidden fourth volatile field)
    expect(json.includes("created on Wednesday")).toBe(false);
  });

  test("volatile-retained and trimmed fixtures produce byte-identical models", () => {
    const fromVolatile = toSortedDependenciesJson(
      mergeSboms([{ sbom: volatileDoc, targetIdentity: TARGET }]),
    );
    const fromTrimmed = toSortedDependenciesJson(
      mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]),
    );

    expect(fromVolatile).toBe(fromTrimmed);
  });
});

describe("mergeSboms — license claim shapes", () => {
  test("license.id becomes a spdx-id claim", () => {
    expect(shapesByPurl().get(asPurl("pkg:npm/mit-pkg@1.0.0"))?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
  });

  test("license.name becomes a name claim", () => {
    expect(shapesByPurl().get(asPurl("pkg:npm/apache-name-pkg@2.0.0"))?.licenseClaims).toEqual([
      { raw: asRawLicense("Apache License 2.0"), kind: "name", source: "generator" },
    ]);
  });

  test("expression becomes an expression claim", () => {
    expect(shapesByPurl().get(asPurl("pkg:npm/expr-pkg@3.0.0"))?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT OR Apache-2.0"), kind: "expression", source: "generator" },
    ]);
  });

  test("a component without a licenses key yields an empty claims array", () => {
    expect(shapesByPurl().get(asPurl("pkg:npm/no-license-pkg@0.1.0"))?.licenseClaims).toEqual([]);
  });
});

describe("mergeSboms — purl-keyed dedup and root exclusion", () => {
  test("two components sharing one purl produce exactly one PackageEntry", () => {
    const model = mergeSboms([{ sbom: shapesDoc, targetIdentity: SYNTHETIC_TARGET }]);
    const dups = model.packages.filter((p) => p.purl === asPurl("pkg:npm/dup-pkg@1.2.3"));

    expect(dups.length).toBe(1);
    // Prod-wins dev fold (gate safety): one contribution is dev-marked, the
    // other (production) carries no marker — the production contribution forces
    // the merged occurrence to production. A shipped occurrence is never masked
    // to dev.
    expect(dups[0]?.occurrences).toEqual([{ target: SYNTHETIC_TARGET, isDevDependency: false }]);
    // claims concatenated across the duplicate entries
    expect(dups[0]?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
  });

  test("duplicate purl entries BOTH carrying the same license claim yield exactly one claim", () => {
    // The real cdxgen dup shape: one entry sourced from yarn.lock, one from
    // package.json, both claiming MIT — must not render "MIT, MIT".
    const doc = {
      components: [
        {
          name: "twice-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/twice-pkg@1.0.0"),
          licenses: [{ license: { id: "MIT" } }],
          properties: [{ name: "SrcFile", value: "yarn.lock" }],
        },
        {
          name: "twice-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/twice-pkg@1.0.0"),
          licenses: [{ license: { id: "MIT" } }],
          properties: [{ name: "SrcFile", value: "package.json" }],
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(model.packages.length).toBe(1);
    expect(model.packages[0]?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
  });

  test("claims differing in raw value or kind all survive the dedup", () => {
    const doc = {
      components: [
        {
          name: "multi-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/multi-pkg@1.0.0"),
          licenses: [{ license: { id: "MIT" } }],
        },
        {
          name: "multi-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/multi-pkg@1.0.0"),
          licenses: [{ license: { name: "MIT" } }, { license: { id: "ISC" } }],
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(model.packages[0]?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
      { raw: asRawLicense("MIT"), kind: "name", source: "generator" },
      { raw: asRawLicense("ISC"), kind: "spdx-id", source: "generator" },
    ]);
  });

  const BLANK_CLAIMS: ReadonlyArray<{ label: string; claim: unknown }> = [
    { label: "an empty expression", claim: { expression: "" } },
    { label: "an empty license id", claim: { license: { id: "" } } },
    { label: "an empty license name", claim: { license: { name: "" } } },
    { label: "a whitespace-only expression", claim: { expression: "   " } },
  ];

  for (const { label, claim } of BLANK_CLAIMS) {
    test(`${label} is skipped as an absent claim`, () => {
      const doc = {
        components: [
          {
            name: "blank-pkg",
            version: "1.0.0",
            purl: asPurl("pkg:npm/blank-pkg@1.0.0"),
            licenses: [claim, { license: { id: "MIT" } }],
          },
        ],
      };
      const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

      expect(model.packages[0]?.licenseClaims).toEqual([
        { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
      ]);
    });
  }

  test("an empty expression falls through to the entry's license id", () => {
    const doc = {
      components: [
        {
          name: "blank-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/blank-pkg@1.0.0"),
          licenses: [{ expression: "", license: { id: "MIT" } }],
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(model.packages[0]?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
  });

  test("the same document merged for two targets does not duplicate claims", () => {
    // The multi-target merge shape: every shared dependency with a known
    // license would otherwise render "MIT, MIT".
    const model = mergeSboms([
      { sbom: shapesDoc, targetIdentity: asTargetIdentity("apps/a") },
      { sbom: shapesDoc, targetIdentity: asTargetIdentity("apps/b") },
    ]);
    const mitPkg = model.packages.find((p) => p.purl === asPurl("pkg:npm/mit-pkg@1.0.0"));

    expect(mitPkg?.occurrences).toEqual([
      { target: asTargetIdentity("apps/a"), isDevDependency: false },
      { target: asTargetIdentity("apps/b"), isDevDependency: false },
    ]);
    expect(mitPkg?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
  });

  test("a components[] entry whose purl equals metadata.component.purl is excluded", () => {
    const entries = shapesByPurl();

    expect(entries.has(asPurl("pkg:npm/synthetic-root@1.0.0"))).toBe(false);
  });

  test("metadata.component itself never becomes a package", () => {
    const model = mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]);

    expect(model.packages.some((p) => p.purl === asPurl("pkg:npm/iframe-rpc"))).toBe(false);
    expect(model.packages.some((p) => p.name === "iframe-rpc")).toBe(false);
  });
});

describe("mergeSboms — dev marker, scope, and display name", () => {
  test("cdx:npm:package:development=true maps to a dev-marked occurrence", () => {
    const model = mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]);
    const remapping = model.packages.find(
      (p) => p.purl === asPurl("pkg:npm/%40ampproject/remapping@2.3.0"),
    );

    expect(remapping?.occurrences).toEqual([{ target: TARGET, isDevDependency: true }]);
    expect(remapping?.rawScope).toBe("optional");
  });

  test("a component without the dev property maps to a prod occurrence", () => {
    const model = mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]);
    const semver = model.packages.find((p) => p.purl === asPurl("pkg:npm/semver@7.6.0"));

    expect(semver?.occurrences).toEqual([{ target: TARGET, isDevDependency: false }]);
    expect(semver?.rawScope).toBe("required");
  });

  test("scope taxonomy is 'app' for every entry this phase", () => {
    const model = mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]);

    expect(model.packages.length).toBeGreaterThan(0);
    expect(model.packages.every((p) => p.scope === "app")).toBe(true);
  });

  test("group '@ampproject' + name 'remapping' gets display name '@ampproject/remapping'", () => {
    const model = mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]);
    const remapping = model.packages.find(
      (p) => p.purl === asPurl("pkg:npm/%40ampproject/remapping@2.3.0"),
    );

    expect(widen(remapping?.name)).toBe("@ampproject/remapping");
  });

  // Inline doc modeling the real cdxgen shape from the live SBOM (gap 19):
  // ungrouped npm packages are emitted with group: "" — not an absent key.
  // Raw SBOM showed {"name":"abab","group":"","purl":"pkg:npm/abab@2.0.6"}.
  const groupShapesDoc = {
    components: [
      {
        name: "abab",
        version: "2.0.6",
        purl: asPurl("pkg:npm/abab@2.0.6"),
        group: "",
      },
      {
        name: "pkg-a",
        version: "1.0.0",
        purl: asPurl("pkg:npm/%40scope/pkg-a@1.0.0"),
        group: "@scope",
      },
      {
        name: "bare-pkg",
        version: "1.0.0",
        purl: asPurl("pkg:npm/bare-pkg@1.0.0"),
      },
    ],
  };

  test("group '' (the real cdxgen ungrouped shape) yields the bare name with no leading slash", () => {
    const model = mergeSboms([{ sbom: groupShapesDoc, targetIdentity: SYNTHETIC_TARGET }]);
    const abab = model.packages.find((p) => p.purl === asPurl("pkg:npm/abab@2.0.6"));

    expect(widen(abab?.name)).toBe("abab");
    expect(abab?.name.startsWith("/")).toBe(false);
  });

  test("fixture component with group '' yields a slash-free display name", () => {
    const entry = shapesByPurl().get(asPurl("pkg:npm/empty-group-pkg@1.0.0"));

    expect(widen(entry?.name)).toBe("empty-group-pkg");
    expect(entry?.name.startsWith("/")).toBe(false);
  });

  test("scoped group and absent group keep their existing display-name contracts", () => {
    const model = mergeSboms([{ sbom: groupShapesDoc, targetIdentity: SYNTHETIC_TARGET }]);
    const byPurl = new Map(model.packages.map((p) => [p.purl, p]));

    expect(widen(byPurl.get(asPurl("pkg:npm/%40scope/pkg-a@1.0.0"))?.name)).toBe("@scope/pkg-a");
    expect(widen(byPurl.get(asPurl("pkg:npm/bare-pkg@1.0.0"))?.name)).toBe("bare-pkg");
  });
});

describe("mergeSboms — ordering, occurrences, and malformed entries", () => {
  test("packages are sorted by comparePackages", () => {
    const model = mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]);
    const resorted = [...model.packages].sort(comparePackages);

    expect(model.packages).toEqual(resorted);
  });

  test("each entry's occurrences equal [targetIdentity]", () => {
    const model = mergeSboms([{ sbom: trimmedDoc, targetIdentity: TARGET }]);

    expect(model.packages.length).toBeGreaterThan(0);
    expect(model.packages.every((p) => p.occurrences.length === 1)).toBe(true);
    expect(model.packages.every((p) => p.occurrences[0]?.target === TARGET)).toBe(true);
  });

  test("multiple inputs union occurrences, sorted ascending", () => {
    const model = mergeSboms([
      { sbom: trimmedDoc, targetIdentity: asTargetIdentity("libraries/iframe-rpc") },
      { sbom: trimmedDoc, targetIdentity: asTargetIdentity("apps/example") },
    ]);

    expect(model.packages.length).toBeGreaterThan(0);
    for (const pkg of model.packages) {
      expect(pkg.occurrences.map((o) => widen(o.target))).toEqual([
        "apps/example",
        "libraries/iframe-rpc",
      ]);
    }
  });

  test("the same target identity twice is deduped in occurrences", () => {
    const model = mergeSboms([
      { sbom: trimmedDoc, targetIdentity: TARGET },
      { sbom: trimmedDoc, targetIdentity: TARGET },
    ]);

    expect(model.packages.every((p) => p.occurrences.length === 1)).toBe(true);
  });

  test("entries lacking a string purl, name, or version are skipped without throwing", () => {
    const model = mergeSboms([{ sbom: shapesDoc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(model.packages.some((p) => p.name === "missing-everything")).toBe(false);
    expect(model.packages.some((p) => p.name === "bad-version")).toBe(false);
  });
});

describe("mergeSboms — field-level tolerance at the boundary (C1, W1, I1)", () => {
  // The boundary's contract: a present-but-wrong-typed OPTIONAL field never
  // drops a component or a document — only an absent/non-string purl/name/
  // version triple is a drop gate. These prove the pre-refactor per-field
  // leniency is restored: a wrong-typed optional is treated as ABSENT, the
  // package is KEPT.

  // W1: one wrong-typed optional field on an otherwise-valid component.
  const wrongTypedOptionals: Array<[string, Record<string, unknown>]> = [
    ["group: 5", { group: 5 }],
    ["group: null", { group: null }],
    ["scope: 99", { scope: 99 }],
    ["author: array", { author: ["x"] }],
    ["licenses: string", { licenses: "MIT" }],
    ["properties: object", { properties: {} }],
    ["evidence: string", { evidence: "x" }],
  ];

  for (const [label, extra] of wrongTypedOptionals) {
    test(`a valid purl/name/version with wrong-typed ${label} is KEPT, the field absent`, () => {
      const doc = {
        components: [
          {
            name: "kept-pkg",
            version: "1.0.0",
            purl: asPurl("pkg:npm/kept-pkg@1.0.0"),
            ...extra,
          },
        ],
      };
      const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

      expect(model.packages.length).toBe(1);
      const pkg = model.packages[0];

      // Wrong-typed group → displayName falls back to the bare name.
      expect(widen(pkg?.name)).toBe("kept-pkg");
      // Wrong-typed scope → no rawScope recorded.
      expect(pkg?.rawScope).toBeUndefined();
      // Wrong-typed licenses → empty claims (non-array coerces to absent).
      expect(pkg?.licenseClaims).toEqual([]);
      // Wrong-typed author/evidence → no attribution fabricated.
      expect(pkg?.attribution).toBeUndefined();
    });
  }

  test("valid group/scope still apply normally (leniency does not blanket-drop good values)", () => {
    const doc = {
      components: [
        {
          name: "pkg-a",
          version: "1.0.0",
          purl: asPurl("pkg:npm/%40scope/pkg-a@1.0.0"),
          group: "@scope",
          scope: "required",
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(widen(model.packages[0]?.name)).toBe("@scope/pkg-a");
    expect(model.packages[0]?.rawScope).toBe("required");
  });

  // C1: malformed metadata must not drop the whole components array.
  test("metadata: null with two valid components yields TWO packages (root purl simply absent)", () => {
    const doc = {
      metadata: null,
      components: [
        { name: "a", version: "1.0.0", purl: asPurl("pkg:npm/a@1.0.0") },
        { name: "b", version: "2.0.0", purl: asPurl("pkg:npm/b@2.0.0") },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(widen(model.packages.map((p) => p.purl).sort())).toEqual([
      asPurl("pkg:npm/a@1.0.0"),
      asPurl("pkg:npm/b@2.0.0"),
    ]);
  });

  test("metadata.component.purl: number (non-string) keeps all components, excludes nothing as root", () => {
    const doc = {
      metadata: { component: { purl: 12345 } },
      components: [
        { name: "a", version: "1.0.0", purl: asPurl("pkg:npm/a@1.0.0") },
        { name: "b", version: "2.0.0", purl: asPurl("pkg:npm/b@2.0.0") },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(model.packages.length).toBe(2);
  });

  test("a valid string root purl is still excluded from the inventory (no regression)", () => {
    const doc = {
      metadata: { component: { purl: asPurl("pkg:npm/root@0.0.0") } },
      components: [
        { name: "root", version: "0.0.0", purl: asPurl("pkg:npm/root@0.0.0") },
        { name: "a", version: "1.0.0", purl: asPurl("pkg:npm/a@1.0.0") },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(widen(model.packages.map((p) => p.purl))).toEqual([asPurl("pkg:npm/a@1.0.0")]);
  });

  // I1: purlSetOf must read purl through an independent tolerant narrow —
  // malformed metadata or a mistyped sibling field never empties the set.
  test("purlSetOf with metadata: null still collects every component purl", () => {
    const doc = {
      metadata: null,
      components: [
        { name: "a", version: "1.0.0", purl: asPurl("pkg:npm/a@1.0.0") },
        { name: "b", version: "2.0.0", purl: asPurl("pkg:npm/b@2.0.0") },
      ],
    };

    expect([...purlSetOf(doc)].sort()).toEqual([
      asPurl("pkg:npm/a@1.0.0"),
      asPurl("pkg:npm/b@2.0.0"),
    ]);
  });

  test("purlSetOf with dependencies: null still collects every component purl", () => {
    const doc = {
      components: [{ name: "a", version: "1.0.0", purl: asPurl("pkg:npm/a@1.0.0") }],
      dependencies: null,
    };

    expect([...purlSetOf(doc)]).toEqual([asPurl("pkg:npm/a@1.0.0")]);
  });

  test("purlSetOf keeps a component's purl even when a sibling optional field is wrong-typed", () => {
    const doc = {
      components: [
        {
          name: "p",
          version: "1.0.0",
          purl: asPurl("pkg:npm/p@1.0.0"),
          group: 5,
        },
      ],
    };

    expect([...purlSetOf(doc)]).toEqual([asPurl("pkg:npm/p@1.0.0")]);
  });
});

describe("mergeSboms — occurrence-level dev/prod scope", () => {
  // The multi-target shape: the same purl consumed by two workspaces,
  // dev-marked in only one — "dev in docs, prod in frontend" is legal and both
  // flags must survive independently.
  const devProperty = { name: "cdx:npm:package:development", value: "true" };
  const sharedDevDoc = {
    components: [
      {
        name: "shared-pkg",
        version: "1.0.0",
        purl: asPurl("pkg:npm/shared-pkg@1.0.0"),
        properties: [devProperty],
      },
    ],
  };
  const sharedProdDoc = {
    components: [
      {
        name: "shared-pkg",
        version: "1.0.0",
        purl: asPurl("pkg:npm/shared-pkg@1.0.0"),
      },
    ],
  };

  test("a purl shared by two targets carries independent per-target dev flags", () => {
    const model = mergeSboms([
      { sbom: sharedDevDoc, targetIdentity: asTargetIdentity("apps/a") },
      { sbom: sharedProdDoc, targetIdentity: asTargetIdentity("apps/b") },
    ]);

    // One row per purl with one occurrence object per target.
    expect(model.packages.length).toBe(1);
    expect(model.packages[0]?.occurrences).toEqual([
      { target: asTargetIdentity("apps/a"), isDevDependency: true },
      { target: asTargetIdentity("apps/b"), isDevDependency: false },
    ]);
  });

  test("the same purl twice in ONE document folds dev flags prod-wins into one occurrence", () => {
    // Property-marker collectors (cdxgen/bun) can emit the same purl twice for
    // one target with DIVERGENT dev markers — here one component is dev-marked
    // and its twin is not (production). The fold is prod-wins: the production
    // twin forces the single occurrence to production, so a shipped copyleft can
    // never be masked to dev (gate safety). The plugin dual-run path never
    // diverges — its duplicates share dev = !prodPurlSet.has(purl) — so this
    // fold direction is observable only on the property-marker collectors.
    const doc = {
      components: [
        {
          name: "dup-scope-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/dup-scope-pkg@1.0.0"),
          properties: [devProperty],
        },
        {
          name: "dup-scope-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/dup-scope-pkg@1.0.0"),
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: SYNTHETIC_TARGET }]);

    expect(model.packages.length).toBe(1);
    expect(model.packages[0]?.occurrences).toEqual([
      { target: SYNTHETIC_TARGET, isDevDependency: false },
    ]);
  });

  test("occurrences sort by target via compareCodeUnits regardless of input order", () => {
    // Merge inputs given in reverse target order still yield sorted output.
    const model = mergeSboms([
      { sbom: sharedProdDoc, targetIdentity: asTargetIdentity("apps/b") },
      { sbom: sharedDevDoc, targetIdentity: asTargetIdentity("apps/a") },
    ]);

    expect(model.packages[0]?.occurrences).toEqual([
      { target: asTargetIdentity("apps/a"), isDevDependency: true },
      { target: asTargetIdentity("apps/b"), isDevDependency: false },
    ]);
  });
});

describe("mergeSboms — CollectedSbom.scope threading", () => {
  // A minimal docker SBOM (the emitter shape): one deb + one apk component.
  const osDoc = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: [
      {
        type: "library",
        name: "libc6",
        version: "2.36-9",
        purl: asPurl("pkg:deb/debian/libc6@2.36-9"),
      },
      {
        type: "library",
        name: "musl",
        version: "1.2.4-r2",
        purl: asPurl("pkg:apk/alpine/musl@1.2.4-r2"),
      },
    ],
  };

  test('an input with scope:"os" tags every produced PackageEntry scope "os"', () => {
    const model = mergeSboms([
      { sbom: osDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
    ]);

    expect(model.packages.length).toBe(2);
    expect(model.packages.every((p) => p.scope === "os")).toBe(true);
  });

  test('absent scope still defaults to "app" (regression — existing entries unchanged)', () => {
    const model = mergeSboms([{ sbom: osDoc, targetIdentity: asTargetIdentity("backend") }]);

    expect(model.packages.length).toBe(2);
    expect(model.packages.every((p) => p.scope === "app")).toBe(true);
  });

  test("scope is per-input: app-scope and os-scope inputs coexist in one model", () => {
    const model = mergeSboms([
      { sbom: trimmedDoc, targetIdentity: TARGET },
      { sbom: osDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
    ]);
    const os = model.packages.filter((p) => p.scope === "os");
    const app = model.packages.filter((p) => p.scope === "app");

    expect(widen(os.map((p) => p.purl).sort())).toEqual([
      asPurl("pkg:apk/alpine/musl@1.2.4-r2"),
      asPurl("pkg:deb/debian/libc6@2.36-9"),
    ]);
    expect(app.length).toBeGreaterThan(0);
    expect(app.every((p) => p.purl.startsWith("pkg:npm/"))).toBe(true);
  });

  // #4: mergeInto never reconciled scope on a purl collision, so a purl shared
  // between a gating (app) input and a non-gating (os) input could be silently
  // demoted to "os" purely by input order. The gating "app" scope must WIN so a
  // shared dependency is never silently moved out of the gate.
  describe("scope reconciliation on a shared purl (#4: gating app wins over os)", () => {
    const SHARED = asPurl("pkg:deb/debian/libc6@2.36-9");
    const appDoc = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [{ type: "library", name: "libc6", version: "2.36-9", purl: SHARED }],
    };

    test("os-input FIRST, app-input second → shared purl resolves to app", () => {
      const model = mergeSboms([
        { sbom: osDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
        { sbom: appDoc, targetIdentity: asTargetIdentity("backend") },
      ]);
      const shared = model.packages.find((p) => p.purl === SHARED);

      expect(shared?.scope).toBe("app");
    });

    test("app-input FIRST, os-input second → shared purl still resolves to app (order-independent)", () => {
      const model = mergeSboms([
        { sbom: appDoc, targetIdentity: asTargetIdentity("backend") },
        { sbom: osDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
      ]);
      const shared = model.packages.find((p) => p.purl === SHARED);

      expect(shared?.scope).toBe("app");
    });

    test("a purl present ONLY in os input keeps os scope (no spurious promotion)", () => {
      const model = mergeSboms([
        { sbom: osDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
      ]);
      const musl = model.packages.find((p) => p.purl === asPurl("pkg:apk/alpine/musl@1.2.4-r2"));

      expect(musl?.scope).toBe("os");
    });
  });
});

// DOCK-03: full-image scan collision semantics. These are PROOF tests — the
// dedup behavior is already implemented by mergeInto's #4 app-wins scope
// reconciliation (merge.ts:458-465) and its prod-wins occurrence fold
// (merge.ts:424-441), plus mergeSboms' purl-verbatim byPurl key. Nothing here
// changes src/merge/merge.ts; a red test in this describe is a real finding.
describe("mergeSboms — full-image scope collision (app wins, image occurrence annotated)", () => {
  // A %40-scoped npm purl — the verified purl-encoding-compatible case between
  // the app generators (cdxgen/yarn plugin) and syft's image scan.
  const SHARED_NPM = asPurl("pkg:npm/%40scope/shared@1.0.0");

  const appDoc = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: [
      {
        type: "library",
        name: "shared",
        group: "@scope",
        version: "1.0.0",
        purl: SHARED_NPM,
      },
    ],
  };

  const imageDoc = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: [
      {
        type: "library",
        name: "shared",
        group: "@scope",
        version: "1.0.0",
        purl: SHARED_NPM,
      },
    ],
  };

  test("an npm purl shared between an app input and the image input folds to one app-scope row with the docker occurrence in Used-in — os-first order", () => {
    const model = mergeSboms([
      { sbom: imageDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
      { sbom: appDoc, targetIdentity: asTargetIdentity("backend") },
    ]);
    const shared = model.packages.filter((p) => p.purl === SHARED_NPM);

    // ONE row, never two — the "annotated, never duplicated" posture.
    expect(shared.length).toBe(1);
    expect(shared[0]?.scope).toBe("app");
    expect(shared[0]?.occurrences).toEqual([
      { target: asTargetIdentity("backend"), isDevDependency: false },
      { target: asTargetIdentity("docker:img/Dockerfile"), isDevDependency: false },
    ]);
  });

  test("an npm purl shared between an app input and the image input folds to one app-scope row with the docker occurrence in Used-in — app-first order (#4 makes order irrelevant)", () => {
    const model = mergeSboms([
      { sbom: appDoc, targetIdentity: asTargetIdentity("backend") },
      { sbom: imageDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
    ]);
    const shared = model.packages.filter((p) => p.purl === SHARED_NPM);

    expect(shared.length).toBe(1);
    expect(shared[0]?.scope).toBe("app");
    expect(shared[0]?.occurrences).toEqual([
      { target: asTargetIdentity("backend"), isDevDependency: false },
      { target: asTargetIdentity("docker:img/Dockerfile"), isDevDependency: false },
    ]);
  });

  // A package the app lockfile marks dev-only
  // still ships in the built image. The image occurrence is never dev (syft
  // carries no dev/prod concept), so mergeInto's prod-wins occurrence fold
  // NEVER collapses the two into one dev-only occurrence — each target keeps
  // its own flag. The package-level classification (render/markdown.ts
  // isDevelopmentOnly: production iff ANY occurrence is non-dev) therefore
  // reads production. This is the conscious, locked consequence: a package
  // shipped in a distributed image carries production distribution
  // obligations even when the app lockfile marks it dev.
  test("a dev-only app package that also ships in the image classifies as production (annotate decision)", () => {
    const devAppDoc = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "shared",
          group: "@scope",
          version: "1.0.0",
          purl: SHARED_NPM,
          properties: [{ name: "cdx:npm:package:development", value: "true" }],
        },
      ],
    };
    const model = mergeSboms([
      { sbom: devAppDoc, targetIdentity: asTargetIdentity("backend") },
      { sbom: imageDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
    ]);
    const shared = model.packages.find((p) => p.purl === SHARED_NPM);

    // Occurrence-level flags per target — the shape that drives the
    // package-level classification (isDevelopmentOnly requires EVERY
    // occurrence dev; here one is not, so the package is production).
    expect(shared?.occurrences).toEqual([
      { target: asTargetIdentity("backend"), isDevDependency: true },
      { target: asTargetIdentity("docker:img/Dockerfile"), isDevDependency: false },
    ]);
    expect(shared?.occurrences.every((o) => o.isDevDependency)).toBe(false);
  });

  test("an image-only package keeps scope os", () => {
    const osOnlyDoc = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "libc6",
          version: "2.36-9",
          purl: asPurl("pkg:deb/debian/libc6@2.36-9"),
        },
      ],
    };
    const model = mergeSboms([
      { sbom: osOnlyDoc, targetIdentity: asTargetIdentity("docker:img/Dockerfile"), scope: "os" },
    ]);
    const os = model.packages.find((p) => p.purl === asPurl("pkg:deb/debian/libc6@2.36-9"));

    expect(os?.scope).toBe("os");
  });

  // Documented limitation of the generated-image model: a component whose
  // name/purl matches the scanning repo's own package, arriving ONLY via the
  // image input, has no rootPurl to exclude it against (the docker OS-SBOM
  // input carries no metadata.component — rootPurlOf reads undefined for it),
  // so the self-reference is retained as a normal os-scope row rather than
  // filtered as first-party. A built image containing the app itself lists it
  // under the image scope.
  test("a component named like the scanning repo arriving only via the image input is retained as an os row (documented limitation)", () => {
    const selfInImageDoc = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "sbomlet",
          version: "1.0.0",
          purl: asPurl("pkg:npm/sbomlet@1.0.0"),
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: selfInImageDoc,
        targetIdentity: asTargetIdentity("docker:img/Dockerfile"),
        scope: "os",
      },
    ]);
    const self = model.packages.find((p) => p.purl === asPurl("pkg:npm/sbomlet@1.0.0"));

    expect(self).toBeDefined();
    expect(self?.scope).toBe("os");
  });
});

describe("mergeSboms — plugin dual-run prod diff", () => {
  // The plugin emits NO properties and NO scope on any component (verified
  // live); dev/prod is derived exclusively from the dual-run set diff:
  // dev = full-run purls ∖ production-run purls.
  function pluginModel(prodPurlSet: ReadonlySet<Purl>): Map<string, PackageEntry> {
    const model = mergeSboms([{ sbom: pluginFullDoc, targetIdentity: TARGET, prodPurlSet }]);

    return new Map(model.packages.map((p) => [p.purl, p]));
  }

  test("purls absent from the prod run are dev; purls present in the prod run are prod", () => {
    const byPurl = pluginModel(purlSetOf(pluginProdDoc));

    // full-only → dev
    expect(byPurl.get(asPurl("pkg:npm/%40eslint/eslintrc@3.3.3"))?.occurrences).toEqual([
      { target: TARGET, isDevDependency: true },
    ]);
    expect(byPurl.get(asPurl("pkg:npm/type-fest@4.26.1"))?.occurrences).toEqual([
      { target: TARGET, isDevDependency: true },
    ]);
    // present in prod → prod
    expect(byPurl.get(asPurl("pkg:npm/semver@7.7.1"))?.occurrences).toEqual([
      { target: TARGET, isDevDependency: false },
    ]);
    expect(byPurl.get(asPurl("pkg:npm/argparse@2.0.1"))?.occurrences).toEqual([
      { target: TARGET, isDevDependency: false },
    ]);
  });

  test("an EMPTY prod purl set marks every occurrence dev (verified devDeps-only case)", () => {
    // Mirrors the verified iframe-rpc run: --production on a devDeps-only
    // project yields exactly 0 components, so everything in full is dev.
    const byPurl = pluginModel(new Set());

    for (const pkg of byPurl.values()) {
      expect(pkg.occurrences).toEqual([{ target: TARGET, isDevDependency: true }]);
    }

    expect(byPurl.size).toBeGreaterThan(0);
  });

  test("prodPurlSet is authoritative over the cdxgen dev property when both are present", () => {
    // RESEARCH Open Question 7: each generator's own semantics apply per
    // target — when the dual-run diff exists, property markers are ignored.
    const doc = {
      components: [
        {
          name: "marked-dev-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/marked-dev-pkg@1.0.0"),
          properties: [{ name: "cdx:npm:package:development", value: "true" }],
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: doc,
        targetIdentity: SYNTHETIC_TARGET,
        prodPurlSet: new Set([asPurl("pkg:npm/marked-dev-pkg@1.0.0")]),
      },
    ]);

    expect(model.packages[0]?.occurrences).toEqual([
      { target: SYNTHETIC_TARGET, isDevDependency: false },
    ]);
  });

  test("the CycloneDX-1.6 acknowledgement field parses through unchanged as a normal spdx-id claim", () => {
    const byPurl = pluginModel(purlSetOf(pluginProdDoc));

    expect(byPurl.get(asPurl("pkg:npm/%40eslint/eslintrc@3.3.3"))?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
    expect(byPurl.get(asPurl("pkg:npm/semver@7.7.1"))?.licenseClaims).toEqual([
      { raw: asRawLicense("ISC"), kind: "spdx-id", source: "generator" },
    ]);
  });

  test("the plugin's exact-duplicate purl pair folds to one entry with one occurrence", () => {
    // The verified virtual-instance artifact: 21 exact-duplicate purl pairs
    // on iframe-rpc. plugin-full.json carries one such pair (type-fest).
    const model = mergeSboms([
      {
        sbom: pluginFullDoc,
        targetIdentity: TARGET,
        prodPurlSet: purlSetOf(pluginProdDoc),
      },
    ]);
    const dups = model.packages.filter((p) => p.purl === asPurl("pkg:npm/type-fest@4.26.1"));

    expect(dups.length).toBe(1);
    expect(dups[0]?.occurrences).toEqual([{ target: TARGET, isDevDependency: true }]);
    expect(dups[0]?.licenseClaims).toEqual([
      { raw: asRawLicense("(MIT OR CC0-1.0)"), kind: "expression", source: "generator" },
    ]);
  });
});

describe("mergeSboms — per-workspace inputs (yarn workspace units)", () => {
  // Per-workspace classification is a MODEL-level lock, not just a
  // fixture-level observation — this describe mirrors the plugin dual-run
  // suite's per-input construction idiom (lines 896-906) but drives TWO
  // distinct targetIdentity inputs at once, the shape collectTargets'
  // workspace expansion produces for a workspaces monorepo.

  test("two distinct-purl workspace inputs attribute occurrences to their OWN target, independently prod/dev split", () => {
    const backendDoc = {
      components: [
        {
          name: "ms",
          version: "2.1.3",
          purl: asPurl("pkg:npm/ms@2.1.3"),
        },
        {
          name: "isarray",
          version: "2.0.5",
          purl: asPurl("pkg:npm/isarray@2.0.5"),
        },
      ],
    };
    const frontendDoc = {
      components: [
        {
          name: "sax",
          version: "1.4.1",
          purl: asPurl("pkg:npm/sax@1.4.1"),
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: backendDoc,
        targetIdentity: asTargetIdentity("backend"),
        prodPurlSet: new Set([asPurl("pkg:npm/ms@2.1.3")]),
      },
      {
        sbom: frontendDoc,
        targetIdentity: asTargetIdentity("frontend"),
        prodPurlSet: new Set([asPurl("pkg:npm/sax@1.4.1")]),
      },
    ]);
    const byPurl = new Map(model.packages.map((p) => [p.purl, p]));

    expect(byPurl.get(asPurl("pkg:npm/ms@2.1.3"))?.occurrences).toEqual([
      { target: asTargetIdentity("backend"), isDevDependency: false },
    ]);
    expect(byPurl.get(asPurl("pkg:npm/isarray@2.0.5"))?.occurrences).toEqual([
      { target: asTargetIdentity("backend"), isDevDependency: true },
    ]);
    expect(byPurl.get(asPurl("pkg:npm/sax@1.4.1"))?.occurrences).toEqual([
      { target: asTargetIdentity("frontend"), isDevDependency: false },
    ]);
  });

  test("a purl shared by two workspaces (prod in one, dev in the other) folds to ONE entry, TWO occurrences, single attribution", () => {
    const sharedPurl = asPurl("pkg:npm/shared-lib@1.0.0");
    const backendDoc = {
      components: [
        {
          name: "shared-lib",
          version: "1.0.0",
          purl: sharedPurl,
          licenses: [{ license: { id: "MIT" } }],
        },
      ],
    };
    const frontendDoc = {
      components: [
        {
          name: "shared-lib",
          version: "1.0.0",
          purl: sharedPurl,
          licenses: [{ license: { id: "MIT" } }],
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: backendDoc,
        targetIdentity: asTargetIdentity("backend"),
        prodPurlSet: new Set([sharedPurl]),
      },
      {
        sbom: frontendDoc,
        targetIdentity: asTargetIdentity("frontend"),
        prodPurlSet: new Set(),
      },
    ]);
    const shared = model.packages.filter((p) => p.purl === sharedPurl);

    // One package entry — the purl-keyed fold never duplicates across inputs.
    expect(shared.length).toBe(1);
    // Two occurrences, sorted by target: backend (prod) before frontend (dev).
    expect(shared[0]?.occurrences).toEqual([
      { target: asTargetIdentity("backend"), isDevDependency: false },
      { target: asTargetIdentity("frontend"), isDevDependency: true },
    ]);
    // First-seen license claim, never duplicated by the second input's
    // identical MIT claim.
    expect(shared[0]?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
  });

  test("the root unit's own EMPTY prod set never suppresses a shared purl's production occurrence contributed by a sibling workspace unit", () => {
    // A dev-only root (its --production run legitimately yields an empty
    // set) also carries the SAME purl in its full run (a plausible shared
    // transitive) AND, independently, that purl is a genuine production
    // dependency of "backend". The root's empty prodPurlSet must never
    // leak into backend's occurrence: mergeSboms reads each
    // occurrence's isDevDependency from ONLY its own input's
    // prodPurlSet — there is no shared/global state a wrong (or merely
    // empty) unit could poison.
    const sharedPurl = asPurl("pkg:npm/shared-lib@1.0.0");
    const rootDoc = {
      components: [{ name: "shared-lib", version: "1.0.0", purl: sharedPurl }],
    };
    const backendDoc = {
      components: [{ name: "shared-lib", version: "1.0.0", purl: sharedPurl }],
    };
    const model = mergeSboms([
      {
        sbom: rootDoc,
        targetIdentity: asTargetIdentity("."),
        prodPurlSet: new Set(), // the dev-only root's empty --production run
      },
      {
        sbom: backendDoc,
        targetIdentity: asTargetIdentity("backend"),
        prodPurlSet: new Set([sharedPurl]),
      },
    ]);
    const shared = model.packages.find((p) => p.purl === sharedPurl);

    // Two occurrences: root correctly dev, backend correctly production —
    // root's empty set decided ONLY root's own occurrence.
    expect(shared?.occurrences).toEqual([
      { target: asTargetIdentity("."), isDevDependency: true },
      { target: asTargetIdentity("backend"), isDevDependency: false },
    ]);
  });

  test("a cross-workspace dependency (member depending on a sibling workspace) is filtered by the existing two-signal first-party rule fed with root-lock firstPartyNames", () => {
    // "backend" is a first-party workspace member (root-lock firstPartyNames)
    // and, when it appears INSIDE frontend's own SBOM as a workspace-linked
    // dependency, it carries the yarn local-version marker — the existing
    // belt-and-braces rule (name in set AND local-version marker) skips it.
    const frontendDoc = {
      components: [
        {
          name: "backend",
          version: "0.0.0-use.local",
          purl: asPurl("pkg:npm/backend@0.0.0-use.local"),
        },
        {
          name: "sax",
          version: "1.4.1",
          purl: asPurl("pkg:npm/sax@1.4.1"),
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: frontendDoc,
        targetIdentity: asTargetIdentity("frontend"),
        prodPurlSet: new Set([asPurl("pkg:npm/sax@1.4.1")]),
        firstPartyNames: new Set(["backend", "frontend"]),
      },
    ]);

    expect(model.packages.some((p) => p.name === "backend")).toBe(false);
    // A real third-party package is untouched by the skip.
    expect(model.packages.some((p) => p.purl === asPurl("pkg:npm/sax@1.4.1"))).toBe(true);
  });

  test("the SAME name at a REAL version (not the local-version marker) is kept even when the name is in firstPartyNames", () => {
    const frontendDoc = {
      components: [
        {
          // Same name as a workspace member, but a REAL published version —
          // the second signal is absent, so the two-signal rule keeps it.
          name: "backend",
          version: "3.2.1",
          purl: asPurl("pkg:npm/backend@3.2.1"),
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: frontendDoc,
        targetIdentity: asTargetIdentity("frontend"),
        firstPartyNames: new Set(["backend"]),
      },
    ]);

    expect(model.packages.some((p) => p.purl === asPurl("pkg:npm/backend@3.2.1"))).toBe(true);
  });
});

describe("mergeSboms — python dev-group marker", () => {
  const PY_TARGET = asTargetIdentity("apps/jupyter");

  test("cdx:pyproject:group 'dev' is dev; custom group and group-less stay prod; purls are pkg:pypi", () => {
    const model = mergeSboms([{ sbom: poetryGroupsDoc, targetIdentity: PY_TARGET }]);
    const byPurl = new Map(model.packages.map((p) => [p.purl, p]));

    expect(byPurl.get(asPurl("pkg:pypi/pytest@8.3.4"))?.occurrences).toEqual([
      { target: PY_TARGET, isDevDependency: true },
    ]);
    // custom group "docs" stays prod (conservative semantics)
    expect(byPurl.get(asPurl("pkg:pypi/sphinx@8.1.3"))?.occurrences).toEqual([
      { target: PY_TARGET, isDevDependency: false },
    ]);
    // no group property at all stays prod
    expect(byPurl.get(asPurl("pkg:pypi/anyio@4.8.0"))?.occurrences).toEqual([
      { target: PY_TARGET, isDevDependency: false },
    ]);
    expect(model.packages.every((p) => p.purl.startsWith("pkg:pypi/"))).toBe(true);
  });
});

describe("mergeSboms — npm optional guard on the dev property", () => {
  // npm-scope-properties.json carries the verified cdxgen 12.5.1 component
  // shapes: optional-prod platform binaries (the @next/swc-* class) carry both
  // cdx:npm:package:development=true and cdx:npm:package:optional=true. The
  // rule: isDev = development && !optional — without the guard those binaries
  // vanish into the dev column and their prod license obligations are silently
  // understated.
  const scopePropsDoc = loadFixture("npm-scope-properties.json");
  const NPM_TARGET = asTargetIdentity("fixture/npm-app");

  function scopeByPurl(): Map<string, PackageEntry> {
    const model = mergeSboms([{ sbom: scopePropsDoc, targetIdentity: NPM_TARGET }]);

    return new Map(model.packages.map((p) => [p.purl, p]));
  }

  test("development=true alone still maps to a dev occurrence", () => {
    expect(scopeByPurl().get(asPurl("pkg:npm/dev-only-pkg@1.0.0"))?.occurrences).toEqual([
      { target: NPM_TARGET, isDevDependency: true },
    ]);
  });

  test("development=true AND optional=true merges as PROD (the @next/swc-* platform-binary class)", () => {
    const swc = scopeByPurl().get(asPurl("pkg:npm/%40next/swc-win32-x64-msvc@16.0.10"));

    expect(swc?.occurrences).toEqual([{ target: NPM_TARGET, isDevDependency: false }]);
    // The fixture's scope: "excluded" field is recorded raw but NEVER drives
    // the dev decision — properties only (Phase-1/2 rule re-confirmed on npm).
    expect(swc?.rawScope).toBe("excluded");
  });

  test("optional=true alone is prod (cdxgen never emits this, but the guard is independent of the dev property)", () => {
    expect(scopeByPurl().get(asPurl("pkg:npm/optional-only-pkg@2.0.0"))?.occurrences).toEqual([
      { target: NPM_TARGET, isDevDependency: false },
    ]);
  });

  test("the guard is order-independent: optional listed BEFORE development still merges prod", () => {
    expect(scopeByPurl().get(asPurl("pkg:npm/optional-first-pkg@3.0.0"))?.occurrences).toEqual([
      { target: NPM_TARGET, isDevDependency: false },
    ]);
  });

  test("cdx:pyproject:group=dev stays dev — the python branch is independent of the guard", () => {
    expect(scopeByPurl().get(asPurl("pkg:pypi/pydev-pkg@1.0.0"))?.occurrences).toEqual([
      { target: NPM_TARGET, isDevDependency: true },
    ]);
  });

  test("a target with prodPurlSet never consults properties — the guard cannot leak into plugin targets", () => {
    // The dev+optional component's purl is ABSENT from the prod set, so the
    // dual-run diff says dev — even though the guard would say prod. The
    // prodPurlSet branch stays authoritative and property-free.
    const model = mergeSboms([
      {
        sbom: scopePropsDoc,
        targetIdentity: NPM_TARGET,
        prodPurlSet: new Set([asPurl("pkg:npm/dev-only-pkg@1.0.0")]),
      },
    ]);
    const byPurl = new Map(model.packages.map((p) => [p.purl, p]));

    expect(byPurl.get(asPurl("pkg:npm/%40next/swc-win32-x64-msvc@16.0.10"))?.occurrences).toEqual([
      { target: NPM_TARGET, isDevDependency: true },
    ]);
    expect(byPurl.get(asPurl("pkg:npm/dev-only-pkg@1.0.0"))?.occurrences).toEqual([
      { target: NPM_TARGET, isDevDependency: false },
    ]);
  });
});

describe("mergeSboms — first-party exclusion (belt-and-braces)", () => {
  test("a workspace/portal member (name in set AND version 0.0.0-use.local) never reaches the inventory", () => {
    const model = mergeSboms([
      {
        sbom: pluginFullDoc,
        targetIdentity: TARGET,
        prodPurlSet: purlSetOf(pluginProdDoc),
        firstPartyNames: new Set(["iframe-rpc-react"]),
      },
    ]);

    expect(model.packages.some((p) => p.name === "iframe-rpc-react")).toBe(false);
    // The rest of the document is untouched by the skip.
    expect(model.packages.some((p) => p.purl === asPurl("pkg:npm/semver@7.7.1"))).toBe(true);
  });

  test("name-only or version-only matches are NOT excluded — BOTH conditions required", () => {
    // A crafted SBOM cannot hide a real package behind the local version
    // marker, and a name collision alone cannot drop a third-party package.
    const doc = {
      components: [
        {
          // Same name as a first-party member, but a REAL published version:
          // name matches, version does not → KEPT.
          name: "iframe-rpc-react",
          version: "9.9.9",
          purl: asPurl("pkg:npm/iframe-rpc-react@9.9.9"),
          licenses: [{ license: { id: "MIT" } }],
        },
        {
          // Local version marker, but the name is NOT in the target's own
          // lockfile member set → KEPT.
          name: "not-a-member",
          version: "0.0.0-use.local",
          purl: asPurl("pkg:npm/not-a-member@0.0.0-use.local"),
          licenses: [],
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: doc,
        targetIdentity: SYNTHETIC_TARGET,
        firstPartyNames: new Set(["iframe-rpc-react"]),
      },
    ]);
    const purls = model.packages.map((p) => p.purl);

    expect(purls).toContain(asPurl("pkg:npm/iframe-rpc-react@9.9.9"));
    expect(purls).toContain(asPurl("pkg:npm/not-a-member@0.0.0-use.local"));
  });

  test("python inputs without firstPartyNames behave identically to before", () => {
    // poetry.lock does not list the root project (verified); the
    // metadata.component root-purl skip already covers it — no exclusion
    // set is built for python targets.
    const withUndefined = mergeSboms([
      { sbom: poetryGroupsDoc, targetIdentity: asTargetIdentity("apps/jupyter") },
    ]);
    const explicit = mergeSboms([
      {
        sbom: poetryGroupsDoc,
        targetIdentity: asTargetIdentity("apps/jupyter"),
        firstPartyNames: undefined,
      },
    ]);

    expect(toSortedDependenciesJson(withUndefined)).toBe(toSortedDependenciesJson(explicit));
    expect(withUndefined.packages.length).toBe(3);
  });
});

describe("mergeSboms — npm first-party double signal", () => {
  // npm-workspace-member.json carries the verified cdxgen 12.5.1
  // workspace-member shape: the member is emitted at its real version
  // (liba@0.1.0 — never 0.0.0-use.local) with cdx:npm:isWorkspace=true. The
  // rule: skip iff the name is in the target's own lockfile-derived set and
  // (yarn local-version marker or the isWorkspace property). Either signal
  // alone keeps the package — a crafted isWorkspace property can never drop a
  // third-party package, and a name collision alone never drops one either.
  const workspaceMemberDoc = loadFixture("npm-workspace-member.json");
  const WS_TARGET = asTargetIdentity("fixture/npm-ws");

  function wsModel(firstPartyNames?: ReadonlySet<string>): CanonicalDependencies {
    return mergeSboms([{ sbom: workspaceMemberDoc, targetIdentity: WS_TARGET, firstPartyNames }]);
  }

  test("a member at its REAL version with isWorkspace=true AND its name in firstPartyNames is excluded", () => {
    const model = wsModel(new Set(["liba"]));
    const purls = model.packages.map((p) => p.purl);

    expect(purls).not.toContain(asPurl("pkg:npm/liba@0.1.0"));
    // The rest of the document is untouched by the skip.
    expect(purls).toContain(asPurl("pkg:npm/ordinary-pkg@2.0.0"));
  });

  test("isWorkspace=true alone (name NOT in the set) keeps the package — a generator marker never drops", () => {
    const model = wsModel(new Set(["liba"]));

    expect(model.packages.map((p) => p.purl)).toContain(
      asPurl("pkg:npm/generator-marker-pkg@1.0.0"),
    );
  });

  test("a name collision WITHOUT any marker keeps the package", () => {
    // Same name as the member, real version, NO isWorkspace property and
    // NOT the yarn local-version marker → KEPT.
    const model = wsModel(new Set(["liba"]));

    expect(model.packages.map((p) => p.purl)).toContain(asPurl("pkg:npm/liba@9.9.9"));
  });

  test("without firstPartyNames every component including the member is kept", () => {
    const model = wsModel(undefined);

    expect(model.packages.map((p) => p.purl)).toContain(asPurl("pkg:npm/liba@0.1.0"));
    expect(model.packages.length).toBe(4);
  });

  test("the yarn local-version signal still excludes through the extended branch", () => {
    // Yarn first-party (name in set AND version 0.0.0-use.local) is
    // unchanged — the isWorkspace signal is an OR alongside it, never a
    // replacement (npm members carry real versions; yarn members carry the
    // local marker).
    const doc = {
      components: [
        {
          name: "yarn-member",
          version: "0.0.0-use.local",
          purl: asPurl("pkg:npm/yarn-member@0.0.0-use.local"),
        },
        {
          name: "kept-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/kept-pkg@1.0.0"),
        },
      ],
    };
    const model = mergeSboms([
      {
        sbom: doc,
        targetIdentity: SYNTHETIC_TARGET,
        firstPartyNames: new Set(["yarn-member"]),
      },
    ]);
    const purls = model.packages.map((p) => p.purl);

    expect(purls).not.toContain(asPurl("pkg:npm/yarn-member@0.0.0-use.local"));
    expect(purls).toContain(asPurl("pkg:npm/kept-pkg@1.0.0"));
  });
});

describe("mergeSboms — multi-PM shared-purl merge proof", () => {
  // A yarn target (plugin shape, dual-run prodPurlSet authority) and an npm
  // target (cdxgen shape, property markers) sharing pkg:npm/shared-lib@1.0.0
  // merge to a single row whose occurrences carry both targets with their
  // per-target dev flags — prod in yarn (purl present in the prod run), dev in
  // npm (cdx:npm:package:development=true).
  const yarnDoc = loadFixture("multi-pm-yarn.json");
  const npmDoc = loadFixture("multi-pm-npm.json");

  test("one shared purl across a yarn and an npm target yields ONE row with both targets in occurrences", () => {
    const model = mergeSboms([
      {
        sbom: yarnDoc,
        targetIdentity: asTargetIdentity("fixture/yarn-app"),
        // Full run == prod run for this fixture: everything yarn sees is prod.
        prodPurlSet: purlSetOf(yarnDoc),
      },
      { sbom: npmDoc, targetIdentity: asTargetIdentity("fixture/npm-app") },
    ]);
    const byPurl = new Map(model.packages.map((p) => [p.purl, p]));
    const shared = byPurl.get(asPurl("pkg:npm/shared-lib@1.0.0"));

    // Exactly one PackageEntry for the shared purl (purl-keyed merge) with
    // deterministic compareCodeUnits occurrence order.
    expect(model.packages.filter((p) => p.purl === asPurl("pkg:npm/shared-lib@1.0.0")).length).toBe(
      1,
    );
    expect(shared?.occurrences).toEqual([
      { target: asTargetIdentity("fixture/npm-app"), isDevDependency: true },
      { target: asTargetIdentity("fixture/yarn-app"), isDevDependency: false },
    ]);
    // Each input's unique packages are present exactly once, single-target.
    expect(byPurl.get(asPurl("pkg:npm/yarn-only-pkg@1.1.0"))?.occurrences).toEqual([
      { target: asTargetIdentity("fixture/yarn-app"), isDevDependency: false },
    ]);
    expect(byPurl.get(asPurl("pkg:npm/npm-only-pkg@2.2.0"))?.occurrences).toEqual([
      { target: asTargetIdentity("fixture/npm-app"), isDevDependency: false },
    ]);
    expect(model.packages.length).toBe(3);
  });
});

describe("mergeSboms — evidence parsing into attribution", () => {
  // plugin-evidence.json follows the 04-RESEARCH verified shape:
  // component.evidence.licenses[].license = { name: "file: <basename>",
  // text: { content: <base64>, contentType, encoding: "base64" } }.
  const evidenceDoc = loadFixture("plugin-evidence.json");
  const EV_TARGET = asTargetIdentity("libraries/evidence-target");

  function evidenceByPurl(): Map<string, PackageEntry> {
    const model = mergeSboms([{ sbom: evidenceDoc, targetIdentity: EV_TARGET }]);

    return new Map(model.packages.map((p) => [p.purl, p]));
  }

  test("Test 1: evidence-bearing components keep licenseClaims byte-identical to a claims-only parse", () => {
    // Strip every evidence key from a fresh parse of the same fixture and
    // compare the claims pipeline output — evidence must be a SEPARATE walk.
    const stripped = loadFixture("plugin-evidence.json") as {
      components: Array<Record<string, unknown>>;
    };

    for (const component of stripped.components) {
      delete component["evidence"];
    }

    const withEvidence = mergeSboms([{ sbom: evidenceDoc, targetIdentity: EV_TARGET }]);
    const claimsOnly = mergeSboms([{ sbom: stripped, targetIdentity: EV_TARGET }]);
    const claimsOf = (
      m: typeof withEvidence,
    ): { purl: string; claims: PackageEntry["licenseClaims"] }[] =>
      m.packages.map((p) => ({ purl: p.purl, claims: p.licenseClaims }));

    expect(JSON.stringify(claimsOf(withEvidence))).toBe(JSON.stringify(claimsOf(claimsOnly)));
    // No "file: <basename>" name ever appears in any claim.
    for (const pkg of withEvidence.packages) {
      for (const claim of pkg.licenseClaims) {
        expect(claim.raw.startsWith("file:")).toBe(false);
      }
    }
  });

  test("Test 2: decode + extraction — concrete line extracted; template case honestly empty", () => {
    const byPurl = evidenceByPurl();
    const alpha = byPurl.get(asPurl("pkg:npm/alpha-license-pkg@1.0.0"));
    const template = byPurl.get(asPurl("pkg:npm/template-pkg@3.0.0"));

    expect(alpha?.attribution?.hasVerbatimText).toBe(true);
    expect(alpha?.attribution?.copyrightLines).toEqual(["Copyright (c) 2015 Jane Doe"]);
    expect(alpha?.attribution?.author).toBe("Jane Doe");

    // The bare Apache template carries NO concrete copyright line — the
    // honest 46/601 template-only case renders empty, never fabricated.
    expect(template?.attribution?.hasVerbatimText).toBe(true);
    expect(template?.attribution?.copyrightLines).toEqual([]);

    // (d) two evidence files: copyright lines union across files.
    const dual = byPurl.get(asPurl("pkg:npm/dual-file-pkg@4.0.0"));

    expect(dual?.attribution?.copyrightLines).toEqual([
      "Copyright (c) 2018 Dual Author",
      "Copyright 2019 Dual Author Apache",
    ]);

    // (e) author but no evidence → attribution key entirely absent.
    const authorOnly = byPurl.get(asPurl("pkg:npm/author-only-pkg@5.0.0"));

    expect(authorOnly?.attribution).toBeUndefined();
  });

  test("Test 3: NOTICE detection by stem match on the stripped basename", () => {
    const notice = evidenceByPurl().get(asPurl("pkg:npm/notice-pkg@2.0.0"));

    expect(notice?.attribution?.noticeTexts).toEqual([
      "Notice Product\nCopyright 2014-2024 Notice Foundation\n\nThis product includes software developed at\nThe Notice Foundation (http://example.org/).\n",
    ]);
    // NOTICE alone is not a verbatim LICENSE text.
    expect(notice?.attribution?.hasVerbatimText).toBe(false);
  });

  test("Test 3b (CR-02): NOTICE.txt with a parseable MIT claim still surfaces the NOTICE body", () => {
    // Pre-fix, the exact-match /^notice$/i classifier sent NOTICE.txt into
    // the license-text branch, where the parseable claim gated it out of
    // verbatimTexts — the NOTICE body was dropped from the legal document
    // entirely (the Apache-2.0 §4(d) silent-omission failure mode).
    const noticeTxt = evidenceByPurl().get(asPurl("pkg:npm/notice-txt-pkg@9.0.0"));

    expect(noticeTxt?.licenseClaims).toEqual([
      { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    ]);
    expect(noticeTxt?.attribution?.noticeTexts).toEqual([
      "Notice Txt Product\nCopyright 2020-2025 Notice Txt Foundation\n\nThis product includes software developed at\nThe Notice Txt Foundation (http://example.org/).\n",
    ]);
    // A NOTICE variant is never a verbatim LICENSE text...
    expect(noticeTxt?.attribution?.hasVerbatimText).toBe(false);
    expect(noticeTxt?.attribution?.verbatimTexts).toBeUndefined();
    // ...but its copyright line is still extracted.
    expect(noticeTxt?.attribution?.copyrightLines).toEqual([
      "Copyright 2020-2025 Notice Txt Foundation",
    ]);
  });

  test("Test 4a: an oversize entry is skipped entirely — nothing stored from it", () => {
    const byPurl = evidenceByPurl();
    const oversize = byPurl.get(asPurl("pkg:npm/oversize-pkg@7.0.0"));

    // Its ONLY evidence entry exceeds the 1 MB decoded cap → no attribution.
    expect(oversize?.attribution).toBeUndefined();
    // The crafted blob's head line must not leak anywhere into the model.
    const dump = toSortedDependenciesJson(
      mergeSboms([{ sbom: evidenceDoc, targetIdentity: EV_TARGET }]),
    );

    expect(dump.includes("Oversize Hacker")).toBe(false);
  });

  test("Test 4b: C0 control chars (minus \\n/\\t), DEL, and C1 are replaced with spaces at intake", () => {
    const ctrl = evidenceByPurl().get(asPurl("pkg:npm/control-char-pkg@8.0.0"));

    // ESC, NUL, DEL, NEL (U+0085), BEL all become spaces; \n and \t survive.
    expect(ctrl?.attribution?.verbatimTexts).toEqual([
      "Evil [2K Text  here  end\nCopyright (c) 2021 Ctrl  Author\tTabbed\nPlain last line\n",
    ]);
    expect(ctrl?.attribution?.copyrightLines).toEqual(["Copyright (c) 2021 Ctrl  Author\tTabbed"]);
    // Defense in depth: nothing stored for this package carries any control
    // character other than \n and \t (raw strings, not JSON-escaped).
    const stored = [
      ...(ctrl?.attribution?.copyrightLines ?? []),
      ...(ctrl?.attribution?.noticeTexts ?? []),
      ...(ctrl?.attribution?.verbatimTexts ?? []),
    ].join("");

    // eslint-disable-next-line no-control-regex -- deliberate control-character class: sanitizer boundary assert
    expect(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(stored)).toBe(false);
  });

  test("direction controls in evidence text are replaced with spaces, line breaks are kept", () => {
    const override = String.fromCodePoint(0x202e);

    expect(sanitizeEvidenceText(`one${override}\r\ntwo\tthree\n`)).toBe("one \ntwo\tthree\n");
  });

  test("Test 4c: at most 8 evidence entries are folded per package", () => {
    const entries = [];

    for (let i = 1; i <= 10; i++) {
      entries.push({
        license: {
          name: `file: LICENSE-${i}`,
          text: {
            content: Buffer.from(`Copyright (c) ${2000 + i} Holder ${i}\n`, "utf8").toString(
              "base64",
            ),
            contentType: "text/plain",
            encoding: "base64",
          },
        },
      });
    }

    const doc = {
      components: [
        {
          name: "many-files-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/many-files-pkg@1.0.0"),
          licenses: [{ license: { id: "MIT" } }],
          evidence: { licenses: entries },
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: EV_TARGET }]);
    const lines = model.packages[0]?.attribution?.copyrightLines ?? [];

    expect(lines).toContain("Copyright (c) 2001 Holder 1");
    expect(lines).toContain("Copyright (c) 2008 Holder 8");
    expect(lines).not.toContain("Copyright (c) 2009 Holder 9");
    expect(lines).not.toContain("Copyright (c) 2010 Holder 10");
  });

  const evidenceEntry = (fileName: string, text: string): unknown => ({
    license: {
      name: `file: ${fileName}`,
      text: { content: Buffer.from(text, "utf8").toString("base64"), encoding: "base64" },
    },
  });

  test("Test 4e: a NOTICE past the license-text cap is still folded, with its copyright line", () => {
    const licenseEntries = Array.from({ length: 8 }, (_, i) =>
      evidenceEntry(
        `licenses/LICENSE-dep${i}.txt`,
        `MIT License\n\nCopyright (c) 2020 Vendor ${i}\n`,
      ),
    );
    const notice = "Big Bundle\nCopyright 2024 The Big Bundle Authors\n";
    const doc = {
      components: [
        {
          name: "big-bundle",
          version: "1.0.0",
          purl: asPurl("pkg:npm/big-bundle@1.0.0"),
          licenses: [{ license: { id: "Apache-2.0" } }],
          evidence: {
            licenses: [
              ...licenseEntries,
              evidenceEntry("licenses/LICENSE-dep8.txt", "Copyright (c) 2021 Ninth Vendor\n"),
              evidenceEntry("NOTICE", notice),
            ],
          },
        },
      ],
    };
    const attribution = mergeSboms([{ sbom: doc, targetIdentity: EV_TARGET }]).packages[0]
      ?.attribution;

    expect(attribution?.noticeTexts).toEqual([notice]);
    expect(attribution?.copyrightLines).toContain("Copyright 2024 The Big Bundle Authors");
    expect(attribution?.copyrightLines).not.toContain("Copyright (c) 2021 Ninth Vendor");
  });

  test("NOTICE entries are capped at 8 per component, and license texts never displace them", () => {
    const notices = Array.from({ length: 12 }, (_, i) =>
      evidenceEntry(`NOTICE.${i}`, `Notice ${i}\nCopyright 2024 Vendor ${i}\n`),
    );
    const licenseTexts = Array.from({ length: 12 }, (_, i) =>
      evidenceEntry(`LICENSE.${i}`, `MIT License\n\nCopyright (c) 2020 Author ${i}\n`),
    );
    const doc = {
      components: [
        {
          name: "many-notices",
          version: "1.0.0",
          purl: asPurl("pkg:npm/many-notices@1.0.0"),
          licenses: [{ license: { id: "Apache-2.0" } }],
          evidence: { licenses: [...licenseTexts, ...notices] },
        },
      ],
    };
    const attribution = mergeSboms([{ sbom: doc, targetIdentity: EV_TARGET }]).packages[0]
      ?.attribution;

    expect(attribution?.noticeTexts?.length).toBe(8);
    expect(attribution?.noticeTexts?.[0]).toBe("Notice 0\nCopyright 2024 Vendor 0\n");
  });

  test.each(["NOTICES", "NOTICE-2.0", "NOTICE.md", "NOTICE.txt.txt"])(
    "%p is a NOTICE file; LICENSE-NOTICE is license text",
    (fileName) => {
      const doc = {
        components: [
          {
            name: "notice-names",
            version: "1.0.0",
            purl: asPurl("pkg:npm/notice-names@1.0.0"),
            licenses: [{ license: { id: "Apache-2.0" } }],
            evidence: {
              licenses: [
                evidenceEntry(fileName, "Notice body\n"),
                evidenceEntry("LICENSE-NOTICE", "License body\n"),
              ],
            },
          },
        ],
      };
      const attribution = mergeSboms([{ sbom: doc, targetIdentity: EV_TARGET }]).packages[0]
        ?.attribution;

      expect(attribution?.noticeTexts).toEqual(["Notice body\n"]);
    },
  );

  test("Test 4d: CRLF evidence intake yields LF-only text with no trailing spaces", () => {
    // Pre-fix, \r (0x0D) sat inside the control-character class and became
    // a SPACE: every CRLF-origin "verbatim" text gained a trailing space on
    // every line — a quiet mutation of text the document presents as
    // verbatim. The contract is byte-faithful MODULO line endings (LF).
    const crlfBody = "CRLF License\r\nCopyright (c) 2022 Crlf Author\r\nlast\rline\r\n";
    const doc = {
      components: [
        {
          name: "crlf-pkg",
          version: "1.0.0",
          purl: asPurl("pkg:npm/crlf-pkg@1.0.0"),
          // name-kind claim only → the verbatim text is retained, so the
          // stored bytes are directly observable.
          licenses: [{ license: { name: "custom crlf license" } }],
          evidence: {
            licenses: [
              {
                license: {
                  name: "file: LICENSE",
                  text: {
                    content: Buffer.from(crlfBody, "utf8").toString("base64"),
                    contentType: "text/plain",
                    encoding: "base64",
                  },
                },
              },
            ],
          },
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: EV_TARGET }]);
    const attribution = model.packages[0]?.attribution;

    // CRLF and bare CR both normalize to LF — no \r, no trailing spaces.
    expect(attribution?.verbatimTexts).toEqual([
      "CRLF License\nCopyright (c) 2022 Crlf Author\nlast\nline\n",
    ]);
    expect(attribution?.copyrightLines).toEqual(["Copyright (c) 2022 Crlf Author"]);
  });

  test("Test 5: verbatim texts retained ONLY for packages with no spdx-id/expression claim", () => {
    const byPurl = evidenceByPurl();
    const named = byPurl.get(asPurl("pkg:npm/named-claim-pkg@6.0.0"));
    const alpha = byPurl.get(asPurl("pkg:npm/alpha-license-pkg@1.0.0"));

    // (f) only a "name"-kind claim → full text retained.
    expect(named?.attribution?.verbatimTexts?.length).toBe(1);
    expect(named?.attribution?.verbatimTexts?.[0]?.includes("public domain")).toBe(true);
    expect(named?.attribution?.copyrightLines).toEqual(["Copyright (c) 2017 Named Claim Author"]);
    // (a) has an spdx-id claim → raw text never enters the model.
    expect(alpha?.attribution?.verbatimTexts).toBeUndefined();
  });

  test("Test 6: the same purl from two CollectedSboms carries attribution once, first-seen", () => {
    const model = mergeSboms([
      { sbom: evidenceDoc, targetIdentity: asTargetIdentity("apps/a") },
      { sbom: loadFixture("plugin-evidence.json"), targetIdentity: asTargetIdentity("apps/b") },
    ]);
    const byPurl = new Map(model.packages.map((p) => [p.purl, p]));
    const alpha = byPurl.get(asPurl("pkg:npm/alpha-license-pkg@1.0.0"));
    const notice = byPurl.get(asPurl("pkg:npm/notice-pkg@2.0.0"));

    // Two targets, ONE attribution — no duplicated lines or NOTICE texts.
    expect(alpha?.occurrences.map((o) => widen(o.target))).toEqual(["apps/a", "apps/b"]);
    expect(alpha?.attribution?.copyrightLines).toEqual(["Copyright (c) 2015 Jane Doe"]);
    expect(notice?.attribution?.noticeTexts?.length).toBe(1);
  });

  test("Test 7: evidence-less fixtures keep the committed dump-model golden byte-identical", () => {
    // attribution is ABSENT, not empty, when no evidence exists — the model
    // change is invisible to every existing golden.
    const golden = readFileSync(
      join(import.meta.dir, "..", "..", "test", "golden", "license-shapes.model.json"),
      "utf-8",
    );

    expect(
      toSortedDependenciesJson(mergeSboms([{ sbom: shapesDoc, targetIdentity: SYNTHETIC_TARGET }])),
    ).toBe(golden);
  });
});

describe("purlSetOf — tolerant purl extraction", () => {
  test("collects every string purl from components[]", () => {
    expect(purlSetOf(pluginProdDoc)).toEqual(
      new Set([
        asPurl("pkg:npm/semver@7.7.1"),
        asPurl("pkg:npm/argparse@2.0.1"),
        asPurl("pkg:npm/iframe-rpc-react@0.0.0-use.local"),
      ]),
    );
  });

  test("malformed documents and entries yield an empty or partial set, never a throw", () => {
    expect(purlSetOf(undefined)).toEqual(new Set());
    expect(purlSetOf("not an object")).toEqual(new Set());
    expect(purlSetOf({ components: "nope" })).toEqual(new Set());
    expect(
      purlSetOf({
        components: [
          null,
          42,
          { name: "no-purl" },
          { purl: 7 },
          { purl: asPurl("pkg:npm/ok@1.0.0") },
        ],
      }),
    ).toEqual(new Set([asPurl("pkg:npm/ok@1.0.0")]));
  });
});

describe("mergeSboms — dependency provenance threading", () => {
  const PROV_DOC = {
    components: [
      { name: "a", version: "1.0.0", purl: asPurl("pkg:npm/a@1.0.0") },
      { name: "b", version: "2.0.0", purl: asPurl("pkg:npm/b@2.0.0") },
    ],
  };

  test("introduction from the per-target map rides onto the matching occurrence", () => {
    const introductions = new Map([
      [asPurl("pkg:npm/a@1.0.0"), { direct: true, introducedBy: [] }],
      [
        asPurl("pkg:npm/b@2.0.0"),
        {
          direct: false,
          introducedBy: [asPurl("pkg:npm/a@1.0.0")],
          path: [asPurl("pkg:npm/a@1.0.0"), asPurl("pkg:npm/b@2.0.0")],
        },
      ],
    ]);
    const model = mergeSboms([
      { sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x"), introductions },
    ]);
    const a = model.packages.find((p) => p.purl === asPurl("pkg:npm/a@1.0.0"));
    const b = model.packages.find((p) => p.purl === asPurl("pkg:npm/b@2.0.0"));

    expect(a?.occurrences[0]?.introduction).toEqual({
      direct: true,
      introducedBy: [],
    });
    expect(b?.occurrences[0]?.introduction).toEqual({
      direct: false,
      introducedBy: [asPurl("pkg:npm/a@1.0.0")],
      path: [asPurl("pkg:npm/a@1.0.0"), asPurl("pkg:npm/b@2.0.0")],
    });
  });

  test("a purl absent from the introductions map gets no introduction (honest residual)", () => {
    const model = mergeSboms([
      {
        sbom: PROV_DOC,
        targetIdentity: asTargetIdentity("apps/x"),
        introductions: new Map([[asPurl("pkg:npm/a@1.0.0"), { direct: true, introducedBy: [] }]]),
      },
    ]);
    const b = model.packages.find((p) => p.purl === asPurl("pkg:npm/b@2.0.0"));

    expect(b?.occurrences[0]?.introduction).toBeUndefined();
  });

  test("no introductions map at all → no occurrence carries introduction (byte-identical residual)", () => {
    const model = mergeSboms([{ sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x") }]);

    for (const pkg of model.packages) {
      for (const occurrence of pkg.occurrences) {
        expect(occurrence.introduction).toBeUndefined();
      }
    }
  });

  test("introduction is PER-TARGET — direct in one workspace, transitive in another, preserved through merge", () => {
    const model = mergeSboms([
      {
        sbom: PROV_DOC,
        targetIdentity: asTargetIdentity("apps/x"),
        introductions: new Map([[asPurl("pkg:npm/b@2.0.0"), { direct: true, introducedBy: [] }]]),
      },
      {
        sbom: PROV_DOC,
        targetIdentity: asTargetIdentity("apps/y"),
        introductions: new Map([
          [asPurl("pkg:npm/b@2.0.0"), { direct: false, introducedBy: [asPurl("pkg:npm/a@1.0.0")] }],
        ]),
      },
    ]);
    const b = model.packages.find((p) => p.purl === asPurl("pkg:npm/b@2.0.0"));

    // Two occurrences, sorted by target; each keeps its own introduction
    // unchanged through the merge (no cross-target reconciliation).
    expect(b?.occurrences).toEqual([
      {
        target: asTargetIdentity("apps/x"),
        isDevDependency: false,
        introduction: { direct: true, introducedBy: [] },
      },
      {
        target: asTargetIdentity("apps/y"),
        isDevDependency: false,
        introduction: { direct: false, introducedBy: [asPurl("pkg:npm/a@1.0.0")] },
      },
    ]);
  });

  test("same-target fold reconciles introduction deterministically, order-independent (#7)", () => {
    // The SAME target identity contributes the SAME purl twice with DIFFERENT
    // introductions. The fold must reconcile (union introducedBy, OR direct,
    // pick the lexicographically-smallest path) rather than first-wins.
    // Optionality is descoped — there is no `optional` field to reconcile.
    const introA = new Map([
      [
        asPurl("pkg:npm/b@2.0.0"),
        {
          direct: false,
          introducedBy: [asPurl("pkg:npm/p2@1.0.0")],
          path: [asPurl("pkg:npm/p2@1.0.0"), asPurl("pkg:npm/b@2.0.0")],
        },
      ],
    ]);
    const introB = new Map([
      [
        asPurl("pkg:npm/b@2.0.0"),
        {
          direct: false,
          introducedBy: [asPurl("pkg:npm/p1@1.0.0")],
          path: [asPurl("pkg:npm/p1@1.0.0"), asPurl("pkg:npm/b@2.0.0")],
        },
      ],
    ]);
    const reconcile = (
      first: ReadonlyMap<Purl, DependencyIntroduction>,
      second: ReadonlyMap<Purl, DependencyIntroduction>,
    ): unknown => {
      const model = mergeSboms([
        { sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x"), introductions: first },
        { sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x"), introductions: second },
      ]);
      const b = model.packages.find((p) => p.purl === asPurl("pkg:npm/b@2.0.0"));

      return b?.occurrences[0]?.introduction;
    };
    const expected = {
      direct: false,
      // union of introducedBy, sorted
      introducedBy: [asPurl("pkg:npm/p1@1.0.0"), asPurl("pkg:npm/p2@1.0.0")],
      // smallest path by compareCodeUnits: p1 < p2
      path: [asPurl("pkg:npm/p1@1.0.0"), asPurl("pkg:npm/b@2.0.0")],
    };

    expect(reconcile(introA, introB)).toEqual(expected);
    // BOTH input orders → identical reconciled result.
    expect(reconcile(introB, introA)).toEqual(expected);
  });

  test("same-target fold ORs direct — a direct contributor wins (#7)", () => {
    const introTransitive = new Map([
      [asPurl("pkg:npm/b@2.0.0"), { direct: false, introducedBy: [asPurl("pkg:npm/p@1.0.0")] }],
    ]);
    const introDirect = new Map([[asPurl("pkg:npm/b@2.0.0"), { direct: true, introducedBy: [] }]]);
    const fold = (
      first: ReadonlyMap<Purl, DependencyIntroduction>,
      second: ReadonlyMap<Purl, DependencyIntroduction>,
    ): unknown => {
      const model = mergeSboms([
        { sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x"), introductions: first },
        { sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x"), introductions: second },
      ]);

      return model.packages.find((p) => p.purl === asPurl("pkg:npm/b@2.0.0"))?.occurrences[0]
        ?.introduction;
    };
    const direct = fold(introTransitive, introDirect) as { direct: boolean };

    expect(direct.direct).toBe(true);
    expect((fold(introDirect, introTransitive) as { direct: boolean }).direct).toBe(true);
  });

  test("reconciling a DIRECT with a TRANSITIVE clears introducedBy + drops path (direct-consistency)", () => {
    // INFO: the same-target fold ORs `direct` but UNIONS introducedBy and
    // keeps a path. Reconciling a direct intro with a transitive one yielded the
    // contradictory {direct:true, introducedBy:[mid], path:[mid,leaf]}; whyCellOf
    // then rendered bare "direct" and HID the (now meaningless) introducer — a
    // direct dependency has no introducer chain. FIX: when the reconciled result
    // is direct, clear introducedBy to [] and drop path.
    const introDirect = new Map([[asPurl("pkg:npm/b@2.0.0"), { direct: true, introducedBy: [] }]]);
    const introTransitive = new Map([
      [
        asPurl("pkg:npm/b@2.0.0"),
        {
          direct: false,
          introducedBy: [asPurl("pkg:npm/mid@2")],
          path: [asPurl("pkg:npm/mid@2"), asPurl("pkg:npm/b@2.0.0")],
        },
      ],
    ]);
    const fold = (
      first: ReadonlyMap<Purl, DependencyIntroduction>,
      second: ReadonlyMap<Purl, DependencyIntroduction>,
    ): unknown => {
      const model = mergeSboms([
        { sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x"), introductions: first },
        { sbom: PROV_DOC, targetIdentity: asTargetIdentity("apps/x"), introductions: second },
      ]);

      return model.packages.find((p) => p.purl === asPurl("pkg:npm/b@2.0.0"))?.occurrences[0]
        ?.introduction;
    };
    const expected = { direct: true, introducedBy: [] };

    // No `path` key, no introducer — a direct dep has no parent chain.
    expect(fold(introDirect, introTransitive)).toEqual(expected);
    // Order-independent.
    expect(fold(introTransitive, introDirect)).toEqual(expected);
  });
});

// ===========================================================================
// Reserved "docker:" namespace: only scope:"os" inputs may mint identities
// starting with "docker:". On a POSIX filesystem a directory can be literally
// named "docker:whatever", so a crafted workspace could otherwise impersonate
// a docker image occurrence and inherit `where`-scoped acceptances reviewed
// for the image layer.
// ===========================================================================

describe("mergeSboms — reserved docker: occurrence namespace", () => {
  const appDoc = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: [
      {
        type: "library",
        name: "busybox",
        version: "9.9.9",
        purl: asPurl("pkg:npm/busybox@9.9.9"),
        licenses: [{ license: { id: "GPL-2.0-only" } }],
      },
    ],
  };

  test("an app input (absent scope) inside the namespace is refused loudly", () => {
    expect(() =>
      mergeSboms([
        {
          sbom: appDoc,
          targetIdentity: asTargetIdentity("docker:examples/docker-scan/Dockerfile"),
        },
      ]),
    ).toThrow(/reserved docker occurrence namespace/);
  });

  test('an explicit scope:"app" input inside the namespace is refused', () => {
    expect(() =>
      mergeSboms([
        {
          sbom: appDoc,
          targetIdentity: asTargetIdentity("docker:evil"),
          scope: "app",
        },
      ]),
    ).toThrow(/reserved docker occurrence namespace/);
  });

  test("the WHOLE prefix is reserved: any non-docker identity starting with docker: is refused", () => {
    for (const identity of ["docker:", "docker:x", "docker:os-packagesx"]) {
      expect(() =>
        mergeSboms([{ sbom: appDoc, targetIdentity: asTargetIdentity(identity) }]),
      ).toThrow(/reserved docker occurrence namespace/);
    }
  });

  test('an identity merely CONTAINING "docker:" elsewhere passes', () => {
    const model = mergeSboms([
      { sbom: appDoc, targetIdentity: asTargetIdentity("apps/docker:tools") },
    ]);

    expect(model.packages.length).toBe(1);
  });

  test('scope:"os" inputs own the namespace: Dockerfile and image-ref identities both pass', () => {
    const model = mergeSboms([
      { sbom: appDoc, targetIdentity: asTargetIdentity("docker:postgres:18"), scope: "os" },
      {
        sbom: appDoc,
        targetIdentity: asTargetIdentity("docker:a/Dockerfile"),
        scope: "os",
      },
    ]);

    expect(model.packages.length).toBe(1);
    expect(model.packages[0]?.occurrences.map((o) => widen(o.target))).toEqual([
      "docker:a/Dockerfile",
      "docker:postgres:18",
    ]);
    // Identical claims across images (both inputs reuse the same appDoc fixture) must never trip
    // the divergence marker — the false-positive hunt this feature most needs to pass.
    expect(model.packages[0]?.dockerClaimDivergence).toBeUndefined();
  });
});

// Cross-image license-claim divergence: two or more docker occurrences of the
// SAME purl declaring different licenses. Comparison is claim-SET based
// (order/duplicate-insensitive); a workspace+docker shared purl is the
// unrelated app-promotion case (untouched here).
describe("mergeSboms — cross-image claim divergence (dockerClaimDivergence)", () => {
  const SHARED = asPurl("pkg:apk/alpine/busybox@1.37.0-r20");

  function dockerDoc(licenseIds: string[]): unknown {
    return {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "busybox",
          version: "1.37.0-r20",
          purl: SHARED,
          licenses: licenseIds.map((id) => ({ license: { id } })),
        },
      ],
    };
  }

  test("two images with the SAME claim → no divergence marker", () => {
    const model = mergeSboms([
      {
        sbom: dockerDoc(["GPL-2.0-only"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["GPL-2.0-only"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toBeUndefined();
  });

  test("two images with DIFFERENT claims → a divergence marker naming both images and both claim sets", () => {
    const model = mergeSboms([
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["Apache-2.0"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toEqual({
      kind: "cross-image-claims",
      byTarget: [
        { target: asTargetIdentity("docker:image-a"), claims: ["MIT"] },
        { target: asTargetIdentity("docker:image-b"), claims: ["Apache-2.0"] },
      ],
    });
  });

  test("order-insensitive: the same two licenses in a different order across images is NOT a divergence", () => {
    const model = mergeSboms([
      {
        sbom: dockerDoc(["MIT", "Apache-2.0"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["Apache-2.0", "MIT"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toBeUndefined();
  });

  test("duplicate-insensitive: a repeated claim in one image's own list is NOT a divergence against a single-claim image", () => {
    const model = mergeSboms([
      {
        sbom: dockerDoc(["MIT", "MIT"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toBeUndefined();
  });

  test("an image with NO declared claim contributes no signal — not a divergence against a single claiming image", () => {
    const model = mergeSboms([
      {
        sbom: dockerDoc([]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toBeUndefined();
  });

  test("three images, one pairwise divergence → ONE conflict marker carrying all three targets (not N pairwise findings)", () => {
    const model = mergeSboms([
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["Apache-2.0"]),
        targetIdentity: asTargetIdentity("docker:image-c"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence?.byTarget).toEqual([
      { target: asTargetIdentity("docker:image-a"), claims: ["MIT"] },
      { target: asTargetIdentity("docker:image-b"), claims: ["MIT"] },
      { target: asTargetIdentity("docker:image-c"), claims: ["Apache-2.0"] },
    ]);
  });

  test("a workspace+docker shared purl is NOT this finding: diverging docker claims never trip the marker when a workspace occurrence also exists (app-promotion case, untouched)", () => {
    const workspaceDoc = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "busybox",
          version: "1.37.0-r20",
          purl: SHARED,
          licenses: [{ license: { id: "0BSD" } }],
        },
      ],
    };
    const model = mergeSboms([
      { sbom: workspaceDoc, targetIdentity: asTargetIdentity("apps/backend") },
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["Apache-2.0"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.scope).toBe("app"); // the existing app-wins promotion, unchanged
    expect(pkg?.dockerClaimDivergence).toBeUndefined();
  });

  test("determinism: the marker's byTarget order is canonical (sorted by target) regardless of input image order", () => {
    const forward = mergeSboms([
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["Apache-2.0"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const reversed = mergeSboms([
      {
        sbom: dockerDoc(["Apache-2.0"]),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
      {
        sbom: dockerDoc(["MIT"]),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
    ]);
    const forwardDivergence = forward.packages.find(
      (p) => p.purl === SHARED,
    )?.dockerClaimDivergence;
    const reversedDivergence = reversed.packages.find(
      (p) => p.purl === SHARED,
    )?.dockerClaimDivergence;

    expect(forwardDivergence).toEqual(reversedDivergence);
    expect(forwardDivergence?.byTarget.map((t) => widen(t.target))).toEqual([
      "docker:image-a",
      "docker:image-b",
    ]);
  });

  function dockerExpressionDoc(expression: string): unknown {
    return {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      components: [
        {
          type: "library",
          name: "busybox",
          version: "1.37.0-r20",
          purl: SHARED,
          licenses: [{ expression }],
        },
      ],
    };
  }

  test("spelling-only compound-expression difference across images is NOT a divergence — the comparison key canonicalizes the expression component, so the claim SET (not the raw spelling) is what is compared", () => {
    const model = mergeSboms([
      {
        sbom: dockerExpressionDoc("MIT AND CC0-1.0"),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerExpressionDoc("CC0-1.0 AND MIT"),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toBeUndefined();
  });

  test("a genuinely different compound claim set still diverges after canonicalization — spelling-blindness never masks a real difference, and the recorded claims keep their as-observed spelling", () => {
    const model = mergeSboms([
      {
        sbom: dockerExpressionDoc("MIT AND CC0-1.0"),
        targetIdentity: asTargetIdentity("docker:image-a"),
        scope: "os",
      },
      {
        sbom: dockerExpressionDoc("MIT AND ISC"),
        targetIdentity: asTargetIdentity("docker:image-b"),
        scope: "os",
      },
    ]);
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toEqual({
      kind: "cross-image-claims",
      byTarget: [
        { target: asTargetIdentity("docker:image-a"), claims: ["MIT AND CC0-1.0"] },
        { target: asTargetIdentity("docker:image-b"), claims: ["MIT AND ISC"] },
      ],
    });
  });

  test("the same license in three claim shapes across images is NOT a divergence", () => {
    const shapes = [
      { license: { id: "MIT" } },
      { expression: "MIT" },
      { license: { name: "MIT" } },
    ];
    const model = mergeSboms(
      shapes.map((claim, index) => ({
        sbom: {
          bomFormat: "CycloneDX",
          specVersion: "1.6",
          components: [
            {
              type: "library",
              name: "busybox",
              version: "1.37.0-r20",
              purl: SHARED,
              licenses: [claim],
            },
          ],
        },
        targetIdentity: asTargetIdentity(`docker:image-${index}`),
        scope: "os",
      })),
    );
    const pkg = model.packages.find((p) => p.purl === SHARED);

    expect(pkg?.dockerClaimDivergence).toBeUndefined();
  });
});

const GRAPH_TARGET = asTargetIdentity("apps/web");
const GRAPHLESS_TARGET = asTargetIdentity("apps/legacy");

/** A yarn-plugin-shaped BOM: a root-anchored graph over root -> direct -> deep. */
function graphBom(dependencies?: unknown): unknown {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: { component: { "bom-ref": "root", purl: asPurl("pkg:npm/root@1.0.0") } },
    components: [
      {
        type: "library",
        name: "direct",
        version: "1.0.0",
        purl: asPurl("pkg:npm/direct@1.0.0"),
        "bom-ref": "direct",
      },
      {
        type: "library",
        name: "deep",
        version: "2.0.0",
        purl: asPurl("pkg:npm/deep@2.0.0"),
        "bom-ref": "deep",
      },
    ],
    ...(dependencies !== undefined ? { dependencies } : {}),
  };
}

/** The same components with no graph at all - what a regressed generator emits. */
function graphlessBom(): unknown {
  return graphBom();
}

const POETRY_LOCK = ["[[package]]", 'name = "a"', 'version = "1.0.0"', ""].join("\n");
const PYPROJECT = ["[project]", 'dependencies = ["a"]', ""].join("\n");

/** cdxgen's python inventory: one component the lock carries, one it does not. */
function pypiBom(): unknown {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: [
      { type: "library", name: "a", version: "1.0.0", purl: asPurl("pkg:pypi/a@1.0.0") },
      { type: "library", name: "b", version: "2.0.0", purl: asPurl("pkg:pypi/b@2.0.0") },
    ],
  };
}

describe("dependency-graph coverage", () => {
  test("targetsWithDependencyGraph names exactly the targets whose lane declared one", () => {
    const targets = targetsWithDependencyGraph([
      { sbom: graphBom(), targetIdentity: GRAPH_TARGET, derivesDependencyGraph: true },
      { sbom: graphlessBom(), targetIdentity: GRAPHLESS_TARGET },
      {
        sbom: graphlessBom(),
        targetIdentity: asTargetIdentity("docker:image-a"),
        derivesDependencyGraph: false,
      },
    ]);

    expect([...targets]).toEqual([GRAPH_TARGET]);
  });

  test("a target whose lane derived a graph passes when its occurrences carry the introductions", () => {
    const sbom = graphBom([
      { ref: "root", dependsOn: ["direct"] },
      { ref: "direct", dependsOn: ["deep"] },
    ]);
    const model = mergeSboms([
      { sbom, targetIdentity: GRAPH_TARGET, introductions: npmIntroductions(sbom) },
    ]);

    expect(
      model.packages.every((pkg) => pkg.occurrences[0]?.introduction !== undefined),
    ).toBeTrue();
    expect(() => assertDependencyGraphCoverage(model, new Set([GRAPH_TARGET]))).not.toThrow();
  });

  test("a target whose lane derived a graph but whose packages carry none fails loudly, naming the target and its packages", () => {
    const sbom = graphlessBom();
    const model = mergeSboms([
      { sbom, targetIdentity: GRAPH_TARGET, introductions: npmIntroductions(sbom) },
    ]);

    expect(() => assertDependencyGraphCoverage(model, new Set([GRAPH_TARGET]))).toThrow(
      'target "apps/web" is collected by a lane that derives a dependency graph, but none of its 2 packages carries introduction data (deep, direct)',
    );
  });

  test("a lockfile-derived graph covering only part of the inventory is not an integrity failure", () => {
    const model = mergeSboms([
      {
        sbom: pypiBom(),
        targetIdentity: GRAPH_TARGET,
        introductions: poetryIntroductions(POETRY_LOCK, PYPROJECT),
      },
    ]);
    const uncovered = model.packages.filter(
      (pkg) => pkg.occurrences[0]?.introduction === undefined,
    );

    expect(widen(uncovered.map((pkg) => pkg.name))).toEqual(["b"]);
    expect(() => assertDependencyGraphCoverage(model, new Set([GRAPH_TARGET]))).not.toThrow();
  });

  test("a target no lane declared a graph for is never checked", () => {
    const model = mergeSboms([{ sbom: graphlessBom(), targetIdentity: GRAPHLESS_TARGET }]);

    expect(() => assertDependencyGraphCoverage(model, new Set([GRAPH_TARGET]))).not.toThrow();
  });

  test("an empty target contributes no packages and cannot fail the check", () => {
    const model = mergeSboms([
      {
        sbom: { bomFormat: "CycloneDX", specVersion: "1.6", components: [] },
        targetIdentity: GRAPH_TARGET,
        introductions: new Map(),
      },
    ]);

    expect(() => assertDependencyGraphCoverage(model, new Set([GRAPH_TARGET]))).not.toThrow();
  });
});

describe("mergeSbomsWithIntake — components the merge cannot identify", () => {
  const INTAKE_TARGET = asTargetIdentity("svc");

  test("nested component.components[] entries are inventoried", () => {
    const doc = {
      components: [
        {
          name: "bundle",
          version: "1.0.0",
          purl: "pkg:maven/g/bundle@1.0.0",
          components: [{ name: "inner", version: "3.0.0", purl: "pkg:maven/g/inner@3.0.0" }],
        },
      ],
    };
    const model = mergeSboms([{ sbom: doc, targetIdentity: INTAKE_TARGET }]);

    expect(model.packages.map((p) => widen(p.purl))).toEqual([
      "pkg:maven/g/bundle@1.0.0",
      "pkg:maven/g/inner@3.0.0",
    ]);
    expect([...purlSetOf(doc)].map((purl) => widen(purl))).toEqual([
      "pkg:maven/g/bundle@1.0.0",
      "pkg:maven/g/inner@3.0.0",
    ]);
  });

  test("each skipped component is tallied by reason; the root and first-party are exclusions", () => {
    const doc = {
      metadata: { component: { purl: "pkg:npm/root@1.0.0" } },
      components: [
        { name: "ok", version: "1.0.0", purl: "pkg:npm/ok@1.0.0" },
        { name: "root", version: "1.0.0", purl: "pkg:npm/root@1.0.0" },
        { name: "member", version: "0.0.0-use.local", purl: "pkg:npm/member@0.0.0-use.local" },
        { group: "com.example", name: "no-purl", version: "1.0.0" },
        { name: "no-version", purl: "pkg:npm/no-version@1.0.0" },
        { name: "blank-version", version: " ", purl: "pkg:npm/blank-version@1.0.0" },
        { name: "numeric-version", version: 2, purl: "pkg:npm/numeric-version@2" },
      ],
    };
    const { model, intake } = mergeSbomsWithIntake([
      { sbom: doc, targetIdentity: INTAKE_TARGET, firstPartyNames: new Set(["member"]) },
    ]);

    expect(model.packages.map((p) => widen(p.name))).toEqual(["ok"]);
    expect(intake).toEqual([
      {
        target: INTAKE_TARGET,
        inventoried: 1,
        minted: 0,
        excluded: 2,
        skipped: { "no-purl": 1, "no-version": 1, "blank-version": 1, malformed: 1 },
      },
    ]);
  });

  describe("purl-less rows of a Maven module's BOM", () => {
    const MAVEN_ROOT = { component: { purl: "pkg:maven/com.example/svc@1.0.0?type=jar" } };
    const OJDBC8 = {
      group: "com.oracle.database.jdbc",
      name: "ojdbc8",
      version: "19.3.0.0",
      licenses: [{ license: { name: "Oracle Free Use Terms and Conditions (FUTC)" } }],
    };
    const MINTED_OJDBC8 = "pkg:maven/com.oracle.database.jdbc/ojdbc8@19.3.0.0";

    function intakeOf(sbom: unknown): ReturnType<typeof mergeSbomsWithIntake> {
      return mergeSbomsWithIntake([{ sbom, targetIdentity: INTAKE_TARGET }]);
    }

    test("a row with group, name and version is inventoried under a minted purl", () => {
      const doc = { metadata: MAVEN_ROOT, components: [OJDBC8] };
      const { model, intake } = intakeOf(doc);

      expect(model.packages.map((p) => [widen(p.purl), widen(p.name)])).toEqual([
        [MINTED_OJDBC8, "com.oracle.database.jdbc/ojdbc8"],
      ]);
      expect(model.packages[0]?.licenseClaims).toEqual([
        {
          raw: asRawLicense("Oracle Free Use Terms and Conditions (FUTC)"),
          kind: "name",
          source: "generator",
        },
      ]);
      expect(intake).toEqual([
        { target: INTAKE_TARGET, inventoried: 1, minted: 1, excluded: 0, skipped: {} },
      ]);
      expect([...purlSetOf(doc)].map((purl) => widen(purl))).toEqual([MINTED_OJDBC8]);
    });

    test("a purl that is not a package URL is replaced by the minted one", () => {
      const doc = { metadata: MAVEN_ROOT, components: [{ ...OJDBC8, purl: "ojdbc8.jar" }] };

      expect(intakeOf(doc).model.packages.map((p) => widen(p.purl))).toEqual([MINTED_OJDBC8]);
    });

    test("each coordinate is percent-encoded as one purl segment, `:` kept", () => {
      const doc = {
        metadata: MAVEN_ROOT,
        components: [{ group: "com.example", name: "my lib", version: "2.0+local:1" }],
      };

      expect(intakeOf(doc).model.packages.map((p) => widen(p.purl))).toEqual([
        "pkg:maven/com.example/my%20lib@2.0%2Blocal:1",
      ]);
    });

    test("a row without a usable group is still skipped without a purl", () => {
      const doc = {
        metadata: MAVEN_ROOT,
        components: [
          { name: "ojdbc8", version: "19.3.0.0" },
          { ...OJDBC8, group: " " },
        ],
      };
      const { model, intake } = intakeOf(doc);

      expect(model.packages).toEqual([]);
      expect(intake).toEqual([
        {
          target: INTAKE_TARGET,
          inventoried: 0,
          minted: 0,
          excluded: 0,
          skipped: { "no-purl": 2 },
        },
      ]);
      expect(purlSetOf(doc).size).toBe(0);
    });

    test("a document whose root is not a Maven module never mints", () => {
      for (const metadata of [{ component: { purl: "pkg:npm/svc@1.0.0" } }, undefined]) {
        const doc = { metadata, components: [OJDBC8] };
        const { model, intake } = intakeOf(doc);

        expect(model.packages).toEqual([]);
        expect(intake[0]?.skipped).toEqual({ "no-purl": 1 });
        expect(purlSetOf(doc).size).toBe(0);
      }
    });
  });
});
