/**
 * Contract tests for the CycloneDX 1.6 emitter.
 *
 * Models are HAND-BUILT: the emitter is
 * tested against the CanonicalDependencies/Verdict contract directly, independent
 * of mergeSboms/normalize. Validation is structural per the CONTEXT
 * decision — the schema facts asserted here (required = bomFormat +
 * specVersion only; expression tuple is additionalProperties:false;
 * duplicate property names allowed) were verified against the official
 * bom-1.6.schema.json in 04-RESEARCH.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";

import {
  asRawLicense,
  type CanonicalDependencies,
  type PackageEntry,
  type Verdict,
  asTargetIdentity,
} from "../model/dependencies";
import { canon, asPurl, asDependencyName, asDependencyVersion } from "../../test/brandTestSupport";
import { makeModel, osMultiSpec } from "../../test/policyTestSupport";
import { annotateFindings } from "../normalize/normalize";
import { renderCyclonedx } from "./cyclonedx";

function golden(name: string): string {
  return readFileSync(join(import.meta.dir, "..", "..", "test", "golden", name), "utf-8");
}

/** Hand-built PackageEntry with sensible defaults for contract tests. */
function entry(
  partial: Partial<PackageEntry> & Pick<PackageEntry, "name" | "version" | "purl">,
): PackageEntry {
  return {
    occurrences: [{ target: asTargetIdentity("apps/a"), isDevDependency: false }],
    licenseClaims: [],
    scope: "app",
    ...partial,
  };
}

const exprEntry = entry({
  purl: asPurl("pkg:npm/expr-pkg@3.0.0"),
  name: asDependencyName("expr-pkg"),
  version: asDependencyVersion("3.0.0"),
  licenseClaims: [
    { raw: asRawLicense("MIT OR Apache-2.0"), kind: "expression", source: "generator" },
  ],
  finding: {
    expression: canon("MIT OR Apache-2.0"),
    elected: canon("Apache-2.0"),
    source: "generator",
    confidence: "exact",
  },
});

const namedEntry = entry({
  purl: asPurl("pkg:npm/jsonify@0.0.1"),
  name: asDependencyName("jsonify"),
  version: asDependencyVersion("0.0.1"),
  licenseClaims: [
    { raw: asRawLicense("Public Domain"), kind: "name", source: "generator" },
    // Duplicate raw under a different kind: the emitted named list must
    // dedup by raw, first-seen order.
    { raw: asRawLicense("Public Domain"), kind: "spdx-id", source: "generator" },
  ],
});

const bareEntry = entry({
  purl: asPurl("pkg:npm/no-license-pkg@1.0.0"),
  name: asDependencyName("no-license-pkg"),
  version: asDependencyVersion("1.0.0"),
});

const baseModel: CanonicalDependencies = {
  packages: [exprEntry, namedEntry, bareEntry],
};

const sharpEntry = entry({
  purl: asPurl("pkg:npm/sharp@0.33.0"),
  name: asDependencyName("sharp"),
  version: asDependencyVersion("0.33.0"),
  occurrences: [
    { target: asTargetIdentity("backend"), isDevDependency: false },
    { target: asTargetIdentity("frontend"), isDevDependency: true },
  ],
});

const sharpVerdicts: Verdict[] = [
  {
    purl: asPurl("pkg:npm/sharp@0.33.0"),
    occurrenceTarget: asTargetIdentity("backend"),
    status: "ok",
    rule: "default:ok",
    reason: "no copyleft obligations",
  },
  {
    purl: asPurl("pkg:npm/sharp@0.33.0"),
    occurrenceTarget: asTargetIdentity("frontend"),
    status: "fail",
    rule: "default:copyleft",
    reason: "copyleft license",
  },
  // A verdict for a DIFFERENT purl must never leak into this component.
  {
    purl: asPurl("pkg:npm/other@1.0.0"),
    occurrenceTarget: asTargetIdentity("frontend"),
    status: "fail",
    rule: "default:copyleft",
    reason: "belongs to another package",
  },
];

interface CdxDoc {
  bomFormat: string;
  specVersion: string;
  version: number;
  metadata: { tools: { components: Array<Record<string, unknown>> } };
  components: Array<Record<string, unknown>>;
}

function parse(output: string): CdxDoc {
  return JSON.parse(output) as CdxDoc;
}

describe("renderCyclonedx — top-level shape", () => {
  test("Test 1: required fields present, volatile fields absent, tools entry locked", () => {
    const output = renderCyclonedx(baseModel);
    const doc = parse(output);

    expect(doc.bomFormat).toBe("CycloneDX");
    expect(doc.specVersion).toBe("1.6");
    expect(doc.version).toBe(1);

    // The volatile-field absence contract: the STRINGS never appear anywhere.
    expect(output.includes("serialNumber")).toBe(false);
    expect(output.includes("timestamp")).toBe(false);

    expect(doc.metadata.tools.components).toEqual([{ type: "application", name: "licenses-tool" }]);
  });
});

describe("renderCyclonedx — license dispatch", () => {
  const output = renderCyclonedx(baseModel);
  const doc = parse(output);
  const byPurl = new Map(doc.components.map((c) => [c["purl"], c]));

  test("Test 2a: a normalized expression emits a single-item expression tuple with ONLY the expression key", () => {
    const component = byPurl.get(asPurl("pkg:npm/expr-pkg@3.0.0"))!;
    const licenses = component["licenses"] as Array<Record<string, unknown>>;

    expect(licenses).toEqual([{ expression: "Apache-2.0 OR MIT" }]);
    // The schema's expression object is additionalProperties:false — a stray
    // id/name key would invalidate the document.
    expect(Object.keys(licenses[0]!)).toEqual(["expression"]);
    expect(licenses.length).toBe(1);
  });

  test("Test 2b: a finding-less package with a named raw emits license.name entries deduped by raw", () => {
    const component = byPurl.get(asPurl("pkg:npm/jsonify@0.0.1"))!;

    expect(component["licenses"]).toEqual([{ license: { name: "Public Domain" } }]);
  });

  test("Test 2c: a package with neither finding expression nor claims has NO licenses key", () => {
    const component = byPurl.get(asPurl("pkg:npm/no-license-pkg@1.0.0"))!;

    expect("licenses" in component).toBe(false);
  });

  test("Test 2d: a finding with null expression falls back to the named-raw dispatch", () => {
    const unknownFinding = entry({
      purl: asPurl("pkg:npm/mystery@1.0.0"),
      name: asDependencyName("mystery"),
      version: asDependencyVersion("1.0.0"),
      licenseClaims: [{ raw: asRawLicense("Custom License"), kind: "name", source: "generator" }],
      finding: {
        expression: null,
        elected: null,
        source: "generator",
        confidence: "none",
      },
    });
    const doc2 = parse(renderCyclonedx({ packages: [unknownFinding] }));

    expect(doc2.components[0]!["licenses"]).toEqual([{ license: { name: "Custom License" } }]);
  });

  test("an os-partial finding keeps the lone expression entry and carries each unrecognized token as a property", () => {
    const osPartial = entry({
      purl: asPurl("pkg:deb/debian/os-partial@1.0"),
      name: asDependencyName("os-partial"),
      version: asDependencyVersion("1.0"),
      scope: "os",
      finding: {
        expression: canon("GPL-2.0-only AND BSD-3-Clause"),
        elected: canon("GPL-2.0-only AND BSD-3-Clause"),
        source: "generator",
        confidence: "exact",
        unrecognizedTokens: ["Artistic", "public-domain"],
      },
    });
    const component = parse(renderCyclonedx({ packages: [osPartial] })).components[0]!;

    expect(component["licenses"]).toEqual([{ expression: "BSD-3-Clause AND GPL-2.0-only" }]);
    expect(component["properties"]).toEqual([
      { name: "licenses-tool:used-in", value: "apps/a" },
      { name: "licenses-tool:scope:apps/a", value: "prod" },
      { name: "licenses-tool:unrecognized-license", value: "Artistic" },
      { name: "licenses-tool:unrecognized-license", value: "public-domain" },
    ]);
  });

  test("an imprecise os-partial (null expression) emits its unrecognized tokens as named entries", () => {
    const imprecisePartial = entry({
      purl: asPurl("pkg:deb/debian/os-imprecise@1.0"),
      name: asDependencyName("os-imprecise"),
      version: asDependencyVersion("1.0"),
      scope: "os",
      finding: {
        expression: null,
        elected: null,
        source: "generator",
        confidence: "imprecise",
        impreciseFamily: "GPL",
        unrecognizedTokens: ["some-custom-token"],
      },
    });
    const component = parse(renderCyclonedx({ packages: [imprecisePartial] })).components[0]!;

    expect(component["licenses"]).toEqual([{ license: { name: "some-custom-token" } }]);
  });

  test("named entries come in the order of their names, whatever the claim order", () => {
    const licensesFor = (claims: string[]): unknown => {
      const { model } = annotateFindings(makeModel([osMultiSpec("libbar", claims)]), []);

      return parse(renderCyclonedx(model)).components[0]!["licenses"];
    };
    const expected = ["BSD", "Custom-Thing", "GPL-3.0-only", "custom-thing"].map((name) => ({
      license: { name },
    }));

    expect(licensesFor(["custom-thing", "GPL-3.0-only", "BSD", "Custom-Thing"])).toEqual(expected);
    expect(licensesFor(["BSD", "Custom-Thing", "custom-thing", "GPL-3.0-only"])).toEqual(expected);
  });

  test("a token that is also a raw claim is named once, not twice", () => {
    const { model } = annotateFindings(
      makeModel([osMultiSpec("libbar", ["BSD", "Custom-Thing"])]),
      [],
    );
    const component = parse(renderCyclonedx(model)).components[0]!;

    expect(component["licenses"]).toEqual([
      { license: { name: "BSD" } },
      { license: { name: "Custom-Thing" } },
    ]);
  });

  test("a finding WITHOUT unrecognizedTokens emits exactly the expression tuple (no regression)", () => {
    const component = byPurl.get(asPurl("pkg:npm/expr-pkg@3.0.0"))!;

    expect(component["licenses"]).toEqual([{ expression: "Apache-2.0 OR MIT" }]);
  });
});

/**
 * CycloneDX 1.6 `licenseChoice` is either an array of `{license}` objects or a single-item
 * `[{expression}]` tuple, never a mix. Returns one message per component breaking that rule.
 */
function licenseChoiceViolations(json: string): string[] {
  const violations: string[] = [];

  for (const component of parse(json).components) {
    const licenses = component["licenses"] as Array<Record<string, unknown>> | undefined;

    if (licenses === undefined) {
      continue;
    }

    const keySets = licenses.map((choice) => Object.keys(choice).join(","));
    const named = keySets.every((keys) => keys === "license");
    const expression = keySets.length === 1 && keySets[0] === "expression";

    if (!named && !expression) {
      violations.push(`${String(component["purl"])}: ${JSON.stringify(licenses)}`);
    }
  }

  return violations;
}

describe("renderCyclonedx — licenseChoice is named entries XOR one expression", () => {
  test("every component of the golden document", () => {
    expect(licenseChoiceViolations(golden("cyclonedx.json"))).toEqual([]);
  });

  test("every component of a model carrying precise and imprecise os-partial findings", () => {
    const { model } = annotateFindings(
      makeModel([
        osMultiSpec("libfoo", ["GPL-2.0-only", "Custom-Thing"]),
        osMultiSpec("libbar", ["BSD", "Custom-Thing"]),
      ]),
      [],
    );
    const json = renderCyclonedx(model);

    expect(json).toContain("Custom-Thing");
    expect(licenseChoiceViolations(json)).toEqual([]);
  });
});

describe("renderCyclonedx — component minimum + purl sort", () => {
  test("Test 3: every component carries type/name/version/purl/bom-ref; purl-sorted even from shuffled input", () => {
    // Deliberately shuffled: bare (n...) first, expr last — purl order is
    // expr-pkg < jsonify < no-license-pkg compareCodeUnits.
    const shuffled: CanonicalDependencies = {
      packages: [bareEntry, namedEntry, exprEntry],
    };
    const doc = parse(renderCyclonedx(shuffled));

    expect(doc.components.map((c) => c["purl"])).toEqual([
      "pkg:npm/expr-pkg@3.0.0",
      "pkg:npm/jsonify@0.0.1",
      "pkg:npm/no-license-pkg@1.0.0",
    ]);
    for (const component of doc.components) {
      expect(component["type"]).toBe("library");
      expect(typeof component["name"]).toBe("string");
      expect(typeof component["version"]).toBe("string");
      expect(typeof component["purl"]).toBe("string");
      expect(component["bom-ref"]).toBe(component["purl"]);
    }

    // Shuffled and pre-sorted input emit identical bytes (defensive sort).
    expect(renderCyclonedx(shuffled)).toBe(renderCyclonedx(baseModel));
  });
});

describe("renderCyclonedx — licenses-tool: properties", () => {
  const model: CanonicalDependencies = { packages: [sharpEntry] };

  test("Test 4a: occurrences + scope + verdict/rule properties in deterministic order", () => {
    const doc = parse(renderCyclonedx(model, sharpVerdicts));

    expect(doc.components[0]!["properties"]).toEqual([
      { name: "licenses-tool:used-in", value: "backend" },
      { name: "licenses-tool:used-in", value: "frontend" },
      { name: "licenses-tool:scope:backend", value: "prod" },
      { name: "licenses-tool:scope:frontend", value: "dev" },
      { name: "licenses-tool:verdict:backend", value: "ok" },
      { name: "licenses-tool:rule:backend", value: "default:ok" },
      { name: "licenses-tool:verdict:frontend", value: "fail" },
      { name: "licenses-tool:rule:frontend", value: "default:copyleft" },
    ]);
  });

  test("Test 4b: without verdicts, no verdict/rule properties exist", () => {
    const output = renderCyclonedx(model);

    expect(output.includes("licenses-tool:verdict")).toBe(false);
    expect(output.includes("licenses-tool:rule")).toBe(false);
    const doc = parse(output);

    expect(doc.components[0]!["properties"]).toEqual([
      { name: "licenses-tool:used-in", value: "backend" },
      { name: "licenses-tool:used-in", value: "frontend" },
      { name: "licenses-tool:scope:backend", value: "prod" },
      { name: "licenses-tool:scope:frontend", value: "dev" },
    ]);
  });

  test("Test 4c: an empty properties array is omitted, not emitted", () => {
    const orphan = entry({
      purl: asPurl("pkg:npm/orphan@1.0.0"),
      name: asDependencyName("orphan"),
      version: asDependencyVersion("1.0.0"),
      occurrences: [],
    });
    const doc = parse(renderCyclonedx({ packages: [orphan] }));

    expect("properties" in doc.components[0]!).toBe(false);
  });
});

describe("renderCyclonedx — injection inertness", () => {
  test("Test 5: hostile package names round-trip through JSON.parse byte-exact", () => {
    const hostile = 'evil"name\\withcontrol\nchars\tand "quotes"';
    const model: CanonicalDependencies = {
      packages: [
        entry({
          purl: asPurl("pkg:npm/hostile@1.0.0"),
          name: asDependencyName(hostile),
          version: asDependencyVersion("1.0.0"),
        }),
      ],
    };
    const doc = parse(renderCyclonedx(model));

    // JSON.stringify is the only encoder — the parsed value is the exact
    // original string, proving no concatenation built any JSON fragment.
    expect(doc.components[0]!["name"]).toBe(hostile);
  });
});

describe("renderCyclonedx — byte determinism", () => {
  test("Test 6: double emit is byte-identical; no CR; exactly one trailing LF", () => {
    const first = renderCyclonedx(baseModel);
    const second = renderCyclonedx(baseModel);

    expect(first).toBe(second);
    expect(first.includes("\r")).toBe(false);
    expect(first.endsWith("\n")).toBe(true);
    expect(first.endsWith("\n\n")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Golden byte-lock: one model exercising EVERY dispatch
// branch — expression tuple (expr-pkg), named raw with dedup (jsonify),
// omitted licenses key (no-license-pkg), multi-occurrence used-in/scope
// properties and verdict/rule properties (sharp). Verdicts include a
// foreign-purl entry to byte-lock the filtering.
// ---------------------------------------------------------------------------

const goldenModel: CanonicalDependencies = {
  packages: [exprEntry, namedEntry, bareEntry, sharpEntry],
};

describe("renderCyclonedx — golden byte equality", () => {
  test("the all-branch golden model matches test/golden/cyclonedx.json byte-for-byte", () => {
    expect(renderCyclonedx(goldenModel, sharpVerdicts)).toBe(golden("cyclonedx.json"));
  });
});
