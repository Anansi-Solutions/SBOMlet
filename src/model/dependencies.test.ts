import { describe, expect, test } from "bun:test";

import { canon } from "../../test/brandTestSupport";
import { conjunctionOf, statesSeveralParts, type LicenseFinding } from "./dependencies";

const imprecise = (parts: Partial<LicenseFinding>): LicenseFinding => ({
  expression: null,
  elected: null,
  source: "generator",
  confidence: "imprecise",
  ...parts,
});

describe("conjunctionOf", () => {
  test("a precise finding is its expression and no family", () => {
    const finding: LicenseFinding = {
      expression: canon("MIT"),
      elected: canon("MIT"),
      source: "generator",
      confidence: "exact",
    };

    expect(conjunctionOf(finding)).toEqual({
      expression: canon("MIT"),
      families: [],
      unrecognizedLabels: [],
    });
  });

  test("a finding known only by its family is that family", () => {
    expect(conjunctionOf(imprecise({ impreciseFamily: "BSD" }))).toEqual({
      expression: null,
      families: ["BSD"],
      unrecognizedLabels: [],
    });
  });

  test("a mixed finding is its precise part and every family", () => {
    const finding = imprecise({
      impreciseFamily: "AGPL",
      impreciseFamilies: ["AGPL", "BSD"],
      preciseExpression: canon("MPL-2.0"),
    });

    expect(conjunctionOf(finding)).toEqual({
      expression: canon("MPL-2.0"),
      families: ["AGPL", "BSD"],
      unrecognizedLabels: [],
    });
  });

  test("an unknown or absent finding has no part", () => {
    const unknown = imprecise({ confidence: "none" });

    expect(conjunctionOf(unknown)).toEqual({
      expression: null,
      families: [],
      unrecognizedLabels: [],
    });
    expect(conjunctionOf(undefined)).toEqual({
      expression: null,
      families: [],
      unrecognizedLabels: [],
    });
  });
});

describe("statesSeveralParts", () => {
  test("a family beside a precise license, or beside another family", () => {
    const besidePrecise = imprecise({ impreciseFamily: "GPL", preciseExpression: canon("MIT") });
    const twoFamilies = imprecise({ impreciseFamily: "GPL", impreciseFamilies: ["BSD", "GPL"] });

    expect(statesSeveralParts(besidePrecise)).toBe(true);
    expect(statesSeveralParts(twoFamilies)).toBe(true);
  });

  test("not one family, one expression, or nothing", () => {
    const expression = canon("GPL-2.0-only AND MIT");

    expect(statesSeveralParts(imprecise({ impreciseFamily: "GPL" }))).toBe(false);
    expect(statesSeveralParts(imprecise({ expression, confidence: "exact" }))).toBe(false);
    expect(statesSeveralParts(undefined)).toBe(false);
  });
});
