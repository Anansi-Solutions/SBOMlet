import { describe, expect, test } from "bun:test";

import { asRawLicense, widen } from "../../../test/brandTestSupport";
import { normalizeRaw, readJoinedNames, readWithoutOwnName, statedTerms } from "../normalize";
import { hedgesResemblance, namesNoLicense } from "./labelGuards";
import { isWebAddress, licenseAtAddress } from "./licenseAddress";
import { foldLicenseName } from "./licenseNames";
import { registeredExceptionNamedBy, statesException } from "./statedException";
import type { RawLicense } from "../../model/dependencies";

const LENGTH = 200_000;
const TIME_LIMIT_MS = 2_000;

const filled = (unit: string): string => unit.repeat(Math.ceil(LENGTH / unit.length));

const HOSTILE_LABELS: ReadonlyArray<readonly [shape: string, label: string]> = [
  ["one letter", filled("a")],
  ["opening parentheses", filled("(")],
  ["closing parentheses", filled(")")],
  ["one-letter words", filled("a ")],
  ["angle-bracketed letters", filled("<a>")],
  ["plus signs", filled("+")],
  ["digits", filled("1")],
  ["dots", filled(".")],
  ["a version of zeros that ends in 1", `GPL 1${filled(".0")}.1`],
  ["spaces between two words", `MIT${filled(" ")}x`],
  ["the word license before a parenthesis", `${filled("license ")}(3 clause)`],
  ["semicolons between two words", `MIT${filled("; ")}x`],
  ["unclosed bracketed addresses", filled("<https://a")],
  ["slashes after a scheme", `https://${filled("/")}`],
  ["a host name before a space", `https://${filled("a")} b`],
  ["an address of dots and suffixes", `https://spdx.org/licenses/${filled(".html")}`],
  ["percent signs in an address", `https://licenses.nuget.org/${filled("%")}`],
  ["encoded parentheses in an address", `https://licenses.nuget.org/${filled("%28")}`],
  ["ids in an address", `https://licenses.nuget.org/${filled("MIT%20OR%20")}MIT`],
  ["commas", filled("MIT,")],
  ["slashes", filled("/")],
  ["commas before a long pause", filled(", or ")],
  ["a comma and a long pause", `GPL 2,${filled(" ")}or later`],
  ["names and slashes", filled("MIT/")],
  ["names and ampersands", filled("MIT & ")],
  ["commas before versions", filled(", v1.0")],
  ["a comma before a long number", `MIT, ${filled("1")}x`],
  ["a comma and hyphens", `MIT,${filled("-")}x`],
  ["addresses and commas", filled("https://a,")],
  ["parenthesized names", filled("MIT (")],
  ["ids without an operator", filled("MIT ")],
  ["names joined by and", filled(" and MIT")],
  ["the connective or", filled(" or ")],
  ["the word and without spaces", filled("and")],
  ["two long names joined by and", `${filled("a ")}and ${filled("MIT ")}`],
  ["an exception and spaces", `GPL-2.0 with classpath exception${filled(" ")},`],
  ["the word exception", `GPL-2.0 with ${filled("exception ")}`],
  ["an exception", `GPL-2.0 with ${filled("classpath ")}`],
];

/** How long `run` takes, in milliseconds. */
function elapsed(run: () => unknown): number {
  const start = performance.now();

  run();

  return performance.now() - start;
}

describe("a long hostile label takes linear time", () => {
  test.each(HOSTILE_LABELS)("normalizeRaw on 200,000 characters of %s", (_, label) => {
    expect(elapsed(() => normalizeRaw(asRawLicense(label)))).toBeLessThan(TIME_LIMIT_MS);
  });

  const STEPS: ReadonlyArray<(label: string) => unknown> = [
    namesNoLicense,
    hedgesResemblance,
    foldLicenseName,
    statedTerms,
    statesException,
    isWebAddress,
    licenseAtAddress,
    registeredExceptionNamedBy,
    readWithoutOwnName,
    readJoinedNames,
  ];

  test.each(HOSTILE_LABELS)("each step of it alone, on %s", (_, label) => {
    for (const step of STEPS) {
      expect(elapsed(() => step(label))).toBeLessThan(TIME_LIMIT_MS);
    }
  });
});

describe("a label of full length whose words begin many listed names", () => {
  const FULL_LENGTH = 500;
  const TIME_LIMIT_FULL_LENGTH_MS = 10;

  /** `head`, `filler` as often as it fits in the bound, `tail`. */
  const padded = (head: string, filler: string, tail: string): string =>
    head + filler.repeat((FULL_LENGTH - head.length - tail.length) / filler.length) + tail;

  test.each([
    ["one-letter words", padded("GPL 2 with ", "a ", "exception")],
    ["thirty-six words", padded("GPL 2 with ", "abcdefghijkl ", "exception")],
    ["an exception and spaces", padded("GPL 2 with foo exception", " ", ",")],
    ["the start of a long name", padded("GPL 2 with ", "gnu general public ", "exception")],
    ["a hedged family and the start of a long name", padded("BSD-like ", "historical ", "")],
    ["slashes", padded("MIT", "/", "MIT")],
    ["commas", padded("MIT", ",", "MIT")],
    ["ampersands", padded("MIT", " & ", "MIT")],
    ["names and slashes", padded("", "MIT/", "MIT")],
    ["names and all marks", padded("", "MIT/X11 & ISC, ", "MIT")],
    ["addresses and commas", padded("", "https://spdx.org/licenses/MIT, ", "MIT")],
    ["the words of two long names", padded("BSD-like ", "gnu library or lesser general ", "")],
  ])("%s", (_, label) => {
    const times = Array.from({ length: 5 }, () => elapsed(() => normalizeRaw(asRawLicense(label))));

    expect(label.length).toBeGreaterThan(FULL_LENGTH - 40);
    expect(label.length).toBeLessThanOrEqual(FULL_LENGTH);
    expect(Math.min(...times)).toBeLessThan(TIME_LIMIT_FULL_LENGTH_MS);
  });
});

describe("the length bounds", () => {
  test("a label of 500 characters is read, a longer one is unknown", () => {
    const spaced = (length: number): RawLicense =>
      asRawLicense(`MIT${"License".padStart(length - "MIT".length)}`);

    expect(widen(normalizeRaw(spaced(500)).expression)).toBe("MIT");
    expect(normalizeRaw(spaced(501))).toEqual({ expression: null, source: "generator" });
  });

  test("the reading without this project's own names has the same bound", () => {
    const spaced = (length: number): string => `MIT${"License".padStart(length - "MIT".length)}`;

    expect(widen(readWithoutOwnName(spaced(500)).expression)).toBe("MIT");
    expect(readWithoutOwnName(spaced(501))).toEqual({ expression: null, source: "generator" });
  });

  test("an address of 500 characters is read, a longer one names no license", () => {
    const padded = (length: number): string => {
      const address = "https://licenses.nuget.org/MIT";

      return address + "%20".repeat((length - address.length) / 3);
    };

    expect(padded(498).length).toBe(498);
    expect(widen(licenseAtAddress(padded(498)) ?? null)).toBe("MIT");
    expect(licenseAtAddress(padded(501))).toBeUndefined();
  });

  test("an SPDX expression may be longer than a name, up to 5,000 characters", () => {
    const joined = (count: number): RawLicense =>
      asRawLicense(Array<string>(count).fill("MIT").join(" AND "));

    expect(joined(625).length).toBe(4_995);
    expect(widen(normalizeRaw(joined(625)).expression)).toBe("MIT");
    expect(normalizeRaw(joined(626))).toEqual({ expression: null, source: "generator" });
  });
});
