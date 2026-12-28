import { describe, expect, test } from "bun:test";

import { asRawLicense, canon } from "../../../test/brandTestSupport";
import { justificationValidity, type JustificationValidity } from "./justificationValidity";
import type { ObservedSignal } from "../../findings/signals";

// Per-value predicates over a partitioned signal. A stale entry - one whose
// recorded detection its lane no longer reports - is a different lane's
// business and is never built here: every case below keeps the recorded
// detection satisfied and asks only whether the stated justification holds.

const signal = (registry: readonly string[], intensive: readonly string[]): ObservedSignal => ({
  registry: registry.map(asRawLicense),
  intensive: intensive.map(asRawLicense),
  union: [...new Set([...registry, ...intensive])].map(asRawLicense),
});

const NO_SIGNAL = signal([], []);

describe("justificationValidity — dual-license-choice", () => {
  const dual = (expression: string, s: ObservedSignal): JustificationValidity =>
    justificationValidity(
      { justification: "dual-license-choice", expression: canon(expression) },
      s,
    );

  test("the recorded choice matches the leaves the scan joined", () => {
    expect(dual("MIT OR CC0-1.0", signal(["(MIT OR CC0-1.0)"], ["CC0-1.0 AND MIT"]))).toEqual({
      outcome: "ok",
    });
  });

  test("recording the branch taken, rather than the choice offered, is disproved", () => {
    const result = dual("MIT", signal(["(MIT OR CC0-1.0)"], ["CC0-1.0 AND MIT"]));

    expect(result.outcome).toBe("invalid");
  });

  test("nothing was AND-joined: the scan's leaves are not the recorded choice", () => {
    const result = dual("MIT OR Apache-2.0", signal(["(MIT OR Apache-2.0)"], ["MIT"]));

    expect(result.outcome).toBe("invalid");
    expect(result.outcome === "invalid" && result.reason).toContain("MIT");
  });

  test("the declared claim no longer offers any recorded leaf", () => {
    const result = dual("MIT OR CC0-1.0", signal(["Apache-2.0"], ["CC0-1.0 AND MIT"]));

    expect(result.outcome).toBe("invalid");
    expect(result.outcome === "invalid" && result.reason).toContain("Apache-2.0");
  });

  test("an expression that is not a choice at all cannot record one", () => {
    expect(dual("MIT AND CC0-1.0", signal(["MIT AND CC0-1.0"], ["CC0-1.0 AND MIT"])).outcome).toBe(
      "invalid",
    );
  });

  test.each([
    [["MIT/CC0"], "one label joins them"],
    [["MIT", "CC0-1.0"], "each claim names one"],
    [["MIT License", "MIT/CC0"], "a claim repeats one"],
    [["MIT/CC0", "MIT OR CC0-1.0"], "one claim joins them, another offers the choice"],
    [["MIT OR CC0-1.0"], "the claim offers the choice itself"],
  ])("with no scan, the declared claims %p record it: %s", (registry) => {
    expect(dual("MIT OR CC0-1.0", signal(registry, []))).toEqual({ outcome: "ok" });
  });

  test.each([
    [["MIT/CC0/ISC"], "a licence the choice drops"],
    [["MIT"], "a licence the choice adds"],
    [["MIT", "ISC"], "another licence"],
    [["MIT OR ISC"], "another choice"],
    [["(MIT OR CC0-1.0) AND ISC"], "a licence beside the choice"],
  ])("with no scan, the declared claims %p disprove it: %s", (registry) => {
    const result = dual("MIT OR CC0-1.0", signal(registry, []));

    expect(result.outcome).toBe("invalid");
    expect(result.outcome === "invalid" && result.reason).toContain(registry[0]!);
  });

  test("the scan's joined reading decides whenever it reads licences", () => {
    expect(dual("MIT OR CC0-1.0", signal(["MIT"], ["CC0-1.0 AND MIT"]))).toEqual({
      outcome: "ok",
    });
    expect(dual("MIT OR CC0-1.0", signal(["MIT/CC0"], ["MIT"])).outcome).toBe("invalid");
  });

  test("neither lane reads a licence: nothing here disproves the choice", () => {
    expect(dual("MIT OR CC0-1.0", NO_SIGNAL)).toEqual({ outcome: "ok" });
  });
});

describe("justificationValidity — a label that joins licences and families", () => {
  const outcomeOf = (
    justification: "declared-more-complete" | "dual-license-choice" | "scan-more-precise",
    expression: string,
    s: ObservedSignal,
  ): string => justificationValidity({ justification, expression: canon(expression) }, s).outcome;

  test.each([
    ["MIT and BSD", "MIT OR BSD-3-Clause", "ok"],
    ["MIT and BSD", "MIT OR BSD-2-Clause OR BSD-3-Clause", "ok"],
    ["MIT, ISC and BSD", "MIT OR ISC OR BSD-3-Clause", "ok"],
    ["BSD and GPL", "BSD-3-Clause OR GPL-2.0-only", "ok"],
    ["MIT and BSD", "MIT OR ISC", "invalid"],
    ["MIT and BSD", "MIT OR BSD-3-Clause OR ISC", "invalid"],
    ["MIT, ISC and BSD", "MIT OR BSD-3-Clause", "invalid"],
    ["BSD and GPL", "BSD-2-Clause OR BSD-3-Clause", "invalid"],
    ["MIT and BSD", "MIT AND BSD-3-Clause", "invalid"],
  ])("dual-license-choice: %p recorded as %p is %s", (label, expression, outcome) => {
    expect(outcomeOf("dual-license-choice", expression, signal([label], []))).toBe(outcome);
    expect(outcomeOf("dual-license-choice", expression, signal([], [label]))).toBe(outcome);
    expect(outcomeOf("dual-license-choice", expression, signal([label], [label]))).toBe(outcome);
  });

  test.each([
    ["MIT AND BSD-3-Clause", "ok"],
    ["MIT", "invalid"],
    ["BSD-3-Clause", "invalid"],
    ["MIT AND BSD-3-Clause AND ISC", "invalid"],
  ])(
    "declared-more-complete: the recorded %p is %s, as for separate claims",
    (expression, outcome) => {
      for (const registry of [["MIT and BSD"], ["MIT", "BSD"]]) {
        expect(outcomeOf("declared-more-complete", expression, signal(registry, []))).toBe(outcome);
      }
    },
  );

  test.each([
    ["MIT AND BSD-3-Clause", "ok"],
    ["MIT", "invalid"],
    ["BSD-3-Clause", "invalid"],
  ])("scan-more-precise: the recorded %p is %s", (expression, outcome) => {
    expect(outcomeOf("scan-more-precise", expression, signal(["MIT"], ["MIT and BSD"]))).toBe(
      outcome,
    );
  });

  test("scan-overdetection still corrects a family the expression leaves out", () => {
    const validity = justificationValidity(
      { justification: "scan-overdetection", expression: canon("MIT") },
      signal(["MIT"], ["MIT and BSD"]),
    );

    expect(validity).toEqual({ outcome: "ok" });
  });

  test("license-not-found is disproved by the licence beside the family", () => {
    const validity = justificationValidity(
      { justification: "license-not-found", expression: canon("MIT") },
      signal(["MIT and BSD"], []),
    );

    expect(validity.outcome).toBe("invalid");
  });
});

describe("justificationValidity — a label that offers a family as a choice", () => {
  test.each([
    ["dual-license-choice", "BSD-3-Clause OR MIT", "ok"],
    ["dual-license-choice", "BSD-2-Clause OR BSD-3-Clause OR MIT", "ok"],
    ["dual-license-choice", "ISC OR MIT", "invalid"],
    ["dual-license-choice", "BSD-3-Clause OR ISC OR MIT", "invalid"],
    ["declared-more-complete", "BSD-3-Clause OR MIT", "ok"],
    ["declared-more-complete", "BSD-3-Clause", "ok"],
    ["declared-more-complete", "MIT", "ok"],
    ["declared-more-complete", "ISC OR MIT", "invalid"],
    ["license-not-found", "MIT", "invalid"],
  ] as const)("%s: MIT or BSD recorded as %p is %s", (justification, expression, outcome) => {
    const rule = { justification, expression: canon(expression) };

    expect(justificationValidity(rule, signal(["MIT or BSD"], [])).outcome).toBe(outcome);
  });
});

describe("justificationValidity — scan-overdetection", () => {
  const overdetected = (expression: string, s: ObservedSignal): JustificationValidity =>
    justificationValidity(
      { justification: "scan-overdetection", expression: canon(expression) },
      s,
    );

  test("the scan still reports a leaf the expression drops", () => {
    expect(overdetected("MIT", signal(["MIT"], ["MIT AND CC-BY-3.0"]))).toEqual({ outcome: "ok" });
  });

  test("nothing left to correct: the entry has become unnecessary", () => {
    const result = overdetected("MIT", signal(["MIT"], ["MIT"]));

    expect(result.outcome).toBe("unnecessary");
    expect(result.outcome === "unnecessary" && result.reason).toContain("scan");
  });

  test("a scan that reads nothing cannot have overdetected anything", () => {
    expect(overdetected("MIT", signal(["MIT"], [])).outcome).toBe("invalid");
  });
});

describe("justificationValidity — scan-found-additional-content", () => {
  const additional = (expression: string, s: ObservedSignal): JustificationValidity =>
    justificationValidity(
      { justification: "scan-found-additional-content", expression: canon(expression) },
      s,
    );

  test("the expression accounts for everything the scan reads", () => {
    expect(additional("MIT AND WTFPL", signal(["MIT"], ["WTFPL"]))).toEqual({ outcome: "ok" });
  });

  test("the scan reads content the adopted expression does not cover", () => {
    const result = additional("MIT", signal(["MIT"], ["GPL-3.0-only"]));

    expect(result.outcome).toBe("invalid");
    expect(result.outcome === "invalid" && result.reason).toContain("GPL-3.0-only");
  });

  test("a scan that reads nothing has no reading to adopt", () => {
    expect(additional("MIT AND WTFPL", signal(["MIT"], [])).outcome).toBe("invalid");
  });
});

describe("justificationValidity — scan-more-precise", () => {
  const precise = (expression: string, s: ObservedSignal): JustificationValidity =>
    justificationValidity({ justification: "scan-more-precise", expression: canon(expression) }, s);

  test("the precise variant is still what the scan reads", () => {
    expect(precise("BSD-2-Clause-Views", signal(["BSD-2-Clause"], ["BSD-2-Clause-Views"]))).toEqual(
      { outcome: "ok" },
    );
  });

  test("the scan has moved to a licence the recorded variant does not cover", () => {
    expect(precise("BSD-2-Clause-Views", signal(["BSD-2-Clause"], ["ISC"])).outcome).toBe(
      "invalid",
    );
  });

  test("no scan reading at all is no more precise reading", () => {
    const result = precise("MIT", signal(["GPL-3.0-only"], []));

    expect(result.outcome).toBe("invalid");
    expect(result.outcome === "invalid" && result.reason).toContain("intensive");
  });
});

describe("justificationValidity — declared-more-complete", () => {
  const declared = (expression: string, s: ObservedSignal): JustificationValidity =>
    justificationValidity(
      { justification: "declared-more-complete", expression: canon(expression) },
      s,
    );

  test("the declared claim still names everything the entry adopted", () => {
    expect(declared("MIT AND CC-BY-3.0", signal(["(MIT AND CC-BY-3.0)"], ["MIT"]))).toEqual({
      outcome: "ok",
    });
  });

  test("the declared claim has dropped part of the adopted expression", () => {
    const result = declared("MIT AND CC-BY-3.0", signal(["MIT"], ["MIT"]));

    expect(result.outcome).toBe("invalid");
    expect(result.outcome === "invalid" && result.reason).toContain("CC-BY-3.0");
  });

  test.each([
    ["MIT AND BSD-3-Clause", ["MIT", "BSD License"]],
    ["MPL-2.0 AND GPL-2.0-only", ["MPL-2.0", "GPL"]],
    ["MIT AND (BSD-2-Clause OR BSD-3-Clause)", ["MIT", "BSD"]],
    ["BSD-3-Clause", ["BSD"]],
    ["GPL-3.0-only", ["GPL-3.0-only", "GPL"]],
  ])("%s states the licence of a declared family: %j", (expression, registry) => {
    expect(declared(expression, signal(registry, []))).toEqual({ outcome: "ok" });
  });

  test.each([
    ["MIT", ["MIT", "BSD License"], "also states BSD"],
    ["MIT AND (BSD-3-Clause OR ISC)", ["MIT", "BSD", "ISC OR BSD-3-Clause"], "also states BSD"],
    ["MIT AND ISC", ["MIT", "BSD"], "no longer names ISC"],
    ["MPL-2.0 AND LGPL-2.1-only", ["MPL-2.0", "GPL"], "no longer names LGPL-2.1-only"],
    ["MIT", ["GPL"], "no longer names MIT"],
  ])("%s does not answer for the declared %j", (expression, registry, detail) => {
    const result = declared(expression, signal(registry, []));

    expect(result.outcome === "invalid" && result.reason).toContain(detail);
  });

  test("a label that names no licence and no family weighs on nothing", () => {
    expect(declared("ISC", signal(["Custom License"], []))).toEqual({ outcome: "ok" });
    expect(declared("MIT", signal(["MIT", "Custom License"], []))).toEqual({ outcome: "ok" });
  });

  test("a declared side that reads nothing is the stale lane's business", () => {
    expect(declared("MIT AND CC-BY-3.0", signal([], ["MIT"]))).toEqual({ outcome: "ok" });
  });
});

describe("justificationValidity — contradictory-claims-recorded", () => {
  const contradictory = (expression: string, s: ObservedSignal): JustificationValidity =>
    justificationValidity(
      { justification: "contradictory-claims-recorded", expression: canon(expression) },
      s,
    );

  test("the two sides still disagree", () => {
    expect(contradictory("AGPL-3.0-only", signal(["BSD-3-Clause"], ["AGPL-3.0-only"]))).toEqual({
      outcome: "ok",
    });
  });

  test("the two sides now agree: nothing contradictory is left to record", () => {
    const result = contradictory("AGPL-3.0-only", signal(["AGPL-3.0-only"], ["AGPL-3.0-only"]));

    expect(result.outcome).toBe("unnecessary");
    expect(result.outcome === "unnecessary" && result.reason).toContain("agree");
  });

  test("agreement is on the licences read, not on how each side spelled them", () => {
    expect(
      contradictory("MIT AND CC0-1.0", signal(["MIT AND CC0-1.0"], ["CC0-1.0 AND MIT"])).outcome,
    ).toBe("unnecessary");
  });

  test("one side silent is no contradiction to record", () => {
    expect(contradictory("AGPL-3.0-only", signal([], ["AGPL-3.0-only"])).outcome).toBe("invalid");
    expect(contradictory("AGPL-3.0-only", signal(["BSD-3-Clause"], [])).outcome).toBe("invalid");
  });
});

describe("justificationValidity — license-not-found", () => {
  const notFound = (expression: string, s: ObservedSignal): JustificationValidity =>
    justificationValidity({ justification: "license-not-found", expression: canon(expression) }, s);

  test("neither side states a licence, so the researched expression stands", () => {
    expect(notFound("MIT", NO_SIGNAL)).toEqual({ outcome: "ok" });
  });

  test("a family label is not a licence anyone can read off the package", () => {
    expect(notFound("MIT", signal(["Dual License"], []))).toEqual({ outcome: "ok" });
  });

  test("the declared side now states a licence", () => {
    const result = notFound("MIT", signal(["Apache-2.0"], []));

    expect(result.outcome).toBe("invalid");
    expect(result.outcome === "invalid" && result.reason).toContain("Apache-2.0");
  });

  test("the scan now states a licence", () => {
    expect(notFound("MIT", signal([], ["Apache-2.0"])).outcome).toBe("invalid");
  });
});

describe("justificationValidity — the reason an invalid entry carries", () => {
  test("it names both sanctioned fallbacks, so the legal refile is in the message", () => {
    const result = justificationValidity(
      { justification: "license-not-found", expression: canon("MIT") },
      signal(["Apache-2.0"], []),
    );

    expect(result.outcome === "invalid" && result.reason).toContain(
      "contradictory-claims-recorded",
    );
    expect(result.outcome === "invalid" && result.reason).toContain("license-reviewed");
  });
});
