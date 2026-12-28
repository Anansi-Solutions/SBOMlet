import { describe, expect, test } from "bun:test";

import { asPurl, asRawLicense, canon } from "../../../test/brandTestSupport";
import {
  isFamilyLabel,
  LABEL_PAIRS,
  LABEL_TRIPLES,
  ordersOf,
  UNKNOWN_LABELS,
} from "../../../test/generatedClaimSets";
import { mixedFinding } from "../../../test/mixedFindingSupport";
import {
  licenseRuleFixture,
  makeModel,
  multiClaimSpec,
  osMultiSpec,
  osPkgSpec,
  pkgSpec,
  runEngine,
  WITHOUT_DEPENDENCY_GRAPHS,
} from "../../../test/policyTestSupport";
import { canonicalizeExpression } from "../../normalize/expression";
import { annotateFindings } from "../../findings/annotate";
import { parsePolicy } from "../parse/parse";
import {
  conjunctionOf,
  type CanonicalDependencies,
  type LicenseFamily,
  type Verdict,
} from "../../model/dependencies";
import {
  acceptedContainerNotices,
  DEV_DOWNGRADE_REASON_SUFFIX,
  evaluate,
  unusedRuleIds,
} from "./evaluate";
import { acceptedSystemCopyleft, systemCopyleftSummaries } from "./systemCopyleft";
import type { Policy } from "../schema";

const CONTAINER = "docker:services/api/Dockerfile";
const PROJECT = "apps/web";

const ACCEPT_PACKAGE = [
  "[[compatible]]",
  'match = "package"',
  'name = "demo"',
  'version = "1.0.0"',
  'as-dependency-of = ["self"]',
  'rationale = "license-reviewed"',
  'where = ["/"]',
].join("\n");

const EXEMPT_BUSL = [
  "[[allow_source_available]]",
  'license = "BUSL-1.1"',
  'reason = "internal use only"',
].join("\n");

const NOT_NETWORK_DEPLOYED = [
  "[target]",
  'license = "MIT"',
  "network = false",
  'distribution = "external"',
].join("\n");

interface MixedPackage {
  precise: string;
  families: readonly LicenseFamily[];
  isInContainer?: boolean;
  isDevDependency?: boolean;
}

function modelWith(mixed: MixedPackage): CanonicalDependencies {
  const occurrence = {
    target: mixed.isInContainer ? CONTAINER : PROJECT,
    dev: mixed.isDevDependency ?? false,
  };
  const spec = mixed.isInContainer
    ? osPkgSpec("pkg:deb/debian/demo@1.0.0", "demo", null, [occurrence])
    : pkgSpec("demo", null, [occurrence]);
  const { packages } = makeModel([spec]);

  return {
    packages: packages.map((entry) => ({
      ...entry,
      finding: mixedFinding(mixed.precise, mixed.families),
    })),
  };
}

function judge(
  mixed: MixedPackage,
  policyText: string,
): { model: CanonicalDependencies; policy: Policy; verdicts: Verdict[]; verdict: Verdict } {
  const model = modelWith(mixed);
  const policy = parsePolicy(policyText);
  const verdicts = evaluate(model, policy, WITHOUT_DEPENDENCY_GRAPHS);

  return { model, policy, verdicts, verdict: verdicts[0]! };
}

describe("evaluate - a package with a precise license and a family", () => {
  const PRECISE = {
    ok: { precise: "MIT", policy: "" },
    warn: { precise: "BUSL-1.1", policy: EXEMPT_BUSL },
    fail: { precise: "GPL-3.0-only", policy: "" },
    denied: { precise: "SSPL-1.0", policy: "" },
    "accepted by license": { precise: "MPL-2.0", policy: licenseRuleFixture("MPL-2.0") },
    "accepted by package": { precise: "MPL-2.0", policy: ACCEPT_PACKAGE },
  } as const;
  const FAMILY = {
    permissive: { family: "BSD", isInContainer: false },
    "could be copyleft": { family: "GPL", isInContainer: false },
    "AGPL in a container": { family: "AGPL", isInContainer: true },
    "AGPL outside a container": { family: "AGPL", isInContainer: false },
  } as const;

  type Row = [keyof typeof PRECISE, keyof typeof FAMILY, Verdict["status"], string];

  const TABLE: Row[] = [
    ["ok", "permissive", "warn", "default:imprecise"],
    ["ok", "could be copyleft", "warn", "default:imprecise-copyleft"],
    ["ok", "AGPL in a container", "fail", "default:agpl-container"],
    ["ok", "AGPL outside a container", "warn", "default:imprecise-copyleft"],
    ["warn", "permissive", "warn", "allow_source_available[0]"],
    ["warn", "could be copyleft", "warn", "allow_source_available[0]"],
    ["warn", "AGPL in a container", "fail", "default:agpl-container"],
    ["warn", "AGPL outside a container", "warn", "default:imprecise-copyleft"],
    ["fail", "permissive", "fail", "default:copyleft"],
    ["fail", "could be copyleft", "fail", "default:copyleft"],
    ["fail", "AGPL in a container", "fail", "default:agpl-container"],
    ["fail", "AGPL outside a container", "fail", "default:copyleft"],
    ["denied", "permissive", "fail", "default:source-available"],
    ["denied", "could be copyleft", "fail", "default:source-available"],
    ["denied", "AGPL in a container", "fail", "default:source-available"],
    ["denied", "AGPL outside a container", "fail", "default:source-available"],
    ["accepted by license", "permissive", "warn", "default:imprecise"],
    ["accepted by license", "could be copyleft", "warn", "default:imprecise-copyleft"],
    ["accepted by license", "AGPL in a container", "fail", "default:agpl-container"],
    ["accepted by license", "AGPL outside a container", "warn", "default:imprecise-copyleft"],
    ["accepted by package", "permissive", "ok", "compatible[0]"],
    ["accepted by package", "could be copyleft", "ok", "compatible[0]"],
    ["accepted by package", "AGPL in a container", "ok", "compatible[0]"],
    ["accepted by package", "AGPL outside a container", "ok", "compatible[0]"],
  ];

  const HANDLING = '[unknown]\nhandling = "warn"\n\n[os_dependencies]\nhandling = "fail"';

  test.each(TABLE)("%s, %s → %s %s", (preciseKey, familyKey, status, rule) => {
    const { precise, policy } = PRECISE[preciseKey];
    const { family, isInContainer } = FAMILY[familyKey];
    const { verdict } = judge(
      { precise, families: [family], isInContainer },
      `${policy}\n\n${HANDLING}`,
    );

    expect({ status: verdict.status, rule: verdict.rule }).toEqual({ status, rule });
    expect(verdict.reason).toContain(precise);
    expect(verdict.reason).toContain(`${family} (imprecise)`);
  });
});

describe("evaluate - how the parts of one package are weighed", () => {
  test("the reason gives the outcome of every part before the deciding reason", () => {
    const { verdict } = judge(
      { precise: "MPL-2.0", families: ["BSD", "GPL"] },
      `${licenseRuleFixture("MPL-2.0")}\n[unknown]\nhandling = "fail"`,
    );

    expect(verdict.status).toBe("fail");
    expect(verdict.reason).toStartWith(
      'strictest of "MPL-2.0" (ok, compatible[0]) and "GPL (imprecise)" (fail, default:imprecise-copyleft) ' +
        'and "BSD (imprecise)" (warn, default:imprecise): imprecise license family "GPL"',
    );
  });

  test("two families are weighed without a precise part", () => {
    const { model, policy } = judge({ precise: "MIT", families: ["AGPL", "BSD"] }, "");
    const {
      preciseExpression: _,
      observedExpressions: __,
      ...finding
    } = model.packages[0]!.finding!;
    const families = { packages: [{ ...model.packages[0]!, finding }] };
    const verdict = evaluate(families, policy, WITHOUT_DEPENDENCY_GRAPHS)[0]!;

    expect(verdict.rule).toBe("default:imprecise-copyleft");
    expect(verdict.reason).toStartWith('strictest of "AGPL (imprecise)" (');
    expect(verdict.reason).toContain('and "BSD (imprecise)" (warn, default:imprecise)');
  });

  test("a scope downgrade still ends the reason", () => {
    const { verdict } = judge(
      { precise: "GPL-3.0-only", families: ["BSD"], isDevDependency: true },
      '[dev_dependencies]\nhandling = "warn"',
    );

    expect(verdict.status).toBe("warn");
    expect(verdict.rule).toBe("default:copyleft");
    expect(verdict.reason).toEndWith("dev-only occurrence (dev_dependencies=warn)");
  });

  test("a suppressed copyleft license does not hide the family beside it", () => {
    const suppressed = [
      "[[workspace.copyleft_suppressed]]",
      `path = "${PROJECT}"`,
      'license = "GPL-3.0-only"',
      'description = "the project is under GPL-3.0"',
    ].join("\n");
    const { verdict } = judge({ precise: "GPL-3.0-only", families: ["BSD"] }, suppressed);

    expect(verdict.status).toBe("warn");
    expect(verdict.reason).toContain(
      '"GPL-3.0-only" (suppressed, workspace.copyleft_suppressed[0])',
    );
  });

  test("a package entry accepts an exempted license and the family beside it", () => {
    const { verdict } = judge(
      { precise: "BUSL-1.1", families: ["AGPL"], isInContainer: true },
      `${EXEMPT_BUSL}\n\n${ACCEPT_PACKAGE}`,
    );

    expect(verdict.status).toBe("warn");
    expect(verdict.rule).toBe("allow_source_available[0]");
    expect(verdict.reason).toEndWith('The package states "BUSL-1.1 AND AGPL (imprecise)".');
  });

  test("the package's license is a sentence of its own in the reason", () => {
    const { verdict } = judge({ precise: "MPL-2.0", families: ["GPL"] }, ACCEPT_PACKAGE);

    expect(verdict.reason).toEndWith(
      'license-reviewed. The package states "MPL-2.0 AND GPL (imprecise)".',
    );
  });

  test("the reason names two permissive families, each with its verdict", () => {
    const { verdicts } = runEngine([multiClaimSpec("demo", ["Apache", "BSD"], [PROJECT])], "");

    expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["warn", "default:imprecise"]);
    expect(verdicts[0]!.reason).toStartWith(
      'strictest of "Apache (imprecise)" (warn, default:imprecise) and "BSD (imprecise)" (warn, default:imprecise): ',
    );
  });

  test("a held license stays the one cited beside a bare AGPL that also passes", () => {
    const { verdict } = judge(
      { precise: "GPL-3.0-only", families: ["AGPL"], isDevDependency: true },
      [
        '[unknown]\nhandling = "fail"',
        '[dev_dependencies]\nhandling = "ignore"',
        '[target]\nlicense = "MIT"\nnetwork = false\ndistribution = "internal"',
      ].join("\n"),
    );

    expect([verdict.status, verdict.rule]).toEqual(["ok", "target:internal-use"]);
    expect(verdict.reason).toContain('"AGPL (imprecise)" (ok, default:imprecise-copyleft)');
  });

  test("a license entry whose license a family outweighs is not unused", () => {
    const { model, policy, verdicts } = judge(
      { precise: "MPL-2.0", families: ["GPL"] },
      licenseRuleFixture("MPL-2.0"),
    );

    expect(unusedRuleIds(policy, model, verdicts, new Set())).toEqual([]);
  });

  test("a license entry that accepts no part stays unused", () => {
    const { model, policy, verdicts } = judge(
      { precise: "MIT", families: ["GPL"] },
      licenseRuleFixture("MPL-2.0"),
    );

    expect(unusedRuleIds(policy, model, verdicts, new Set())).toEqual(["compatible[0]"]);
  });
});

describe("AGPL notices - a bare AGPL beside another license", () => {
  test("an accepted package is listed with every part", () => {
    const { model, policy, verdicts } = judge(
      { precise: "MIT", families: ["AGPL", "BSD"], isInContainer: true },
      ACCEPT_PACKAGE,
    );
    const notices = acceptedContainerNotices(model, policy, verdicts);

    expect(notices.map(({ license }) => license)).toEqual([
      "MIT AND AGPL (imprecise) AND BSD (imprecise)",
    ]);
  });

  test("a family offered instead of the AGPL is listed beside it", () => {
    const { model, policy, verdicts } = runEngine(
      [multiClaimSpec("demo", ["AGPL-3.0-only or BSD"], [CONTAINER], "os")],
      ACCEPT_PACKAGE,
    );

    expect(acceptedContainerNotices(model, policy, verdicts).map(({ license }) => license)).toEqual(
      ["AGPL-3.0-only (imprecise alternative: BSD)"],
    );
  });

  test("an obligation the policy ignores is still listed", () => {
    const { model, policy, verdicts, verdict } = judge(
      { precise: "MIT", families: ["AGPL"], isInContainer: true },
      `${NOT_NETWORK_DEPLOYED}\n\n[os_dependencies]\nhandling = "ignore"`,
    );

    expect(verdict.status).toBe("ok");
    expect(verdict.rule).toBe("default:copyleft");
    expect(acceptedContainerNotices(model, policy, verdicts)).toHaveLength(1);
  });
});

describe("system copyleft tables - a family beside a precise license", () => {
  test("a warned package is not counted, so it keeps its own row", () => {
    const { model, policy, verdicts, verdict } = judge(
      { precise: "GPL-2.0-only", families: ["BSD"], isInContainer: true },
      "",
    );

    expect(verdict.rule).toBe("default:copyleft");
    expect(verdict.status).toBe("warn");
    expect(systemCopyleftSummaries(model, policy, verdicts)).toEqual([]);
  });

  test("an accepted package counts under its copyleft license and its copyleft family", () => {
    const { model, policy, verdicts } = judge(
      { precise: "GPL-2.0-only", families: ["BSD", "LGPL"], isInContainer: true },
      ACCEPT_PACKAGE,
    );
    const [container] = acceptedSystemCopyleft(model, policy, verdicts);

    expect(container?.licenses).toEqual([
      { license: "GPL-2.0-only", packages: 1 },
      { license: "LGPL (imprecise)", packages: 1 },
    ]);
  });

  test("a family beside a license that alone was accepted is not counted as accepted", () => {
    const { model, policy, verdicts, verdict } = judge(
      { precise: "GPL-2.0-or-later", families: ["LGPL"], isInContainer: true },
      [
        '[unknown]\nhandling = "fail"',
        '[os_dependencies]\nhandling = "ignore"',
        licenseRuleFixture("GPL-2.0-or-later"),
      ].join("\n"),
    );

    expect([verdict.status, verdict.rule]).toEqual(["ok", "compatible[0]"]);
    expect(acceptedSystemCopyleft(model, policy, verdicts)[0]?.licenses).toEqual([
      { license: "GPL-2.0-or-later", packages: 1 },
    ]);
  });

  test("a package whose only copyleft is an unaccepted family is not counted", () => {
    const { model, policy, verdicts, verdict } = judge(
      { precise: "MIT", families: ["LGPL"], isInContainer: true },
      [
        '[unknown]\nhandling = "fail"',
        '[os_dependencies]\nhandling = "ignore"',
        licenseRuleFixture("MIT"),
      ].join("\n"),
    );

    expect(verdict.rule).toBe("compatible[0]");
    expect(acceptedSystemCopyleft(model, policy, verdicts)).toEqual([]);
  });
});

describe("evaluate - a label that offers a license or a family", () => {
  const verdictOf = (label: string, policy = ""): Verdict =>
    runEngine([multiClaimSpec("demo", [label], [PROJECT])], policy).verdicts[0]!;
  const NAMES_BSD = 'the alternative "BSD (imprecise)" cannot be assessed';

  test.each([
    ["Apache-2.0 or BSD", "ok", "default:ok"],
    ["GPL-3.0-only or BSD", "fail", "default:copyleft"],
    ["LicenseRef-Vendor or BSD", "warn", "default:unknown"],
  ])("%p is judged on its license: %s, %s", (label, status, rule) => {
    const verdict = verdictOf(label);

    expect([verdict.status, verdict.rule]).toEqual([status, rule]);
    expect(verdict.reason).toContain(NAMES_BSD);
  });

  test("a target judges the license and names the alternative", () => {
    const verdict = verdictOf("GPL-3.0-only or BSD", NOT_NETWORK_DEPLOYED);

    expect([verdict.status, verdict.rule]).toEqual(["fail", "target:incompatible"]);
    expect(verdict.reason).toContain(NAMES_BSD);
  });

  test("a denied license fails, although a family is offered beside it", () => {
    const verdict = verdictOf("SSPL-1.0 or BSD");

    expect([verdict.status, verdict.rule]).toEqual(["fail", "default:source-available"]);
    expect(verdict.reason).toContain('states "SSPL-1.0 (imprecise alternative: BSD)"');
  });

  test.each([
    ["GPL-3.0-only or BSD", licenseRuleFixture("GPL-3.0-only"), "ok"],
    ["GPL-3.0-only or BSD", ACCEPT_PACKAGE, "ok"],
    ["BUSL-1.1 or BSD", EXEMPT_BUSL, "warn"],
  ])("%p accepted by an entry still names the alternative", (label, policy, status) => {
    const verdict = verdictOf(label, policy);

    expect(verdict.status).toBe(status as Verdict["status"]);
    expect(verdict.reason).toContain("(imprecise alternative: BSD)");
  });

  test("a stricter part decides, and the reason still names the alternative", () => {
    const verdict = runEngine([multiClaimSpec("demo", ["MIT or BSD", "GPL"], [PROJECT])], "")
      .verdicts[0]!;

    expect(verdict.reason).toContain('"MIT (imprecise alternative: BSD)" (ok, default:ok)');
  });

  test("a development occurrence keeps the marker of its downgrade last", () => {
    const { verdicts } = runEngine(
      [multiClaimSpec("demo", ["GPL-3.0-only or BSD"], [{ target: PROJECT, dev: true }])],
      '[dev_dependencies]\nhandling = "warn"',
    );

    expect(verdicts[0]!.reason).toContain(NAMES_BSD);
    expect(verdicts[0]!.reason.endsWith(DEV_DOWNGRADE_REASON_SUFFIX)).toBe(true);
  });
});

describe("evaluate - one label that states a denied license and a family", () => {
  const verdictUnder = (policy: string): Verdict =>
    runEngine([multiClaimSpec("demo", ["BSD-style and SSPL-1.0"], [PROJECT])], policy).verdicts[0]!;

  test("fails as the denied license does alone", () => {
    const verdict = verdictUnder("");

    expect([verdict.status, verdict.rule]).toEqual(["fail", "default:source-available"]);
    expect(verdict.reason).toContain("SSPL-1.0 AND BSD (imprecise)");
  });

  test("still warns about the family once the license is exempted", () => {
    const verdict = verdictUnder(EXEMPT_BUSL.replace("BUSL-1.1", "SSPL-1.0"));

    expect(verdict.status).toBe("warn");
    expect(verdict.reason).toContain('"BSD (imprecise)" (warn, default:imprecise)');
  });
});

describe("evaluate - claims that state a precise license and a family", () => {
  type Row = [
    claims: [string, string],
    place: "project" | "container",
    policy: string,
    status: Verdict["status"],
    rule: string,
  ];

  const ROWS: Row[] = [
    [
      ["MPL-2.0", "GPL"],
      "project",
      licenseRuleFixture("MPL-2.0"),
      "warn",
      "default:imprecise-copyleft",
    ],
    [["MIT OR GPL-2.0-only", "GPL"], "project", "", "warn", "default:imprecise-copyleft"],
    [["GPL-2.0-only", "AGPL"], "container", "", "fail", "default:agpl-container"],
    [["GPL", "AGPL"], "container", "", "fail", "default:agpl-container"],
    [["MIT", "BSD"], "project", "", "warn", "default:imprecise"],
    [["GPL-3.0-only", "BSD"], "project", "", "fail", "default:copyleft"],
    [["SSPL-1.0", "BSD"], "project", "", "fail", "default:source-available"],
  ];

  test.each(ROWS)("%j in a %s", (claims, place, policy, status, rule) => {
    const verdictOf = (order: string[]): Verdict => {
      const spec =
        place === "container"
          ? osMultiSpec("demo", order)
          : multiClaimSpec("demo", order, [PROJECT]);

      return runEngine([spec], policy).verdicts[0]!;
    };
    const verdict = verdictOf(claims);

    expect({ status: verdict.status, rule: verdict.rule }).toEqual({ status, rule });
    expect(verdict.reason).toContain(canonicalizeExpression(asRawLicense(claims[0])));
    expect(verdict.reason).toContain(`${claims[1]} (imprecise)`);
    expect(verdictOf([...claims].reverse())).toEqual(verdict);
  });
});

describe("evaluate - a family the package's precise license belongs to", () => {
  test.each([
    [["BSD-3-Clause", "BSD"], "", "default:ok"],
    [["GPL-3.0-only", "GPL"], licenseRuleFixture("GPL-3.0-only"), "compatible[0]"],
  ])("%j passes", (claims, policy, rule) => {
    for (const order of [claims, [...claims].reverse()]) {
      const verdict = runEngine([multiClaimSpec("demo", order, [PROJECT])], policy).verdicts[0]!;

      expect([verdict.status, verdict.rule]).toEqual(["ok", rule]);
    }
  });
});

describe("evaluate - a known license beside an unrecognized label", () => {
  const FAIL_ON_UNKNOWN = '[unknown]\nhandling = "fail"\n';

  function verdictOf(claims: string[], policy = "", isDevDependency = false): Verdict {
    const target = { target: PROJECT, dev: isDevDependency };

    return runEngine([multiClaimSpec("demo", claims, [target])], policy).verdicts[0]!;
  }

  test.each([
    [["GPL-3.0-only", "Custom License"], "", "fail", "default:copyleft"],
    [["AGPL-3.0-only", "SEE LICENSE IN LICENSE.txt"], "", "fail", "default:copyleft"],
    [["MIT", "Custom License"], "", "warn", "default:unknown"],
    [["MIT", "Custom License"], FAIL_ON_UNKNOWN, "fail", "default:unknown"],
    [["MIT", "GPL", "Custom License"], "", "warn", "default:imprecise-copyleft"],
    [["BSD", "Custom License"], "", "warn", "default:unknown"],
    [["BUSL-1.1", "Custom License"], "", "fail", "default:source-available"],
    [["BUSL-1.1", "Custom License"], EXEMPT_BUSL, "warn", "allow_source_available[0]"],
    [
      ["GPL-3.0-only", "Custom License"],
      licenseRuleFixture("GPL-3.0-only"),
      "warn",
      "default:unknown",
    ],
    [["GPL-3.0-only", "Custom License"], ACCEPT_PACKAGE, "ok", "compatible[0]"],
    [["LicenseRef-Vendor", "Custom License"], "", "warn", "default:unknown"],
  ])("%j under %j: %s %s", (claims, policy, status, rule) => {
    for (const order of ordersOf(claims)) {
      const verdict = verdictOf(order, policy);

      expect([verdict.status, verdict.rule]).toEqual([status, rule]);
      expect(verdict.reason).toContain(claims.at(-1)!);
    }
  });

  test("an exemption does not lift the failure an unrecognized label asks for", () => {
    const verdict = verdictOf(["BUSL-1.1", "Custom License"], `${FAIL_ON_UNKNOWN}\n${EXEMPT_BUSL}`);

    expect([verdict.status, verdict.rule]).toEqual(["fail", "default:unknown"]);
  });

  test("a development dependency's failure is lowered, and the reason still ends with why", () => {
    const verdict = verdictOf(["MIT", "Custom License"], FAIL_ON_UNKNOWN, true);

    expect(verdict.status).toBe("warn");
    expect(verdict.reason).toEndWith(DEV_DOWNGRADE_REASON_SUFFIX);
  });

  test("a system package is judged on what is known", () => {
    const { verdicts } = runEngine(
      [osMultiSpec("demo", ["MIT", "Custom License"])],
      FAIL_ON_UNKNOWN,
    );

    expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["ok", "default:ok"]);
  });

  test("a license rule that accepts the known license is in use", () => {
    const { model, policy, verdicts } = runEngine(
      [multiClaimSpec("demo", ["GPL-3.0-only", "Custom License"], [PROJECT])],
      licenseRuleFixture("GPL-3.0-only"),
    );

    expect(unusedRuleIds(policy, model, verdicts, new Set())).toEqual([]);
  });
});

describe("evaluate - a license reference beside a copyleft license", () => {
  const DEV_IGNORED = '[dev_dependencies]\nhandling = "ignore"';
  const SYSTEM_IGNORED = '[os_dependencies]\nhandling = "ignore"';
  const UNKNOWN_FAILS = '[unknown]\nhandling = "fail"';
  const SUPPRESSED = [
    "[[workspace.copyleft_suppressed]]",
    `path = "${PROJECT}"`,
    'license = "GPL-3.0-only"',
    'description = "copyleft workspace"',
  ].join("\n");
  const ACCEPT_REFERENCE = licenseRuleFixture("LicenseRef-Vendor");

  type Place = "project" | "development" | "container";

  function judgeClaims(
    claims: readonly string[],
    place: Place,
    policy: string,
  ): ReturnType<typeof runEngine> {
    const occurrence = { target: PROJECT, dev: place === "development" };
    const spec =
      place === "container"
        ? osMultiSpec("demo", [...claims])
        : multiClaimSpec("demo", [...claims], [occurrence]);

    return runEngine([spec], policy);
  }

  const IGNORED_OR_SUPPRESSED: [Place, string][] = [
    ["development", DEV_IGNORED],
    ["container", SYSTEM_IGNORED],
    ["container", `${NOT_NETWORK_DEPLOYED}\n\n${SYSTEM_IGNORED}`],
    ["project", SUPPRESSED],
  ];

  test.each(IGNORED_OR_SUPPRESSED)("is not silenced in a %s under %j", (place, policy) => {
    const alone = judgeClaims(["LicenseRef-Vendor"], place, policy).verdicts[0]!;

    expect([alone.status, alone.rule]).toEqual(["warn", "default:unknown"]);

    for (const claims of [
      ["MIT", "GPL-3.0-only", "LicenseRef-Vendor"],
      ["GPL-3.0-only AND LicenseRef-Vendor"],
      ["GPL-3.0-only", "Custom License", "LicenseRef-Vendor"],
    ]) {
      for (const order of ordersOf(claims)) {
        const verdict = judgeClaims(order, place, policy).verdicts[0]!;

        expect([verdict.status, verdict.rule]).toEqual(["warn", "default:unknown"]);
        expect(verdict.reason).toContain('"LicenseRef-Vendor" (warn, default:unknown)');
      }
    }
  });

  test("fails where an unknown license fails, in a suppressed workspace", () => {
    const { verdicts } = judgeClaims(
      ["GPL-3.0-only", "LicenseRef-Vendor"],
      "project",
      `${UNKNOWN_FAILS}\n\n${SUPPRESSED}`,
    );

    expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["fail", "default:unknown"]);
    expect(verdicts[0]!.reason).toStartWith(
      'strictest of "GPL-3.0-only" (suppressed, workspace.copyleft_suppressed[0]) and "LicenseRef-Vendor" (fail, default:unknown): ',
    );
  });

  test("never replaces the verdict on a family that is as severe", () => {
    const { verdicts } = judgeClaims(
      ["GPL-3.0-only", "BSD", "LicenseRef-Vendor"],
      "development",
      DEV_IGNORED,
    );

    expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["warn", "default:imprecise"]);
    expect(verdicts[0]!.reason).toContain('"LicenseRef-Vendor" (warn, default:unknown)');
  });

  test("changes nothing where the copyleft license is as severe", () => {
    for (const place of ["project", "development", "container"] as const) {
      const { verdicts } = judgeClaims(["GPL-3.0-only", "LicenseRef-Vendor"], place, "");

      expect(verdicts[0]!.rule).toBe("default:copyleft");
      expect(verdicts[0]!.reason).toStartWith('copyleft license "GPL-3.0-only AND LicenseRef-');
    }
  });

  test.each([
    ["project", SUPPRESSED, "suppressed", "workspace.copyleft_suppressed[0]"],
    ["development", DEV_IGNORED, "ok", "default:copyleft"],
  ] as const)(
    "a rule that accepts the reference settles it in a %s, and is in use",
    (place, setting, status, rule) => {
      const { model, policy, verdicts } = judgeClaims(
        ["GPL-3.0-only", "LicenseRef-Vendor"],
        place,
        `${setting}\n\n${ACCEPT_REFERENCE}`,
      );

      expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual([status, rule]);
      expect(unusedRuleIds(policy, model, verdicts, new Set())).toEqual([]);
    },
  );

  test.each([
    [
      "(GPL-3.0-only AND LicenseRef-Vendor) OR (AGPL-3.0-only AND LicenseRef-Other)",
      "GPL-3.0-only OR LicenseRef-Vendor",
    ],
    [
      "(GPL-3.0-only AND LicenseRef-Vendor) OR (GPL-2.0-only AND LicenseRef-Other)",
      "GPL-3.0-only OR LicenseRef-Vendor",
    ],
    [
      "(LGPL-2.1-only AND LicenseRef-Vendor) OR (MPL-2.0 AND LicenseRef-Other)",
      "MPL-2.0 OR LicenseRef-Other",
    ],
  ])("%s is settled by a rule that accepts one alternative whole", (claim, pattern) => {
    const other = pattern.includes("LicenseRef-Other") ? "LicenseRef-Vendor" : "LicenseRef-Other";
    const accepting = `${UNKNOWN_FAILS}\n\n${licenseRuleFixture(pattern)}`;

    for (const place of ["project", "development", "container"] as const) {
      const alone = judgeClaims([claim], place, accepting).verdicts[0]!;
      const both = judgeClaims([claim], place, `${accepting}\n\n${licenseRuleFixture(other)}`);

      expect([alone.status, alone.rule]).toEqual(["ok", "compatible[0]"]);
      expect(alone.reason).toStartWith(
        `"${canonicalizeExpression(asRawLicense(claim))}" satisfies compatible license pattern "${pattern}"`,
      );
      expect(both.verdicts[0]!).toEqual(alone);
      expect(unusedRuleIds(both.policy, both.model, both.verdicts, new Set())).toEqual([
        "compatible[1]",
      ]);
    }
  });

  test("beside a copyleft license is not accepted by a rule for that license alone", () => {
    const { verdicts } = judgeClaims(
      ["GPL-3.0-only AND LicenseRef-Vendor"],
      "project",
      licenseRuleFixture("GPL-3.0-only"),
    );

    expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["fail", "default:copyleft"]);
  });

  test("beside a permissive license keeps the unknown license's verdict", () => {
    for (const [place, policy] of IGNORED_OR_SUPPRESSED) {
      const { verdicts } = judgeClaims(["MIT", "LicenseRef-Vendor"], place, policy);

      expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["warn", "default:unknown"]);
    }
  });
});

describe("evaluate - an exemption for one of several required licenses", () => {
  const ACCEPT_GPL = licenseRuleFixture("GPL-3.0-only");
  const FOR_GPL_2 =
    '[target]\nlicense = "GPL-2.0-only"\nnetwork = false\ndistribution = "external"';

  test.each([
    [["BUSL-1.1", "AGPL-3.0-only"], EXEMPT_BUSL, "fail", "default:copyleft"],
    [["BUSL-1.1 AND AGPL-3.0-only"], EXEMPT_BUSL, "fail", "default:copyleft"],
    [["BUSL-1.1 AND (GPL-3.0-only OR GPL-2.0-only)"], EXEMPT_BUSL, "fail", "default:copyleft"],
    [
      ["BUSL-1.1", "GPL-3.0-only"],
      `${EXEMPT_BUSL}\n${ACCEPT_GPL}`,
      "warn",
      "allow_source_available[0]",
    ],
    [
      ["BUSL-1.1 AND (GPL-2.0-only OR GPL-3.0-only)"],
      `${EXEMPT_BUSL}\n${ACCEPT_GPL}`,
      "warn",
      "allow_source_available[0]",
    ],
    [
      ["BUSL-1.1", "GPL-3.0-only"],
      `${EXEMPT_BUSL}\n${ACCEPT_PACKAGE}`,
      "warn",
      "allow_source_available[0]",
    ],
    [["BUSL-1.1", "MIT"], EXEMPT_BUSL, "warn", "allow_source_available[0]"],
    [["BUSL-1.1 AND (MIT OR GPL-3.0-only)"], EXEMPT_BUSL, "warn", "allow_source_available[0]"],
    [
      ["BUSL-1.1 AND (Apache-2.0 OR GPL-2.0-only)"],
      `${EXEMPT_BUSL}\n${FOR_GPL_2}`,
      "warn",
      "allow_source_available[0]",
    ],
    [["BUSL-1.1 AND Apache-2.0"], `${EXEMPT_BUSL}\n${FOR_GPL_2}`, "fail", "target:incompatible"],
    [["BUSL-1.1 OR GPL-3.0-only"], EXEMPT_BUSL, "warn", "allow_source_available[0]"],
    [["GPL-3.0-only AND (BUSL-1.1 OR GPL-2.0-only)"], EXEMPT_BUSL, "fail", "default:copyleft"],
  ])("%j under %j: %s %s", (claims, policy, status, rule) => {
    for (const order of ordersOf(claims)) {
      const verdict = runEngine([multiClaimSpec("demo", order, [PROJECT])], policy).verdicts[0]!;

      expect([verdict.status, verdict.rule]).toEqual([status, rule]);
    }
  });

  test("the reason names the exempted license and the one that fails", () => {
    const { verdicts } = runEngine(
      [multiClaimSpec("demo", ["BUSL-1.1", "AGPL-3.0-only"], [PROJECT])],
      EXEMPT_BUSL,
    );

    expect(verdicts[0]!.reason).toStartWith(
      'strictest of "BUSL-1.1" (warn, allow_source_available[0]) and "AGPL-3.0-only" (fail, default:copyleft): ',
    );
  });

  test.each(["BUSL-1.1 WITH Classpath-exception-2.0", "BUSL-1.1+"])(
    "%s is the exempted license, not one beside it",
    (license) => {
      const reasonFor = (claim: string): string =>
        runEngine([multiClaimSpec("demo", [claim], [PROJECT])], EXEMPT_BUSL).verdicts[0]!.reason;

      expect(reasonFor(license)).toStartWith('source-available license "BUSL-1.1" is ALLOWED');
      expect(reasonFor(`${license} AND GPL-3.0-only`)).toStartWith(
        'strictest of "BUSL-1.1" (warn, allow_source_available[0]) and "GPL-3.0-only" (fail, default:copyleft): copyleft license "GPL-3.0-only" (from "GPL-3.0-only")',
      );
    },
  );

  test("every license the exemption does not name is still judged", () => {
    const { verdicts } = runEngine(
      [multiClaimSpec("demo", ["Elastic-2.0 AND EUPL-1.2"], [PROJECT])],
      EXEMPT_BUSL.replace("BUSL-1.1", "Elastic-2.0"),
    );

    expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["fail", "default:copyleft"]);
    expect(verdicts[0]!.reason).toStartWith(
      'strictest of "Elastic-2.0" (warn, allow_source_available[0]) and "EUPL-1.2" (fail, default:copyleft): ',
    );
  });

  test("two exempted licenses leave nothing else to judge", () => {
    const exemptSspl = EXEMPT_BUSL.replace("BUSL-1.1", "SSPL-1.0");
    const { verdicts } = runEngine(
      [multiClaimSpec("demo", ["BUSL-1.1", "SSPL-1.0"], [PROJECT])],
      `${EXEMPT_BUSL}\n${exemptSspl}`,
    );

    expect([verdicts[0]!.status, verdicts[0]!.rule]).toEqual(["warn", "allow_source_available[0]"]);
    expect(verdicts[0]!.reason).not.toContain("strictest of");
  });

  test.each([
    [["BUSL-1.1", "GPL-3.0-only"], "GPL-3.0-only", []],
    [["BUSL-1.1 AND GPL-3.0-only"], "GPL-3.0-only", []],
    [["BUSL-1.1", "GPL-3.0-only", "BSD"], "GPL-3.0-only", []],
    [["BUSL-1.1"], "BUSL-1.1", ["compatible[0]"]],
    [["BUSL-1.1", "BSD"], "BUSL-1.1", ["compatible[0]"]],
    [["BUSL-1.1", "GPL-3.0-only"], "BUSL-1.1", ["compatible[0]"]],
    [["BUSL-1.1 OR GPL-3.0-only"], "GPL-3.0-only", ["compatible[0]"]],
  ])("%j with a license rule for %s leaves %j unused", (claims, license, unused) => {
    const { model, policy, verdicts } = runEngine(
      [multiClaimSpec("demo", claims, [PROJECT])],
      `${EXEMPT_BUSL}\n${licenseRuleFixture(license)}`,
    );

    expect(unusedRuleIds(policy, model, verdicts, new Set())).toEqual(unused);
  });
});

describe("evaluate - a clarification that states the exact license of a family", () => {
  const CLAIMS = [
    { raw: "MIT", kind: "spdx-id", source: "generator" },
    { raw: "BSD License", kind: "name", source: "registry" },
  ] as const;

  function verdictUnder(expression: string): Verdict {
    const clarification = [
      "[[clarify]]",
      'name = "demo"',
      'version = "1.0.0"',
      'detected = { registry = "BSD License" }',
      'justification = "declared-more-complete"',
      `expression = "${expression}"`,
    ].join("\n");
    const policy = parsePolicy(clarification);
    const model = makeModel([multiClaimSpec("demo", [], [PROJECT])]);

    model.packages[0]!.licenseClaims = CLAIMS.map((claim) => ({
      ...claim,
      raw: asRawLicense(claim.raw),
    }));

    const annotated = annotateFindings(model, policy.clarify).model;

    return evaluate(annotated, policy, WITHOUT_DEPENDENCY_GRAPHS)[0]!;
  }

  test("is accepted when it keeps every declared part", () => {
    const verdict = verdictUnder("MIT AND BSD-3-Clause");

    expect([verdict.status, verdict.rule]).toEqual(["ok", "clarify[0]"]);
  });

  test.each(["MIT", "MIT AND ISC"])(
    "is invalid when it leaves the family out: %s",
    (expression) => {
      const verdict = verdictUnder(expression);

      expect([verdict.status, verdict.rule]).toEqual(["fail", "clarify:invalid[0]"]);
    },
  );
});

describe("evaluate - a clarification that records the family behind a label", () => {
  const SPECS = {
    project: multiClaimSpec("demo", [], [PROJECT]),
    container: osMultiSpec("demo", []),
  };

  test.each([
    ["project", "BSD"],
    ["project", "BSD License"],
    ["container", "BSD"],
    ["container", "BSD License"],
  ] as const)("applies in a %s beside an unrecognized label, recorded as %s", (place, recorded) => {
    const model = makeModel([SPECS[place]]);
    const [entry] = model.packages;
    const policy = parsePolicy(
      [
        "[[clarify]]",
        'name = "demo"',
        `version = "${entry!.version}"`,
        `detected = { registry = "Custom License", intensive = "${recorded}" }`,
        'justification = "scan-more-precise"',
        'expression = "BSD-3-Clause"',
      ].join("\n"),
    );

    entry!.licenseClaims = [
      { raw: asRawLicense("Custom License"), kind: "name", source: "registry" },
      { raw: asRawLicense("BSD License"), kind: "name", source: "scancode" },
    ];

    const annotated = annotateFindings(model, policy.clarify).model;
    const [verdict] = evaluate(annotated, policy, WITHOUT_DEPENDENCY_GRAPHS);

    expect([verdict!.status, verdict!.rule]).toEqual(["ok", "clarify[0]"]);
    expect(annotated.packages[0]!.finding?.expression).toBe(canon("BSD-3-Clause"));
  });
});

describe("evaluate - generated claim sets", () => {
  /** One verdict per claim list, all judged in a single run, with the same package name in each. */
  function verdictsOf(claimLists: readonly string[][], place: string, policy: string): Verdict[] {
    const names = claimLists.map((_, index) => `demo-${index}-end`);
    const { verdicts } = runEngine(
      claimLists.map((claims, index) =>
        place === "container"
          ? osMultiSpec(names[index]!, claims)
          : multiClaimSpec(names[index]!, claims, [PROJECT]),
      ),
      policy,
    );
    const byName = new Map(verdicts.map((v) => [/demo-\d+-end/.exec(v.purl)![0], v]));

    return names.map((name) => {
      const verdict = byName.get(name)!;

      return {
        ...verdict,
        purl: asPurl("pkg:generic/demo"),
        reason: verdict.reason.replaceAll(name, "demo"),
      };
    });
  }

  /** The generated sets are judged in this many separate tests per place, to keep each one short. */
  const ORDER_SHARES = 6;

  test.each(
    ["project", "container"].flatMap((place) =>
      Array.from({ length: ORDER_SHARES }, (_, share) => [place, share + 1] as const),
    ),
  )("the claim order never changes the verdict in a %s (share %i of the sets)", (place, share) => {
    const sets = [...LABEL_PAIRS, ...LABEL_TRIPLES]
      .filter((_, index) => index % ORDER_SHARES === share - 1)
      .map((set) => ordersOf(set));
    const verdicts = verdictsOf(sets.flat(), place, licenseRuleFixture("MPL-2.0"));
    let next = 0;

    for (const orders of sets) {
      const [first, ...others] = verdicts.slice(next, (next += orders.length));

      for (const other of others) {
        expect(other).toEqual(first!);
      }
    }
  });

  const SEVERITY: Verdict["status"][] = ["ok", "suppressed", "warn", "fail"];
  const severityOf = (verdict: Verdict): number => SEVERITY.indexOf(verdict.status);

  /** The claims of a set, without a bare family that a precise license of the set belongs to. */
  function partsOf(set: readonly string[]): string[] {
    const { model } = annotateFindings(
      makeModel([multiClaimSpec("demo", [...set], [PROJECT])]),
      [],
    );
    const { families } = conjunctionOf(model.packages[0]!.finding);

    return set.filter((raw) => !isFamilyLabel(raw) || families.includes(raw));
  }

  const POLICIES = [
    ["no policy", ""],
    ["a license rule", licenseRuleFixture("MPL-2.0")],
    ["a license rule for a copyleft license", licenseRuleFixture("GPL-3.0-only")],
    ["unknown licenses failing", '[unknown]\nhandling = "fail"\n'],
  ] as const;

  test.each(POLICIES)(
    "a joined label is judged as its parts stated separately, under %s",
    (_, policy) => {
      const sets = [...LABEL_PAIRS, ...LABEL_TRIPLES].filter((set) =>
        set.every((raw) => !raw.includes(" OR ") && !UNKNOWN_LABELS.includes(raw)),
      );

      for (const place of ["project", "container"]) {
        expect(
          verdictsOf(
            sets.map((set) => [set.join(" and ")]),
            place,
            policy,
          ),
        ).toEqual(verdictsOf(sets, place, policy));
      }
    },
  );

  test.each(POLICIES)(
    "a set is judged at least as severely as each of its claims, under %s",
    (_, policy) => {
      const sets = [...LABEL_PAIRS, ...LABEL_TRIPLES];
      const labels = [...new Set(sets.flat())];
      const alone = new Map(
        verdictsOf(
          labels.map((raw) => [raw]),
          "project",
          policy,
        ).map((verdict, index) => [labels[index]!, severityOf(verdict)]),
      );
      const together = verdictsOf(sets, "project", policy).map(severityOf);

      for (const [index, set] of sets.entries()) {
        for (const part of partsOf(set)) {
          expect([set, together[index]! >= alone.get(part)!]).toEqual([set, true]);
        }
      }
    },
  );
});
