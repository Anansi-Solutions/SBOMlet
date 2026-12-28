import { describe, expect, test } from "bun:test";

import { osPkgSpec, pkgSpec, runEngine, type PackageSpec } from "../../../test/policyTestSupport";
import { widen } from "../../../test/brandTestSupport";
import {
  acceptedSystemCopyleft,
  systemCopyleftSummaries,
  type AcceptedSystemCopyleft,
  type SystemCopyleftSummary,
} from "./systemCopyleft";

const API = "docker:services/api/Dockerfile";
const BUILD = "docker:tools/build/Dockerfile";

/** One Debian system package, named like the last segment of its purl. */
function debPackage(name: string, claim: string | null, targets: readonly string[]): PackageSpec {
  return osPkgSpec(`pkg:deb/debian/${name}@1.0.0?distro=debian-13`, name, claim, targets);
}

/** A `[[compatible]]` entry accepting one package by name. */
function accepting(name: string, rationale: string, where = "/"): string {
  return [
    "[[compatible]]",
    'match = "package"',
    `name = "${name}"`,
    'version = "1.0.0"',
    'as-dependency-of = ["self"]',
    `rationale = "${rationale}"`,
    `where = ["${where}"]`,
    "",
  ].join("\n");
}

function summaries(specs: readonly PackageSpec[], policyText = ""): SystemCopyleftSummary[] {
  const { model, policy, verdicts } = runEngine(specs, policyText);

  return systemCopyleftSummaries(model, policy, verdicts);
}

function accepted(specs: readonly PackageSpec[], policyText: string): AcceptedSystemCopyleft[] {
  const { model, policy, verdicts } = runEngine(specs, policyText);

  return acceptedSystemCopyleft(model, policy, verdicts);
}

function names(purls: readonly string[]): string[] {
  return purls.map((purl) => purl.replace(/^pkg:deb\/debian\/(.+)@.*$/, "$1"));
}

const NETWORK_FALSE_TARGET = [
  "[target]",
  'license = "MIT"',
  "network = false",
  'distribution = "external"',
].join("\n");

const SSPL_EXEMPTION = [
  "[[allow_source_available]]",
  'license = "SSPL-1.0"',
  'reason = "internal use only"',
].join("\n");

describe("systemCopyleftSummaries", () => {
  test("one summary per container, sorted, a shared package in each", () => {
    const result = summaries([
      debPackage("shared", "GPL-2.0-only", [BUILD, API]),
      debPackage("bash", "GPL-3.0-or-later", [API]),
      debPackage("libmit", "MIT", [API]),
    ]);

    expect(widen(result.map((summary) => summary.target))).toEqual([API, BUILD]);
    expect(names(result[0]!.purls)).toEqual(["bash", "shared"]);
    expect(names(result[1]!.purls)).toEqual(["shared"]);
    expect(result[0]!.licenses).toEqual([
      { license: "GPL-2.0-only", packages: 1 },
      { license: "GPL-3.0-or-later", packages: 1 },
    ]);
  });

  test("a package counts once under each distinct copyleft license, exceptions included", () => {
    const [summary] = summaries([
      debPackage("both", "GPL-2.0-only AND LGPL-2.1-or-later AND MIT", [API]),
      debPackage("gcc", "GPL-3.0-or-later WITH GCC-exception-3.1", [API]),
      debPackage(
        "repeats",
        "(GPL-2.0-only AND MIT) AND (GPL-2.0-only OR (GPL-3.0-only AND Zlib))",
        [API],
      ),
    ]);

    expect(summary!.purls).toHaveLength(3);
    expect(summary!.licenses).toEqual([
      { license: "GPL-2.0-only", packages: 2 },
      { license: "GPL-3.0-or-later WITH GCC-exception-3.1", packages: 1 },
      { license: "LGPL-2.1-or-later", packages: 1 },
    ]);
  });

  test("an OR counts under its elected branch only", () => {
    const [summary] = summaries([
      debPackage("two-copyleft", "GPL-2.0-only OR MPL-2.0", [API]),
      debPackage("permissive-branch", "GPL-2.0-only OR MIT", [API]),
    ]);

    expect(names(summary!.purls)).toEqual(["two-copyleft"]);
    expect(summary!.licenses).toEqual([{ license: "GPL-2.0-only", packages: 1 }]);
  });

  test.each([
    ["an opaque alternative", "GPL-2.0-only OR LicenseRef-Commercial", ""],
    ["a license reference beside the copyleft one", "GPL-2.0-only AND LicenseRef-Vendor", ""],
    ["an exempted source-available license", "SSPL-1.0", SSPL_EXEMPTION],
    ["an unknown license", null, '[unknown]\nhandling = "fail"\n'],
    ["an imprecise family", "GPL", ""],
    ["an AGPL failure", "AGPL-3.0-only", ""],
    ["an AGPL warning under network = false", "AGPL-3.0-only", NETWORK_FALSE_TARGET],
    ["an imprecise AGPL warning under network = false", "AGPL", NETWORK_FALSE_TARGET],
    ["os_dependencies = fail", "GPL-2.0-only", '[os_dependencies]\nhandling = "fail"\n'],
    ["os_dependencies = ignore", "GPL-2.0-only", '[os_dependencies]\nhandling = "ignore"\n'],
    ["an accepted package", "GPL-2.0-only", accepting("tool", "os-package-unmodified")],
  ])("%s is not summarized", (_case, claim, policyText) => {
    expect(summaries([debPackage("tool", claim, [API])], policyText)).toEqual([]);
  });

  test("an application package's copyleft warning is not summarized", () => {
    const spec = pkgSpec("app-lib", "GPL-2.0-only", [{ target: API, dev: true }]);

    expect(summaries([spec])).toEqual([]);
  });
});

test("both projections count the packages with a label the tool did not recognize", () => {
  const specs = [
    debPackage("clean", "GPL-2.0-only", [API]),
    {
      ...debPackage("labelled", null, [API]),
      claims: ["GPL-2.0-only", "Acme Terms", "Other Terms"],
    },
  ];
  const acceptance =
    accepting("clean", "license-reviewed") + accepting("labelled", "license-reviewed");

  expect(summaries(specs)[0]!.unrecognizedLabels).toBe(1);
  expect(accepted(specs, acceptance)[0]!.unrecognizedLabels).toBe(1);
});

describe("acceptedSystemCopyleft", () => {
  test("counts the accepting entries' rationales per container", () => {
    const [block, ...others] = accepted(
      [
        debPackage("bash", "GPL-3.0-or-later", [API]),
        debPackage("coreutils", "GPL-3.0-or-later", [API]),
        debPackage("nss", "MPL-2.0", [API]),
      ],
      accepting("nss", "license-reviewed") +
        accepting("bash", "os-package-unmodified") +
        accepting("coreutils", "os-package-unmodified"),
    );

    expect(others).toEqual([]);
    expect(names(block!.purls)).toEqual(["bash", "coreutils", "nss"]);
    expect(block!.licenses).toEqual([
      { license: "GPL-3.0-or-later", packages: 2 },
      { license: "MPL-2.0", packages: 1 },
    ]);
    expect(block!.rationales).toEqual([
      { rationale: "license-reviewed", packages: 1 },
      { rationale: "os-package-unmodified", packages: 2 },
    ]);
  });

  test("a license-form entry accepts too", () => {
    const policyText = [
      "[[compatible]]",
      'match = "license"',
      'pattern = "MPL-2.0"',
      'rationale = "license-reviewed"',
      'where = ["/"]',
    ].join("\n");

    expect(accepted([debPackage("nss", "MPL-2.0", [API])], policyText)).toHaveLength(1);
  });

  test("a package accepted in one container and warned in another is in one block each", () => {
    const { model, policy, verdicts } = runEngine(
      [debPackage("bash", "GPL-3.0-or-later", [API, BUILD])],
      accepting("bash", "os-package-unmodified", API),
    );
    const targets = (rows: readonly SystemCopyleftSummary[]): readonly string[] =>
      widen(rows.map((row) => row.target));

    expect(targets(acceptedSystemCopyleft(model, policy, verdicts))).toEqual([API]);
    expect(targets(systemCopyleftSummaries(model, policy, verdicts))).toEqual([BUILD]);
  });

  test.each([
    ["a permissive license", "MIT"],
    ["a permissive license and an unassessable alternative", "MIT OR LicenseRef-Commercial"],
    ["a permissive family", "BSD"],
    ["only a license reference", "LicenseRef-Vendor"],
    ["no license", null],
    ["an AGPL license", "AGPL-3.0-only"],
    ["an AGPL license beside another copyleft one", "GPL-3.0-only AND AGPL-3.0-only"],
    ["the AGPL family", "AGPL"],
  ])("an accepted package with %s is not listed", (_case, claim) => {
    const specs = [debPackage("tool", claim, [API])];

    expect(accepted(specs, accepting("tool", "license-reviewed"))).toEqual([]);
  });

  test.each([
    ["GPL", "GPL (imprecise)", 0],
    ["LGPL", "LGPL (imprecise)", 0],
    ["EUPL", "EUPL (imprecise)", 0],
    ["GPL-2.0-only OR LicenseRef-Commercial", "GPL-2.0-only", 1],
    ["GPL-2.0-only AND LicenseRef-Vendor", "GPL-2.0-only", 1],
    ["GPL-2.0-only OR (MIT AND LicenseRef-Vendor)", "GPL-2.0-only", 1],
    ["GPL-2.0-only OR (BUSL-1.1 AND LicenseRef-Terms)", "GPL-2.0-only", 0],
  ])("an accepted package under %s counts as %s", (claim, license, unassessedReferences) => {
    const [block] = accepted(
      [debPackage("tool", claim, [API])],
      accepting("tool", "license-reviewed"),
    );

    expect(block).toMatchObject({ licenses: [{ license, packages: 1 }], unassessedReferences });
  });

  test.each([
    ["LicenseRef-Vendor-Terms", 1],
    ["DocumentRef-vendor:LicenseRef-Terms", 1],
    ["MIT OR LicenseRef-Vendor-Terms", 1],
    ["MIT OR (BUSL-1.1 AND LicenseRef-Vendor-Terms)", 0],
    ["MIT", 0],
  ])("a GPL family package that also states %s has %d unassessed", (statement, expected) => {
    const spec = { ...debPackage("tool", null, [API]), claims: ["GPL", statement] };
    const [block] = accepted([spec], accepting("tool", "license-reviewed"));

    expect(block).toMatchObject({
      licenses: [{ license: "GPL (imprecise)", packages: 1 }],
      unassessedReferences: expected,
    });
  });

  test("a warning, or a package os_dependencies ignores, is not an acceptance", () => {
    const specs = [debPackage("tool", "GPL-2.0-only", [API])];

    expect(accepted(specs, "")).toEqual([]);
    expect(accepted(specs, '[os_dependencies]\nhandling = "ignore"\n')).toEqual([]);
  });

  test.each([
    ["another rule's index", { rule: "denied[0]" }],
    ["a voided entry", { rule: "compatible:voided[0]" }],
    ["a failing verdict", { status: "fail" as const }],
  ])("%s is not an acceptance", (_case, change) => {
    const { model, policy, verdicts } = runEngine(
      [debPackage("tool", "GPL-2.0-only", [API])],
      accepting("tool", "license-reviewed"),
    );
    const changed = verdicts.map((verdict) => ({ ...verdict, ...change }));

    expect(acceptedSystemCopyleft(model, policy, verdicts)).toHaveLength(1);
    expect(acceptedSystemCopyleft(model, policy, changed)).toEqual([]);
  });

  test("an accepted application package is not listed", () => {
    const specs = [pkgSpec("app-lib", "GPL-2.0-only", [API])];

    expect(accepted(specs, accepting("app-lib", "license-reviewed"))).toEqual([]);
  });
});
