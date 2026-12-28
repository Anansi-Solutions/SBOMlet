import { describe, expect, test } from "bun:test";

import {
  asDependencyName,
  asDependencyVersion,
  asPurl,
  asRawLicense,
  asRelativePath,
  asTargetIdentity,
} from "../../test/brandTestSupport";
import { mixedFinding } from "../../test/mixedFindingSupport";
import { renderCyclonedx } from "./cyclonedx";
import { renderMarkdown } from "./markdown";
import { renderNotices } from "./notices";
import type { CanonicalDependencies, LicenseFinding, Verdict } from "../model/dependencies";

const PURL = asPurl("pkg:npm/two-licenses@1.0.0");
const PROJECT = asTargetIdentity("apps/web");

function modelWith(finding: LicenseFinding): CanonicalDependencies {
  return {
    packages: [
      {
        purl: PURL,
        name: asDependencyName("two-licenses"),
        version: asDependencyVersion("1.0.0"),
        occurrences: [{ target: PROJECT, isDevDependency: false }],
        licenseClaims: [
          { raw: asRawLicense("MPL-2.0"), kind: "spdx-id", source: "generator" },
          { raw: asRawLicense("GPL"), kind: "name", source: "registry" },
        ],
        scope: "app",
        attribution: {
          copyrightLines: ["Copyright (c) 2020 Someone"],
          noticeTexts: [],
          hasVerbatimText: false,
        },
        finding,
      },
    ],
  };
}

const model = modelWith(mixedFinding("MPL-2.0", ["GPL"]));

const verdict: Verdict = {
  purl: PURL,
  occurrenceTarget: PROJECT,
  status: "fail",
  rule: "default:copyleft",
  reason: "synthetic",
};

describe("a package with a precise license and a family", () => {
  test("the report's License cell and its imprecise-licenses row show both", () => {
    const report = renderMarkdown(model, {
      policyPath: asRelativePath("policy.toml"),
      suppressedWorkspaces: [],
      verdicts: [verdict],
    });
    const review = report.slice(report.indexOf("## Imprecise licenses"));

    expect(report).toContain("| two-licenses | npm | 1.0.0 | MPL-2.0 AND GPL (imprecise) |");
    expect(review).toContain("two-licenses");
  });

  test("a choice of licenses keeps its parentheses, and unrecognized labels stay last", () => {
    const report = renderMarkdown(
      modelWith({
        ...mixedFinding("MIT OR Apache-2.0", ["BSD", "GPL"]),
        unrecognizedTokens: ["custom"],
      }),
    );

    expect(report).toContain(
      "| (Apache-2.0 OR MIT) AND BSD (imprecise) AND GPL (imprecise) (+ custom) |",
    );
  });

  test("the notices show both and carry the text of the precise one", () => {
    const notices = renderNotices(model);

    expect(notices).toContain("License: MPL-2.0 AND GPL (imprecise)\n");
    expect(notices).toContain("### MPL-2.0\n");
    expect(notices).toContain("Mozilla Public License Version 2.0");
  });

  test("CycloneDX names each claim and states no expression", () => {
    const [component] = JSON.parse(renderCyclonedx(model)).components;

    expect(component.licenses).toEqual([
      { license: { name: "MPL-2.0" } },
      { license: { name: "GPL" } },
    ]);
  });
});
