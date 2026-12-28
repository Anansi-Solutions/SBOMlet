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
import { annotateFindings } from "../findings/annotate";
import { renderCyclonedx } from "./cyclonedx";
import { renderMarkdown } from "./markdown";
import { renderNotices } from "./notices";
import type {
  CanonicalDependencies,
  LicenseClaim,
  LicenseFinding,
  Verdict,
} from "../model/dependencies";

const PURL = asPurl("pkg:npm/two-licenses@1.0.0");
const PROJECT = asTargetIdentity("apps/web");

const STATED: LicenseClaim[] = [
  { raw: asRawLicense("MPL-2.0"), kind: "spdx-id", source: "generator" },
  { raw: asRawLicense("GPL"), kind: "name", source: "registry" },
];

function modelWith(
  finding: LicenseFinding | undefined,
  licenseClaims = STATED,
): CanonicalDependencies {
  return {
    packages: [
      {
        purl: PURL,
        name: asDependencyName("two-licenses"),
        version: asDependencyVersion("1.0.0"),
        occurrences: [{ target: PROJECT, isDevDependency: false }],
        licenseClaims,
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
      { license: { name: "GPL" } },
      { license: { name: "MPL-2.0" } },
    ]);
  });
});

describe("a package whose one label joins a license and a family", () => {
  const claims: LicenseClaim[] = [
    { raw: asRawLicense("BSD-style and SSPL-1.0"), kind: "name", source: "registry" },
  ];
  const joined = annotateFindings(modelWith(undefined, claims), []).model;

  test("the report and the notices show both parts", () => {
    const report = renderMarkdown(joined);

    expect(report).toContain("| SSPL-1.0 AND BSD (imprecise) |");
    expect(report.slice(report.indexOf("## Imprecise licenses"))).toContain("two-licenses");
    expect(renderNotices(joined)).toContain("License: SSPL-1.0 AND BSD (imprecise)\n");
  });

  test("CycloneDX names the label and states no expression", () => {
    const [component] = JSON.parse(renderCyclonedx(joined)).components;

    expect(component.licenses).toEqual([{ license: { name: "BSD-style and SSPL-1.0" } }]);
  });
});

describe("a package whose label offers a license or a family", () => {
  const claims: LicenseClaim[] = [
    { raw: asRawLicense("BSD or Apache License, Version 2.0"), kind: "name", source: "registry" },
  ];
  const offering = annotateFindings(modelWith(undefined, claims), []).model;

  test("the report and the notices show the family as an alternative", () => {
    const report = renderMarkdown(offering);

    expect(report).toContain("| Apache-2.0 (imprecise alternative: BSD) |");
    expect(report).toContain("- Unknown license: 0\n");
    expect(report).not.toContain("## Imprecise licenses");
    expect(renderNotices(offering)).toContain("License: Apache-2.0 (imprecise alternative: BSD)\n");
  });

  test("CycloneDX names the label and states no expression", () => {
    const [component] = JSON.parse(renderCyclonedx(offering)).components;

    expect(component.licenses).toEqual([
      { license: { name: "BSD or Apache License, Version 2.0" } },
    ]);
  });

  test("CycloneDX lists an unrecognized label of a system package once", () => {
    const [entry] = offering.packages;
    const system: CanonicalDependencies = {
      packages: [
        {
          ...entry!,
          scope: "os",
          licenseClaims: [
            ...claims,
            { raw: asRawLicense("custom"), kind: "name", source: "generator" },
          ],
        },
      ],
    };
    const [component] = JSON.parse(renderCyclonedx(annotateFindings(system, []).model)).components;

    expect(component.licenses).toEqual([
      { license: { name: "BSD or Apache License, Version 2.0" } },
      { license: { name: "custom" } },
    ]);
    expect(JSON.stringify(component.properties)).not.toContain("unrecognized-license");
  });
});

describe("a package with a known license and an unrecognized label", () => {
  const claimsOf = (...raws: string[]): LicenseClaim[] =>
    raws.map((raw) => ({ raw: asRawLicense(raw), kind: "name", source: "generator" }));
  const stating = (...raws: string[]): CanonicalDependencies =>
    annotateFindings(modelWith(undefined, claimsOf(...raws)), []).model;

  test("the report shows both and counts the license as unknown", () => {
    const report = renderMarkdown(stating("MPL-2.0", "Custom License"));

    expect(report).toContain("| two-licenses | npm | 1.0.0 | MPL-2.0 (+ Custom License) |");
    expect(report).toContain("- Unknown license: 1\n");
    expect(report).not.toContain("## Imprecise licenses");
  });

  test("a family beside them also gets a row among the imprecise licenses", () => {
    const report = renderMarkdown(stating("MPL-2.0", "GPL", "Custom License"));
    const review = report.slice(report.indexOf("## Imprecise licenses"));

    expect(report).toContain("- Unknown license: 1\n");
    expect(review).toContain("| MPL-2.0 AND GPL (imprecise) (+ Custom License) |");
  });

  test("the notices list it as unknown and carry the text of the known license", () => {
    const notices = renderNotices(stating("MPL-2.0", "Custom License"));
    const listed = notices.slice(notices.indexOf("## Packages with unknown licenses"));

    expect(notices).toContain("License: MPL-2.0 (+ Custom License)\n");
    expect(listed).toContain("- two-licenses@1.0.0 — MPL-2.0 (+ Custom License)\n");
    expect(listed).not.toContain("no license text is included");
    expect(listed).toContain("Mozilla Public License Version 2.0");
  });

  test("a package without any known license is still listed as having no text", () => {
    const notices = renderNotices(stating("Custom License"));

    expect(notices).toContain("- two-licenses@1.0.0 — unknown license, no text included\n");
    expect(notices).not.toContain("after the plus sign");
  });

  test("CycloneDX names each claim once and states no expression", () => {
    const [component] = JSON.parse(
      renderCyclonedx(stating("MPL-2.0", " Custom License ")),
    ).components;

    expect(component.licenses).toEqual([
      { license: { name: " Custom License " } },
      { license: { name: "MPL-2.0" } },
    ]);
    expect(JSON.stringify(component.properties)).not.toContain("unrecognized-license");
  });
});

describe("a label that holds control characters", () => {
  const ESCAPE = String.fromCodePoint(0x1b);
  const RIGHT_TO_LEFT_OVERRIDE = String.fromCodePoint(0x202e);
  const LABEL = `${ESCAPE}[2Kerase${RIGHT_TO_LEFT_OVERRIDE}me`;
  const claims: LicenseClaim[] = [
    { raw: asRawLicense("MIT"), kind: "spdx-id", source: "generator" },
    { raw: asRawLicense(LABEL), kind: "name", source: "registry" },
  ];
  const hostile = annotateFindings(modelWith(undefined, claims), []).model;

  test("reaches neither the report nor the notices with them", () => {
    const report = renderMarkdown(hostile, {
      policyPath: asRelativePath("policy.toml"),
      suppressedWorkspaces: [],
      verdicts: [{ ...verdict, reason: `also states "${LABEL}"` }],
    });
    const notices = renderNotices(hostile);

    expect(report).toContain("| MIT (+  \\[2Kerase me) |");
    expect(report).toContain('also states " \\[2Kerase me"');
    expect(notices).toContain("two-licenses@1.0.0 — MIT (+  \\[2Kerase me)");

    for (const output of [report, notices]) {
      expect(output).not.toContain(ESCAPE);
      expect(output).not.toContain(RIGHT_TO_LEFT_OVERRIDE);
    }
  });

  test("is stated in CycloneDX as the source wrote it", () => {
    expect(renderCyclonedx(hostile)).toContain(JSON.stringify(LABEL));
  });
});
