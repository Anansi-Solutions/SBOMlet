import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, test } from "bun:test";

import {
  ORT_COMMIT,
  ORT_NAMES_HEADING,
  parseOrtMapping,
  renderOrtLicenseNames,
  withOrtNamesProvenance,
} from "../../../../scripts/ort-license-names";
import {
  assertWithinSizeGate,
  LICENSE_NAMES_HEADING,
  licenseNamesSectionOf,
  renderProvenance,
  sha256Hex,
  SIZE_GATES,
} from "../../../../scripts/update-compat-data";
import {
  licenseNamesOf,
  parseLicense,
  registeredLicensesOf,
  renderLicenseNames,
  withLicenseNamesProvenance,
  withRetries,
} from "../../../../scripts/update-license-names";
import {
  narrowOrtLicenseNames,
  narrowScancodeLicenseNames,
  ORT_LICENSE_NAMES,
  SCANCODE_LICENSE_NAMES,
} from "./publishedNames";

const COMPAT_DIR = join(import.meta.dir, "..", "..", "..", "policy", "compat");
const SCANCODE_PATH = join(COMPAT_DIR, "scancode-licensedb-index.json");
const PROVENANCE_PATH = join(COMPAT_DIR, "PROVENANCE.md");

describe("vendored ScanCode license names", () => {
  const NAMES_TEXT = readFileSync(join(import.meta.dir, "scancode-license-names.json"), "utf8");
  const PROVENANCE = readFileSync(PROVENANCE_PATH, "utf8");
  const MIT = { licenseKey: "mit", spdxId: "MIT" };

  test("the committed file is sorted, deduplicated and byte-stable", () => {
    expect(renderLicenseNames(SCANCODE_LICENSE_NAMES)).toBe(NAMES_TEXT);
  });

  test("the committed file covers every registered license of the committed index", () => {
    const index: unknown = JSON.parse(readFileSync(SCANCODE_PATH, "utf8"));
    const ids = new Set(registeredLicensesOf(index).map(({ spdxId }) => spdxId));

    expect(new Set(SCANCODE_LICENSE_NAMES.keys())).toEqual(ids);
  });

  test("PROVENANCE.md records the committed file's sha256", async () => {
    expect(licenseNamesSectionOf(PROVENANCE)).toContain(await sha256Hex(NAMES_TEXT));
  });

  test("entries without a registered SPDX license id are not looked up", () => {
    expect(
      registeredLicensesOf([
        { license_key: "mit", spdx_license_key: "MIT" },
        { license_key: "proprietary", spdx_license_key: "LicenseRef-scancode-proprietary" },
        { license_key: "llvm-exception", spdx_license_key: "LLVM-exception" },
        { license_key: "unmapped", spdx_license_key: null },
      ]),
    ).toEqual([MIT]);
  });

  test("a record ScanCode marks deprecated is not looked up", () => {
    expect(
      registeredLicensesOf([
        { license_key: "mit", spdx_license_key: "MIT", is_deprecated: false },
        { license_key: "wxwindows", spdx_license_key: "wxWindows", is_deprecated: true },
      ]),
    ).toEqual([MIT]);
  });

  test("a license key that is not a plain file name is rejected before it reaches a URL", () => {
    expect(() =>
      registeredLicensesOf([{ license_key: "../mit?x", spdx_license_key: "MIT" }]),
    ).toThrow(/unexpected license_key/);
  });

  test("a downloaded license yields its name and short name", () => {
    expect(
      licenseNamesOf(
        { key: "mit", spdx_license_key: "MIT", name: "MIT License", short_name: "MIT" },
        MIT,
      ),
    ).toEqual(["MIT License", "MIT"]);
  });

  test.each([
    { key: "isc", spdx_license_key: "MIT", name: "MIT License", short_name: "MIT" },
    { key: "mit", spdx_license_key: "ISC", name: "MIT License", short_name: "MIT" },
    { key: "mit", spdx_license_key: "MIT", name: " ", short_name: "MIT" },
    { key: "mit", spdx_license_key: "MIT", name: "MIT License" },
    { key: "mit", spdx_license_key: "MIT", name: "MIT\u0000", short_name: "MIT" },
    { key: "mit", spdx_license_key: "MIT", name: "MIT\nLicense", short_name: "MIT" },
    { key: "mit", spdx_license_key: "MIT", name: "M".repeat(201), short_name: "MIT" },
  ])("a download that is not the expected license is rejected: %p", (downloaded) => {
    expect(() => licenseNamesOf(downloaded, MIT)).toThrow(/mit\.json/);
  });

  test("a page that is not JSON is rejected, naming the license", () => {
    expect(() => parseLicense("<html>Down for maintenance</html>", MIT)).toThrow(
      /mit\.json: not JSON/,
    );
  });

  test("a names file outside the size gate is rejected", () => {
    expect(() =>
      assertWithinSizeGate(Buffer.byteLength(NAMES_TEXT), SIZE_GATES.licenseNames),
    ).not.toThrow();
    expect(() => assertWithinSizeGate(10_000, SIZE_GATES.licenseNames)).toThrow(
      /scancode-license-names\.json/,
    );
  });

  test("a failed request is retried with growing pauses, then given up on", async () => {
    const pauses: number[] = [];
    const pause = (ms: number): Promise<void> => {
      pauses.push(ms);

      return Promise.resolve();
    };
    let calls = 0;
    const failingUntil = (success: number) => (): Promise<string> => {
      calls += 1;

      return calls < success ? Promise.reject(new Error(`call ${calls}`)) : Promise.resolve("ok");
    };

    expect(await withRetries(failingUntil(3), pause)).toBe("ok");
    expect(pauses).toEqual([1000, 2000]);

    calls = 0;
    pauses.length = 0;

    await expect(withRetries(failingUntil(Infinity), pause)).rejects.toThrow("call 4");
    expect(pauses).toEqual([1000, 2000, 4000]);
  });

  test("the license-names section states when the index it was built from was retrieved", () => {
    const source = { retrievalUrl: "u", retrievedAt: "names-date", sha256: "s" };
    const provenance = [
      "## scancode-licensedb-index.json",
      "- **Retrieval timestamp:** index-date",
      LICENSE_NAMES_HEADING,
    ].join("\n");
    const section = licenseNamesSectionOf(withLicenseNamesProvenance(provenance, source));

    expect(section).toContain("names-date");
    expect(section).toContain("index-date");
    expect(() => withLicenseNamesProvenance("", source)).toThrow(/PROVENANCE\.md/);
  });

  test.each([[[]], [{ MIT: [] }], [{ MIT: "MIT License" }], [{ MIT: [""] }]])(
    "a malformed names file is rejected: %p",
    (raw) => {
      expect(() => narrowScancodeLicenseNames(raw, "probe-names.json")).toThrow(
        /probe-names\.json/,
      );
    },
  );

  test("each update task keeps the other's PROVENANCE.md sections", () => {
    const source = { retrievalUrl: "u", retrievedAt: "r", upstreamTimestamp: "t", sha256: "s" };
    const withNames = withLicenseNamesProvenance(PROVENANCE, source);
    const ortSection = PROVENANCE.slice(PROVENANCE.indexOf(ORT_NAMES_HEADING));

    expect(withNames.endsWith(ortSection)).toBe(true);
    expect(withNames.split("## scancode-license-names.json")[0]).toBe(
      PROVENANCE.split("## scancode-license-names.json")[0]!,
    );

    const rerendered = renderProvenance(
      { matrix: source, copyleft: source, scancode: source },
      licenseNamesSectionOf(PROVENANCE),
    );

    expect(licenseNamesSectionOf(rerendered)).toBe(licenseNamesSectionOf(PROVENANCE));
  });
});

describe("vendored ORT license names", () => {
  const NAMES_TEXT = readFileSync(join(import.meta.dir, "ort-license-names.json"), "utf8");
  const PROVENANCE = readFileSync(PROVENANCE_PATH, "utf8");
  const entriesOf = (text: string): Array<[string, string]> => parseOrtMapping(text, "names.yml");

  test("the committed file is sorted and byte-stable", () => {
    expect(renderOrtLicenseNames(ORT_LICENSE_NAMES)).toBe(NAMES_TEXT);
  });

  test("PROVENANCE.md records the committed file's sha256, commit and upstream copyright", async () => {
    const section = PROVENANCE.slice(PROVENANCE.indexOf(ORT_NAMES_HEADING));

    expect(section).toContain(await sha256Hex(NAMES_TEXT));
    expect(section).toContain(ORT_COMMIT);
    expect(section).toContain("The ORT Project Copyright Holders");
  });

  test("PROVENANCE.md records the sha256 of the names, the license and the notice", async () => {
    const provenanceOf = async (): Promise<string> => {
      const retrievedAt =
        /\*\*Retrieval timestamp:\*\* (\S+)/.exec(
          PROVENANCE.slice(PROVENANCE.indexOf(ORT_NAMES_HEADING)),
        )?.[1] ?? "";
      const sha256Of = async (name: string): Promise<string> =>
        sha256Hex(readFileSync(join(import.meta.dir, name), "utf8"));

      return withOrtNamesProvenance(PROVENANCE, {
        retrievedAt,
        sha256: await sha256Of("ort-license-names.json"),
        licenseSha256: await sha256Of("ort-LICENSE.txt"),
        noticeSha256: await sha256Of("ort-NOTICE.txt"),
      });
    };

    expect(await provenanceOf()).toBe(PROVENANCE);
  });

  test.each([
    ["ort-LICENSE.txt", SIZE_GATES.ortLicense],
    ["ort-NOTICE.txt", SIZE_GATES.ortNotice],
  ])("%s passes its size gate, and an empty or huge download does not", (name, gate) => {
    const { length } = readFileSync(join(import.meta.dir, name));

    expect(() => assertWithinSizeGate(length, gate)).not.toThrow();
    expect(() => assertWithinSizeGate(100, gate)).toThrow(name);
    expect(() => assertWithinSizeGate(500_000, gate)).toThrow(name);
  });

  test("upstream's license and notice files are kept with the data", () => {
    const vendored = (name: string): string => readFileSync(join(import.meta.dir, name), "utf8");

    expect(vendored("ort-LICENSE.txt")).toContain("Version 2.0, January 2004");
    expect(vendored("ort-NOTICE.txt")).toContain("The ORT Project");
  });

  test("quoted and bare names are read, comments and the document marker skipped", () => {
    const text = [
      "# a comment: with a colon",
      "---",
      '"BSD \\"New\\" or\\n      other: license": BSD-3-Clause',
      "GPLv2+: GPL-2.0-or-later",
      '"OSI Approved": NONE',
      "",
    ].join("\n");

    expect(entriesOf(text)).toEqual([
      ['BSD "New" or other: license', "BSD-3-Clause"],
      ["GPLv2+", "GPL-2.0-or-later"],
      ["OSI Approved", "NONE"],
    ]);
  });

  test.each([
    "MIT License: MIT",
    '"MIT": ',
    '"MIT" : MIT',
    '"MIT: MIT',
    '"MI\\qT": MIT',
    '" ": MIT',
    "MIT: [MIT, ISC]",
    "MIT: MIT # comment",
    "  MIT: MIT",
    "MIT: not an expression",
    "- MIT",
    "<html>",
  ])("a line of another shape is rejected with its position: %p", (line) => {
    expect(() => entriesOf(`---\n${line}`)).toThrow(/names\.yml:2/);
  });

  test("a name with two expressions is rejected; a repeated entry is not", () => {
    expect(() =>
      renderOrtLicenseNames([
        ["Expat", "MIT"],
        ["Expat", "ISC"],
      ]),
    ).toThrow(/"Expat" maps to both/);
    expect(
      renderOrtLicenseNames([
        ["Expat", "MIT"],
        ["Expat", "MIT"],
      ]),
    ).toBe('{\n  "Expat": "MIT"\n}\n');
  });

  test("a names file outside the size gate is rejected", () => {
    expect(() =>
      assertWithinSizeGate(Buffer.byteLength(NAMES_TEXT), SIZE_GATES.ortNames),
    ).not.toThrow();
    expect(() => assertWithinSizeGate(10_000, SIZE_GATES.ortNames)).toThrow(
      /ort-license-names\.json/,
    );
  });

  test.each([[[]], [{ MIT: "" }], [{ MIT: ["MIT"] }], [{ " ": "MIT" }]])(
    "a malformed names file is rejected: %p",
    (raw) => {
      expect(() => narrowOrtLicenseNames(raw, "probe-names.json")).toThrow(/probe-names\.json/);
    },
  );

  test("updating the section keeps the others and does not repeat it", () => {
    const updated = withOrtNamesProvenance(PROVENANCE, {
      retrievedAt: "r",
      sha256: "s",
      licenseSha256: "l",
      noticeSha256: "n",
    });

    expect(updated.split(ORT_NAMES_HEADING)).toHaveLength(2);
    expect(updated.split(ORT_NAMES_HEADING)[0]).toBe(PROVENANCE.split(ORT_NAMES_HEADING)[0]!);
  });
});
