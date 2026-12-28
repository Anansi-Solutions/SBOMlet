import { expect, test } from "bun:test";

import { asRawLicense, canon } from "../../../test/brandTestSupport";
import { readLabel, type LabelReading } from "./index";

test.each<[label: string, reading: LabelReading]>([
  ["MIT", { kind: "license", expression: canon("MIT"), statedAs: "expression" }],
  ["MIT License", { kind: "license", expression: canon("MIT"), statedAs: "name" }],
  ["license: MIT", { kind: "license", expression: canon("MIT"), statedAs: "name" }],
  ["BSD License", { kind: "family", family: "BSD" }],
  ["Public Domain", { kind: "unrecognized" }],
  ["", { kind: "unrecognized" }],
])("readLabel(%p)", (label, reading) => {
  expect(readLabel(asRawLicense(label))).toEqual(reading);
});
