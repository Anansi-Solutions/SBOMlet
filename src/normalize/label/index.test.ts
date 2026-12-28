import { expect, test } from "bun:test";

import { asRawLicense, canon } from "../../../test/brandTestSupport";
import { readLabel, type LabelReading } from "./index";

test.each<[label: string, reading: LabelReading]>([
  ["MIT", { kind: "license", expression: canon("MIT"), statedAs: "expression" }],
  ["MIT License", { kind: "license", expression: canon("MIT"), statedAs: "name" }],
  ["license: MIT", { kind: "license", expression: canon("MIT"), statedAs: "name" }],
  ["BSD License", { kind: "family", family: "BSD" }],
  [
    "BSD License and MIT, Apache 2.0",
    { kind: "combination", expression: canon("Apache-2.0 AND MIT"), families: ["BSD"] },
  ],
  ["GPL/BSD", { kind: "combination", expression: null, families: ["BSD", "GPL"] }],
  ["BSD and BSD License", { kind: "family", family: "BSD" }],
  [
    "Apache 2.0 with GPL",
    { kind: "combination", expression: canon("Apache-2.0"), families: ["GPL"] },
  ],
  [
    "BSD or Apache License, Version 2.0",
    {
      kind: "license",
      expression: canon("Apache-2.0"),
      statedAs: "name",
      alternativeFamilies: ["BSD"],
    },
  ],
  ["Public Domain", { kind: "unrecognized" }],
  ["", { kind: "unrecognized" }],
])("readLabel(%p)", (label, reading) => {
  expect(readLabel(asRawLicense(label))).toEqual(reading);
});
