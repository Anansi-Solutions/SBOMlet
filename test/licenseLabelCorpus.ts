import type { LicenseClaimKind } from "../src/model/dependencies";

/** How a label of the corpus reads: the confidence of the finding it gives on its own. */
export type CorpusClass = "exact" | "named" | "none" | "imprecise";

// The full 33-row live corpus (3616 packages, captured 2026-06-11):
// every distinct (kind, raw) value the real repo produces, with the expected
// Normalized column. [raw, kind, expectedExpression, class]
export const CORPUS: ReadonlyArray<
  [raw: string, kind: LicenseClaimKind, expected: string | null, klass: CorpusClass]
> = [
  ["MIT", "spdx-id", "MIT", "exact"],
  ["Apache-2.0", "spdx-id", "Apache-2.0", "exact"],
  ["ISC", "spdx-id", "ISC", "exact"],
  ["BSD-3-Clause", "spdx-id", "BSD-3-Clause", "exact"],
  ["MIT-0", "spdx-id", "MIT-0", "exact"],
  ["BSD-2-Clause", "spdx-id", "BSD-2-Clause", "exact"],
  ["FSL-1.1-MIT", "spdx-id", "FSL-1.1-MIT", "exact"],
  ["BlueOak-1.0.0", "spdx-id", "BlueOak-1.0.0", "exact"],
  ["LGPL-3.0-or-later", "spdx-id", "LGPL-3.0-or-later", "exact"],
  ["AGPL-3.0-only", "spdx-id", "AGPL-3.0-only", "exact"],
  ["(MIT OR CC0-1.0)", "expression", "(MIT OR CC0-1.0)", "exact"],
  ["CC-BY-4.0", "spdx-id", "CC-BY-4.0", "exact"],
  // A bare family label is present but imprecise: it states no clause count.
  ["BSD", "name", null, "imprecise"],
  ["CC0-1.0", "spdx-id", "CC0-1.0", "exact"],
  ["Apache-2.0 AND LGPL-3.0-or-later", "expression", "Apache-2.0 AND LGPL-3.0-or-later", "exact"],
  ["Unlicense", "spdx-id", "Unlicense", "exact"],
  ["0BSD", "spdx-id", "0BSD", "exact"],
  ["(CC-BY-4.0 AND MIT)", "expression", "(CC-BY-4.0 AND MIT)", "exact"],
  ["(MIT OR Apache-2.0)", "expression", "(MIT OR Apache-2.0)", "exact"],
  ["MPL-2.0", "spdx-id", "MPL-2.0", "exact"],
  ["(MPL-2.0 OR Apache-2.0)", "expression", "(MPL-2.0 OR Apache-2.0)", "exact"],
  [
    "Apache-2.0 AND LGPL-3.0-or-later AND MIT",
    "expression",
    "Apache-2.0 AND LGPL-3.0-or-later AND MIT",
    "exact",
  ],
  ["BSD-3-Clause OR MIT", "expression", "BSD-3-Clause OR MIT", "exact"],
  ["Python-2.0", "spdx-id", "Python-2.0", "exact"],
  ["Apache License, Version 2.0", "name", "Apache-2.0", "named"],
  ["(AFL-2.1 OR BSD-3-Clause)", "expression", "(AFL-2.1 OR BSD-3-Clause)", "exact"],
  ["Public Domain", "name", null, "none"],
  ["(MIT OR GPL-3.0-or-later)", "expression", "(MIT OR GPL-3.0-or-later)", "exact"],
  ["(WTFPL OR MIT)", "expression", "(WTFPL OR MIT)", "exact"],
  ["(MIT AND Zlib)", "expression", "(MIT AND Zlib)", "exact"],
  [
    "(BSD-2-Clause OR MIT OR Apache-2.0)",
    "expression",
    "(BSD-2-Clause OR MIT OR Apache-2.0)",
    "exact",
  ],
  ["CC-BY-3.0", "spdx-id", "CC-BY-3.0", "exact"],
  ["(Unlicense OR Apache-2.0)", "expression", "(Unlicense OR Apache-2.0)", "exact"],
];
