/** Published license names that would resolve a label to a license it does not identify. */

import type { LicenseFamily } from "../model/dependencies";

/** A published name left out of the name table, and why. */
export interface ExcludedName {
  source: "spdx" | "scancode";
  name: string;
  /** The expression the source gives the name. */
  expression: string;
  reason: string;
  /** The imprecise family a label with this name is; absent when it is unknown. */
  family?: LicenseFamily;
}

interface Exclusion {
  source: ExcludedName["source"];
  reason: string;
  family?: LicenseFamily;
  names: ReadonlyArray<readonly [name: string, expression: string]>;
}

const EXCLUSIONS: readonly Exclusion[] = [
  // Another license has the name.
  {
    source: "scancode",
    reason: "SPDX registers this name for X11",
    names: [["X11 License", "ICU"]],
  },
  {
    source: "scancode",
    reason: "SPDX registers the FSF Unlimited License as FSFUL",
    names: [
      ["FSF-Unlimited", "FSFULLR"],
      ["Free Software Foundation - Unlimited License", "FSFULLR"],
    ],
  },
  {
    source: "scancode",
    reason: "SPDX registers this name for OpenSSL",
    names: [["OpenSSL License", "OpenSSL-standalone"]],
  },
  {
    source: "scancode",
    reason: "SPDX registers this name for PSF-2.0",
    names: [["Python Software Foundation License v2", "Python-2.0"]],
  },
  // The name fits several licenses.
  {
    source: "scancode",
    reason: "reads as the BSD family, with no clause count",
    family: "BSD",
    names: [
      ["Berkeley Software License Agreement", "BSD-4.3TAHOE"],
      ["BSLA", "BSD-4.3TAHOE"],
    ],
  },
  {
    source: "scancode",
    reason: "a 3-clause version is registered too",
    names: [["Brian Gladman License", "Brian-Gladman-2-Clause"]],
  },
  {
    source: "scancode",
    reason: "SPDX registers two Paul Mackerras licenses, told apart by an acknowledgment clause",
    names: [
      ["Paul Mackerras License", "Mackerras-3-Clause-acknowledgment"],
      ["Paul Mackerras New License", "Mackerras-3-Clause"],
    ],
  },
  {
    source: "scancode",
    reason: "the Creative Commons public domain mark, CC-PDM-1.0, is registered too",
    names: [["CC-PD", "CC-PDDC"]],
  },
  {
    source: "scancode",
    reason: "version 2.0 is registered too",
    names: [["Norwegian Licence for Open Government Data", "NLOD-1.0"]],
  },
  {
    source: "scancode",
    reason: "the 1986, 1994 and 1999 versions are all registered",
    names: [
      ["Regexp License", "Spencer-86"],
      ["Henry Spencer Regexp License", "Spencer-94"],
    ],
  },
  {
    source: "scancode",
    reason: "the 1998 and 2015 versions are registered too",
    names: [["W3C Software Notice and License", "W3C"]],
  },
  // The name states a term that neither the SPDX id nor its SPDX name carries.
  {
    source: "spdx",
    reason: "SPDX renamed the id to bzip2-1.0.6, but the name states 1.0.5",
    names: [
      ["bzip2-1.0.5", "bzip2-1.0.6"],
      ["bzip2 and libbzip2 License v1.0.5", "bzip2-1.0.6"],
    ],
  },
  {
    source: "scancode",
    reason: "states a GPL alternative",
    names: [["Brian Gladman Dual BSD-GPL", "Brian-Gladman-3-Clause"]],
  },
  {
    source: "scancode",
    reason: "states Apache 2.0, which the license becomes only after two years",
    names: [
      ["FSL-1.1-Apache-2.0", "FSL-1.1-ALv2"],
      ["Functional Source License, Version 1.1, Apache 2.0 Future License", "FSL-1.1-ALv2"],
    ],
  },
  {
    source: "scancode",
    reason: "states a license version SPDX does not record",
    names: [
      ["Aladdin FPL v8", "Aladdin"],
      ["Aladdin Free Public License v8", "Aladdin"],
      ["CNRI Open Source License Agreement for Python 1.6", "CNRI-Python"],
      ["CNRI Python 1.6", "CNRI-Python"],
      ["CNRI Open Source License Agreement for Python 1.6.1", "CNRI-Python-GPL-Compatible"],
      ["CNRI Python 1.6.1", "CNRI-Python-GPL-Compatible"],
      ["IPA Font License 1.0", "IPA"],
      ["IPA Font License Agreement v1.0", "IPA"],
      ["Indiana Extreme License 1.2", "xpp"],
      ["Indiana University Extreme! Lab Software License Version 1.2", "xpp"],
      ["Motosoto 0.9.1", "Motosoto"],
      ["Motosoto Open Source License v0.9.1", "Motosoto"],
      ["NOKOS License 1.0a", "Nokia"],
      ["Nokia Open Source License 1.0a", "Nokia"],
      ["NOSL 1.0", "NOSL"],
      ["Netizen Open Source License 1.0", "NOSL"],
      ["Ricoh Source Code Public License 1.0", "RSCPL"],
      ["Ricoh Source Code Public License v1.0", "RSCPL"],
      ["SCEA Shared Source License 1.0", "SCEA"],
      ["TOSL 1.0a", "TOSL"],
      ["Trusster Open Source License 1.0a", "TOSL"],
      ["WTFNMFPL-1.0", "WTFNMFPL"],
      ["WTFPL 2.0", "WTFPL"],
    ],
  },
  {
    source: "scancode",
    reason: "states the version of a product, not of a license",
    names: [
      ["Allegro 4 License", "Giftware"],
      ["Flex 2.5", "BSD-3-Clause-flex"],
      ["Flex License v2.5", "BSD-3-Clause-flex"],
      ["STLport License 4.5", "Boehm-GC-without-fee"],
      ["STLport License v4.5", "Boehm-GC-without-fee"],
    ],
  },
  {
    source: "scancode",
    reason: "states a number that is not a version but cannot be told from one",
    names: [
      ["dl-de/by-2-0-de", "DL-DE-BY-2.0"],
      ["ESA-PL – v2.4 – Permissive (Type 3)", "ESA-PL-permissive-2.4"],
      [
        "European Space Agency Public License – v2.4 – Permissive (Type 3)",
        "ESA-PL-permissive-2.4",
      ],
      ["ESA-PL - V2.4 - Strong Copyleft (Type 1)", "ESA-PL-strong-copyleft-2.4"],
      [
        "European Space Agency Public License (ESA-PL) - V2.4 - Strong Copyleft (Type 1)",
        "ESA-PL-strong-copyleft-2.4",
      ],
      ["ESA-PL – v2.4 – Weak Copyleft (Type 2)", "ESA-PL-weak-copyleft-2.4"],
      [
        "European Space Agency Public License – v2.4 – Weak Copyleft (Type 2)",
        "ESA-PL-weak-copyleft-2.4",
      ],
      ["X11-Style (DEC 2)", "HPND-DEC"],
    ],
  },
  {
    source: "scancode",
    reason: "states the MIT family, which SPDX does not give the license",
    names: [
      ["MIT Old Style", "Advanced-Cryptics-Dictionary"],
      ["MIT Old Style no advertising", "NTP"],
      ["MIT Taylor Variant", "pkgconf"],
      ["MIT Veillard Variant", "ISC-Veillard"],
      ["MIT Xfig Variant", "Xfig"],
    ],
  },
  {
    source: "scancode",
    reason: "states the BSD family, which SPDX does not give the license",
    names: [
      ["Intel BSD - Export Control", "Intel"],
      ["Purdue BSD-Style License", "lsof"],
    ],
  },
  {
    source: "scancode",
    reason: "a library's name, which cannot be told from the Library GPL",
    names: [["PBM Library License", "xlock"]],
  },
  {
    source: "scancode",
    reason: "the + of the product name cannot be told from an or-later grant",
    names: [["M+ Fonts license", "mplus"]],
  },
];

export const EXCLUDED_NAMES: readonly ExcludedName[] = EXCLUSIONS.flatMap(
  ({ names, ...exclusion }) =>
    names.map(([name, expression]) => ({ ...exclusion, name, expression })),
);
