/** Published license names that would resolve a label to a license it does not identify. */

import type { LicenseFamily } from "../model/dependencies";
import type { NameSource } from "./nameSources";

/** A published name left out of the name table, and why. */
export interface ExcludedName {
  source: NameSource;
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
    ],
  },
  {
    source: "scancode",
    reason: "states the BSD family, which SPDX does not give the license",
    names: [["Intel BSD - Export Control", "Intel"]],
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
  // SPDX's names without their version.
  {
    source: "versionless",
    reason: "also the usual abbreviation of the Business Source License, BUSL-1.1",
    names: [["BSL", "BSL-1.0"]],
  },
  {
    source: "versionless",
    reason: "also an abbreviation of the Apache License",
    names: [["APL", "APL-1.0"]],
  },
  {
    source: "versionless",
    reason: "also an abbreviation of the Open Publication License",
    names: [["OPL", "OPL-1.0"]],
  },
  {
    source: "versionless",
    reason: "also an abbreviation of the Interbase Public License",
    names: [["IPL", "IPL-1.0"]],
  },
  {
    source: "versionless",
    reason: "an abbreviation other licenses or agreements use too",
    names: [
      ["CAL", "CAL-1.0"],
      ["CDL", "CDL-1.0"],
      ["SPL", "SPL-1.0"],
      ["SUL", "SUL-1.0"],
      ["TPL", "TPL-1.0"],
      ["UCL", "UCL-1.0"],
      ["VSL", "VSL-1.0"],
    ],
  },
  {
    source: "versionless",
    reason: "names a product or an organization, not its license",
    names: [
      ["3D-Slicer", "3D-Slicer-1.0"],
      ["3d slicer license", "3D-Slicer-1.0"],
      ["Frameworx", "Frameworx-1.0"],
      ["Interbase", "Interbase-1.0"],
      ["NICTA", "NICTA-1.0"],
      ["OGC", "OGC-1.0"],
      ["Watcom", "Watcom-1.0"],
      ["libselinux", "libselinux-1.0"],
    ],
  },
  {
    source: "versionless",
    reason: "a version outside the SPDX license list exists",
    names: [
      ["CC-SA", "CC-SA-1.0"],
      ["creative commons share alike generic", "CC-SA-1.0"],
      ["COIL", "COIL-1.0"],
      ["OPUBL", "OPUBL-1.0"],
      ["open publication license", "OPUBL-1.0"],
      ["sybase open watcom public license", "Watcom-1.0"],
    ],
  },
  {
    source: "versionless",
    reason: "a phrase many licenses could be called by",
    names: [["open public license", "OPL-1.0"]],
  },
  // ORT: the license is not the one the name states.
  {
    source: "ort",
    reason: "adds a NonCommercial term the name does not state",
    names: [["Creative Commons License Attribution-NoDerivs 3.0 Unported", "CC-BY-NC-ND-3.0"]],
  },
  {
    source: "ort",
    reason: "is the address of CECILL-C, not of CECILL-1.0",
    names: [["http://www.cecill.info/licences/Licence_CeCILL-C_V1-en.txt", "CECILL-1.0"]],
  },
  {
    source: "ort",
    reason: "states version 2, while version 1.0 of the Perl license is the one given",
    names: [["Perl Artistic v2", "Artistic-1.0-Perl"]],
  },
  {
    source: "ort",
    reason: "states LGPL version 2, not 2.1",
    names: [
      ["GNU LGPL v2", "LGPL-2.1-only"],
      ["GNU LGPL v2+", "LGPL-2.1-or-later"],
    ],
  },
  {
    source: "ort",
    reason: "states no or-later grant",
    names: [["GNU LGPL v2.1", "LGPL-2.1-or-later"]],
  },
  {
    source: "ort",
    reason: "states CDDL version 1.1, not 1.0",
    names: [["CDDL v1.1 / GPL v2 dual license", "CDDL-1.0 OR GPL-2.0-only"]],
  },
  {
    source: "ort",
    reason: "states an or-later grant, which SPDX has no expression for with this license",
    names: [
      ["Apache License, V2 or later", "Apache-2.0"],
      ["Apache License, V2.0 or later", "Apache-2.0"],
      ["EPL (Eclipse Public License), V1.0 or later", "EPL-1.0"],
    ],
  },
  {
    source: "ort",
    reason: "the OSI gives this title to Zlib",
    names: [
      ["Zlib / Libpng License", "zlib-acknowledgement"],
      ["Zlib/Libpng License", "zlib-acknowledgement"],
    ],
  },
  {
    source: "ort",
    reason:
      "the name states a version its target id does not carry, so no mechanical check can " +
      "confirm it; this project's own list states it instead",
    names: [
      ["EDL 1.0", "BSD-3-Clause"],
      ["EDL-1.0", "BSD-3-Clause"],
      ["Eclipse Distribution License (EDL), Version 1.0", "BSD-3-Clause"],
      ["Eclipse Distribution License - Version 1.0", "BSD-3-Clause"],
      ["Eclipse Distribution License - v 1.0", "BSD-3-Clause"],
      ["Eclipse Distribution License v. 1.0", "BSD-3-Clause"],
      ["Eclipse Distribution License v1.0", "BSD-3-Clause"],
    ],
  },
  {
    source: "ort",
    reason: "names the license after its project; this project's own list states it instead",
    names: [
      ["Bouncy Castle Licence", "MIT"],
      ["Bouncy Castle License", "MIT"],
    ],
  },
  {
    source: "ort",
    reason: "spells out the GPL after an abbreviation of the LGPL",
    names: [["GNU LGP (GNU General Public License), V2 or later", "LGPL-2.0-or-later"]],
  },
  // ORT: the name fits several licenses.
  {
    source: "ort",
    reason: "reads as the BSD family, with no clause count",
    family: "BSD",
    names: [
      ["Berkeley Software Distribution (BSD) License", "BSD-2-Clause"],
      ["BSD License for HSQL", "BSD-3-Clause"],
      ["HSQLDB License, a BSD open source license", "BSD-3-Clause"],
      ["Kirkk.com BSD License", "BSD-3-Clause"],
      ["BSD - See ndg/httpsclient/LICENCE file for details", "BSD-3-Clause"],
    ],
  },
  {
    source: "ort",
    reason: "states no clause count",
    names: [["ISC/BSD License", "BSD-2-Clause OR ISC"]],
  },
  {
    source: "ort",
    reason: "Simplified and FreeBSD are two titles of one license, not a choice of two",
    names: [
      [
        "BSD 2-clause &quot;Simplified&quot; or &quot;FreeBSD&quot; License",
        "BSD-2-Clause OR BSD-2-Clause-Views",
      ],
      [
        'BSD 2-clause \\"Simplified\\" or \\"FreeBSD\\" License',
        "BSD-2-Clause OR BSD-2-Clause-Views",
      ],
    ],
  },
  {
    source: "ort",
    reason: "a name of the X11 license alone, not a choice of two",
    names: [["MIT/X11", "MIT OR X11"]],
  },
  {
    source: "ort",
    reason: "reads as the Apache family, with no version",
    family: "Apache",
    names: [["Apache Software License", "Apache-2.0"]],
  },
  {
    source: "ort",
    reason: "states no version, and several are registered",
    names: [
      ["bzip2 license", "bzip2-1.0.6"],
      ["CeCILL Licence française de logiciel libre", "CECILL-2.0"],
      ["Eclipse Public License", "EPL-1.0"],
      ["Eiffel Forum License", "EFL-2.0"],
      ["Eiffel Forum License (EFL)", "EFL-2.0"],
      ["Netscape Public License", "NPL-1.0"],
      ["Netscape Public License (NPL)", "NPL-1.0"],
      ["Sun Industry Standards Source License (SISSL)", "SISSL"],
      ["The SAX License", "SAX-PD"],
      ["The W3C Software License", "W3C"],
      ["w3cl", "W3C"],
      ["Zope Public", "ZPL-2.1"],
      ["Zope Public License", "ZPL-2.1"],
      ["zope license", "ZPL-2.1"],
    ],
  },
  {
    source: "ort",
    reason: "reads as the GPL or the Library GPL, with no version",
    names: [["GNU General Public Library", "GPL-3.0-or-later"]],
  },
  {
    source: "ort",
    reason: "does not say which Creative Commons license",
    names: [
      ["Creative Commons 3.0", "CC-BY-3.0"],
      ["Creative Commons Public Domain", "CC-PDDC"],
    ],
  },
  {
    source: "ort",
    reason: "also abbreviates the Artistic License, which has a version 2.0",
    names: [["AL 2.0", "Apache-2.0"]],
  },
  {
    source: "ort",
    reason: "SPDX uses APL for the Adaptive Public License",
    names: [
      ["APL2", "Apache-2.0"],
      ["APLv2.0", "Apache-2.0"],
    ],
  },
  {
    source: "ort",
    reason: "the Eclipse Foundation publishes a Distribution License too",
    names: [
      ["eclipse 1.0", "EPL-1.0"],
      ["eclipse 2.0", "EPL-2.0"],
    ],
  },
  {
    source: "ort",
    reason: "the Python and CNRI licenses are registered too",
    names: [["Python license", "PSF-2.0"]],
  },
  {
    source: "ort",
    reason: "ICU moved from its own license to the Unicode one",
    names: [
      ["Unicode/ICU License", "ICU"],
      ["icu-unicode license", "ICU"],
    ],
  },
  {
    source: "ort",
    reason: "a list that does not say whether both licenses apply or one is chosen",
    names: [
      ["MIT, 2-clause BSD", "BSD-2-Clause AND MIT"],
      ["MIT, 3-clause BSD", "BSD-3-Clause AND MIT"],
      ["MPLv2.0, MIT Licences", "MIT AND MPL-2.0"],
    ],
  },
  // ORT: the name is not a license's.
  {
    source: "ort",
    reason: "names a product or project, not its license",
    names: [
      ["Bouncy", "MIT"],
      ["bouncy-license", "MIT"],
      ["CUP Parser Generator Copyright Notice, License, and Disclaimer", "HPND"],
      [
        "GWT Terms",
        "Apache-2.0 AND BSD-3-Clause AND CC0-1.0 AND EPL-1.0 AND LGPL-2.1-only AND MPL-1.1",
      ],
      ["Go license", "BSD-3-Clause"],
      ["The Go license", "BSD-3-Clause"],
      ["HSQLDB License", "BSD-3-Clause"],
      ["Jython Software License", "Python-2.0"],
      [
        "License Agreement For Open Source Computer Vision Library (3-clause BSD License)",
        "BSD-3-Clause",
      ],
      ["Ruby's", "Ruby"],
      ["Scala License", "Apache-2.0 AND BSD-3-Clause AND MIT"],
      ["jQuery license", "MIT"],
      ["zope 1.1", "ZPL-1.1"],
      ["zope 2.0", "ZPL-2.0"],
      ["zope 2.1", "ZPL-2.1"],
      ["zope v2.1", "ZPL-2.1"],
    ],
  },
  {
    source: "ort",
    reason: "says the license is only based on the one given",
    names: [["Mockrunner License, based on Apache Software License, version 1.1", "Apache-1.1"]],
  },
  {
    source: "ort",
    reason: "too short a word to name a license",
    names: [["wtf", "WTFPL"]],
  },
  {
    source: "ort",
    reason: "the page at a project's own address can change",
    names: [
      ["http://ant-contrib.sourceforge.net/tasks/LICENSE.txt", "Apache-1.1"],
      ["http://asm.ow2.org/license.html", "BSD-3-Clause"],
      ["http://json.codeplex.com/license", "MIT"],
      ["http://polymer.github.io/LICENSE.txt", "BSD-3-Clause"],
      ["http://svnkit.com/license.html", "TMate"],
      [
        "http://www.gwtproject.org/terms.html",
        "Apache-2.0 AND BSD-3-Clause AND CC0-1.0 AND EPL-1.0 AND LGPL-2.1-only AND MPL-1.1",
      ],
      ["http://www.scala-lang.org/downloads/license.html", "Apache-2.0 AND BSD-3-Clause AND MIT"],
      ["http://www.scala-lang.org/node/146", "Apache-2.0 AND BSD-3-Clause AND MIT"],
      ["https://github.com/dotnet/core-setup/blob/master/LICENSE.TXT", "MIT"],
      ["https://github.com/dotnet/corefx/blob/master/LICENSE.TXT", "MIT"],
      ["https://raw.github.com/RDFLib/rdflib/master/LICENSE", "BSD-3-Clause"],
      ["https://raw.githubusercontent.com/NuGet/NuGet.Client/dev/LICENSE.txt", "Apache-2.0"],
      ["https://raw.githubusercontent.com/aspnet/AspNetCore/2.0.0/LICENSE.txt", "Apache-2.0"],
      ["https://raw.githubusercontent.com/aspnet/Home/2.0.0/LICENSE.txt", "Apache-2.0"],
      ["https://www.scala-lang.org/license.html", "Apache-2.0 AND BSD-3-Clause AND MIT"],
      ["https://www.scala-lang.org/license/", "Apache-2.0 AND BSD-3-Clause AND MIT"],
    ],
  },
  {
    source: "ort",
    reason: "an encyclopedia article about the license",
    names: [["http://en.wikipedia.org/wiki/Zlib_License", "Zlib"]],
  },
  {
    source: "ort",
    reason: "the address states no version",
    names: [
      ["http://creativecommons.org/licenses/publicdomain", "CC-PDDC"],
      ["http://www.gnu.org/copyleft/lesser.html", "LGPL-3.0-only"],
    ],
  },
  {
    source: "ort",
    reason: "only the Apache, Creative Commons and Eclipse pages are trusted to stay as they are",
    names: [["http://www.cecill.info/licences/Licence_CeCILL_V2.1-en.txt", "CECILL-2.1"]],
  },
  // ORT: the name states something the checks cannot tell from a version or a grant.
  {
    source: "ort",
    reason: "states a number that is not a version but cannot be told from one",
    names: [["The OpenLDAP Public License, Version 2.8, 17 August 2003", "OLDAP-2.8"]],
  },
  {
    source: "ort",
    reason: "the + before the exception cannot be told from an or-later grant",
    family: "GPL",
    names: [["GPLv2+CE", "GPL-2.0-only WITH Classpath-exception-2.0"]],
  },
];

export const EXCLUDED_NAMES: readonly ExcludedName[] = EXCLUSIONS.flatMap(
  ({ names, ...exclusion }) =>
    names.map(([name, expression]) => ({ ...exclusion, name, expression })),
);
