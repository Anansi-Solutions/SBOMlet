/**
 * License names this project adds: labels packages carry, whose meaning is clear, that nothing else
 * resolves. They are read before the published names and the guards. A name another source gains
 * must be removed here.
 */
export interface OwnLicenseName {
  name: string;
  /** The current SPDX id of the license. */
  id: string;
  /** Why the name means that license, in terms a maintainer can check. */
  reason: string;
  /** Set when the name without "license" is a product's, so a label must hold the word. */
  needsLicenseWord?: true;
}

export const OWN_LICENSE_NAMES: readonly OwnLicenseName[] = [
  {
    name: "PSFL",
    id: "PSF-2.0",
    reason: "short for Python Software Foundation License, SPDX's name for PSF-2.0",
  },
  {
    name: "PSF License Version 2",
    id: "PSF-2.0",
    reason: "SPDX's name for PSF-2.0 with Python Software Foundation shortened to PSF",
  },
  {
    name: "MIT X11",
    id: "X11",
    reason: "the X11 license was also called the MIT/X Consortium License",
  },
  {
    name: "MIT (X11)",
    id: "X11",
    reason: "the X11 license was also called the MIT/X Consortium License",
  },
  {
    name: "MIT/X11",
    id: "X11",
    reason: "the X11 license was also called the MIT/X Consortium License; ncurses writes this",
  },
  {
    name: "MIT / X11",
    id: "X11",
    reason: "MIT/X11 written with spaces around its slash",
  },
  {
    name: "X11/MIT",
    id: "X11",
    reason: "MIT/X11 with its two names the other way round",
  },
  {
    name: "X11 (MIT)",
    id: "X11",
    reason: "the parenthetical gives the other name of the X11 license",
  },
  {
    name: "MIT/X Consortium License",
    id: "X11",
    reason: "the X11 license was published by the MIT X Consortium under this name",
  },
  {
    name: "MIT/X11 (Expat)",
    id: "MIT",
    reason: "Expat is the MIT text, and it says which text MIT/X11 means here",
  },
  {
    name: "Expat (MIT/X11)",
    id: "MIT",
    reason: "Expat is the MIT text, and the parenthetical only explains the name",
  },
  {
    name: "Bouncy Castle License",
    id: "MIT",
    reason: "the Bouncy Castle licence is the MIT text",
    needsLicenseWord: true,
  },
  {
    name: "Go License",
    id: "BSD-3-Clause",
    reason: "the license of the Go project is the 3-clause BSD text",
    needsLicenseWord: true,
  },
  {
    name: "ASL 1.1",
    id: "Apache-1.1",
    reason: "Fedora's short name for the Apache Software License 1.1",
  },
  {
    name: "GFDL-NIV-1.3+",
    id: "GFDL-1.3-no-invariants-or-later",
    reason: "Debian's short name: GFDL 1.3 or later with no invariant sections",
  },
  {
    name: "Perl Artistic v2",
    id: "Artistic-2.0",
    reason: "version 2 of Perl's Artistic License is the Artistic License 2.0",
  },
  {
    name: "CeCILL-2.1 Free Software License Agreement (CECILL-2.1)",
    id: "CECILL-2.1",
    reason: "the text of PyPI's classifier for CeCILL 2.1",
  },
  {
    name: "Original BSD License",
    id: "BSD-4-Clause",
    reason: 'SPDX names BSD-4-Clause the BSD 4-Clause "Original" or "Old" License',
  },
  {
    name: "BSD-3-clause-Berkeley",
    id: "BSD-3-Clause",
    reason: "the BSD licenses come from Berkeley, so the word adds nothing to the clause count",
  },
  {
    name: "zlib/libpng License",
    id: "Zlib",
    reason: "the title the OSI gives the zlib license",
  },
  {
    name: "Zlib / Libpng License",
    id: "Zlib",
    reason: "the title the OSI gives the zlib license, with spaces around its slash",
  },
  {
    name: "Zlib and Libpng License",
    id: "Zlib",
    reason: "the title the OSI gives the zlib license, with its slash written as a word",
    needsLicenseWord: true,
  },
  {
    name: 'BSD 2-Clause "Simplified" or "FreeBSD" License',
    id: "BSD-2-Clause",
    reason: "SPDX's former full name for BSD-2-Clause; both titles are of one license",
  },
  {
    name: "BSD 2-Clause &quot;Simplified&quot; or &quot;FreeBSD&quot; License",
    id: "BSD-2-Clause",
    reason: "the former SPDX name with its quotation marks escaped for HTML",
  },
  {
    name: 'BSD 2-Clause \\"Simplified\\" or \\"FreeBSD\\" License',
    id: "BSD-2-Clause",
    reason: "the former SPDX name with its quotation marks escaped by backslashes",
  },
  {
    name: "Zero-Clause BSD",
    id: "0BSD",
    reason: "SPDX's name BSD Zero Clause License in another word order",
  },
  {
    name: "Affero General Public License v3",
    id: "AGPL-3.0-only",
    reason: "SPDX's name for AGPL-3.0-only without the GNU; no other license has these words",
  },
  {
    name: "Affero General Public License v3 or later",
    id: "AGPL-3.0-or-later",
    reason: "the GNU AGPL starts at version 3; Affero's own earlier license is version 1",
  },
  {
    name: "https://www.eclipse.org/legal/epl-2.0/",
    id: "EPL-2.0",
    reason: "the page the Eclipse Foundation gives for the Eclipse Public License 2.0",
  },
  {
    name: "Eclipse Distribution License - v 1.0",
    id: "BSD-3-Clause",
    reason: "the text of the Eclipse Distribution License 1.0 is the 3-clause BSD license",
  },
  {
    name: "Eclipse Distribution License (EDL), Version 1.0",
    id: "BSD-3-Clause",
    reason: "the text of the Eclipse Distribution License 1.0 is the 3-clause BSD license",
  },
  {
    name: "EDL 1.0",
    id: "BSD-3-Clause",
    reason: "short for Eclipse Distribution License 1.0, whose text is the 3-clause BSD license",
  },
  {
    name: "GENERAL PUBLIC LICENSE, version 3 (GPL-3.0)",
    id: "GPL-3.0-only",
    reason: "states the GPL at version 3 in words and as an id, with no grant of later versions",
  },
  {
    name: "Apache License Version 2.0, January 2004",
    id: "Apache-2.0",
    reason: "the heading of the license text itself",
  },
];
