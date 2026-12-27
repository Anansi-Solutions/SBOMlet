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
    name: "Expat (MIT/X11)",
    id: "MIT",
    reason: "Expat is the MIT text, and the parenthetical only explains the name",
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
