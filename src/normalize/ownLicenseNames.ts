/**
 * License names this project adds: labels packages carry, whose meaning is clear, that no published
 * list spells the same way and no rule covers. A name another source gains must be removed here.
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
    name: "Original BSD License",
    id: "BSD-4-Clause",
    reason: 'SPDX names BSD-4-Clause the BSD 4-Clause "Original" or "Old" License',
  },
  {
    name: "BSD-3-clause-Berkeley",
    id: "BSD-3-Clause",
    reason: "the BSD licenses come from Berkeley, so the word adds nothing to the clause count",
  },
];
