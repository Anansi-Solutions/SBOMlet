/** Which SPDX ids are versions of one license, read from the ids themselves. */
import { CANONICAL_LICENSE_ID } from "../spdxCasing";
import { SPDX_LICENSE_NAMES } from "./spdxLicenseList";

/** The GNU grant an id ends in; `GPL-2.0-only`, `GPL-2.0+` and `GPL-2.0` are one version. */
const GRANT = /(?:-(?:only|or-later)|\+)$/;

/** A version inside an id: the `2.0` of `GPL-2.0`, not the clause count of `BSD-3-Clause`. */
const VERSION_IN_ID = /-[1-9]\d*(?:\.\d+)*[a-z]?(?=-(?!clause)|$)/g;

/** The first version of a license, at the end of an id: `CC0-1.0`, `BlueOak-1.0.0`. */
const FIRST_VERSION = /-1(?:\.0)+$/;

const withoutGrant = (id: string): string => id.toLowerCase().replace(GRANT, "");

const withoutVersion = (id: string): string => withoutGrant(id).replace(VERSION_IN_ID, "");

/**
 * Every registered id. The packages with the ids and the names can hold different SPDX releases.
 */
const REGISTERED_IDS = new Set([...CANONICAL_LICENSE_ID.values(), ...SPDX_LICENSE_NAMES.keys()]);

/** Id without version → the registered ids, current and deprecated, that share it. */
const VERSIONS_BY_LICENSE = Array.from(REGISTERED_IDS).reduce(
  (versions, id) =>
    versions.set(
      withoutVersion(id),
      (versions.get(withoutVersion(id)) ?? new Set<string>()).add(withoutGrant(id)),
    ),
  new Map<string, Set<string>>(),
);

/**
 * True when SPDX registers, or once registered, another version of the license `id` names:
 * `MPL-1.1` for `MPL-2.0`. A name that states no version leaves open which of them it means.
 */
export function hasOtherVersions(id: string): boolean {
  return (VERSIONS_BY_LICENSE.get(withoutVersion(id))?.size ?? 0) > 1;
}

/**
 * The part of `id` before its version when the license has that version only: `CC0` for `CC0-1.0`.
 * Undefined for an only registered version above 1.0, such as `Elastic-2.0`: an earlier version
 * exists that SPDX does not list.
 */
export function stemOfOnlyVersion(id: string): string | undefined {
  return FIRST_VERSION.test(id) && !hasOtherVersions(id)
    ? id.replace(FIRST_VERSION, "")
    : undefined;
}
