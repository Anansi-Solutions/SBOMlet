/**
 * A license family a label or SPDX id names, as written in either: `GPLv2`, `GPL-2.0-only`,
 * `Apache2`, `(MPL 2.0)`. `Lesser`, `Library` and `Affero` spell out the LGPL and AGPL.
 */
export const FAMILY_NAME =
  /(?<![a-z])(mit|bsd|apache|mpl|epl|cddl|isc|zlib|eupl|[al]?gpl|lesser|library|affero)(?=v?\d|[^a-z]|$)/gi;
