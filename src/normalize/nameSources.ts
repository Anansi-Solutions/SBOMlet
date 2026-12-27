/**
 * Where license names come from, the most authoritative source first:
 *
 * - `spdx`: SPDX's ids and names; SPDX assigns the ids;
 * - `scancode`: ScanCode's names, its curators' descriptions of a license text;
 * - `versionless`: SPDX's ids and names without their version, for a license that has one version;
 * - `ort`: the names of the OSS Review Toolkit (ORT), labels seen on packages, each with the
 *   license its curators read into it;
 * - `own`: the few names this project adds because no other source has them.
 */
export const NAME_SOURCES = ["spdx", "scancode", "versionless", "ort", "own"] as const;

/** One source of license names. */
export type NameSource = (typeof NAME_SOURCES)[number];
