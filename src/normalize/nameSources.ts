/**
 * The publishers of license names, the most authoritative first. SPDX assigns the ids; ScanCode's
 * names are its curators' descriptions of a license text; those of the OSS Review Toolkit (ORT) are
 * labels seen on packages, each with the license its curators read into it.
 */
export const NAME_SOURCES = ["spdx", "scancode", "ort"] as const;

/** One publisher of license names. */
export type NameSource = (typeof NAME_SOURCES)[number];
