import type { LicenseFamily } from "../src/model/dependencies";

/**
 * Precise labels of the pool: permissive, weak and strong copyleft, one denied by default, and two
 * choices. No label repeats a license of another, so combining them simplifies nothing away.
 */
export const PRECISE_LABELS = [
  "MIT",
  "Apache-2.0",
  "MPL-2.0",
  "LGPL-2.1-only",
  "GPL-3.0-only",
  "SSPL-1.0",
  "0BSD OR GPL-2.0-only",
  "BSD-2-Clause OR BSD-3-Clause",
];

export const FAMILY_LABELS: LicenseFamily[] = ["AGPL", "Apache", "BSD", "EUPL", "GPL", "LGPL"];

export function isFamilyLabel(label: string): label is LicenseFamily {
  return FAMILY_LABELS.some((family) => family === label);
}

export const UNKNOWN_LABELS = ["custom-token-a", "custom-token-b"];

const POOL = [...PRECISE_LABELS, ...FAMILY_LABELS, ...UNKNOWN_LABELS];

export const LABEL_PAIRS = POOL.flatMap((a, index) => POOL.slice(index + 1).map((b) => [a, b]));

export const LABEL_TRIPLES = LABEL_PAIRS.flatMap((pair) =>
  POOL.slice(POOL.indexOf(pair[1]!) + 1).map((last) => [...pair, last]),
);

export function ordersOf<T>(items: readonly T[]): T[][] {
  return items.length <= 1
    ? [[...items]]
    : items.flatMap((item, index) =>
        ordersOf(items.filter((_, other) => other !== index)).map((rest) => [item, ...rest]),
      );
}
