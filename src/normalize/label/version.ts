/** `version` without the `.0` it ends in: `3.0` and `3.0.0` are `3`, `1.10` stays. */
export function withoutTrailingZeros(version: string): string {
  let end = version.length;

  while (version.endsWith(".0", end)) {
    end -= 2;
  }

  return version.slice(0, end);
}

/**
 * The start of a version, with its `version` or `v`: the 2.0 of `Apache License, Version 2.0`, the
 * 3 of `BSD, 3-Clause`; not the 0 of `MIT, 0BSD`. For a lookahead right after a mark.
 */
export const VERSION_AHEAD =
  /[\s-]*(?:v(?:ersion|\.)?\s*)?(?:\d+(?:\.\d+)+[a-z]?|\d+)(?!\.?[a-z\d])/;

/** The words after a version that say whether later ones are granted: `or later`, `only`. */
export const GRANT_WORDS = /\bor[\s-]+(?:any[\s-]+)?later\b|\bonly\b/;
