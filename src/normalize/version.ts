/** `version` without the `.0` it ends in: `3.0` and `3.0.0` are `3`, `1.10` stays. */
export function withoutTrailingZeros(version: string): string {
  let end = version.length;

  while (version.endsWith(".0", end)) {
    end -= 2;
  }

  return version.slice(0, end);
}
