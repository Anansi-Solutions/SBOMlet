/**
 * Replaces each control character with a space, so third-party text can neither forge a line, erase
 * one in a terminal, nor display in another order than it is written: the C0 range (line breaks,
 * tab and ESC included), DEL, the C1 range, and the Unicode direction controls.
 */
export function withoutControlCharacters(value: string): string {
  return value.replace(
    // eslint-disable-next-line no-control-regex -- deliberate control-character class: sanitizer
    /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,
    " ",
  );
}
