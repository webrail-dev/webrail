/**
 * Text hygiene for strings that originate on remote pages.
 *
 * - `stripInvisibleText`: removes characters a human reader cannot see but a model would read
 *   (zero-width, bidi overrides, Unicode tag characters, C0/C1 controls).
 * - `sanitizeForTerminal`: additionally collapses everything onto one line so a page title can
 *   never move the cursor, change colours, or set the window title.
 */

// Zero-width & joiner controls, bidi embeddings/overrides/isolates, invisible operators, BOM,
// soft hyphen, Hangul fillers, variation-selector supplement and tag characters.
// U+200D (ZWJ) and U+FE0F are kept because emoji sequences need them. U+200C (ZWNJ) is kept after
// a letter of a script without case, where it is ordinary spelling (Persian, Hindi).
const INVISIBLE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B\u200E\u200F\u202A-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]|(?<![\p{Lo}\p{M}])\u200C|[\u{E0000}-\u{E0FFF}]/gu;

// C0 controls except tab/newline/carriage return, DEL, and the C1 range (8-bit ESC/CSI/OSC).
const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;

export function stripInvisibleText(input: string): string {
  return input.replace(INVISIBLE_RE, "").replace(CONTROL_RE, "");
}

export function sanitizeForTerminal(input: unknown): string {
  const text = typeof input === "string" ? input : input === undefined || input === null ? "" : String(input);
  return text
    .replace(INVISIBLE_RE, "")
    .replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]+/g, " ")
    .trim();
}
