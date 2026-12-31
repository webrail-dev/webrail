/**
 * Whether a part of an address is made of words, as a site calls its own places: `search`, `v2`, `get-prices`,
 * `openingHours`. Whatever is none is a value: a number, an id, a code, a key. A site leads people with words, and what
 * nobody could say aloud was given to somebody.
 */
const LONGEST_WORD = 30;
export function isMadeOfWords(part: string): boolean {
  return part.split(/[^\p{L}\p{M}\p{N}]+/u).filter(Boolean).every((token) => {
    const [, letters] = /^(?:\d{1,2})?([\p{L}\p{M}]+)\d{0,2}$/u.exec(token) ?? [];
    if (!letters || letters.length > LONGEST_WORD) return false;
    // `getStationTimes` has three words in it. In `aBxKqZ` nothing is one.
    const inside = letters.match(/\p{Lu}+(?!\p{Ll})|\p{Lu}?[\p{Ll}\p{Lo}\p{M}]+/gu) ?? [letters];
    return inside.length < 3 || letters.length / inside.length >= 3;
  });
}
