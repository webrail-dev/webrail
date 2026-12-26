import type { Page } from "playwright";
import { isSameNameElsewhere, isSameSiteHost } from "../engine/public-suffix.js";
import { askedWords } from "./tier15-discovery.js";

const plain = (text: string) => text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
function said(address: string): string {
  try {
    return plain(decodeURIComponent(address.replace(/\+/g, " ")));
  } catch {
    return plain(address);
  }
}

/**
 * What was asked for in the address, when the site has led to another page that knows nothing of it any more: its old
 * address for a search ends at the front page. What stands there is a list, and not the answer.
 */
export async function lostQuestion(page: Page, asked: string): Promise<string | null> {
  if (!URL.canParse(asked) || !URL.canParse(page.url()) || new URL(asked).pathname === new URL(page.url()).pathname) return null;
  const words = askedWords(asked);
  const now = said(page.url());
  // With one of them still there, the site knows what this is about.
  if (words.length === 0 || words.some((word) => now.includes(plain(word)))) return null;
  const shown = await page
    .evaluate(() => [document.title, ...[...document.querySelectorAll("h1, h2")].slice(0, 10).map((h) => h.textContent), ...[...document.querySelectorAll("input")].slice(0, 60).filter((i) => /^(?:search|text)$/.test(i.type)).map((i) => i.value)].join("\n"))
    .then(plain)
    .catch(() => null);
  return shown === null || words.some((word) => shown.includes(plain(word))) ? null : words[0]!;
}

/** The site that was asked, also when it goes by the same name with another ending now. */
export function isStillThere(asked: string, now: string): boolean {
  if (!URL.canParse(asked) || !URL.canParse(now)) return false;
  const [a, b] = [new URL(asked).hostname, new URL(now).hostname];
  return isSameSiteHost(a, b) || isSameNameElsewhere(a, b);
}

/**
 * Asks once more, as a person does: into the search field of the page that the site led to. The new address, or null.
 * The word was meant for this site, so no other one hears it.
 */
export async function askAgain(page: Page, words: string, asked: string): Promise<string | null> {
  if (!isStillThere(asked, page.url())) return null;
  const { typeSearch } = await import("./repair.js");
  if (!(await typeSearch(page, words))) return null;
  return isStillThere(asked, page.url()) && said(page.url()).includes(plain(words)) ? page.url() : null;
}
