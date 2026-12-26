import type { Browser, Page } from "playwright";
import { launchChromiumWithFallback } from "../engine/dom-runner.js";
import type { ExtractedItem } from "../engine/extractor.js";
import { assertSafePublicUrl, isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import { installPageSsrfGuards } from "../engine/cdp-fallback.js";
import { printValue } from "./find-records.js";
import { pageLines } from "./page-words.js";
import { asksForList, isOnScreen, readScreenLists, type ScreenList } from "./screen-list.js";
import type { Tier15DiscoveryResult } from "./tier15-discovery.js";

/**
 * A page read over plain HTTP holds more than one list, and its menu can look more like data than the list
 * a person came for. So before such a list is saved for good, the page is opened once and asked what it shows.
 */

/** Only these ways guess which list of a page is meant. A feed or the API of a platform is what it is. */
const GUESSES = new Set(["static_html", "nextdata"]);

const OPEN_MS = 12_000;
const SETTLE_MS = 8_000;

/** Waits until the page shows its list and the list stays the same, or shows none for long enough. */
export async function waitForScreenList(page: Page, intent: string, maxMs = SETTLE_MS): Promise<ScreenList[] | null> {
  const until = Date.now() + maxMs;
  let last = "";
  let lists: ScreenList[] | null = null;
  while (Date.now() < until && !page.isClosed()) {
    lists = await readScreenLists(page, intent);
    const main = lists?.[0];
    const now = main && main.rows.length >= 3 ? `${main.label}|${main.total}|${main.rows[0]!.title}` : "";
    if (now && now === last) return lists;
    last = now;
    await page.waitForTimeout(700).catch(() => {});
  }
  return lists;
}

/** Runs in the page: how many of these links and names stand where a person reads, and not in a menu. */
function countShown({ urls, titles }: { urls: string[]; titles: string[] }): { read: number; menu: number } {
  const tidy = (t: string | null | undefined) => (t ?? "").replace(/\s+/g, " ").trim().toLowerCase();
  const wanted = urls.map((url, i) => ({ url: url.replace(/#.*$/, ""), title: tidy(titles[i]) }));
  const inMenu = (el: Element) =>
    el.closest("nav,header,footer,[role=navigation],[role=menu],[role=menubar],[role=tablist],[role=banner],[role=contentinfo]") !== null && el.closest("main,article,[role=main]") === null;
  const isDrawn = (el: Element) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width >= 2 && r.height >= 2 && r.right > 0 && r.left < (window.innerWidth || 1280) && s.visibility !== "hidden" && s.display !== "none";
  };
  const links = Array.from(document.querySelectorAll("a[href]")).slice(0, 5_000);
  let read = 0;
  let menu = 0;
  for (const { url, title } of wanted) {
    const own = links.filter((a) => (url && (a as HTMLAnchorElement).href.replace(/#.*$/, "") === url) || (title.length >= 3 && tidy(a.textContent) === title));
    if (own.some((a) => isDrawn(a) && !inMenu(a))) read++;
    else if (own.length > 0) menu++;
    else if (title.length >= 8 && tidy(document.body?.innerText).includes(title)) read++;
  }
  return { read, menu };
}

/**
 * "other": the page shows a list for this, and these records are not it. "unknown": the page did not open for
 * a browser, or shows nothing that could be compared. That is no reason to doubt the records.
 */
export async function comparePage(page: Page, intent: string, items: ExtractedItem[]): Promise<"same" | "other" | "unknown"> {
  const lists = await waitForScreenList(page, intent);
  if (!lists) return "unknown";
  // One entry, and it says what the page is about: a heading, while the list stands below it.
  if (items.length < 2 && asksForList(intent) && lists.some((l) => l.rows.length >= 5)) return "other";
  const asked = lists.filter((l) => l.isExact && l.rows.filter((r) => r.url).length >= Math.max(3, l.rows.length * 0.6));
  if ((asked.length > 0 ? asked : lists).some((l) => isOnScreen(items, l))) return "same";
  if (asked.length > 0) return "other";
  const rows = items.slice(0, 10).filter((i) => i.url || i.title);
  const shown = await page
    .evaluate(countShown, { urls: rows.map((r) => String(r.url ?? "")), titles: rows.map((r) => String(r.title ?? "")) })
    .catch(() => null);
  if (!shown || rows.length === 0) return "unknown";
  if (shown.read >= rows.length / 2) return "same";
  // What stands in a menu, or nowhere at all while the page shows a list, is not what the page is for.
  const main = lists.find((l) => l.rows.filter((r) => r.url).length >= 5);
  return main && shown.read < rows.length * 0.3 && printValue(rows[0]!.title) !== printValue(main.rows[0]!.title) ? "other" : "unknown";
}

type Asked = { url: string; intent: string; allowLocalhost?: boolean; policyCheck?: (url: string, actionKind: "read" | "write") => void };
type Found = Pick<Tier15DiscoveryResult, "ok" | "strategy" | "items" | "blueprint">;

/** Whether the list may not be saved as it is. */
export const isAnotherList = async (found: Found, opts: Asked): Promise<boolean> => (await lookAtPage(found, opts)).isOther;

/** What the page itself says about the records that were found for it, and what else it shows. `isSame` is false when they are a guess and could not be compared. */
export async function lookAtPage(found: Found, opts: Asked): Promise<{ isOther: boolean; isSame?: boolean; shows?: string[] }> {
  if (!found.ok || !found.blueprint || !GUESSES.has(found.strategy) || asksForList(opts.intent) === false) return { isOther: false };
  let browser: Browser | null = null;
  let guard: Awaited<ReturnType<typeof installPageSsrfGuards>> | null = null;
  try {
    browser = await launchChromiumWithFallback({ headless: true });
    const context = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const page = await context.newPage();
    const allowLocalhost = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
    guard = await installPageSsrfGuards(page, { allowLocalhost, isolatedContext: true, ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}), actionKind: "read" });
    const answer = await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: OPEN_MS });
    if (!answer || answer.status() >= 400 || answer.status() === 202) return { isOther: false, isSame: false };
    await assertSafePublicUrl(page.url(), { allowLocalhost });
    const verdict = await comparePage(page, opts.intent, found.items);
    return { isOther: verdict === "other", isSame: verdict === "same", shows: pageLines(await page.content()) };
  } catch {
    // Without a browser on this computer the list is saved as before.
    return { isOther: false, isSame: false };
  } finally {
    guard?.dispose();
    await browser?.close().catch(() => {});
  }
}
