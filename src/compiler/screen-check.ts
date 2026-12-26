import type { Browser } from "playwright";
import { launchChromiumWithFallback } from "../engine/dom-runner.js";
import { extractFromHtml, type ExtractedItem } from "../engine/extractor.js";
import type { Blueprint } from "../schema/blueprint.js";
import { asksForList, findOnScreen, readScreenLists, rowsFound, type ScreenList } from "./screen-list.js";

type Http = NonNullable<Blueprint["tier1_http"]>;
export type ShownPage = { html: string; styled: string; url: string };

const LOOK_MS = 6_000;

export const readWith = (t1: Http, page: { html: string; url: string }, limit = 10): ExtractedItem[] =>
  t1.itemSelector ? extractFromHtml(page.html, t1.itemSelector, t1.fallbackItemSelectors, t1.fields, page.url, limit, t1.dedupeBy, { editorialFilter: t1.editorialFilter, pageUrl: page.url }) : [];

/**
 * The same way to read, made right by what the screen shows. Only the name and the link of a row are taken anew when
 * that is enough, because the way may know more about a row, such as its price. Best first.
 */
export function madeRight(t1: Http, page: { html: string; url: string }, list: ScreenList): Http[] {
  const rules = findOnScreen({ body: page.html, json: false }, list, page.url);
  if (rules?.responseType !== "html" || !rules.itemSelector || !rules.fields.title) return [];
  const { fallbackItemSelectors, dedupeBy, ...rest } = t1;
  const { title, url } = rules.fields;
  const inPlace: Http = { ...t1, fields: { ...t1.fields, title, ...(url ? { url } : {}) } };
  const anew: Http = { ...rest, itemSelector: rules.itemSelector, fields: rules.fields, ...(rules.dedupeBy ? { dedupeBy: rules.dedupeBy } : {}) };
  const right = (way: Http) => rowsFound(readWith(way, page), list);
  return right(inPlace) >= right(anew) ? [inPlace, anew] : [anew, inPlace];
}

/**
 * Holds what a run has read against the page as it stood on the screen. It asks the site for nothing: the page is
 * there already, and is only laid out once more, without its scripts. Which list of a page is the main one is a guess,
 * so what was read stays as it is, and so does the action. The names on the screen are told to the one who asked.
 */
export async function heldAgainstScreen(bp: Blueprint, page: ShownPage): Promise<"same" | { shown: string[] } | null> {
  const t1 = bp.tier1_http;
  if (bp.actionKind === "write" || t1?.responseType !== "html" || !t1.itemSelector || asksForList(bp.intent) === false) return null;
  let browser: Browser | null = null;
  let timer: NodeJS.Timeout | undefined;
  const look = async (): Promise<ScreenList | undefined> => {
    browser = await launchChromiumWithFallback({ headless: true });
    const tab = await (await browser.newContext({ viewport: { width: 1280, height: 860 }, javaScriptEnabled: false })).newPage();
    await tab.route("**/*", (route) => (route.request().isNavigationRequest() && route.request().frame() === tab.mainFrame() ? route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: page.styled }) : route.abort()));
    await tab.goto(page.url, { waitUntil: "domcontentloaded", timeout: LOOK_MS });
    return (await readScreenLists(tab, bp.intent))?.[0];
  };
  try {
    const list = await Promise.race([look(), new Promise<undefined>((resolve) => ((timer = setTimeout(() => resolve(undefined), LOOK_MS)), timer.unref?.()))]);
    if (!list || list.rows.length < 3) return null;
    const before = rowsFound(readWith(t1, page), list);
    if (before >= Math.min(10, list.rows.length)) return "same";
    const [way] = madeRight(t1, page, list);
    if (!way || rowsFound(readWith(way, page), list) <= before) return null;
    return { shown: list.rows.slice(0, 3).map((row) => row.title.slice(0, 100)) };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    await (browser as Browser | null)?.close().catch(() => {});
  }
}
