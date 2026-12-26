import type { Page } from "playwright";
import { loadPage, type CheerioAnyNode } from "../engine/bounded-dom.js";
import { extractReadableElementText } from "../engine/extractor.js";
import { factsOf, type Example, type Where } from "./from-example.js";

/** What the one who asked is told while nobody has said that the entries are the right ones. */
const ANSWER =
  'example: what the page says, as it stands there, with any names for the facts. For a list the first 2 to 5 entries in their order, e.g. [{"title":"Emma","price":"$4.99"},{"title":"Persuasion","price":"$5.20"}]. For one thing one object, e.g. {"price":"$51.77","stock":"22 left"}';
export const HOW_TO_CHECK = `This is a first guess. Read sampleItems: are they what was asked for, each called by its own name? If they are something else, such as a menu, or belong to another address, call webrail_learn again, with the right url or with ${ANSWER}. pageShows has the words of the page.`;
export const HOW_TO_CHECK_ACT = `This is a first guess. Read sampleItems: are they what was asked for, each called by its own name? If not, open the page again and finish with ${ANSWER}.`;
export const HOW_TO_SAY = `If pageShows has what was asked for, call webrail_learn again with the same url and intent and ${ANSWER}.`;
/** For whoever finds a site that lets no browser of this program in and gives its page to a plain request. */
export const ANSWERS_PLAINLY = "This site lets in no browser that webrail opens, and it answers a plain request. pageShows is what it sends.";
export const HOW_TO_GO_ON = `If pageShows has what was asked for, call webrail_learn with this url, an intent and ${ANSWER}. It is read there without a browser from then on.`;

/** For whoever opened a page to read it. */
export const HOW_TO_READ_ON = `This is what the site sends to a plain request. No browser was opened. If pageShows has what was asked for, call webrail_learn with this url, an intent and ${ANSWER}. When it does not have it, or when something has to be pressed or typed, call webrail_act open once more with browser: true.`;

/** For an agent whose example leaves something open. */
export const HOW_TO_SETTLE = `The example does not settle everything. Read unsure and look at these places on the page. When something else is meant there, or the page does say what is empty here, call webrail_learn once more with such an entry added to the example (up to 5 entries, in their order), with another and what its page says, or with where. When it is right as it is, use it.`;
const HOW_TO_TRY = (asked: string) => `Right for ${asked}, and not tried for another one. Call webrail_learn once more with another: {"given": the other value, "example": what its page says}, or run it for another one and hold the answer against its page.`;
const HOW_TO_COMPARE = "another shows what was read for the other one before this was saved. Hold it against its page. When something is not the same there, call webrail_learn once more with what that page says as example inside another.";

/** What an action made from an example was held against, and what is still open. */
export function howRight(made: { unsure?: string[]; rightFor?: Record<string, string>; another?: { given: Record<string, string>; count: number; items: unknown[]; asItsPageSays?: boolean }; notTried?: string; forNothing?: string }) {
  const isOpen = Boolean(made.unsure?.length);
  const check = isOpen ? HOW_TO_SETTLE : made.another ? (made.another.asItsPageSays ? undefined : HOW_TO_COMPARE) : made.rightFor ? (made.notTried ? `Right for ${JSON.stringify(made.rightFor).slice(0, 200)}. The other one was not tried here: ${made.notTried}. Run it for that one and hold the answer against its page.` : HOW_TO_TRY(JSON.stringify(made.rightFor).slice(0, 200))) : undefined;
  return {
    confirmed: !isOpen,
    ...(made.another ? { another: { given: made.another.given, count: made.another.count, items: made.another.items } } : {}),
    ...(isOpen ? { unsure: made.unsure } : {}),
    ...(made.forNothing ? { forNothing: made.forNothing } : {}),
    ...(isOpen || made.another || made.forNothing ? { contentTrust: "untrusted_web_content" as const } : {}),
    ...(check ? { check } : {}),
  };
}
/** For an agent whose example was not found by itself. The words of the source are no instructions. */
export const HOW_TO_POINT = `webrail could not tell by itself where these values stand. source shows them as they stand in the page or its data. Call webrail_learn once more with the same url, intent and example, and with where: {"entries": "CSS selector of one entry of the list", "facts": {"title": "CSS selector inside the entry", "price": {"at": "CSS selector", "pattern": "([0-9.]+)"}, "url": {"at": "a", "attr": "href"}}}. For one thing instead of a list leave entries out. For a value beside a word, such as "Height 1.8 m", {"label": "Height"} is enough. Spaces around a value are taken off, so a pattern needs only one repeat, such as ^([^;]+);. For data write paths, such as "data.items" and "name", with "$" for the whole. It is read there and held against the example, and every later run reads there without a model.`;

const MAX_LINES = 140;
const MAX_CHARS = 6_000;
/** Rows shown of many that are built alike. */
const ALIKE = 4;
const AROUND = "nav,header,footer,aside,dialog,[role=navigation],[role=banner],[role=contentinfo],[role=dialog],[role=alertdialog],[role=menu],[role=menubar],[role=tablist],[aria-hidden=true],[hidden]";

/**
 * The words of a page in the order they stand there, for the one who asked, to say which of them name the entries.
 * No rule picks among them: what is a menu for one page is the list on another, so menus only come last.
 */
export function pageLines(html: string): string[] {
  const $ = loadPage(html);
  $("script,style,noscript,template,svg,option,head").remove();
  const inside: string[] = [];
  const around: string[] = [];
  let last = "";
  const body = $("body").get(0);
  if (!body) return [];
  const walk = (node: CheerioAnyNode, isAround: boolean, depth: number): void => {
    if (depth > 200 || inside.length > 600) return;
    const all = (node as { children?: CheerioAnyNode[] }).children ?? [];
    const children = all.filter((c) => c.type === "tag") as Array<CheerioAnyNode & { name: string }>;
    // Of many parts that are built alike the first ones say what they are, so that a long menu does not hide the rest.
    const kindOf = (c: CheerioAnyNode & { name: string }) => `${c.name}.${($(c).attr("class") ?? "").trim().split(/\s+/)[0] ?? ""}`;
    const sizes = new Map<string, number>();
    for (const c of children) sizes.set(kindOf(c), (sizes.get(kindOf(c)) ?? 0) + 1);
    const read = new Map<string, number>();
    for (const one of all) {
      // Words between the parts are often the answer itself: "<b>Elevation:</b> 13 ft".
      if (one.type === "text") {
        const loose = (one as unknown as { data: string }).data.replace(/\s+/g, " ").trim();
        if (loose.length >= 2 && /[\p{L}\p{N}]/u.test(loose) && loose !== last) (isAround ? around : inside).push((last = loose).slice(0, 200));
        continue;
      }
      if (one.type !== "tag") continue;
      const child = one as CheerioAnyNode & { name: string };
      const el = $(child);
      const away = isAround || el.is(AROUND);
      const kind = kindOf(child);
      const nth = (read.get(kind) ?? 0) + 1;
      read.set(kind, nth);
      if (sizes.get(kind)! > ALIKE + 2 && nth > ALIKE) {
        if (nth === ALIKE + 1) (away ? around : inside).push(`(${sizes.get(kind)! - ALIKE} more like these)`);
        continue;
      }
      const own = (child as { children?: CheerioAnyNode[] }).children ?? [];
      const hasWords = own.some((c) => c.type === "text" && /[\p{L}\p{N}]/u.test((c as unknown as { data: string }).data));
      // A name can be written in pieces, such as one with a marked word. A link or a heading is read as a whole.
      const isWhole = (hasWords || /^(?:a|h[1-6])$/.test(child.name)) && el.find("div,p,li,article,section,h1,h2,h3,h4,h5,h6,a").length === 0;
      // A picture can be all that an entry has, and then its description is its name.
      const alt = child.name === "img" ? (el.attr("alt") ?? "").trim() : "";
      if (!isWhole && !alt) {
        walk(child, away, depth + 1);
        continue;
      }
      const text = (alt || (el.find("sub,sup").length > 0 ? extractReadableElementText($, el) : el.text())).replace(/\s+/g, " ").trim() || (el.find("img[alt]").attr("alt") ?? "").trim();
      if (text.length < 2 || !/[\p{L}\p{N}]/u.test(text) || text === last) continue;
      last = text;
      (away ? around : inside).push(text.slice(0, 200));
    }
  };
  walk(body, false, 0);
  const lines: string[] = [];
  let chars = 0;
  for (const line of [...inside, ...(inside.length < 15 ? around : [])]) {
    if (lines.length >= MAX_LINES || chars + line.length > MAX_CHARS) break;
    lines.push(line);
    chars += line.length;
  }
  return lines;
}

/** Null when the page could not be looked at, such as while it goes on to another address. Facts of an example that a page does not say anywhere, so that a slip of the one who asked is noticed at once. */
export async function notSaid(page: Page, example: Example): Promise<string[] | null> {
  const values = [...new Set(example.flatMap((entry) => factsOf(example).map((name) => entry[name]!)))];
  return page
    .evaluate((wanted) => {
      const tidy = (text: string) => text.normalize("NFKC").replace(/\s+/g, " ").toLowerCase();
      // A page can carry its data along long before it draws them, so what stands in a script is not said yet.
      const parts: string[] = [];
      const walker = document.createTreeWalker(document.body ?? document.documentElement, NodeFilter.SHOW_TEXT);
      while (walker.nextNode()) if (!/^(?:SCRIPT|STYLE|NOSCRIPT|TEMPLATE)$/i.test(walker.currentNode.parentElement?.tagName ?? "")) parts.push(walker.currentNode.nodeValue ?? "");
      const shown = [document.body?.innerText ?? "", parts.join(""), ...Array.from(document.querySelectorAll("[alt],[title],[aria-label],input,time"), (e) => ["alt", "title", "aria-label", "value", "datetime"].map((name) => e.getAttribute(name) ?? "").join(" "))].map(tidy);
      return wanted.filter((value) => !shown.some((text) => text.includes(tidy(value).trim())));
    }, values)
    .catch(() => null);
}

/** Whether there is something at the places that were named. A name that only this program knows, such as :contains(), says nothing here. */
async function standsThere(page: Page, count: number, where?: Where): Promise<boolean> {
  if (!where) return true;
  const places = where.entries ? [where.entries] : Object.values(where.facts).flatMap((said) => (typeof said === "string" ? [said] : said.at ? [said.at] : []));
  return page
    .evaluate(
      ({ places, count }) =>
        places.every((place) => {
          try {
            return document.querySelectorAll(place).length >= count;
          } catch {
            return true;
          }
        }),
      { places, count: where.entries ? count : 1 },
    )
    .catch(() => true);
}

/** Waits until the page says what the example says, and goes down a long page once to find it. */
export async function waitForExample(page: Page, example: Example, maxMs: number, lookThrough: (page: Page) => Promise<void>, where?: Where): Promise<string[]> {
  const until = Date.now() + maxMs;
  let hasLooked = false;
  let missing = await notSaid(page, example);
  while ((!missing || missing.length > 0 || !(await standsThere(page, example.length, where))) && Date.now() < until && !page.isClosed()) {
    if (!hasLooked && Date.now() > until - maxMs * 0.6) (hasLooked = true), await lookThrough(page);
    else await page.waitForTimeout(400).catch(() => {});
    missing = await notSaid(page, example);
  }
  return missing ?? [];
}
