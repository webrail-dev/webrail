import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Browser, Page } from "playwright";
import { installPageSsrfGuards } from "../engine/cdp-fallback.js";
import { launchChromiumWithFallback } from "../engine/dom-runner.js";
import type { ExtractedItem } from "../engine/extractor.js";
import { assertSafePublicUrl, isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import { WebRailRunner } from "../engine/runner.js";
import { ExecutionLedger } from "../engine/write-guard.js";
import { BlueprintRegistry } from "../registry/store.js";
import { sanitizeBlueprint, type Blueprint } from "../schema/blueprint.js";
import { LocalBlindVault } from "../vault/local-vault.js";
import { waitForScreenList } from "./page-check.js";
import { madeRight, readWith } from "./screen-check.js";
import { asksForList, rowsFound, type ScreenList } from "./screen-list.js";

/**
 * A way to read a page can fit the one page it was made from by chance: the first link of each row is the entry there,
 * and on another day something else stands before it. So the search is tried once more with a word that its own results
 * hold, and what the action gives is held against what the screen shows. Where they differ, the way is made anew from
 * the second page, and it takes the place of the first one only when it reads both pages at least as well.
 */

const OPEN_MS = 12_000;
const WHOLE_MS = 25_000;

/**
 * A word out of the results that was not searched for. Common ones first, because they find something again, but not
 * one that nearly every row has: that is something the page writes beside each, such as "new" or "opens in a new tab".
 */
export function anotherWord(titles: string[], asked: string): string | undefined {
  const before = asked.toLowerCase();
  const seen = new Map<string, number>();
  for (const title of titles) {
    for (const word of new Set(title.toLowerCase().split(/[^\p{L}]+/u))) {
      const isLong = /^[a-z]+$/.test(word) ? word.length >= 5 && word.length <= 14 : word.length >= 2 && word.length <= 14;
      if (isLong && !before.includes(word) && !word.includes(before)) seen.set(word, (seen.get(word) ?? 0) + 1);
    }
  }
  const most = Math.max(2, titles.length * 0.6);
  return [...seen].filter(([, n]) => n <= most).sort((a, b) => b[1] - a[1] || b[0].length - a[0].length)[0]?.[0];
}

/**
 * Where the action reads with this word. Not the address that was given for it: a site can have moved its search, and
 * then the old address shows something else. Nothing when the word has no place in it, or something else is missing.
 */
export function addressWith(t1: NonNullable<Blueprint["tier1_http"]>, input: string, word: string, others: Record<string, unknown>): string | undefined {
  // The page must not choose which address is asked.
  if (t1.urlTemplate.split("/", 3)[2]?.includes("{{")) return undefined;
  let isIn = false;
  const fill = (text: string, encode: (value: string) => string): string | undefined => {
    let isWhole = true;
    const out = text.replace(/\{\{([\w-]+)\}\}/g, (_all, name: string) => {
      if (name === input) return (isIn = true), encode(word);
      if (others[name] === undefined) isWhole = false;
      return encode(String(others[name] ?? ""));
    });
    return isWhole ? out : undefined;
  };
  const base = t1.method === "GET" ? fill(t1.urlTemplate, encodeURIComponent) : undefined;
  if (!base || !URL.canParse(base)) return undefined;
  const url = new URL(base);
  for (const [name, value] of Object.entries(t1.queryParams ?? {})) {
    const filled = fill(String(value), (v) => v);
    // One that may be left out, such as the number of the page.
    if (filled !== undefined && filled !== "") url.searchParams.set(name, filled);
  }
  return isIn ? url.href : undefined;
}

/** An action that only opens a page and reads it, as if the page were asked for by its address. */
function openedPage({ tier2_dom: t2 }: Blueprint): Blueprint["tier1_http"] {
  const [open, ...then] = t2?.steps ?? [];
  if (!t2?.itemSelector || open?.action !== "goto" || !then.every((step) => step.action === "waitForSelector")) return undefined;
  return { method: "GET", urlTemplate: open.urlTemplate, responseType: "html", itemSelector: t2.itemSelector, fields: t2.fields } as Blueprint["tier1_http"];
}

type Look = { list: ScreenList; html: string; url: string };

export async function checkWithAnotherWord(
  bp: Blueprint,
  items: ExtractedItem[],
  opts: { url: string; intent: string; allowLocalhost?: boolean; policyCheck?: (url: string, actionKind: "read" | "write") => void },
): Promise<{ blueprint: Blueprint; items: ExtractedItem[] } | null> {
  const t1 = bp.tier1_http ?? openedPage(bp);
  const [input, ...more] = Object.entries(bp.inputs ?? {}).filter(([name]) => name !== "limit");
  // Only a visitor's page, and only rules that go by the places on it. What a person reads with their sign-in is asked for once.
  const allowLocalhost = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
  if (bp.actionKind === "write" || (bp.visibility === "private" && !allowLocalhost) || !input || t1?.responseType !== "html" || !t1.itemSelector || asksForList(opts.intent) === false) return null;
  if (more.some(([, other]) => other.required && other.default === undefined)) return null;
  const asked = String(input[1].default ?? "");
  const word = asked ? anotherWord(items.map((item) => String(item.title ?? "")), asked) : undefined;
  const others = Object.fromEntries(more.map(([name, other]) => [name, other.default]));
  const [first, second] = word ? [asked, word].map((value) => addressWith(t1, input[0], value, others)) : [];
  if (!word || !first || !second) return null;

  const until = Date.now() + WHOLE_MS;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-word-"));
  let browser: Browser | null = null;
  const look = async (address: string): Promise<Look | null> => {
    browser ??= await launchChromiumWithFallback({ headless: true });
    const page: Page = await (await browser.newContext({ viewport: { width: 1280, height: 860 } })).newPage();
    const guard = await installPageSsrfGuards(page, { allowLocalhost, isolatedContext: true, ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}), actionKind: "read" });
    try {
      const answer = await page.goto(address, { waitUntil: "domcontentloaded", timeout: OPEN_MS });
      if (!answer || answer.status() >= 400 || answer.status() === 202) return null;
      await assertSafePublicUrl(page.url(), { allowLocalhost });
      const list = (await waitForScreenList(page, opts.intent, 5_000))?.[0];
      return list && list.rows.length >= 3 ? { list, html: await page.content(), url: page.url() } : null;
    } finally {
      guard.dispose();
      await page.context().close().catch(() => {});
    }
  };
  /** What somebody would get who runs it with this word. Where the site refuses a plain request, a run reads this same page. */
  const give = async (way: Blueprint, value: string, name: string, there: Look): Promise<ExtractedItem[]> => {
    if (!way.tier1_http) return readWith(openedPage(way)!, there);
    const own = path.join(dir, name);
    const registry = new BlueprintRegistry(own);
    registry.save(way);
    const runner = new WebRailRunner(registry, undefined, {
      ledger: new ExecutionLedger({ persistPath: null }),
      vault: new LocalBlindVault({ vaultPath: path.join(own, "vault.enc.json"), keyPath: path.join(own, "vault.key") }),
      cwd: own,
      disableProjectOverlay: true,
      skipLocalStats: true,
    });
    const run = await runner.run(way.domain, way.intent, { limit: 10, [input[0]]: value }, { allowBrowserFallback: false, autoHeal: false, noCache: true, vcrMode: "off", limit: 10, writePolicy: { maxWritesPerDay: 0 }, skipLocalStats: true, disableProjectOverlay: true });
    // Never what somebody reads who is signed in. (Everything on this computer counts as private.)
    return run.readInOwnChrome || (run.authenticated && way.visibility !== "private") ? [] : run.ok ? run.items : run.errorCode === "BOT_BLOCKED" ? readWith(way.tier1_http!, there) : [];
  };
  const compare = async (): Promise<{ blueprint: Blueprint; items: ExtractedItem[] } | null> => {
    const there = await look(second);
    if (!there) return null;
    // One visit is enough when the page that was opened says it: some sites stop answering after a few.
    const all = Math.min(10, there.list.rows.length);
    if (rowsFound(readWith(t1, there), there.list) >= all) return null;
    const before = rowsFound(await give(bp, word, "a", there), there.list);
    if (before >= all) return null;
    const [way] = madeRight(t1, there, there.list);
    if (!way) return null;
    const steps = (bp.tier2_dom?.steps ?? []).map((step) => (step.action === "waitForSelector" ? { ...step, selector: way.itemSelector! } : step));
    const anew = sanitizeBlueprint({
      ...bp,
      ...(bp.tier1_http ? { tier1_http: way } : {}),
      ...(bp.tier2_dom ? { tier2_dom: { ...bp.tier2_dom, steps, itemSelector: way.itemSelector!, fields: way.fields } } : {}),
    });
    if (rowsFound(await give(anew, word, "b", there), there.list) <= before || Date.now() > until) return null;
    const here = await look(first);
    const again = here ? await give(anew, asked, "c", here) : [];
    return here && rowsFound(again, here.list) >= rowsFound(items, here.list) ? { blueprint: anew, items: again } : null;
  };
  let timer: NodeJS.Timeout | undefined;
  try {
    // What was learned stands. A check that cannot be made in time changes nothing about it.
    return await Promise.race([compare(), new Promise<null>((resolve) => ((timer = setTimeout(() => resolve(null), WHOLE_MS)), timer.unref?.()))]);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    await (browser as Browser | null)?.close().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
