import readline from "node:readline";
import { chromium, type BrowserContext, type Cookie } from "playwright";
import { isBrowserIn, lendSavedProfile, type LentProfile } from "../engine/cdp-fallback.js";
import { SessionManager, type LentSignIn } from "../engine/session-manager.js";
import type { HookPlan } from "./plan.js";

/**
 * Lends the browser in which the person is signed in to a script (`hook.ts`, and `python/wrap/sitecustomize.py`).
 * The script opens it with its own Playwright, as webrail would. This program holds the lock meanwhile, gives the browser
 * the cookies that it forgets when it is closed, and takes them home at the end. The two speak over the pipes between them,
 * one line of JSON at a time. No port into the browser is opened.
 */
const say = (what: object): void => void process.stdout.write(`${JSON.stringify(what)}\n`);
// When the script has ended nobody reads it any more, and there is still something to be done.
process.stdout.on("error", () => {});
const [site = "", shown, how] = process.argv.slice(2);
const { also = [], waitsMs = 60_000 } = JSON.parse(process.env.WEBRAIL_WRAP_PLAN ?? "{}") as Partial<HookPlan>;

/** Two scripts of one person may start at the same time. It is there for one after the other. */
async function take(): Promise<LentProfile> {
  // Two scripts on a timetable begin in the same moment, and both have seen that it is free (`untilItIsFree`).
  for (const until = Date.now() + waitsMs; ; await new Promise((r) => setTimeout(r, 500))) {
    try {
      return await lendSavedProfile({ headless: shown !== "window", isTrial: how === "trial", /* Without a name it stands for every site. */ ...(also.length === 0 && URL.canParse(site) ? { site: new URL(site).hostname } : {}) });
    } catch (err) {
      if (!/PROFILE_IN_USE/.test(String(err)) || Date.now() > until) throw err;
    }
  }
}

/** A browser that was ended by force has not written down which cookies it got last. Those that last longer than a visit are given to it anew. */
async function writeDown({ how: { dir, options } }: LentProfile, cookies: Cookie[]): Promise<void> {
  const last = cookies.filter((c) => c.expires > 0);
  if (last.length === 0) return;
  for (const until = Date.now() + 5000; isBrowserIn(dir) && Date.now() < until; ) await new Promise((r) => setTimeout(r, 50));
  const { executable_path: executablePath, chromium_sandbox: chromiumSandbox, ...more } = options;
  const context = await chromium.launchPersistentContext(dir, { ...more, headless: true, chromiumSandbox, ...(executablePath ? { executablePath } : {}) } as object);
  try {
    await context.addCookies(last);
  } finally {
    await context.close();
  }
}

try {
  const lent = await take();
  let now: Cookie[] = [];
  /** What the script has since it was last spoken to. */
  let had: Cookie[] = [];
  const isOne = (a: Cookie) => (c: Cookie): boolean => a.name === c.name && a.domain === c.domain && a.path === c.path;
  const withThese = (all: Cookie[], newer: Cookie[]): Cookie[] => [...all.filter((c) => !newer.some((a) => isOne(a)(c))), ...newer];
  const add: Cookie[] = [];
  // Of the browser only its cookies are needed here, what its pages keep for this visit, and when a page was loaded. The script says all of it.
  let tab: Record<string, string> | undefined;
  /** What the pages have written last for this visit, and whose that is. */
  let visits: [string, Record<string, string>][] = [];
  const pages = () => [];
  const addInitScript = async (): Promise<void> => {};
  const loaded: ((what: unknown) => void)[] = [];
  const context = { pages, writtenForVisit: () => visits, addInitScript, cookies: async () => now, addCookies: async (more: Cookie[]) => void add.push(...more), on: (name: string, tell: (what: unknown) => void) => (name === "response" && loaded.push(tell), context) } as unknown as BrowserContext;
  let all: LentSignIn[] | undefined;
  const newest = async (): Promise<typeof tab> => {
    const seeds: Record<string, string> = {};
    for (const one of all!) Object.assign(seeds, await one.newTab());
    return Object.keys(seeds).length > 0 ? seeds : undefined;
  };
  say(lent.how);
  try {
    for await (const line of readline.createInterface({ input: process.stdin })) {
      const said = JSON.parse(line) as { cookies: Cookie[]; visits?: typeof visits; end?: boolean; isCut?: boolean; isNewTab?: boolean };
      visits = said.visits ?? visits;
      // What was not handed over yet is newer than what the script had when it last spoke. Where it has another one now, the site has given it that since.
      const isOld = (a: Cookie): boolean => {
        const [was, is] = [had.find(isOne(a)), said.cookies.find(isOne(a))];
        return was !== undefined && is !== undefined && was.value !== is.value;
      };
      add.splice(0, add.length, ...add.filter((a) => !isOld(a)));
      now = withThese(said.cookies, add);
      lent.works();
      if (said.end) {
        for (const one of all ?? []) await one().catch(() => {});
        if (said.isCut) await writeDown(lent, now).catch(() => {});
      }
      else if (all === undefined) {
        all = [];
        for (const at of [site, ...also]) {
          const one = await new SessionManager().lendForgotten(context, at).catch(() => null);
          if (one) all.push(one);
        }
        tab = await newest();
      } else if (said.isNewTab) tab = await newest();
      else for (const tell of loaded) tell({ request: () => ({ isNavigationRequest: () => true }) });
      const given = add.splice(0);
      had = withThese(now, given);
      say({ add: given, ...(tab ? { tab } : {}) });
      tab = undefined;
    }
  } finally {
    // The script is through, or was ended.
    await lent.release();
  }
} catch (err) {
  say({ error: err instanceof Error ? err.message : String(err) });
}
process.exit(0);
