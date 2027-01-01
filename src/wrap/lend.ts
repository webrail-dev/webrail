import readline from "node:readline";
import { chromium, type BrowserContext, type Cookie } from "playwright";
import { isBrowserIn, lendSavedProfile, type LentProfile } from "../engine/cdp-fallback.js";
import { SessionManager } from "../engine/session-manager.js";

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

/** Two scripts of one person may start at the same time. It is there for one after the other. */
async function take(): Promise<LentProfile> {
  for (const until = Date.now() + 60_000; ; await new Promise((r) => setTimeout(r, 500))) {
    try {
      return await lendSavedProfile({ headless: shown !== "window", isTrial: how === "trial", ...(URL.canParse(site) ? { site: new URL(site).hostname } : {}) });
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
  const add: Cookie[] = [];
  // Of the browser only its cookies are needed here, and when a page was loaded. The script says both.
  const loaded: ((what: unknown) => void)[] = [];
  const context = { cookies: async () => now, addCookies: async (more: Cookie[]) => void add.push(...more), on: (name: string, tell: (what: unknown) => void) => (name === "response" && loaded.push(tell), context) } as unknown as BrowserContext;
  let takeHome: (() => Promise<void>) | null | undefined;
  say(lent.how);
  try {
    for await (const line of readline.createInterface({ input: process.stdin })) {
      const said = JSON.parse(line) as { cookies: Cookie[]; end?: boolean; isCut?: boolean };
      // What was not handed over yet is newer than what the script has.
      now = [...said.cookies.filter((c) => !add.some((a) => a.name === c.name && a.domain === c.domain && a.path === c.path)), ...add];
      if (said.end) {
        await takeHome?.();
        if (said.isCut) await writeDown(lent, now).catch(() => {});
      }
      else if (takeHome === undefined) {
        loaded.length = 0;
        takeHome = await new SessionManager().lendForgotten(context, site).catch(() => null);
      } else for (const tell of loaded) tell({ request: () => ({ isNavigationRequest: () => true }) });
      say({ add: add.splice(0) });
    }
  } finally {
    // The script is through, or was ended.
    await lent.release();
  }
} catch (err) {
  say({ error: err instanceof Error ? err.message : String(err) });
}
process.exit(0);
