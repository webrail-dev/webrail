import { canReadInOwnChrome, noteCheckForPeople } from "./own-chrome.js";
import { isCheckPage } from "./robot-check.js";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { chromium, type BrowserContext, type Page } from "playwright";
import { getDefaultChromeProfileDir } from "./cdp-fallback.js";
import { isUnseen, launchChromiumWithFallback } from "./dom-runner.js";
import { classifyHttpResponseFailure } from "./extractor.js";
import { DEFAULT_BLOCK_INDICATORS } from "../schema/blueprint.js";

/**
 * Some sites answer neither a plain request nor a browser without a window, and open at once in an ordinary
 * one. That is the last step, on the person's own computer only: a window that they see, with nothing in it
 * changed. When the site asks whether somebody is there, the person answers, and nobody else does.
 */

const isOn = (value: string | undefined) => value === "1" || value === "true";

/** False on servers, in CI and wherever nobody could see a window. */
export function canOpenWindow(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isOn(env.WEBRAIL_NO_WINDOW)) return false;
  if (isOn(env.WEBRAIL_WINDOW)) return true;
  if (isOn(env.CI) || env.VITEST || env.SSH_CONNECTION) return false;
  return process.platform === "darwin" || process.platform === "win32" || Boolean(env.DISPLAY || env.WAYLAND_DISPLAY);
}

/**
 * A window comes up in front of whatever the person is doing, and an agent reads many pages. So none is opened by
 * itself, unless the person has said once that it may be: what a site shows to no program is read behind, in a tab of
 * their own Chrome, or not at all. Signing in, paying and `showBrowser` are asked for and have their own way.
 */
export function opensWindowByItself(env: NodeJS.ProcessEnv = process.env): boolean {
  return isOn(env.WEBRAIL_WINDOW) && canOpenWindow(env);
}

export interface OpenedWindow {
  context: BrowserContext;
  close: () => Promise<void>;
}

/**
 * The windows have a browser folder of their own, next to the one with the sign-ins and apart from it. A site
 * that was satisfied once that somebody is there remembers it in there, so the person is not asked every time.
 */
const windowFolder = () => path.join(path.dirname(getDefaultChromeProfileDir()), "window-profile");

/** One window for everything that runs at the same time and shortly after. */
interface SharedWindow {
  opened: Promise<BrowserContext>;
  users: number;
  timer?: NodeJS.Timeout;
}
let shared: SharedWindow | null = null;
const KEEP_OPEN_MS = 45_000;

async function openFolder(): Promise<BrowserContext> {
  const folder = windowFolder();
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  let failure: unknown;
  for (const channel of ["chrome", "msedge", "chromium"] as const) {
    try {
      return await chromium.launchPersistentContext(folder, { headless: isUnseen(false), channel, viewport: { width: 1280, height: 860 }, acceptDownloads: true, handleSIGINT: false, handleSIGTERM: false });
    } catch (err) {
      failure = err;
      // Another webrail has this folder open. Asking for another browser would only fail the same way.
      if (/ProcessSingleton|already in use|SingletonLock|existing browser session/i.test(err instanceof Error ? err.message : "")) break;
    }
  }
  throw failure;
}

function openShared(): SharedWindow {
  const mine: SharedWindow = { opened: openFolder(), users: 0 };
  mine.opened.then(
    // The person can close it at any time.
    (context) => context.on("close", () => void (shared === mine && (shared = null))),
    () => void (shared === mine && (shared = null)),
  );
  return mine;
}

/**
 * The lasting window remembers the checks that somebody has answered, for every action. A sign-in is never put into it:
 * the next action would be somebody then. With `withSignIn` it is a window of its own.
 */
export async function openWindow({ withSignIn = false }: { withSignIn?: boolean } = {}): Promise<OpenedWindow> {
  if (withSignIn) return openLoose();
  shared ??= openShared();
  const mine = shared;
  try {
    const context = await mine.opened;
    mine.users++;
    clearTimeout(mine.timer);
    let isClosed = false;
    return {
      context,
      close: async () => {
        if (isClosed) return;
        isClosed = true;
        mine.users--;
        // Each run closes its own tab. Another one can be in the middle of its own, and the person can have opened one.
        if (mine.users > 0) return;
        mine.timer = setTimeout(() => {
          if (mine.users > 0) return;
          if (shared === mine) shared = null;
          void context.close().catch(() => {});
        }, KEEP_OPEN_MS);
        mine.timer.unref?.();
      },
    };
  } catch {
    if (shared === mine) shared = null;
    return openLoose();
  }
}

/** A window of its own that remembers nothing once it is closed. */
async function openLoose(): Promise<OpenedWindow> {
  const browser = await launchChromiumWithFallback({ headless: false, prefer: "chrome" });
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 860 }, acceptDownloads: true });
    return { context, close: () => browser.close().catch(() => {}) };
  } catch (err) {
    await browser.close().catch(() => {});
    throw err;
  }
}

/** Closes the window at once, for a program that ends. */
export async function closeWindows(): Promise<void> {
  const open = shared;
  shared = null;
  clearTimeout(open?.timer);
  await open?.opened.then((context) => context.close()).catch(() => {});
}

const chromeFolders = (): string[] => {
  const home = os.homedir();
  if (process.platform === "darwin") return [path.join(home, "Library/Application Support/Google/Chrome")];
  if (process.platform === "win32") return [path.join(process.env.LOCALAPPDATA ?? path.join(home, "AppData/Local"), "Google/Chrome/User Data")];
  return [path.join(process.env.XDG_CONFIG_HOME ?? path.join(home, ".config"), "google-chrome")];
};

/**
 * The Chrome that the person has open, when they allowed programs to join it (chrome://inspect/#remote-debugging).
 * Chrome itself asks them each time, and shows it while it lasts. Null when they did not, or it is not running.
 */
export async function findOwnChrome(folders: string[] = chromeFolders(), env: NodeJS.ProcessEnv = process.env): Promise<string | null> {
  if (isOn(env.WEBRAIL_NO_OWN_CHROME) || (env.VITEST && folders.length > 0 && chromeFolders().includes(folders[0]!))) return null;
  for (const folder of folders) {
    try {
      const [port, address] = fs.readFileSync(path.join(folder, "DevToolsActivePort"), "utf8").trim().split("\n");
      if (!/^\d{2,5}$/.test(port ?? "") || !/^\/devtools\/browser\/[\w-]{8,80}$/.test(address ?? "")) continue;
      // The file stays behind when Chrome ends.
      const isThere = await new Promise<boolean>((resolve) => {
        const socket = net.connect({ host: "127.0.0.1", port: Number(port), timeout: 500 });
        const done = (answer: boolean) => (socket.destroy(), resolve(answer));
        socket.once("connect", () => done(true)).once("error", () => done(false)).once("timeout", () => done(false));
      });
      if (isThere) return `ws://127.0.0.1:${port}${address}`;
    } catch {
      // not allowed, or no Chrome
    }
  }
  return null;
}

/** Whether an answer is a check for people. It is remembered for the site that gave it. */
export function isCheckForPeople(body: string, url: string, status = 200): boolean {
  const found = body && classifyHttpResponseFailure({ status: 200, body, finalUrl: url, contentType: "text/html", blockIndicators: DEFAULT_BLOCK_INDICATORS, checkLoginAndGeo: false });
  const asks = Boolean(found && found.kind === "bot_blocked" && !found.saysNo);
  // Words are enough to wait for a moment. To read as the person it takes proof that it is about programs.
  const isProven = isCheckPage({ body, status, url });
  if (isProven) noteCheckForPeople(url);
  return asks || isProven;
}

export const asksForPerson = async (page: Page): Promise<boolean> => {
  const status = await page.evaluate(() => (performance.getEntriesByType("navigation")[0] as { responseStatus?: number } | undefined)?.responseStatus).catch(() => undefined);
  return isCheckForPeople(await page.content().catch(() => ""), page.url(), status);
};

/** A question that somebody can answer, unlike a page that only says no. */
const isQuestion = (page: Page): Promise<boolean> =>
  page
    .evaluate(() => {
      const frames = "iframe[src*='captcha' i],iframe[src*='challenge' i],iframe[title*='captcha' i],iframe[title*='challenge' i],[id*='captcha' i],[class*='captcha' i],[class*='challenge' i],[id*='challenge' i]";
      const words = `${document.title} ${document.body?.innerText.slice(0, 3_000) ?? ""}`;
      return document.querySelector(frames) !== null || /verif(?:y|ying)|human|\brobot\b|press (?:&|and) hold|just a moment|checking your|one more step|security check|puzzle|\uC0AC\uB78C\uC778\uC9C0|\uB85C\uBD07\uC774|\uBCF4\uC548 \uD655\uC778/i.test(words);
    })
    .catch(() => true);

/** How long a person has to answer. Agents wait about a minute for a tool. */
const ANSWER_MS = 40_000;
/** Checks that the browser passes by itself take a few seconds. */
const BY_ITSELF_MS = 4_000;

/**
 * Leaves a human check to the person in front of the window. True when the page is there: either nothing was
 * asked, or somebody answered.
 */
/** Where the everyday Chrome of the person can be read as well, that is tried before they are asked for anything. */
const answerMs = (): number => (canReadInOwnChrome() ? BY_ITSELF_MS + 2_000 : ANSWER_MS);

export async function waitForPerson(page: Page, maxMs = answerMs()): Promise<boolean> {
  const start = Date.now();
  let isShown = false;
  while (!page.isClosed() && Date.now() - start < maxMs) {
    if (!(await asksForPerson(page))) return true;
    // Nobody can answer a page that only says no.
    if (Date.now() - start > 1_500 && !(await isQuestion(page))) return false;
    if (!isShown && maxMs >= ANSWER_MS && Date.now() - start > BY_ITSELF_MS) {
      isShown = true;
      await page.bringToFront().catch(() => {});
    }
    await page.waitForTimeout(700).catch(() => {});
  }
  return !page.isClosed() && !(await asksForPerson(page));
}
