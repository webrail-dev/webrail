import { normalizeDomain } from "../registry/store.js";
import { isLongSite } from "./door-memory.js";
import { lookThrough } from "../compiler/screen-list.js";
import type { BrowserContext, Page, Response as PwResponse } from "playwright";
import { assertSafePublicUrlWithIps, isLocalhostAllowedByEnv } from "./net-guard.js";
import { asksForPerson, findOwnChrome, isCheckForPeople, openWindow, opensWindowByItself, waitForPerson } from "./browser-window.js";
import { connectToLocalCdp, installPageSsrfGuards } from "./cdp-fallback.js";
import { loadPage } from "./bounded-dom.js";
import { canReadInOwnChrome, isLetIn, readInOwnChrome, showedCheck } from "./own-chrome.js";
import { launchChromiumWithFallback } from "./dom-runner.js";
import type { HttpRequestOptions, HttpResponse, TransientCookie } from "./http-client.js";

/**
 * The same request that a site refused over HTTP, sent from a page of that site in a browser. Whatever an action
 * reads or sends works this way, also one that asks an API and never opened a page.
 */

/** From the one nobody notices to the one that needs the person. */
export type BrowserDoor = "hidden" | "window" | "own";

export interface BrowserTransport {
  /** The way that the last answer came by. */
  door: BrowserDoor;
  /** The last page that the person's own Chrome has read, as it was sent and as it stood on the screen. */
  page?: { html: string; styled: string; url: string };
  send: (request: HttpRequestOptions) => Promise<HttpResponse>;
  close: () => Promise<void>;
}

export interface DoorOptions {
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** How long a person has to answer when the site asks for one. */
  waitMs?: number;
  /** The requests carry a saved sign-in. */
  withSignIn?: boolean;
}

/** Which ways through a browser there are on this computer, in the order in which they are tried. */
export async function openDoors(): Promise<BrowserDoor[]> {
  const doors: BrowserDoor[] = ["hidden"];
  if (opensWindowByItself()) doors.push("window");
  // To be joined, Chrome asks the person with a window of its own each time. A tab behind asks for nothing.
  if (canReadInOwnChrome() || (opensWindowByItself() && (await findOwnChrome()))) doors.push("own");
  return doors;
}

/** Headers that a browser sets itself, and that no page may set. */
const OWN_HEADERS = /^(?:accept-(?:charset|encoding|language)|access-control-.*|connection|content-length|cookie2?|date|dnt|expect|host|keep-alive|origin|permissions-policy|proxy-.*|referer|sec-.*|te|trailer|transfer-encoding|upgrade|user-agent|via)$/i;

/** Pages are only read there, one tab at a time. Whatever would change something never goes this way. */
function readerInOwnChrome(opts: DoorOptions): BrowserTransport {
  const through: BrowserTransport = {
    door: "own",
    close: async () => {},
    send: async (req) => {
      const started = Date.now();
      if (req.method !== "GET" || req.actionKind === "write" || req.returnRawBytes) throw new Error("The person's own Chrome is only used to read pages.");
      // Proof on one page says nothing about the next one. The window looks first, and may be let in by itself.
      if (!showedCheck(req.url) && opensWindowByItself()) {
        const window = await openBrowserTransport("window", opts);
        try {
          const answer = await window.send(req);
          if (answer.ok && !isCheckForPeople(answer.body, answer.finalUrl ?? req.url, answer.status)) {
            through.door = "window";
            return answer;
          }
        } catch {
          // What it showed is noted, or there is no proof.
        } finally {
          await window.close();
        }
      }
      through.door = "own";
      req.onBeforeTransport?.();
      const page = await readInOwnChrome(req.url, { ...(isLongSite(normalizeDomain(new URL(req.url).hostname)) ? { restMs: 4_000 } : {}), ...(req.timeoutMs ? { timeoutMs: req.timeoutMs } : {}), ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}) });
      const limit = req.maxResponseBytes ?? 4 * 1024 * 1024;
      // Chrome shows an answer that is data as plain text.
      const start = page.html.search(/<body\b/i);
      const alone = start >= 0 && page.html.length < limit && /^<body\b[^>]{0,500}>\s{0,50}<pre\b/i.test(page.html.slice(start, start + 700)) ? loadPage(page.html)("body > pre").first().text().trim() : "";
      const isData = /^[[{]/.test(alone);
      const body = isData ? alone : page.html;
      if (body.length > limit) throw new Error(`The answer is longer than ${limit} bytes.`);
      const isIn = isData || isLetIn(page);
      through.page = isIn && !isData && page.isDrawn ? { html: page.html, styled: page.styled, url: page.url } : undefined;
      return { status: isIn ? 200 : 403, ok: isIn, headers: { "content-type": isData ? "application/json" : "text/html; charset=utf-8" }, body, finalUrl: page.url, latencyMs: Date.now() - started, transport: "native-fetch" };
    },
  };
  return through;
}

export async function openBrowserTransport(door: BrowserDoor, opts: DoorOptions = {}): Promise<BrowserTransport> {
  if (door === "own" && canReadInOwnChrome()) return readerInOwnChrome(opts);
  let context: BrowserContext;
  let page: Page;
  let closeBrowser: () => Promise<void>;
  if (door === "own") {
    const address = await findOwnChrome();
    if (!address) throw new Error("The Chrome of the person cannot be joined.");
    // They have to say yes in Chrome first.
    const own = await connectToLocalCdp(address, { timeoutMs: 40_000 });
    context = own.context;
    page = own.page;
    closeBrowser = own.release;
  } else {
    if (door === "window") {
      const opened = await openWindow({ withSignIn: opts.withSignIn });
      context = opened.context;
      closeBrowser = opened.close;
    } else {
      const browser = await launchChromiumWithFallback({ headless: true, prefer: "chrome" });
      closeBrowser = () => browser.close().catch(() => {});
      context = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    }
    page = await context.newPage().catch(async (err: unknown) => {
      await closeBrowser();
      throw err;
    });
  }
  // The page may load what it needs, and nothing on this computer or in its network.
  const guard = await installPageSsrfGuards(page, { isolatedContext: false, allowSafePopups: false, allowLocalhost: isLocalhostAllowedByEnv(), preservePageGlobals: door !== "hidden", ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}), skipPolicy: true, actionKind: "write", blockStateChanges: false, onNavigationBlock: () => {} });
  let isClosed = false;

  /** Opens an address as a visitor does, and waits when the site wants to see a person first. */
  const visit = async (url: string, timeoutMs: number): Promise<{ status: number; headers: Record<string, string>; last: PwResponse | null }> => {
    let last: PwResponse | null = null;
    const note = (r: PwResponse) => {
      if (r.request().isNavigationRequest() && r.frame() === page.mainFrame()) last = r;
    };
    page.on("response", note);
    try {
      last = (await page.goto(url, { waitUntil: "domcontentloaded", timeout: timeoutMs })) ?? last;
      // Many sites only look at the browser for a few seconds. Where nobody can answer, nothing more is waited for.
      const isThere = await waitForPerson(page, door === "hidden" ? 5_000 : opts.waitMs);
      // The page that comes after a check is a new one, and has to arrive first.
      if (isThere && (last?.status() ?? 200) >= 300) await page.waitForLoadState("domcontentloaded", { timeout: 5_000 }).catch(() => {});
      if (isThere) await page.waitForFunction(() => document.readyState !== "loading" && (document.body?.innerText.trim().length ?? 0) > 0, undefined, { timeout: 3_000 }).catch(() => {});
    } finally {
      page.off("response", note);
    }
    const answer = last as PwResponse | null;
    return { status: answer?.status() ?? 200, headers: answer ? await answer.allHeaders().catch(() => ({})) : {}, last: answer };
  };

  const send = async (req: HttpRequestOptions): Promise<HttpResponse> => {
    const started = Date.now();
    if (req.returnRawBytes) throw new Error("A file cannot be fetched this way.");
    opts.policyCheck?.(req.url, req.actionKind ?? (req.method === "GET" ? "read" : "write"));
    const url = new URL(req.url);
    await assertSafePublicUrlWithIps(req.url, { allowLocalhost: isLocalhostAllowedByEnv(), ...(req.signal ? { signal: req.signal } : {}) });
    const timeoutMs = Math.max(1_000, req.timeoutMs ?? 20_000);
    if (door === "window" && !opts.withSignIn && req.initialCookieJar?.length) throw new Error("A sign-in is not put into the window that lasts.");
    if (door !== "own") await context.addCookies((req.initialCookieJar ?? []).flatMap(asCookie(url))).catch(() => {});
    const limit = req.maxResponseBytes ?? 4 * 1024 * 1024;
    const answered = (status: number, headers: Record<string, string>, body: string, finalUrl: string): HttpResponse => {
      if (body.length > limit) throw new Error(`The answer is longer than ${limit} bytes.`);
      return { status, ok: status >= 200 && status < 300, headers, body, finalUrl, latencyMs: Date.now() - started, transport: "native-fetch" };
    };

    const isPage = req.method === "GET" && !/json/i.test(req.headers?.accept ?? req.headers?.Accept ?? "json");
    if (isPage) {
      req.onBeforeTransport?.();
      const seen = await visit(req.url, timeoutMs);
      // Some lists are drawn only when somebody goes down to them. That was seen when the action was made.
      if (seen.status < 400 && isLongSite(normalizeDomain(url.hostname)) && !(await asksForPerson(page))) await lookThrough(page);
      return answered(seen.status, { ...seen.headers, "content-type": seen.headers["content-type"] ?? "text/html" }, await page.content(), page.url());
    }
    // Asked for by a page of the same site, as the site's own pages do.
    if (page.url() === "about:blank" || new URL(page.url()).origin !== url.origin) {
      const seen = await visit(`${url.origin}/`, timeoutMs);
      // The front of an address for programs is often closed to everybody. Only a check that stayed says something.
      if (await asksForPerson(page)) return answered(seen.status, { ...seen.headers, "content-type": "text/html" }, await page.content(), page.url());
    }
    req.onBeforeTransport?.();
    const headers = Object.fromEntries(Object.entries(req.headers ?? {}).filter(([name]) => !OWN_HEADERS.test(name)));
    const got = await page.evaluate(
      async ({ address, method, headers, body, timeoutMs }) => {
        const stop = new AbortController();
        const timer = setTimeout(() => stop.abort(), timeoutMs);
        try {
          const res = await fetch(address, { method, headers, credentials: "include", redirect: "follow", signal: stop.signal, ...(body !== undefined ? { body } : {}) });
          return { status: res.status, headers: Object.fromEntries(res.headers), body: await res.text(), url: res.url };
        } finally {
          clearTimeout(timer);
        }
      },
      { address: req.url, method: req.method, headers, body: req.body, timeoutMs },
    );
    // An interface can answer with a check as well, without any page that shows it.
    if (got.status >= 400 || /html/i.test(got.headers["content-type"] ?? "")) isCheckForPeople(got.body.slice(0, 200_000), got.url || req.url, got.status);
    return answered(got.status, got.headers, got.body, got.url || req.url);
  };

  return {
    door,
    send,
    close: async () => {
      if (isClosed) return;
      isClosed = true;
      guard.dispose();
      if (door === "window") await page.close().catch(() => {});
      await closeBrowser();
    },
  };
}

/** Cookies of a saved sign-in, for the site that they belong to. */
const asCookie =
  (url: URL) =>
  (c: TransientCookie): Array<Parameters<BrowserContext["addCookies"]>[0][number]> =>
    c.expires === 0 || (c.domain ? !(`.${url.hostname}`.endsWith(`.${c.domain.replace(/^\./, "")}`)) : c.host !== url.hostname)
      ? []
      : [{ name: c.name, value: c.value, ...(c.domain ? { domain: `.${c.domain.replace(/^\./, "")}` } : { domain: c.host }), path: c.path || "/", secure: c.secure, httpOnly: c.httpOnly ?? false, ...(c.sameSite ? { sameSite: c.sameSite } : {}), ...(c.expires && c.expires > 0 ? { expires: c.expires } : {}) }];
