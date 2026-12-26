import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { BrowserContext, CDPSession, Page, Response, Route } from "playwright";
import { getDefaultChromeProfileDir } from "../engine/cdp-fallback.js";
import { isSensitiveParamKey } from "../schema/blueprint.js";

/**
 * Makes Playwright code that is already there faster from its second run, without changing a line of it.
 *
 * Much of what such code reads stands in the page as the server sends it; the seconds go into scripts, pictures and
 * waiting. During the first run every value the code reads is read a second time, out of sight and without the
 * network, from what the server had sent. Where both are the same for everything read on a page, the next visit loads
 * that page without scripts and pictures. It stays the same browser and the same page object.
 *
 * Whenever something else is asked of such a page, or a value is missing, the page is loaded in full and the question
 * asked again. A page on which something is clicked or typed, or that comes before one, is always loaded in full.
 */

export interface FastPagesOptions {
  /** Pages that load faster than this anyway stay as they are. */
  minMs?: number;
  /** Where to remember what was found out. Only fingerprints are kept, no addresses and no content. */
  file?: string;
}

export interface FastPageVisit {
  url: string;
  latencyMs: number;
  /** How long the same page took in full, with everything the code waited for. */
  fullMs: number;
}

type Step = [method: string, args: unknown[]];
/**
 * 1: the same value was there both times. 0: there was nothing either time, which proves nothing: a "sold out" that
 * only a script writes would be missed. A page with such a question is loaded in full until there is an answer.
 */
type Reads = Record<string, 0 | 1>;
interface Known {
  reads: Reads;
  css: boolean;
  fullMs: number;
  at: number;
  uses: number;
  failed: number;
  never?: true;
}

interface Visit {
  key: string;
  site: string;
  url: string;
  options: unknown;
  light: boolean;
  reads: Reads;
  css: boolean;
  /** Something was read that the page has only with its scripts, or that cannot be checked. */
  isRich: boolean;
  fullMs: number;
  startedAt: number;
  html?: Promise<string | null>;
  styles: Map<string, Promise<string | null>>;
  checks: Promise<void>;
  checkPages: Map<boolean, Promise<Page | null>>;
  upgrade?: Promise<unknown>;
  lightMs?: number;
}

const FRESH_MS = 24 * 60 * 60_000;
const NEVER_MS = 7 * FRESH_MS;
const RECHECK_EVERY = 20;
const MAX_KNOWN = 2_000;
const LIGHT_WAIT_MS = 1_500;
const UNWRAP = Symbol("the object itself");
const STEPS = Symbol("how to get there");

const BUILDERS = new Set(["locator", "getByTestId", "getByAltText", "getByLabel", "getByPlaceholder", "getByText", "getByTitle", "getByRole", "filter", "first", "last", "nth", "and", "or", "visible"]);
const READS = new Set([
  "title", "content", "textContent", "innerText", "innerHTML", "getAttribute", "inputValue", "isVisible", "isHidden", "isChecked", "isDisabled", "isEditable", "isEnabled",
  "$", "$$", "$eval", "$$eval", "evaluate", "evaluateAll", "allTextContents", "allInnerTexts", "count", "all", "elementHandle", "elementHandles",
  "waitFor", "waitForSelector", "waitForFunction", "waitForTimeout", "waitForLoadState",
]);
const WAITS = new Set(["waitFor", "waitForSelector", "waitForFunction", "waitForTimeout", "waitForLoadState"]);
const HANDLES = new Set(["$", "$$", "elementHandle", "elementHandles", "waitForSelector", "all"]);
const ACTIONS = new Set([
  "click", "dblclick", "tap", "fill", "clear", "type", "press", "pressSequentially", "check", "uncheck", "setChecked", "selectOption", "selectText", "hover", "focus", "blur",
  "dispatchEvent", "setInputFiles", "dragAndDrop", "dragTo", "drop",
]);
/** Nothing about the page itself is asked or changed. */
const NEUTRAL = new Set([
  "constructor", "context", "opener", "url", "isClosed", "viewportSize", "setViewportSize", "setDefaultTimeout", "setDefaultNavigationTimeout", "setExtraHTTPHeaders", "bringToFront", "video",
  "workers", "requestGC", "unroute", "unrouteAll", "removeLocatorHandler", "toString", "page", "describe", "description", "normalize", "consoleMessages", "clearConsoleMessages", "pageErrors", "clearPageErrors", "requests",
]);
/** The code wants to see or change what the page loads, so it has to load everything. */
const WATCHES = new Set([
  "route", "routeFromHAR", "routeWebSocket", "exposeFunction", "exposeBinding", "addInitScript", "addLocatorHandler", "waitForEvent", "waitForResponse", "waitForRequest", "waitForNavigation", "waitForURL",
  "mainFrame", "frame", "frames", "frameLocator", "emulateMedia",
]);
const WATCHED_EVENTS = ["request", "response", "requestfinished", "requestfailed", "console", "pageerror", "websocket", "dialog", "download", "popup", "page", "frameattached", "framenavigated"];
/** A function that does more than look. Scrolling only matters when more appears, and that shows in what is read. */
const DOES_SOMETHING =
  /\.\s*(?:click|submit|requestSubmit|dispatchEvent|focus|reload|assign|pushState|replaceState|replaceWith|append|appendChild|prepend|insertBefore|insertAdjacentHTML|setAttribute|removeAttribute|remove|removeChild|setItem|removeItem|postMessage|play|observe)\s*\(|\bfetch\s*\(|XMLHttpRequest|localStorage|sessionStorage|indexedDB|\bimport\s*\(|\bsetTimeout\b|\bsetInterval\b|location\s*(?:\.\s*href\s*)?=[^=]|cookie\s*=[^=]|\.\s*(?:value|checked|innerHTML|outerHTML|textContent|innerText|hidden|disabled|selected)\s*=[^=]/;

const isProxy = (value: unknown): value is { [UNWRAP]: object; [STEPS]: Step[] } => typeof value === "object" && value !== null && (value as Record<symbol, unknown>)[UNWRAP] !== undefined;
/** `undefined` is what a function gives that returns nothing: no answer that could be missed. */
const isEmpty = (value: unknown, method = ""): boolean => (method === "isHidden" ? value === true : value === false) || value === null || value === "" || value === 0 || (Array.isArray(value) && value.length === 0);
const isProven = (reads: Reads): boolean => Object.keys(reads).length > 0 && Object.values(reads).every((read) => read === 1);
const hash = (text: string): string => createHash("sha256").update(text).digest("base64url").slice(0, 22);
const defaultFile = () => path.join(path.dirname(getDefaultChromeProfileDir()), "fast-pages.json");

class Memory {
  constructor(private readonly file: string) {}

  private all(): Record<string, Known> {
    try {
      const known = JSON.parse(fs.readFileSync(this.file, "utf8")) as Record<string, Known>;
      return known && typeof known === "object" && !Array.isArray(known) ? known : {};
    } catch {
      return {};
    }
  }

  get(key: string): Known | undefined {
    const known = this.all()[key];
    if (!known || typeof known.at !== "number" || typeof known.reads !== "object") return undefined;
    return Date.now() - known.at < (known.never ? NEVER_MS : FRESH_MS) ? known : undefined;
  }

  set(key: string, known: Known): void {
    const all = { ...this.all(), [key]: known };
    const kept = Object.entries(all).filter(([, k]) => Date.now() - k.at < NEVER_MS).sort((a, b) => b[1].at - a[1].at).slice(0, MAX_KNOWN);
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
      const temp = `${this.file}.${process.pid}.tmp`;
      fs.writeFileSync(temp, JSON.stringify(Object.fromEntries(kept)), { mode: 0o600 });
      fs.renameSync(temp, this.file);
    } catch {
      // Without it the next run is only as slow as this one.
    }
  }
}

/** Pages of one kind: numbers and the last part of a longer address differ between them. */
function kindOfPage(address: URL): string {
  const parts = address.pathname.split("/").filter(Boolean);
  const kind = parts.map((part, i) => (/\d/.test(part) || (i > 0 && i === parts.length - 1) ? "*" : part));
  return `${address.origin}/${kind.join("/")}?${[...new Set(address.searchParams.keys())].sort().join("&")}`;
}

function signature(steps: Step[]): string | null {
  const write = (value: unknown, depth: number): string | null => {
    if (typeof value === "function") return `f:${value.toString()}`;
    if (value instanceof RegExp) return `r:${value}`;
    // "#row-17" and "#row-18" are the same question.
    if (typeof value === "string") return `s:${value.replace(/\d+/g, "0")}`;
    if (value === null || typeof value !== "object") return typeof value === "number" ? "n" : String(value);
    if (isProxy(value)) return value[STEPS].some(([m]) => HANDLES.has(m)) ? null : signature(value[STEPS]);
    if (depth > 4 || (Object.getPrototypeOf(value) !== Object.prototype && !Array.isArray(value))) return null;
    const parts = Object.entries(value).map(([k, v]) => [k, write(v, depth + 1)] as const);
    return parts.some(([, v]) => v === null) ? null : `{${parts.map(([k, v]) => `${k}=${v}`).join(",")}}`;
  };
  const parts: string[] = [];
  for (const [method, args] of steps) {
    // How long to wait is not what is asked.
    const said = args.map((arg) => write(arg && typeof arg === "object" && "timeout" in arg && !isProxy(arg) ? { ...arg, timeout: undefined } : arg, 0));
    if (said.some((s) => s === null)) return null;
    parts.push(`${method}(${said.join(";")})`);
  }
  return hash(parts.join("."));
}

const within = <T>(work: Promise<T>, ms: number): Promise<T> => {
  void work.catch(() => {});
  let timer: ReturnType<typeof setTimeout>;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("too late")), ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
};

function sameAnswer(a: unknown, b: unknown, method: string): boolean {
  if (WAITS.has(method) && method !== "waitForSelector") return true;
  if (HANDLES.has(method)) return Array.isArray(a) && Array.isArray(b) ? a.length === b.length : isEmpty(a) === isEmpty(b);
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

export class FastPages {
  private readonly memory: Memory;
  private readonly original: Record<string, (...args: never[]) => unknown>;
  private readonly heard = new Map<string, number>();
  private readonly minMs: number;
  /** Kinds of pages that were read in this run, by site: they come before an action when one follows. */
  private readonly readHere = new Map<string, Set<string>>();
  private visit: Visit | null = null;
  private checkContext: Promise<BrowserContext | null> | null = null;
  private cdp: Promise<CDPSession> | null = null;
  private isLight = false;
  private inside = 0;
  private epoch = 0;
  private isWatched = false;
  private isPaused = false;

  constructor(
    private readonly page: Page,
    options: FastPagesOptions,
    private readonly onVisit: (visit: FastPageVisit) => void,
  ) {
    this.memory = new Memory(options.file ?? defaultFile());
    this.minMs = options.minMs ?? 400;
    this.original = Object.getPrototypeOf(page) as typeof this.original;
  }

  /** Only where a second, unseen look is possible: Chromium that Playwright started. */
  static start(page: Page, options: FastPagesOptions, onVisit: (visit: FastPageVisit) => void): FastPages | null {
    try {
      if (page.context().browser()?.browserType().name() !== "chromium") return null;
      const fast = new FastPages(page, options, onVisit);
      fast.attach();
      return fast;
    } catch {
      return null;
    }
  }

  private attach(): void {
    const { page, original } = this;
    const names = Object.getOwnPropertyNames(original).filter((name) => !name.startsWith("_") && name !== "constructor" && typeof original[name] === "function");
    const define = (name: string, value: (...args: unknown[]) => unknown) => Object.defineProperty(page, name, { value, configurable: true, writable: true, enumerable: false });
    for (const name of names) {
      if (name === "goto") define(name, (url, options) => this.goto(url as string, options));
      else if (name === "close") define(name, async (...args) => (await this.settle(), this.call("close", args)));
      else if (NEUTRAL.has(name)) continue;
      else if (BUILDERS.has(name)) define(name, (...args) => this.wrap(this.call(name, args) as object, [[name, args]]));
      else if (WATCHES.has(name)) {
        define(name, (...args) => {
          // Playwright itself asks for the main frame on the way to a locator.
          if (this.inside === 0) this.watched();
          return this.call(name, args);
        });
      } else define(name, (...args) => this.ask(page, [], name, args));
    }
    for (const name of ["keyboard", "mouse", "touchscreen"] as const) {
      const real = page[name] as object | undefined;
      if (real) Object.defineProperty(page, name, { configurable: true, get: () => this.wrap(real, [[name, []]], true) });
    }
    page.on("response", (response) => this.keepStyle(response));
    page.on("close", () => void this.finish());
    // A script often ends right after its last value. What was found out about it is wanted next time.
    const context = page.context();
    for (const owner of [context, context.browser()]) {
      if (!owner) continue;
      const close = owner.close.bind(owner) as (...args: unknown[]) => Promise<void>;
      Object.defineProperty(owner, "close", { configurable: true, writable: true, value: async (...args: unknown[]) => (await this.settle(), close(...args)) });
    }
    for (const event of WATCHED_EVENTS) this.heard.set(event, this.listeners(event));
  }

  private listeners(event: string): number {
    const count = (emitter: unknown) => (emitter as { listenerCount?: (e: string) => number }).listenerCount?.(event) ?? 0;
    return count(this.page) + count(this.page.context());
  }

  /** Listeners that were there before, or that this library adds itself, are told with `expectListeners`. */
  expectListeners(): void {
    for (const event of WATCHED_EVENTS) this.heard.set(event, this.listeners(event));
  }

  private call(name: string, args: unknown[]): unknown {
    this.inside++;
    try {
      return this.original[name]!.apply(this.page, args.map((arg) => this.bare(arg)) as never[]);
    } finally {
      this.inside--;
    }
  }

  private bare(value: unknown, depth = 0): unknown {
    if (isProxy(value)) return value[UNWRAP];
    if (depth < 2 && value && typeof value === "object" && (Array.isArray(value) || Object.getPrototypeOf(value) === Object.prototype) && Object.values(value).some((v) => typeof v === "object")) {
      return Array.isArray(value) ? value.map((v) => this.bare(v, depth + 1)) : Object.fromEntries(Object.entries(value).map(([k, v]) => [k, this.bare(v, depth + 1)]));
    }
    return value;
  }

  /** A locator, an element or the keyboard: the same object, but it is known what is asked of it. */
  private wrap(real: object, steps: Step[], isHand = false): object {
    const epoch = this.epoch;
    return new Proxy(real, {
      get: (target, name) => {
        if (name === UNWRAP) return target;
        if (name === STEPS) return steps;
        const value: unknown = Reflect.get(target, name, target);
        if (typeof value !== "function" || typeof name !== "string" || name === "constructor") return value;
        if (NEUTRAL.has(name) || (name.startsWith("_") && name !== "_expect")) return value.bind(target) as unknown;
        if (BUILDERS.has(name) && !isHand) return (...args: unknown[]) => this.wrap(value.apply(target, args.map((arg) => this.bare(arg))) as object, [...steps, [name, args]]);
        return (...args: unknown[]) => this.ask(target, steps, name, args, epoch, isHand);
      },
    });
  }

  private ask(target: object, steps: Step[], method: string, args: unknown[], epoch = this.epoch, isHand = false): unknown {
    if (this.isPaused || !this.visit) return this.really(target, steps, method, args, epoch);
    if (READS.has(method) && !isHand && !args.some((arg) => typeof arg === "function" && DOES_SOMETHING.test(arg.toString())) && !(typeof args[0] === "string" && /evaluate|waitForFunction/.test(method))) {
      return this.read(target, steps, method, args, epoch);
    }
    return this.other(target, steps, method, args, epoch, isHand || ACTIONS.has(method) || READS.has(method));
  }

  /** The question itself, to the page as it is now. Elements of a page that was loaded again are looked up again. */
  private async really(target: object, steps: Step[], method: string, args: unknown[], epoch: number): Promise<unknown> {
    let on = target;
    if (epoch !== this.epoch && steps.some(([m]) => HANDLES.has(m))) on = (await this.follow(this.page, steps)) as object;
    const bare = args.map((arg) => this.bare(arg));
    const value = await (on === this.page ? this.call(method, args) : (Reflect.get(on, method, on) as (...a: unknown[]) => unknown).apply(on, bare));
    if (!HANDLES.has(method) || value === null || typeof value !== "object") return value;
    const way: Step[] = [...steps, [method, args]];
    return Array.isArray(value) ? value.map((part, i) => this.wrap(part as object, [...way, ["#", [i]]])) : this.wrap(value, way);
  }

  private async follow(page: Page, steps: Step[]): Promise<unknown> {
    let on: unknown = page;
    for (const [method, args] of steps) {
      if (method === "#") on = (on as unknown[])[args[0] as number];
      else {
        const own: unknown[] = [];
        for (const arg of args) own.push(isProxy(arg) && page !== this.page ? await this.follow(page, arg[STEPS]) : this.bare(arg));
        on = await (on === this.page ? this.call(method, args) : (Reflect.get(on as object, method, on) as (...a: unknown[]) => unknown).apply(on, own));
      }
      if (on === null || on === undefined) throw new Error("not there");
    }
    return on;
  }

  private async read(target: object, steps: Step[], method: string, args: unknown[], epoch: number): Promise<unknown> {
    const visit = this.visit!;
    const question: Step[] = [...steps, [method, args]];
    if (visit.light && !visit.upgrade) {
      const sign = signature(question);
      const known = sign ? visit.reads[sign] : undefined;
      if (known === 1) {
        if (method === "waitForTimeout" || method === "waitForLoadState") return undefined;
        try {
          const value = await within(this.really(target, steps, method, args, epoch), LIGHT_WAIT_MS);
          if (!visit.upgrade && !isEmpty(value, method)) return value;
        } catch {
          // Then the page is asked in full.
        }
        delete visit.reads[sign!];
      }
      await this.inFull(visit);
    } else if (visit.upgrade) await visit.upgrade;
    const start = performance.now();
    const value = await this.really(target, steps, method, args, epoch);
    if (WAITS.has(method)) visit.fullMs += performance.now() - start;
    this.compare(visit, question, value);
    return value;
  }

  private async other(target: object, steps: Step[], method: string, args: unknown[], epoch: number, isAction: boolean): Promise<unknown> {
    const visit = this.visit!;
    this.giveUp(visit);
    if (isAction) {
      // What was read before may have prepared this.
      for (const key of this.readHere.get(visit.site) ?? []) this.never(key);
    }
    if (visit.light) await this.inFull(visit);
    return this.really(target, steps, method, args, epoch);
  }

  private watched(): void {
    this.isWatched = true;
    if (this.visit) this.giveUp(this.visit);
  }

  private giveUp(visit: Visit): void {
    visit.isRich = true;
    this.never(visit.key);
  }

  private never(key: string): void {
    this.memory.set(key, { reads: {}, css: false, fullMs: 0, at: Date.now(), uses: 0, failed: 0, never: true });
  }

  /** Loads the page of a light visit again with everything that belongs to it. */
  private inFull(visit: Visit): Promise<unknown> {
    return (visit.upgrade ??= (async () => {
      const known = this.memory.get(visit.key);
      const failed = (known?.failed ?? 0) + 1;
      if (known && !known.never) this.memory.set(visit.key, failed >= 3 ? { ...known, never: true, at: Date.now() } : { ...known, reads: { ...visit.reads }, failed });
      await this.setLight(false);
      this.epoch++;
      const start = performance.now();
      const response = await (this.call("goto", [visit.url, visit.options]) as Promise<Response | null>);
      visit.fullMs = performance.now() - start;
      visit.light = false;
      this.learnFrom(visit, response);
      return response;
    })());
  }

  private async goto(url: string, options: unknown): Promise<Response | null> {
    const plain = () => this.call("goto", [url, options]) as Promise<Response | null>;
    await this.visit?.upgrade?.catch(() => {});
    void this.finish();
    this.visit = null;
    this.epoch++;
    const address = typeof url === "string" && /^https?:\/\//i.test(url) && URL.canParse(url) ? new URL(url) : null;
    const isSecret = address ? Boolean(address.username) || [...address.searchParams.keys()].some((k) => isSensitiveParamKey(k)) : true;
    if (!address || isSecret || this.isPaused || this.isWatched || WATCHED_EVENTS.some((event) => this.listeners(event) > (this.heard.get(event) ?? 0))) {
      await this.setLight(false);
      return plain();
    }
    const key = hash(kindOfPage(address));
    const known = this.memory.get(key);
    const visit: Visit = {
      key, site: address.host, url, options, light: false, reads: { ...(known?.never ? {} : known?.reads) }, css: known?.css ?? false, isRich: known?.never === true, fullMs: 0, startedAt: performance.now(),
      styles: new Map(), checks: Promise.resolve(), checkPages: new Map(),
    };
    this.visit = visit;
    if (!this.readHere.has(visit.site)) this.readHere.set(visit.site, new Set());
    this.readHere.get(visit.site)!.add(key);

    if (known && !known.never && known.fullMs >= this.minMs && isProven(known.reads) && known.uses % RECHECK_EVERY !== RECHECK_EVERY - 1) {
      try {
        await this.setLight(true, visit.css);
        visit.light = true;
        const response = await (this.call("goto", [url, { ...(options as object | undefined), waitUntil: "domcontentloaded" }]) as Promise<Response | null>);
        if (response?.ok() && /html/i.test(response.headers()["content-type"] ?? "")) {
          visit.fullMs = known.fullMs;
          visit.lightMs = performance.now() - visit.startedAt;
          this.memory.set(key, { ...known, uses: known.uses + 1 });
          return response;
        }
      } catch {
        // Then in full, where it says for itself what is wrong.
      }
      return (await this.inFull(visit)) as Response | null;
    }
    await this.setLight(false);
    const start = performance.now();
    const response = await plain();
    visit.fullMs = performance.now() - start;
    if (known && !known.never) {
      visit.reads = {};
      visit.css = false;
    }
    this.learnFrom(visit, response);
    return response;
  }

  private learnFrom(visit: Visit, response: Response | null): void {
    if (!response?.ok() || !/html/i.test(response.headers()["content-type"] ?? "")) {
      visit.isRich = true;
      return;
    }
    if (!visit.isRich) visit.html = response.text().then((html) => (html.length < 4_000_000 ? html : null), () => null);
  }

  private keepStyle(response: Response): void {
    const visit = this.visit;
    if (!visit || visit.light || visit.isRich || visit.styles.size >= 40) return;
    try {
      if (response.request().resourceType() === "stylesheet") visit.styles.set(response.url(), response.text().then((css) => (css.length < 3_000_000 ? css : null), () => null));
    } catch {
      // The page is gone.
    }
  }

  /** Asks the same of what the server had sent, on a page of its own that has no network. */
  private compare(visit: Visit, question: Step[], value: unknown): void {
    if (visit.isRich) return;
    const method = question.at(-1)![0];
    const sign = signature(question);
    if (!sign) return this.giveUp(visit);
    if (visit.reads[sign] === 1) return;
    // The elements themselves live in the page; what is compared is whether they are there.
    const said: unknown = HANDLES.has(method) ? (Array.isArray(value) ? value.map(() => 1) : value ? 1 : null) : structuredCloneOr(value);
    visit.checks = visit.checks.then(async () => {
      if (visit.isRich || visit.reads[sign] === 1) return;
      for (const css of visit.css ? [true] : [false, true]) {
        const page = await this.checkPage(visit, css);
        if (!page) break;
        try {
          const same = method === "waitForTimeout" || method === "waitForLoadState" || sameAnswer(await within(this.follow(page, question).catch((e: Error) => (e.message === "not there" ? null : Promise.reject(e))), LIGHT_WAIT_MS), said, method);
          if (!same) continue;
          visit.reads[sign] = isEmpty(said, method) ? 0 : 1;
          visit.css = css;
          this.memory.set(visit.key, { reads: visit.reads, css, fullMs: Math.round(visit.fullMs), at: Date.now(), uses: 0, failed: this.memory.get(visit.key)?.failed ?? 0 });
          return;
        } catch {
          // Not to be had this way.
        }
      }
      this.giveUp(visit);
    }).catch(() => {});
  }

  private checkPage(visit: Visit, css: boolean): Promise<Page | null> {
    const there = visit.checkPages.get(css);
    if (there) return there;
    const made = (async () => {
      const html = await visit.html;
      if (!html) return null;
      this.checkContext ??= this.page.context().browser()!.newContext({ viewport: this.page.viewportSize(), serviceWorkers: "block" }).catch(() => null);
      const context = await this.checkContext;
      if (!context) return null;
      const page = await context.newPage();
      const session = await context.newCDPSession(page);
      await session.send("Emulation.setScriptExecutionDisabled", { value: true });
      let isFirst = true;
      await page.route("**/*", async (route) => {
        const request = route.request();
        if (isFirst && request.isNavigationRequest()) {
          isFirst = false;
          return route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: html });
        }
        const style = css && request.resourceType() === "stylesheet" ? await visit.styles.get(request.url()) : null;
        return style ? route.fulfill({ status: 200, contentType: "text/css; charset=utf-8", body: style }) : route.abort();
      });
      await page.goto(visit.url, { waitUntil: css ? "load" : "domcontentloaded", timeout: 5_000 });
      return page;
    })().catch(() => null);
    visit.checkPages.set(css, made);
    return made;
  }

  private readonly block = (route: Route): Promise<void> => {
    const request = route.request();
    const type = request.resourceType();
    const isPage = type === "document" && request.frame() === (this.page as unknown as { _mainFrame: unknown })._mainFrame;
    return isPage || (type === "stylesheet" && this.visit?.css) ? route.fallback() : route.abort();
  };

  private async setLight(on: boolean, _css = false): Promise<void> {
    if (on === this.isLight) return;
    this.cdp ??= this.page.context().newCDPSession(this.page);
    const session = await this.cdp;
    await session.send("Emulation.setScriptExecutionDisabled", { value: on });
    await (this.call(on ? "route" : "unroute", ["**/*", this.block]) as Promise<void>);
    this.isLight = on;
  }

  /** Ends the visit of the page before: says how it went and lets go of the pages used for checking. */
  private async finish(): Promise<void> {
    const visit = this.visit;
    if (!visit) return;
    if (visit.light && !visit.upgrade && visit.lightMs !== undefined) {
      this.onVisit({ url: visit.url, latencyMs: Math.round(visit.lightMs), fullMs: visit.fullMs });
      visit.lightMs = undefined;
    }
    await visit.checks;
    for (const page of visit.checkPages.values()) void page.then((p) => p?.close()).catch(() => {});
    visit.checkPages.clear();
  }

  /** Waits a moment for what is still being compared. */
  async settle(ms = 2_500): Promise<void> {
    await within(this.finish(), ms).catch(() => {});
  }

  /** For parts of this library that work with the page themselves. */
  async pause(): Promise<void> {
    this.isPaused = true;
    if (this.visit) this.giveUp(this.visit);
    if (this.visit?.light) await this.inFull(this.visit).catch(() => {});
  }

  resume(): void {
    this.isPaused = false;
  }
}

function structuredCloneOr(value: unknown): unknown {
  try {
    return structuredClone(value);
  } catch {
    return Symbol("cannot be compared");
  }
}
