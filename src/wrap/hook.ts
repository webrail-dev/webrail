import { AsyncLocalStorage } from "node:async_hooks";
import dgram from "node:dgram";
import { channel } from "node:diagnostics_channel";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
import { execFileSync, spawn } from "node:child_process";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import type { APIRequestContext, APIResponse, Browser, BrowserContext, BrowserType, CDPSession, Cookie, Frame, Page, Request as PageRequest, Route, WebSocketRoute } from "playwright";
import { waitOutProofs } from "../engine/bound-sign-in.js";
import { seededTab, WrittenForVisit, type SeededTab } from "../engine/session-storage.js";
import { readings, spellings, standsIn, textsIn } from "./own-words.js";
import { loadPlaywrightOf, type HeardThere, type HookPlan, type HookReport } from "./plan.js";

/**
 * Loaded by node before the script of the person (`node --import`). The script stays as it is: when it asks Playwright
 * for a browser it is given the one in which the person is signed in, and what happens there is written down for `wrap`.
 */
const plan = JSON.parse(process.env.WEBRAIL_WRAP_PLAN ?? "{}") as HookPlan;
const report: HookReport = { launched: false, signedIn: false, sent: [], held: null };
const pages: Page[] = [];
let isTold = false;
/** The script may load the very Playwright that webrail loads. What webrail opens itself is not caught again. */
let isOpening = false;
/** What Playwright and webrail connect to by themselves is opened inside of this, and is not the script's. */
const notTheScript = new AsyncLocalStorage<true>();

/** What could change something, whoever sends it. It is written down before it leaves, for the script may be ended at any time. */
const isSending = (method: string): boolean => !/^(?:GET|HEAD|OPTIONS|CONNECT)$/i.test(method);
const lineOf = (method: string, url: string): string => `${method.toUpperCase()} ${url.split("?")[0]}`;
const note = (what: string): void => {
  const line = withoutTyped(what);
  if (report.sent.length >= 50 || report.sent.includes(line)) return;
  report.sent.push(line);
  save();
};

/** While a correction is tried: what the script was given to read, so that somebody can say whether it is the right thing. */
const read: string[] = [];
function readDown(value: unknown): void {
  try {
    const text = typeof value === "object" ? JSON.stringify(value) : String(value ?? "");
    if (/[\p{L}\p{N}]/u.test(text)) read.push(text.slice(0, 2000));
    if (read.length > 30) read.shift();
  } catch {
    // An element of the page is no text.
  }
}

/** The browser of the person goes home before the process ends, with whatever the sites have changed in its sign-ins. */
let goHome: (() => Promise<void>) | undefined;
let ending: Promise<never> | undefined;
const end = (code: number): Promise<never> =>
  (ending ??= (async (): Promise<never> => {
    save();
    await look().catch(() => {});
    await goHome?.().catch(() => {});
    return process.exit(code);
  })());
/** While a corrected script is tried the run ends at the moment of sending: that it came there is what was to be shown. */
const endHere = (line: string, says: string): Promise<never> => {
  report.held ??= withoutTyped(line);
  Object.assign(report, { says: withoutTyped(says).slice(0, 4000), read: [...read] });
  return end(0);
};
/** A way of sending on which nobody can look. */
const cannotSee = (): Promise<never> => {
  report.isUnseen = true;
  return end(0);
};
/** A request that the script makes itself, beside the pages. */
async function passes(method: string, url: string, body?: unknown): Promise<void> {
  const says = typeof body === "string" ? body : body && Object.getPrototypeOf(body) === Object.prototype ? JSON.stringify(body) : "";
  if (isSending(method) && staysHere(lineOf(method, url), `${url} ${says}`)) await ending;
}

/** Something is about to be sent. It is written down, or while a correction is tried it stays here and the run ends. */
function staysHere(line: string, says = line): boolean {
  // The run has ended before. This is said on the way out.
  if (report.held) return true;
  if (plan.hold) return void endHere(line, says), true;
  note(line);
  return false;
}
/** The same for what goes out below Playwright. */
const isHeldBack = (line: string, says?: string): boolean => !isOpening && !notTheScript.getStore() && staysHere(line, says);

/** A worker of the script and a program forked from it write here as well, each what it has seen. */
function save(): void {
  try {
    const others = JSON.parse(fs.readFileSync(plan.report, "utf8")) as HookReport;
    report.sent = [...new Set([...report.sent, ...others.sent])];
    report.held ??= others.held;
    if (others.isUnseen) report.isUnseen = true;
  } catch {
    // It is the first.
  }
  fs.writeFileSync(plan.report, JSON.stringify(report), { mode: 0o600 });
}

/** What was read, to find out afterwards which address gave the result. */
const heard: HeardThere = { read: [], typed: [] };
const MOST_READ = 60;
const LONGEST_READ = 2_000_000;
const coming = new Set<Promise<void>>();
const hasWords = (type: string | null | undefined): boolean => /json|html|text\/plain/i.test(type ?? "");
function hear(url: string, body?: () => Promise<string>): void {
  if (!plan.heard || isOpening || !/^https?:/.test(url)) return;
  let one = heard.read.find((r) => r.url === url);
  if (!one && heard.read.length < MOST_READ) heard.read.push((one = { url, body: "" }));
  if (!one || one.body || !body) return;
  const read = body().then((text) => void (text.length <= LONGEST_READ && (one.body = text)), () => {}).finally(() => coming.delete(read));
  coming.add(read);
}
const saveHeard = (): void => {
  if (plan.heard) fs.writeFileSync(plan.heard, JSON.stringify(heard), { mode: 0o600 });
};

const inTime = <T>(what: Promise<T>): Promise<T | null> => Promise.race([what, new Promise<null>((r) => setTimeout(() => r(null), 2000).unref())]).catch(() => null);

/** webrail itself looks at the page. What it looks for is no place that the script has named. */
let isLooking = false;
/** Code that the script runs in the page, or a program that reads the source of it, has places of its own. */
const LOOKS_BY_ITSELF = /\bevaluate|\$eval\b|querySelector|cheerio/;
/**
 * They stand in the script among all its other words. Which of them are about the page is asked of the page: what finds an
 * element there is such a place. Playwright looks in a world of its own, so the page does not see the words. It is asked before
 * the script leaves a page or closes it, and at the end.
 */
async function findOwnPlaces(page: Page): Promise<void> {
  if (!LOOKS_BY_ITSELF.test(sourceOfScript) || page.isClosed() || page.url() === "about:blank") return;
  const places = (report.places ??= []);
  const words = [...new Set(textsIn(sourceOfScript))].filter((w) => w.length <= 200 && /^[\w\s#.[\]="'():>~+*,^$|-]+$/.test(w) && /[a-z]/i.test(w) && !places.includes(w)).slice(0, 200);
  await Promise.all(words.map(async (w) => {
    const as = /^[\w-]+$/.test(w) ? `${/^[a-z]/i.test(w) ? `${w}, .${w}, #${w}, [${w}], ` : ""}[name="${w}"]` : w;
    if ((await page.locator(`css=${as}`).count().catch(() => 0)) > 0 && places.length < MOST_PLACES && !places.includes(w)) places.push(w);
  }));
}
/** So are the words of the script that the page shows, such as the name of a column that it looks for. */
function takeWords(shows: string): void {
  const places = (report.places ??= []);
  for (const w of new Set(textsIn(sourceOfScript).map((one) => one.trim()))) if (w.length > 2 && w.length <= 200 && places.length < MOST_PLACES && !places.includes(w) && standsIn(shows, w)) places.push(w);
}
const quietly = async <T>(what: () => Promise<T>): Promise<T> => {
  isLooking = true;
  try { return await what(); } finally { isLooking = false; }
};
/**
 * On the way through its pages a script waits a few seconds for this in all. One that goes through hundreds of large pages
 * would wait for minutes, and they are all of one kind. At the end the last page is looked at in any case.
 */
let leftForLooking = 2500;
async function onTheWay(what: () => Promise<unknown>): Promise<boolean> {
  if (leftForLooking <= 0) return false;
  const began = Date.now();
  await what().catch(() => {});
  leftForLooking -= Date.now() - began;
  return true;
}

/** What the last page showed. It is read before the browser goes away, for whoever has to correct the script. */
async function look(): Promise<void> {
  if (coming.size > 0) await Promise.race([Promise.all(coming), new Promise((r) => setTimeout(r, 1000).unref())]);
  if (isTold) return;
  isTold = true;
  const page = [...pages].reverse().find((p) => !p.isClosed());
  // One that does not answer any more says nothing else either, and the script has to come to its end.
  const title = page ? await quietly(() => inTime(page.title())) : null;
  if (page && title === null) report.page = { url: withoutTyped(page.url()), title: "", shows: "" };
  else if (page) {
    await quietly(() => inTime(findOwnPlaces(page)));
    isLooking = true;
    const shows = await Promise.race([page.locator("body").ariaSnapshot({ timeout: 4000 }), new Promise<string>((r) => setTimeout(() => r(""), 5000).unref())]).catch(() => "");
    // What somebody has typed into a field for passwords is shown by no browser, and by this neither.
    const unseen = shows ? await inTime(page.locator("input[type=password]").all().then((all) => Promise.all(all.map((one) => one.inputValue({ timeout: 1000 }))))) : [];
    report.page = { url: withoutTyped(page.url()), title: withoutTyped(title!), shows: unseen ? withoutTyped(withoutFields(unseen.filter(Boolean).reduce((s, v) => s.replaceAll(v, "(typed)"), shows))).slice(0, 12_000) : "" };
    takeWords(report.page.shows);
    isLooking = false;
  }
  save();
}

/** `page.request`, `context.request` and `request.newContext()` send without a page. */
const watched = new WeakSet<object>();
function watchRequests(api: APIRequestContext): void {
  if (watched.has(api)) return;
  watched.add(api);
  for (const verb of ["get", "post", "put", "patch", "delete", "fetch"] as const) {
    const send = (api[verb] as (...a: unknown[]) => Promise<APIResponse>).bind(api);
    (api as unknown as Record<string, unknown>)[verb] = async (to: string | { url(): string; method(): string }, o?: { method?: string }) => {
      const url = typeof to === "string" ? to : to.url();
      const method = verb === "fetch" ? (o?.method ?? (typeof to === "string" ? "GET" : to.method())) : verb;
      await passes(method, url, (o as { data?: unknown } | undefined)?.data);
      const answer = await notTheScript.run(true, () => send(to, o));
      if (/^get$/i.test(method) && answer.ok() && hasWords(answer.headers()["content-type"])) hear(answer.url(), () => answer.text());
      return answer;
    };
  }
}

/**
 * What a page sends before the script has pressed, written or run anything in it is sent for everybody who opens it, such
 * as the counting of visitors. It is no work of the script.
 */
const touched = new Set<Page>();
/** Something was touched before. What a page sends that goes away then is told of by nobody, and may be the work of the script. */
let isAnyTouched = false;
/** The script opens another page in them. What that one sends is again what everybody gets. */
const opens = new Set<Page>();
/**
 * What has left until now left before the touch, also when it is told of later. So the page is asked something first. It
 * tells everything in its order: what it has told of by the time it answers was there already.
 */
let askPage: ((f: Frame) => Promise<unknown>) | undefined;
async function touch(these: Page[]): Promise<void> {
  const answered = Promise.all(these.map((p) => askPage?.(p.mainFrame()).catch(() => {})));
  await Promise.race([answered, new Promise((r) => setTimeout(r, 500).unref())]);
  these.forEach((p) => touched.add(p));
  isAnyTouched = true;
}
const bodyOf = (r: PageRequest): string => r.postData() ?? "";
/** Whose a request is, is decided when it leaves. */
const isWorkOf = new WeakMap<PageRequest, boolean>();
function isWork(r: PageRequest): boolean {
  let is = isWorkOf.get(r);
  if (is === undefined) {
    try {
      is = touched.has(r.frame().page());
    } catch {
      // It belongs to no page that is known yet.
      is = isAnyTouched;
    }
    isWorkOf.set(r, is);
  }
  return is;
}
const ACTS = ["click", "dblclick", "tap", "fill", "clear", "type", "press", "pressSequentially", "check", "uncheck", "setChecked", "selectOption", "setInputFiles", "dispatchEvent", "dragTo", "dragAndDrop", "evaluate", "evaluateAll", "evaluateHandle", "$eval", "$$eval", "addScriptTag", "setContent", "insertText", "down", "up", "move", "wheel"];
const TYPES = ["fill", "type", "pressSequentially", "selectOption"];
/**
 * What the script has typed and nobody knows where it has it from: neither the script nor its arguments hold it, and it was
 * read on no page. A password from a variable of the computer is such a one. It is taken out of everything that is written
 * down here. What the script itself holds, `wrap` can see.
 */
const everTyped = new Set<string>();
/** Whatever it has typed, also what it holds itself. In a field of the page that is no word of the page. */
const inFields = new Set<string>();
const withoutFields = (shows: string): string =>
  shows.replace(/^(\s*- (?:textbox|searchbox|combobox|spinbutton)\b[^\n]*?: )(.+)$/gm, (all, field: string, value: string) => ([...inFields].some((v) => (v.length < 3 ? value === v : spellings(v).some((one) => value.includes(one)))) ? `${field}(typed)` : all));
const sourceOfScript = ((): string => { try { return fs.readFileSync(plan.script, "utf8"); } catch { return ""; } })();
const withoutTyped = (text: string): string => [...everTyped].filter((v) => !read.some((r) => r.includes(v))).flatMap(spellings).sort((a, b) => b.length - a.length).reduce((s, v) => s.replaceAll(v, "(typed)"), text);
/** Here a script gives no place, but what is run, sent or put into the page. */
const NO_PLACE = /^(?:evaluate|waitForFunction|set|add|dispatchEvent|press)/;
const MOST_PLACES = 400;
function placesIn(name: string, a: unknown[]): void {
  const places = (report.places ??= []);
  const value = TYPES.includes(name) ? a.filter((x) => typeof x === "string" || Array.isArray(x)).at(-1) : undefined;
  const collect = (v: unknown, depth: number): void => {
    if (v === value && value !== undefined) return;
    let word = v instanceof RegExp ? v.source : v;
    if (typeof word === "string") {
      // An address can carry a key behind its question mark, or a name and a password in front.
      if (/^\w+:\/\//.test(word)) for (const [, v] of (word as string).matchAll(/[?&#][^=&#]*=([^&#]+)/g)) readings(v!).forEach(noteTyped);
      if (/^\w+:\/\//.test(word)) word = word.replace(/[?#].*$/s, "").replace(/^(\w+:\/\/)[^/@]*@/, "$1");
      if (places.length < MOST_PLACES && (word as string).length < 1000 && !places.includes(word as string)) places.push(word as string);
    } else if (v !== null && typeof v === "object" && depth < 3 && (Array.isArray(v) || Object.getPrototypeOf(v) === Object.prototype)) for (const one of Object.values(v)) collect(one, depth + 1);
  };
  for (const one of /^\$\$?eval/.test(name) ? a.slice(0, 1) : a) collect(one, 0);
}
/** What stands behind the question marks of the addresses that the pages have given to the script. */
const ofTheSite = new Set<string>();
const SETTING = /[?&][^=&#?"'\\\s]+=([^&#"'\\\s<>]+)/g;
function notesAddresses(value: unknown): void {
  try {
    const text = typeof value === "string" ? value : value !== null && typeof value === "object" ? JSON.stringify(value) : "";
    if (text.length < 500_000 && text.includes("?")) for (const [, v] of text.matchAll(SETTING)) if (ofTheSite.size < 5000) readings(v!).forEach((one) => ofTheSite.add(one));
  } catch {
    // An element of the page is no text.
  }
}
function noteTyped(v: string): void {
  if (v.length > 2 && !ofTheSite.has(v) && !process.argv.includes(v) && !sourceOfScript.includes(v)) everTyped.add(v);
}
/** The value stands behind the place where it goes. */
function typed(a: unknown[]): void {
  const value = a.filter((x) => typeof x === "string" || Array.isArray(x)).at(-1);
  for (const v of [value].flat()) if (typeof v === "string" && v !== "") noteTyped(v), inFields.add(v);
  for (const v of [value].flat()) if (plan.heard && typeof v === "string" && v.trim() && heard.typed.length < 40 && !heard.typed.includes(v)) heard.typed.push(v);
}
const GIVES_AN_ELEMENT = ["$", "$$", "waitForSelector", "elementHandle", "elementHandles"];
const known = new WeakSet<object>();
/** Every object of its kind says from now on when it is used for something that could make the page send. */
function tellsOfTouching(thing: object): void {
  const kind = Object.getPrototypeOf(thing) as Record<string, (...a: unknown[]) => unknown>;
  if (known.has(kind)) return;
  known.add(kind);
  const evaluate = kind.evaluate;
  // Frames and what is found in them. A keyboard has no places.
  for (const name of typeof kind.locator === "function" ? Object.getOwnPropertyNames(kind) : []) {
    const go = Object.getOwnPropertyDescriptor(kind, name)?.value as ((...a: unknown[]) => unknown) | undefined;
    if (typeof go !== "function" || name === "constructor" || name.startsWith("_") || NO_PLACE.test(name)) continue;
    kind[name] = function (this: unknown, ...a: unknown[]) {
      if (!isOpening && !isLooking) placesIn(name, a);
      return go.apply(this, a);
    };
  }
  if (typeof kind.goto === "function" && evaluate) askPage = (f) => evaluate.call(f, "1") as Promise<unknown>;
  for (const name of [...ACTS, ...GIVES_AN_ELEMENT]) {
    const go = kind[name];
    if (typeof go !== "function") continue;
    kind[name] = GIVES_AN_ELEMENT.includes(name)
      ? async function (this: unknown, ...a: unknown[]) {
          const got = await go.apply(this, a);
          for (const one of [got].flat()) if (one) tellsOfTouching(one as object);
          return got;
        }
      : async function (this: unknown, ...a: unknown[]) {
          if (TYPES.includes(name)) typed(a);
          const these = pages.filter((p) => !p.isClosed() && !touched.has(p));
          if (these.length > 0) await touch(these);
          // It takes a moment until the run has ended, and in that the script would go on.
          if (ending) await ending;
          return go.apply(this, a);
        };
  }
  for (const name of Object.getOwnPropertyNames(kind)) {
    const go = Object.getOwnPropertyDescriptor(kind, name)?.value as ((...a: unknown[]) => unknown) | undefined;
    if (typeof go !== "function" || name === "constructor" || name.startsWith("_") || name === "goto") continue;
    kind[name] = function (this: unknown, ...a: unknown[]) {
      const got = go.apply(this, a);
      return got instanceof Promise && !isLooking ? got.then((value: unknown) => (plan.hold && readDown(value), notesAddresses(value), value)) : got;
    };
  }
  const open = kind.goto as Frame["goto"] | undefined;
  if (typeof open === "function")
    kind.goto = async function (this: Frame, ...a: unknown[]) {
      const page = this.page();
      if (this === page.mainFrame()) {
        if (!isOpening) await onTheWay(() => quietly(() => inTime(findOwnPlaces(page))));
        opens.add(page);
      }
      return open.apply(this, a as Parameters<Frame["goto"]>).finally(() => opens.delete(page));
    } as (...a: unknown[]) => unknown;
}
function follow(page: Page): void {
  // What the last one showed is read anew when another one comes.
  isTold = false;
  // It was opened by a press, or by the script, which then says where it goes.
  if (touched.size > 0) touched.add(page);
  pages.push(page);
  watchRoutes(page);
  if (plan.hold) holdSockets(page);
  watchSockets(page);
  page.on("framenavigated", (f) => {
    if (f === page.mainFrame() && opens.delete(page)) touched.delete(page);
  });
  const close = page.close.bind(page);
  page.close = async (o) => {
    // The script can have looked at it with words that nobody else has heard, and it may be its last one.
    const isLast = !pages.some((p) => p !== page && !p.isClosed());
    const at = page.url();
    const isSeen = page.isClosed() || (await onTheWay(() => (isLast ? look() : quietly(() => inTime(findOwnPlaces(page))))));
    // What an earlier page showed is not what this one did.
    if (isLast && !isSeen) {
      const shows = (await quietly(() => inTime(page.locator("body").innerText({ timeout: 1000 })))) ?? "";
      report.page = { url: withoutTyped(at), title: "", shows: withoutTyped(shows.slice(0, 12_000)) };
    }
    // This browser ends with its last page, and the one that the script has asked for does not.
    closing.add(page);
    if (endsWithItsPages.has(page.context()) && page.context().pages().every((p) => closing.has(p))) await notTheScript.run(true, () => page.context().newPage()).catch(() => {});
    await whileClosing(page, () => close(o));
  };
  for (const thing of [page.mainFrame(), page.locator("html"), page.keyboard, page.mouse, page.touchscreen]) tellsOfTouching(thing);
}

/**
 * A script can hold requests up itself (`page.route`) and let them go, and then nobody after it is asked. So what it lets
 * go is looked at there, with the method that the script gives it.
 */
type Handler = (route: Route, request: PageRequest) => unknown;
const watchedHandlers = new WeakMap<Handler, Handler>();
function watchRoutes(thing: Page | BrowserContext): void {
  const kind = Object.getPrototypeOf(thing) as { route: Page["route"]; unroute: Page["unroute"] };
  if (known.has(kind.route)) return;
  const { route: set, unroute: unset } = kind;
  const letGo = async (route: Route, o: { method?: string; url?: string } | undefined): Promise<void> => {
    const r = route.request();
    const line = lineOf(o?.method ?? r.method(), o?.url ?? r.url());
    if (!isSending(o?.method ?? r.method()) || !isWork(r) || !(plan.hold || o?.method) || !staysHere(line, `${line} ${bodyOf(r)}`)) return;
    await route.abort().catch(() => {});
    await ending;
  };
  kind.route = function (this: Page, at, handler, o) {
    const watched: Handler = watchedHandlers.get(handler as Handler) ?? ((route, request) => {
      for (const name of ["continue", "fetch"] as const) {
        const go = (route[name] as (o?: object) => Promise<unknown>).bind(route);
        (route as unknown as Record<string, unknown>)[name] = async (more?: { method?: string; url?: string }) => (await letGo(route, more), go(more));
      }
      return handler(route, request);
    });
    watchedHandlers.set(handler as Handler, watched);
    return set.call(this, at, watched, o);
  };
  kind.unroute = function (this: Page, at, handler) {
    return unset.call(this, at, handler && (watchedHandlers.get(handler as Handler) ?? handler));
  };
  known.add(kind.route);
}

/** A page can also talk on a connection that stays open. What it says there after it was touched is sending, like a request. */
const socketLine = (url: string): string => `WS ${url.split("?")[0]}`;
/** Those that go through `throughHere`, by address. */
const looked = new Map<string, number>();
function watchSockets(page: Page): void {
  page.on("websocket", (ws) => {
    if (!plan.hold) return void ws.on("framesent", () => touched.has(page) && note(socketLine(ws.url())));
    const n = looked.get(ws.url()) ?? 0;
    // A worker opens one of its own, for example.
    if (n === 0) return void cannotSee();
    looked.set(ws.url(), n - 1);
  });
}

/**
 * The browser as a whole shows every request to whoever asks, and has asked before a page was loaded: behind whatever the
 * script lets go, and also what a page sends while it goes away or is closed. Playwright announces the requests of pages
 * that stay, and lets those go without a word. While nothing may leave, this place decides about all, before they leave. In
 * a run that counts it only looks at what may come from a page that goes away, when the answer is there, and holds up none.
 */
const announced: PageRequest[] = [];
/** The announcement of a request can come a moment after it is shown. */
async function announcementOf(method: string, url: string, body: string): Promise<PageRequest | undefined> {
  for (let i = 0; ; i++) {
    const at = announced.findIndex((r) => r.method() === method && r.url() === url && bodyOf(r) === body);
    if (at >= 0 || i === 6) return announced.splice(at, at >= 0 ? 1 : 0)[0];
    await new Promise((later) => setTimeout(later, 10));
  }
}
const isShown = new Map<Browser, Promise<boolean>>();
const looking: CDPSession[] = [];
const showAll = (whole: CDPSession): Promise<unknown> => {
  const answered = { urlPattern: "*", requestStage: "Response" } as const;
  return whole.send("Fetch.enable", { patterns: plan.hold ? [{ urlPattern: "*" }] : [{ ...answered, resourceType: "Ping" }, { ...answered, resourceType: "Fetch" }] });
};
async function seeAll(browser: Browser): Promise<boolean> {
  try {
    // Only a Chromium can be asked.
    const whole = await browser.newBrowserCDPSession();
    whole.on("Fetch.requestPaused", async ({ requestId, request: r }) => {
      const letGo = (): Promise<unknown> => whole.send("Fetch.continueRequest", { requestId }).catch(() => {});
      if (!plan.hold) void letGo();
      let stays = false;
      if (isSending(r.method)) {
        const [line, body] = [lineOf(r.method, r.url), r.postData ?? ""];
        // Two that go to one address at the same time are told apart by what they say.
        const one = await announcementOf(r.method, r.url, body);
        // In a run that counts, one that was announced was looked at when it left.
        stays = (one ? plan.hold && isWork(one) : isAnyTouched) && staysHere(line, `${line} ${body}`);
      }
      if (stays) await whole.send("Fetch.failRequest", { requestId, errorReason: "Aborted" }).catch(() => {});
      else if (plan.hold) await letGo();
    });
    await showAll(whole);
    looking.push(whole);
    return true;
  } catch {
    return false;
  }
}
/** What a page still sends at its end is lost when somebody looks at it. So in a run that counts nobody does while something is closed. */
async function whileClosing(page: Page | null, close: () => Promise<void>): Promise<void> {
  // A browser does not always answer to this while something is closed.
  if (!plan.hold) await Promise.race([Promise.all(looking.map((l) => l.send("Fetch.disable").catch(() => {}))), new Promise((r) => setTimeout(r, 500).unref())]);
  try {
    await close();
    // While nothing may leave it is of interest that something would have, and that is shown a moment later.
    if (plan.hold && page && touched.has(page)) await new Promise((r) => setTimeout(r, 100));
  } finally {
    if (!plan.hold) for (const whole of looking) void showAll(whole).catch(() => {});
  }
}
/** The script can hold them up itself as well (`page.routeWebSocket`). Whoever lets a message go to the site is asked here. */
function throughHere(ws: WebSocketRoute): WebSocketRoute {
  const [connect, onMessage] = [ws.connectToServer.bind(ws), ws.onMessage.bind(ws)];
  let isTaken = false;
  ws.onMessage = (tell) => ((isTaken = true), onMessage(tell));
  ws.connectToServer = () => {
    looked.set(ws.url(), (looked.get(ws.url()) ?? 0) + 1);
    const site = connect();
    const send = site.send.bind(site);
    site.send = (message) => (isAnyTouched && staysHere(socketLine(ws.url()), message.toString()) ? undefined : send(message));
    if (!isTaken) onMessage((message) => site.send(message));
    return site;
  };
  return ws;
}
function holdSockets(thing: Page | BrowserContext): void {
  const kind = Object.getPrototypeOf(thing) as { routeWebSocket: Page["routeWebSocket"] };
  if (known.has(kind.routeWebSocket)) return;
  const set = kind.routeWebSocket;
  kind.routeWebSocket = function (this: Page, at, handler) {
    return set.call(this, at, (ws) => handler(throughHere(ws)) as unknown);
  };
  known.add(kind.routeWebSocket);
}

/** Every request that could change something is written down. While a corrected script is tried, none of them leaves. */
async function watch(context: BrowserContext): Promise<void> {
  if (plan.hold) {
    // An older Playwright has no way to hold such a connection up.
    if (typeof context.routeWebSocket !== "function") await cannotSee();
    holdSockets(context);
    await context.routeWebSocket(() => true, (ws) => void ws.connectToServer());
  }
  const close = context.close.bind(context);
  context.close = (o) => whileClosing(null, () => close(o));
  const browser = context.browser();
  if (browser && !isShown.has(browser)) isShown.set(browser, seeAll(browser));
  const isSeen = browser ? await isShown.get(browser)! : false;
  context.on("page", follow);
  context.pages().forEach(follow);
  watchRequests(context.request);
  watchRoutes(context);
  if (plan.heard)
    context.on("response", (r) => {
      const q = r.request();
      if (q.method() === "GET" && r.ok() && /^(?:document|xhr|fetch)$/.test(q.resourceType()) && hasWords(r.headers()["content-type"])) hear(r.url(), () => r.text());
    });
  context.on("request", (r) => {
    if (!isSending(r.method())) return;
    if (isSeen) announced.push(r);
    if (isWork(r) && !plan.hold) note(lineOf(r.method(), r.url()));
  });
  if (!plan.hold || isSeen) return;
  await context.route("**/*", async (route) => {
    const r = route.request();
    if (!isSending(r.method()) || !isWork(r) || !staysHere(lineOf(r.method(), r.url()), `${lineOf(r.method(), r.url())} ${bodyOf(r)}`)) return route.fallback();
    await route.abort().catch(() => {});
    await ending;
  });
}

function watchBrowser(browser: Browser): Browser {
  const newContext = browser.newContext.bind(browser);
  browser.newContext = async (c) => {
    const context = await newContext(c);
    await watch(context);
    return context;
  };
  browser.newPage = async (c) => (await browser.newContext(c)).newPage();
  const close = browser.close.bind(browser);
  browser.close = async (c) => {
    await look();
    await close(c);
  };
  return browser;
}

/** The person's browser as the context that a script opens for itself. */
function asOwn(context: BrowserContext, first: Page): BrowserContext {
  let isFirst = true;
  const newPage = async (): Promise<Page> => {
    if (!isFirst) return context.newPage();
    isFirst = false;
    return first;
  };
  return new Proxy(context, {
    get: (t, k) => (k === "newPage" ? newPage : k === "close" ? async () => {} : typeof t[k as never] === "function" ? (t[k as never] as (...a: unknown[]) => unknown).bind(t) : t[k as never]),
  });
}

/**
 * The browser of the person in the shape of the one that the script has asked for. It is opened with the first context,
 * for only then the script says what its pages are like: the address they begin with, their size, their language.
 */
function asBrowser(lent: Lent, asked: object | undefined, otherwise: () => Promise<Browser>): Browser {
  type Opened = Pick<Browser, "newContext" | "newPage" | "contexts" | "close" | "isConnected">;
  let now: Opened | undefined;
  let opening: Promise<Opened> | undefined;
  const open = (wanted?: object): Promise<Opened> =>
    (opening ??= (async () => {
      const mine = await openForThePerson(lent, { ...asked, ...wanted }).catch(notThere);
      if (!mine) return (now = await otherwise());
      await watch(mine.context);
      // A script that opens another one would be a stranger there again.
      const own = asOwn(mine.context, mine.page);
      let isOpen = true;
      return (now = {
        newContext: async () => own,
        newPage: () => own.newPage(),
        contexts: () => [own],
        isConnected: () => isOpen,
        close: async () => {
          await look();
          await mine.close();
          isOpen = false;
        },
      });
    })());
  let isLeft = false;
  const is: Partial<Record<keyof Browser, unknown>> = {
    newPage: async (c?: object) => (await open(c)).newPage(c),
    newContext: async (c?: object) => (await open(c)).newContext(c),
    contexts: () => now?.contexts() ?? [],
    isConnected: () => now?.isConnected() ?? !isLeft,
    version: () => "",
    on: () => is,
    once: () => is,
    close: async () => {
      await opening?.catch(() => {});
      if (!now && !isLeft) await lent.end();
      isLeft = true;
      await now?.close();
    },
  };
  return is as unknown as Browser;
}

/** The browser of the person, which ends when no page is open any more. */
const endsWithItsPages = new WeakSet<BrowserContext>();
/** Pages that the script is closing. It can close several at once. */
const closing = new WeakSet<Page>();

/** One question and its answer at a time, a line of JSON each. */
interface Lent {
  /** What the browser has to be opened with. */
  how: { dir: string; options: Record<string, unknown>; first: string[] };
  ask: (what?: object) => Promise<Record<string, unknown>>;
  /** Without waiting for anything, for the moment at which the process ends. */
  tellNow: (what: object) => void;
  end: () => Promise<void>;
}
async function lend(headless: boolean | undefined): Promise<Lent> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  // On its own feet, for it has work to do when the script has ended. Windows would end it together with the script.
  const program = notTheScript.run(true, () => spawn(process.execPath, [path.join(here, "lend.js"), plan.site!, headless === false ? "window" : "headless", ...(plan.hold ? ["trial"] : [])], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true, detached: true }));
  const answers = readline.createInterface({ input: program.stdout })[Symbol.asyncIterator]();
  const ended = new Promise<void>((r) => program.once("close", () => r()));
  let last: Promise<unknown> = Promise.resolve();
  const lent: Omit<Lent, "how"> = {
    ask: (what) => {
      const answer = last.catch(() => {}).then(async () => {
        if (what) program.stdin.write(`${JSON.stringify(what)}\n`);
        const said = JSON.parse((await answers.next()).value ?? '{"error":"it did not open"}') as Record<string, unknown>;
        if (said.error) throw new Error(String(said.error));
        return said;
      });
      last = answer;
      return answer;
    },
    tellNow: (what) => {
      const fd = (program.stdin as unknown as { _handle?: { fd: number } })._handle?.fd;
      const bytes = Buffer.from(`${JSON.stringify(what)}\n`);
      // On Windows a pipe has no number, and what is written to it is handed over at once.
      if (fd === undefined || fd < 0) return void program.stdin.write(bytes);
      for (let at = 0, tries = 0; at < bytes.length && tries < 200; tries++) {
        try {
          at += fs.writeSync(fd, bytes, at);
        } catch {
          wait(5);
        }
      }
    },
    end: () => (program.stdin.end(), ended),
  };
  try {
    return { ...lent, how: (await lent.ask()) as unknown as Lent["how"] };
  } catch (err) {
    await lent.end();
    throw err;
  }
}
/** What makes it the browser that the sites know. All else is as the script wants it. */
const ITS_OWN = ["headless", "channel", "executablePath", "chromiumSandbox", "args", "ignoreDefaultArgs", "ignoreAllDefaultArgs", "env", "proxy", "userAgent", "storageState"];
const saidBy = (wanted: object | undefined): object => Object.fromEntries(Object.entries(wanted ?? {}).filter(([name, value]) => value !== undefined && !ITS_OWN.includes(name)));
const wait = (ms: number): void => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
/** The program that this Chromium is, by the link that it leaves in its folder. */
function programIn(dir: string): number | null {
  try {
    const pid = Number(fs.readlinkSync(path.join(dir, "SingletonLock")).split("-").at(-1));
    return process.kill(pid, 0) ? pid : null;
  } catch {
    return null;
  }
}
/** One that has ended stays on the list of programs until this process has taken note of it, which it no longer does. */
function isRunning(pid: number): boolean {
  try {
    return !/Z/.test(execFileSync("ps", ["-o", "stat=", "-p", String(pid)], { encoding: "utf8" }));
  } catch {
    return false;
  }
}
/**
 * The browser in which the person is signed in. Another program of webrail (`lend.ts`) holds its lock, lends the sign-ins
 * that the browser has forgotten and takes them home, on the way as well. So the script can end at any moment.
 */
async function openForThePerson(lent: Lent, wanted: object | undefined): Promise<{ context: BrowserContext; page: Page; close: () => Promise<void> }> {
  const { dir, options: o, first } = lent.how;
  const { chromium } = await import("playwright");
  let context: BrowserContext;
  let page: Page;
  let seeds: Record<string, string> | undefined;
  /** The way to each tab. It goes beside Playwright's own ways, which count as something that the script does. */
  const ways = new Map<Page, Promise<{ cdp: CDPSession; tab: SeededTab }>>();
  // What the pages keep for this visit, where the sign-in stands there.
  let onNew = (): void => {};
  const written = new WrittenForVisit((origin) => Object.hasOwn(seeds ?? {}, origin), () => onNew());
  const wayTo = (p: Page): Promise<{ cdp: CDPSession; tab: SeededTab }> => {
    if (!ways.has(p)) ways.set(p, notTheScript.run(true, async () => { const cdp = await context.newCDPSession(p); await written.hear(cdp); return { cdp, tab: await seededTab(cdp, p.url()) }; }));
    return ways.get(p)!;
  };
  isOpening = true;
  try {
    const { executable_path: executablePath, chromium_sandbox: chromiumSandbox, ...more } = o;
    context = await notTheScript.run(true, () => chromium.launchPersistentContext(dir, { ...more, ...saidBy(wanted), chromiumSandbox, ...(executablePath ? { executablePath } : {}) } as object));
    page = context.pages()[0] ?? (await context.newPage());
    await waitOutProofs(context, page, dir);
    for (const url of first) await page.goto(url, { waitUntil: "commit", timeout: 5000 }).catch(() => {});
    const given = (await lent.ask({ cookies: await context.cookies() })) as { add: Cookie[]; tab?: Record<string, string> };
    if (given.add.length > 0) await context.addCookies(given.add);
    seeds = given.tab;
    if (seeds) await (await wayTo(page)).tab.give(seeds);
  } catch (err) {
    await context!?.close().catch(() => {});
    await lent.end();
    throw err;
  } finally {
    isOpening = false;
  }
  report.signedIn = true;
  /** Every tab is heard, also one that the site has opened, and what they have said until now has arrived. */
  const look = async (): Promise<void> => {
    if (!seeds) return;
    await Promise.race([Promise.all(context.pages().map((p) => wayTo(p).catch(() => {}))), new Promise<void>((r) => setTimeout(r, 1000).unref())]);
    await written.settle();
  };
  let cookies: Cookie[] | undefined;
  let isHome = false;
  /** Something else of webrail may have got a newer key from the site meanwhile. The script goes on with that one, unless the site has just given it one as well. */
  const takeIn = async (what: { cookies: Cookie[]; visits: unknown; isNewTab?: boolean }): Promise<{ tab?: typeof seeds }> => {
    const said = (await lent.ask(what).catch(() => ({}))) as { add?: Cookie[]; tab?: typeof seeds };
    if (said.add?.length && !isHome) {
      const valueIn = (all: Cookie[], c: Cookie) => all.find((x) => x.name === c.name && x.domain === c.domain && x.path === c.path)?.value;
      const now = await context.cookies().catch(() => what.cookies);
      const add = said.add.filter((c) => valueIn(now, c) === valueIn(what.cookies, c));
      if (add.length > 0) await context.addCookies(add).catch(() => {});
    }
    return said;
  };
  endsWithItsPages.add(context);
  // Each tab has a storage of its own, and the site may have given a new sign-in since the first one was opened. So a tab
  // gets the newest when it goes somewhere for the first time.
  const begins = (one: Page): void => {
    const go = one.goto.bind(one);
    one.goto = async (...to) => {
      const way = isHome ? null : await wayTo(one).catch(() => null);
      if (way?.tab.isNew()) {
        cookies = await context.cookies().catch(() => cookies);
        await look();
        const { tab } = await takeIn({ cookies: cookies ?? [], visits: written.list(), isNewTab: true });
        if (tab) await way.tab.give((seeds = tab)).catch(() => {});
      }
      return go(...to);
    };
  };
  if (seeds) {
    begins(page);
    const open = context.newPage.bind(context);
    context.newPage = async () => {
      const one = await open();
      if (isHome) return one;
      await wayTo(one).then(({ tab }) => tab.give(seeds!)).catch(() => {});
      begins(one);
      return one;
    };
  }
  // A sign-in can be given anew with every answer, and the script can be ended at any moment. What comes while this is told is told after it.
  let [isTelling, isMore] = [false, false];
  const tell = async (): Promise<void> => {
    isMore = true;
    if (isTelling) return;
    isTelling = true;
    while (isMore && !isHome) {
      isMore = false;
      cookies = await context.cookies().catch(() => cookies);
      await look();
      if (cookies && !isHome) await takeIn({ cookies, visits: written.list() });
      // Some pages write something down all the time.
      if (isMore) await new Promise<void>((r) => setTimeout(r, 100).unref());
    }
    isTelling = false;
  };
  context.on("response", (r) => void (/^(?:document|xhr|fetch)$/.test(r.request().resourceType()) && tell()));
  onNew = () => void tell();
  if (seeds) context.on("page", (p) => void wayTo(p).catch(() => {}));
  const close = context.close.bind(context);
  let going: Promise<void> | undefined;
  const go = async (): Promise<void> => {
    cookies = await context.cookies().catch(() => cookies);
    await look();
    isHome = true;
    if (cookies) await lent.ask({ cookies, visits: written.list(), end: true }).catch(() => {});
    await close();
    await lent.end();
  };
  goHome = () => (going ??= Promise.race([go(), new Promise<void>((r) => setTimeout(r, 15_000).unref())]));
  // Before Playwright, which ends the browser by force there. It writes down what it has only when it is asked to end.
  process.prependListener("exit", () => {
    if (isHome) return;
    const program = programIn(dir);
    // One that cannot be asked, as on Windows, writes nothing down any more. Then the lender sees to that.
    if (cookies) lent.tellNow({ cookies, visits: written.list(), end: true, isCut: !program });
    if (!program) return;
    process.kill(program, "SIGTERM");
    for (const until = Date.now() + 3000; isRunning(program) && Date.now() < until; ) wait(10);
  });
  return { context, page, close: goHome };
}

/** Where requests over HTTP go that were seen. Any other connection of the script talks in another way: to a mail server, a database. */
const overHttp = new Set<string>();
/** Such a request opens its connection inside of this. It can lead to a proxy, or to the number behind the name. */
const connectsFor = new AsyncLocalStorage<{ isWaiting: boolean }>();
/** Nobody can tell from outside what is said on another connection. So to open one counts as sending. */
const connect = net.Socket.prototype.connect as (...a: unknown[]) => net.Socket;
net.Socket.prototype.connect = function (this: net.Socket, ...a: unknown[]) {
  const [to, where] = (Array.isArray(a[0]) ? a[0] : a) as [unknown, unknown];
  const o = (to !== null && typeof to === "object" ? to : Number.isInteger(Number(to)) ? { port: to, host: where } : { path: to }) as { path?: string; port?: number; host?: unknown };
  const line = o.path && !o.port ? `UNIX ${o.path}` : `TCP ${typeof o.host === "string" ? o.host : "localhost"}:${o.port}`;
  // One that stays here never connects.
  if (!connectsFor.getStore()?.isWaiting && !overHttp.has(line) && isHeldBack(line)) return this;
  return connect.apply(this, a);
} as typeof net.Socket.prototype.connect;
const sendAlone = dgram.Socket.prototype.send as (...a: unknown[]) => void;
dgram.Socket.prototype.send = function (this: dgram.Socket, ...a: unknown[]) {
  // The message comes first, perhaps with the part of it that is meant, and then where it goes.
  const numbers = a.slice(1).filter((x) => typeof x === "number");
  const host = a.slice(1).find((x) => typeof x === "string") ?? "localhost";
  if (!isHeldBack(`UDP ${numbers.length > 0 ? `${host}:${numbers.at(-1)}` : "where it is connected to"}`)) sendAlone.apply(this, a);
} as typeof dgram.Socket.prototype.send;

// A script may also send without Playwright: axios, got and older ones through node itself, others through undici.
for (const [through, scheme] of [[http, "http:"], [https, "https:"]] as const) {
  const send = through.request as (...a: unknown[]) => http.ClientRequest;
  (through as unknown as Record<string, unknown>).request = (...a: unknown[]) => {
    const [to, more] = a;
    const named = typeof to === "string" ? new URL(to) : to instanceof URL ? to : null;
    const o = (named ? (typeof more === "object" ? more : {}) : to) as http.RequestOptions;
    const host = o.hostname ?? o.host ?? named?.hostname ?? "localhost";
    const place = String(o.path ?? (named ? named.pathname + named.search : "/"));
    const port = o.port ?? named?.port;
    const url = `${o.protocol ?? named?.protocol ?? scheme}//${host}${port ? `:${port}` : ""}${place}`;
    const full = /^https?:/.test(place) ? place : URL.canParse(url) ? new URL(url).href : url;
    // From a request like this one on it is no HTTP any more, and anything can be said.
    const isSocket = Object.keys(o.headers ?? {}).some((name) => /^upgrade$/i.test(name));
    const line = isSocket ? socketLine(full.replace(/^http/, "ws")) : lineOf(o.method ?? "GET", full);
    // One that stays here never gets a connection, and the script waits for its answer until the run ends.
    if ((isSocket || isSending(o.method ?? "GET")) && isHeldBack(line, full)) return send({ createConnection: () => new net.Socket() });
    if (!isSocket && /^get$/i.test(o.method ?? "GET")) hear(full);
    overHttp.add(`TCP ${host}:${port ?? (scheme === "https:" ? 443 : 80)}`);
    const request = { isWaiting: true };
    const asked = connectsFor.run(request, () => send(...a));
    return asked.once("socket", () => void (request.isWaiting = false));
  };
  // Node's own `get` does not go through the `request` that others see.
  (through as unknown as Record<string, unknown>).get = (...a: unknown[]) => {
    const asked = (through.request as (...a: unknown[]) => http.ClientRequest)(...a);
    asked.end();
    return asked;
  };
}
syncBuiltinESMExports();
channel("undici:request:create").subscribe((message) => {
  const { request: r } = message as { request: { method: string; origin: string | URL; path: string; upgrade?: unknown; aborted: boolean } };
  const full = new URL(r.path, String(r.origin)).href;
  const line = r.upgrade ? socketLine(full.replace(/^http/, "ws")) : lineOf(r.method, full);
  // Undici sends none that nobody waits for any more.
  if ((r.upgrade || isSending(r.method)) && isHeldBack(line, full)) r.aborted = true;
  else if (r.method === "GET" && !r.upgrade) hear(full);
});
channel("undici:client:beforeConnect").subscribe((message) => {
  const { connectParams: to } = message as { connectParams: { hostname: string; protocol: string; port: string } };
  overHttp.add(`TCP ${to.hostname}:${to.port || (to.protocol === "https:" ? 443 : 80)}`);
});
const plainFetch = globalThis.fetch;
globalThis.fetch = async (to, o) => {
  const asked = to instanceof Request ? to : null;
  const method = o?.method ?? asked?.method ?? "GET";
  await passes(method, asked?.url ?? String(to), o?.body);
  // It is looked at here, and not once more below.
  const answer = await notTheScript.run(true, () => plainFetch(to, o));
  if (plan.heard && /^get$/i.test(method) && answer.ok && hasWords(answer.headers.get("content-type"))) {
    const copy = answer.clone();
    hear(answer.url, () => copy.text());
  }
  return answer;
};

save();
const playwright = await loadPlaywrightOf(plan.script);
if (playwright) {
  for (const kind of [playwright.chromium, playwright.firefox, playwright.webkit]) {
    for (const name of ["launch", "launchPersistentContext", "connect", "connectOverCDP"] as const) {
      const go = (kind[name] as (...a: unknown[]) => Promise<Browser | BrowserContext>).bind(kind);
      (kind as unknown as Record<string, unknown>)[name] = (...a: unknown[]) => notTheScript.run(true, () => go(...a));
    }
    // One that runs already, with whatever is open in it.
    for (const name of ["connect", "connectOverCDP"] as const) {
      const join = (kind[name] as (...a: unknown[]) => Promise<Browser>).bind(kind);
      (kind as unknown as Record<string, unknown>)[name] = async (...a: unknown[]) => {
        const browser = await join(...a);
        if (isOpening) return browser;
        report.launched = true;
        for (const context of browser.contexts()) await watch(context);
        return watchBrowser(browser);
      };
    }
  }
  const newRequests = playwright.request.newContext.bind(playwright.request);
  playwright.request.newContext = async (o) => {
    const api = await newRequests(o);
    if (!isOpening) watchRequests(api);
    return api;
  };
  // The person is signed in in a Chromium. In the other browsers a script is a stranger, and what it sends is written down as well.
  for (const other of [playwright.firefox, playwright.webkit]) {
    const [open, openOwn] = [other.launch.bind(other), other.launchPersistentContext.bind(other)];
    other.launch = async (o) => ((report.launched = true), watchBrowser(await open(o)));
    other.launchPersistentContext = async (dir, o) => {
      report.launched = true;
      const context = await openOwn(dir, o);
      await watch(context);
      return context;
    };
  }
  const chromium = playwright.chromium as BrowserType & { launch: BrowserType["launch"] };
  const launch = chromium.launch.bind(chromium);
  const launchOwn = chromium.launchPersistentContext.bind(chromium);
  chromium.launch = async (o) => {
    if (isOpening) return launch(o);
    report.launched = true;
    const otherwise = async () => watchBrowser(await launch(o));
    const lent = await lendIfThere(o?.headless);
    return lent ? asBrowser(lent, o, otherwise) : otherwise();
  };
  chromium.launchPersistentContext = async (dir, o) => {
    if (isOpening) return launchOwn(dir, o);
    report.launched = true;
    const lent = await lendIfThere(o?.headless);
    const mine = lent && (await openForThePerson(lent, o).catch(notThere));
    if (!mine) {
      const context = await launchOwn(dir, o);
      await watch(context);
      return context;
    }
    const { context, close } = mine;
    await watch(context);
    context.close = async () => {
      await look();
      await close();
    };
    return context;
  };
}

/**
 * Better a script that is nobody there than one that does not run. But when a sign-in is saved and somebody else has the browser
 * just now, it would read what a stranger sees, and nobody would notice. The script's own second browser is no such case.
 */
const notThere = (err: Error): null => {
  report.notSignedIn = err.message;
  if (plan.inUse && !report.signedIn && err.message.startsWith("PROFILE_IN_USE")) throw new Error(plan.inUse);
  return null;
};
const lendIfThere = async (headless: boolean | undefined): Promise<Lent | null> => (plan.site ? lend(headless).catch(notThere) : null);

const fail = async (err: unknown): Promise<void> => {
  if (ending) return;
  const said = err instanceof Error ? (err.stack ?? err.message) : String(err);
  report.error = withoutTyped(said);
  process.stderr.write(`${said}\n`);
  await end(1);
};
process.on("uncaughtException", (err) => void fail(err));
process.on("unhandledRejection", (err) => void fail(err));
process.on("exit", () => (save(), saveHeard()));
