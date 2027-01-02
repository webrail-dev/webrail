import { spawn } from "node:child_process";
import type { APIRequestContext, APIResponse, ElementHandle, FrameLocator, Locator, Page } from "playwright";
import { finalizePlaywrightDownload, writeBinaryFileSafely, type BinaryDownloadOptions, type DownloadedFile, type PlaywrightDownloadLike } from "../engine/binary-download.js";
import { INSIDE } from "./inside.js";
import { nameOfControl } from "./right-record.js";

/**
 * The outer half of the box. The code that an agent wrote stands in a process without rights and can only
 * ask; here every wish is looked up in a list, carried out on the real page, and answered with plain data.
 * What is not on the lists does not exist for the code: no files, no programs, no cookies, no other browser.
 */

export interface BoxStep {
  /** What was done, such as "click" or "keyboard.press". */
  method: string;
  /** The control as the code named it. */
  target?: string;
  /** Values typed or chosen. */
  values?: string[];
  /** The control itself, for whoever has to look at it before it is touched. */
  locator?: Locator;
  /** The same where the code holds the element itself. */
  element?: ElementHandle;
  /** How long the code itself wants to wait for the control. */
  timeoutMs?: number;
  page: Page;
}

/** A request that the code makes itself, or that the page is about to make. */
export interface Asking {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | null;
}

export interface BoxOptions {
  /** The page, or how to get one. It is opened when the code first asks for it, so code that only fetches never starts a browser. */
  page: Page | (() => Promise<Page>);
  /** What `fetch` goes through while no page is open. */
  plainFetch?: () => Promise<APIRequestContext>;
  input: Record<string, string | number | boolean>;
  /** The control that is about to be pressed, for the function that reads whose it is. */
  pressed?: ElementHandle | null;
  timeoutMs?: number;
  /** Refuses an address that the code itself asks for. Where the page goes by itself is not its business. */
  /** `isLed`: a site has led there, and the code has not asked for it. */
  checkAddress?: (url: string, isLed?: boolean) => string | null | Promise<string | null>;
  /** Refuses to read or use a page that stands at this address, however it came there. */
  checkPlace?: (url: string) => string | null;
  /** Called before anything is pressed, typed or chosen. An error stops the run there. */
  beforeStep?: (step: BoxStep) => Promise<void>;
  afterStep?: (step: BoxStep) => Promise<void>;
  /** Why a request of the code itself that is sent like a change may not leave. Null when it may. */
  whyNotByFetch?: string | ((r: Pick<Asking, "method" | "url" | "body">) => string | null);
  /** Called before a request of the code itself leaves that is sent like a change. An error keeps it back. What comes back is told the answer. */
  beforeAsking?: (r: Asking, page: Page) => Promise<(status: number, text: string) => void>;
  /** The request that is about to leave, for the function that reads whose it is. */
  request?: Asking;
  /** Called before a script of the code runs in the page, which can press things as well. */
  beforeScript?: (page: Page, onlyWaits?: boolean, script?: { words: string; given: unknown[] }) => Promise<void>;
  /** Called before the code itself goes to another address. */
  beforeLeaving?: (page: Page) => Promise<void>;
  /** The files that the caller named, by input. */
  givenFiles?: Record<string, string>;
  downloads?: BinaryDownloadOptions;
  /** How often a site may lead on. */
  mostRedirects?: number;
  /** Why the code may not write a file. */
  noFiles?: string;
  signal?: AbortSignal;
  /** The code says itself when it changes something: `await send(() => save.click())`. */
  onSend?: (when: "begin" | "end", page: Page) => Promise<void>;
  /** Is given what the site sent when the code itself asked for an address to read. */
  heard?: (url: string, answer: APIResponse) => void;
}

export interface BoxResult {
  ok: boolean;
  value?: unknown;
  error?: string;
  errorName?: string;
  /** The line of the saved code at which it ended. */
  line?: number;
  logs: string[];
  steps: { method: string; target?: string }[];
  files: DownloadedFile[];
  ms: number;
  /** Whether the code asked for a page, so that a browser was needed. */
  usedPage: boolean;
  /** Addresses that did not answer a fetch with what was asked for. */
  refused: { url: string; status: number }[];
  /** Pages that came to a fetch with next to nothing to read: what stands there is made by scripts. */
  empty: string[];
}

type Data = null | string | number | boolean | Data[] | { [k: string]: Data };
type Kind = "Page" | "Frame" | "Response" | "Request" | "Download" | "Dialog" | "FileChooser" | "APIResponse" | "ElementHandle" | "JSHandle";

const words = (s: string): Set<string> => new Set(s.split(/\s+/).filter(Boolean));
const CHAIN = words("locator getByRole getByText getByLabel getByPlaceholder getByAltText getByTitle getByTestId filter first last nth and or frameLocator contentFrame owner describe");
const READS = words("count innerText textContent innerHTML allInnerTexts allTextContents inputValue getAttribute isVisible isHidden isEnabled isDisabled isChecked isEditable boundingBox waitFor evaluate evaluateAll ariaSnapshot scrollIntoViewIfNeeded elementHandle elementHandles screenshot");
const ACTS = words("click dblclick tap hover fill clear type press pressSequentially check uncheck setChecked selectOption selectText setInputFiles focus blur dragTo dispatchEvent");
/** What says at once what is there now, and does not wait for it. */
const ASKS_AT_ONCE = words("count allInnerTexts allTextContents isVisible isHidden evaluateAll elementHandles");
const LOOKS = words("title content waitForSelector waitForLoadState waitForURL waitForTimeout waitForFunction evaluate $ $$ $eval $$eval innerText textContent innerHTML inputValue getAttribute isVisible isHidden isEnabled isDisabled isChecked isEditable");
const ALLOWED: Record<Kind, Set<string>> = {
  Page: new Set([...LOOKS, ...ACTS, ...words("goto reload goBack goForward waitForResponse waitForRequest waitForEvent on once setDefaultTimeout setDefaultNavigationTimeout setViewportSize bringToFront close screenshot pdf ariaSnapshot opener keyboard.press keyboard.type keyboard.insertText keyboard.down keyboard.up mouse.click mouse.dblclick mouse.move mouse.down mouse.up mouse.wheel request.get request.post request.put request.patch request.delete request.fetch request.head context.newPage context.pages context.waitForEvent")]),
  Frame: new Set([...LOOKS, ...ACTS, ...words("goto waitForNavigation")]),
  Response: words("json text body finished allHeaders headerValue") as Set<string>,
  Request: words("allHeaders headerValue postDataJSON response") as Set<string>,
  Download: words("saveAs path failure cancel") as Set<string>,
  Dialog: words("accept dismiss") as Set<string>,
  FileChooser: words("setFiles") as Set<string>,
  APIResponse: words("json text body dispose") as Set<string>,
  ElementHandle: new Set([...[...READS].filter((x) => !/^(?:count|all|elementHandle|evaluateAll|waitFor$)/.test(x)), ...ACTS, ...words("$ $$ $eval $$eval waitForElementState waitForSelector contentFrame ownerFrame dispose")]),
  JSHandle: words("evaluate jsonValue dispose") as Set<string>,
};
ALLOWED.Page.add("waitForNavigation");
const EVENTS = words("download popup page response request requestfinished requestfailed dialog filechooser load domcontentloaded framenavigated close");
const MAX_ANSWER = 12_000_000;
/** As many as a browser follows. */
const MOST_REDIRECTS = 20;

/** `export default async function` is how the code is written; a plain script has to hand the function over. */
export function readyToRun(code: string): string {
  const starts = [...code.matchAll(/^[ \t]*export\s+default\s+/gm)];
  if (starts.length !== 1) throw new Error("the code has to have exactly one `export default async function ({ page, input, fetch, files }) { ... }`");
  if (/^[ \t]*(?:import\s*["'{*\w]|export\s+(?!default))/m.test(code)) throw new Error("the code cannot import or export anything else: page, input, fetch and files are handed to it");
  const at = starts[0]!;
  return `(() => { "use strict"; let made; ${code.slice(0, at.index)}made = ${code.slice(at.index! + at[0].length)}\n; return made; })()`;
}

const lower = (h: Record<string, string> = {}): Record<string, string> => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), String(v)]));
/** What Playwright makes of the three ways to give a request its body, as text that somebody can read. */
function bodyOf(o: { headers?: Record<string, string>; data?: unknown; form?: Record<string, unknown>; multipart?: Record<string, unknown> }): Pick<Asking, "headers" | "body"> {
  const headers = lower(o.headers);
  const kind = (type: string): Record<string, string> => ({ "content-type": type, ...headers });
  if (o.form) return { headers: kind("application/x-www-form-urlencoded"), body: new URLSearchParams(Object.entries(o.form).map(([k, v]) => [k, String(v)])).toString() };
  if (o.multipart) return { headers: kind("application/x-www-form-urlencoded"), body: new URLSearchParams(Object.entries(o.multipart).map(([k, v]) => [k, v !== null && typeof v === "object" ? `the file ${String((v as { name?: unknown }).name ?? "")}` : String(v)])).toString() };
  if (o.data === undefined || o.data === null) return { headers, body: null };
  if (Buffer.isBuffer(o.data)) return { headers, body: o.data.toString("latin1") };
  return typeof o.data === "string" ? { headers, body: o.data } : { headers: kind("application/json"), body: JSON.stringify(o.data) };
}

const kindOf = (v: unknown): Kind | null => {
  if (v === null || typeof v !== "object") return null;
  const has = (...k: string[]) => k.every((x) => typeof (v as Record<string, unknown>)[x] === "function");
  if (has("goto", "bringToFront")) return "Page";
  if (has("goto", "childFrames")) return "Frame";
  if (has("suggestedFilename", "saveAs")) return "Download";
  if (has("accept", "dismiss", "defaultValue")) return "Dialog";
  if (has("isMultiple", "setFiles")) return "FileChooser";
  if (has("finished", "status")) return "Response";
  if (has("isNavigationRequest")) return "Request";
  if (has("status", "body", "dispose")) return "APIResponse";
  if (has("asElement")) return (v as { asElement(): unknown }).asElement() ? "ElementHandle" : "JSHandle";
  return null;
};

function permissionFlags(): string[] {
  const [major = 0, minor = 0] = process.versions.node.split(".").map(Number);
  return [major > 23 || (major === 23 && minor >= 5) || (major === 22 && minor >= 13) ? "--permission" : "--experimental-permission"];
}

export async function runInBox(code: string, opts: BoxOptions): Promise<BoxResult> {
  const t0 = Date.now();
  const result: BoxResult = { ok: false, logs: [], steps: [], files: [], ms: 0, usedPage: false, refused: [], empty: [] };
  let ready: string;
  try {
    ready = readyToRun(code);
  } catch (err) {
    return { ...result, error: (err as Error).message, errorName: "SyntaxError" };
  }
  const child = spawn(process.execPath, [...permissionFlags(), "--disallow-code-generation-from-strings", "--no-warnings", "--max-old-space-size=256", "-e", INSIDE], {
    env: process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "" } : {},
    stdio: ["pipe", "pipe", "ignore"],
    windowsHide: true,
  });

  const things = new Map<number, unknown>();
  const ids = new Map<unknown, number>();
  let last = 1;
  const pages = new Set<Page>();
  const idOf = (v: unknown): number => {
    let id = ids.get(v);
    if (id === undefined) {
      id = ++last;
      ids.set(v, id);
      things.set(id, v);
    }
    return id;
  };
  let main: Page | undefined;
  let opening: Promise<Page> | undefined;
  const openPage = (): Promise<Page> =>
    (opening ??= (typeof opts.page === "function" ? opts.page() : Promise.resolve(opts.page)).then((p) => {
      result.usedPage = true;
      main = p;
      ids.set(p, 1);
      things.set(1, p);
      pages.add(p);
      return p;
    }));

  const isFar = (url: string): boolean => Boolean(opts.checkPlace?.(url));
  const requestNow = (r: import("playwright").Request): Data => ({ url: r.url(), method: r.method(), headers: isFar(r.url()) ? {} : r.headers(), postData: isFar(r.url()) ? null : (r.postData() ?? "").slice(0, 200_000) || null, resourceType: r.resourceType(), isNavigationRequest: r.isNavigationRequest() });
  const now = (v: unknown, kind: Kind): { [k: string]: Data } => {
    if (kind === "Page") {
      const p = v as Page;
      const frames = p.isClosed() ? [] : p.frames().slice(0, 60);
      return { url: p.url(), isClosed: p.isClosed(), viewportSize: p.viewportSize() as Data, frames: frames.map((f) => ({ $: "o", id: idOf(f), k: "Frame", s: { url: f.url(), name: f.name(), isDetached: f.isDetached(), page: idOf(p) } })) };
    }
    if (kind === "Frame") {
      const f = v as import("playwright").Frame;
      return { url: f.url(), name: f.name(), isDetached: f.isDetached(), page: idOf(f.page()) };
    }
    if (kind === "Response") {
      const r = v as import("playwright").Response;
      return { url: r.url(), status: r.status(), statusText: r.statusText(), ok: r.ok(), headers: isFar(r.url()) ? {} : r.headers(), request: { $: "o", id: idOf(r.request()), k: "Request", s: requestNow(r.request()) } };
    }
    if (kind === "Request") return requestNow(v as import("playwright").Request) as { [k: string]: Data };
    if (kind === "Download") return { url: (v as PlaywrightDownloadLike).url(), suggestedFilename: (v as PlaywrightDownloadLike).suggestedFilename() };
    if (kind === "Dialog") return { message: (v as import("playwright").Dialog).message(), type: (v as import("playwright").Dialog).type(), defaultValue: (v as import("playwright").Dialog).defaultValue() };
    if (kind === "FileChooser") return { isMultiple: (v as import("playwright").FileChooser).isMultiple() };
    if (kind === "APIResponse") {
      const r = v as import("playwright").APIResponse;
      return { url: r.url(), status: r.status(), statusText: r.statusText(), ok: r.ok(), headers: r.headers() };
    }
    return {};
  };

  const encode = (v: unknown, depth = 0): Data => {
    if (depth > 60) throw new Error("the value is too deep");
    if (v === undefined) return { $: "u" };
    if (v === null || typeof v === "string" || typeof v === "boolean") return v;
    if (typeof v === "number") return Number.isFinite(v) ? v : { $: "n", s: String(v) };
    if (typeof v === "bigint") return { $: "i", s: String(v) };
    if (typeof v !== "object") return { $: "u" };
    if (Buffer.isBuffer(v) || v instanceof Uint8Array) return { $: "b", s: Buffer.from(v).toString("base64") };
    if (v instanceof Date) return { $: "d", s: v.getTime() };
    if (v instanceof RegExp) return { $: "r", s: v.source, f: v.flags };
    if (v instanceof Error) return { $: "e", s: v.message };
    const kind = kindOf(v);
    if (kind) {
      if (kind === "Page") pages.add(v as Page);
      return { $: "o", id: idOf(v), k: kind, s: now(v, kind) };
    }
    if (Array.isArray(v)) return v.map((x) => encode(x, depth + 1));
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k === "$" ? "$$" : k, encode(x, depth + 1)]));
  };

  const calls = new Map<number, { ok: (v: unknown) => void; no: (e: Error) => void }>();
  let callNo = 0;
  const line = (o: unknown): void => {
    if (child.stdin.writable) child.stdin.write(`${JSON.stringify(o)}\n`);
  };
  const callBack = (id: number, args: unknown[]): Promise<unknown> =>
    new Promise((ok, no) => {
      const i = ++callNo;
      calls.set(i, { ok, no });
      line({ cb: id, i, a: args.map((x) => encode(x)) });
    });

  const chained = (base: number, chain: unknown): Locator => {
    let at = things.get(base) as Page | Locator | FrameLocator;
    if (!at || (kindOf(at) !== "Page" && kindOf(at) !== "Frame")) throw new Error("unknown page");
    if (!Array.isArray(chain) || chain.length === 0 || chain.length > 60) throw new Error("unknown locator");
    for (const [method, args] of chain as [string, Data[]][]) {
      if (!CHAIN.has(method)) throw new Error(`${method} is not part of a locator`);
      const f = (at as unknown as Record<string, unknown>)[method];
      if (typeof f !== "function") throw new Error(`${method} cannot be used at this place of a locator`);
      at = (f as (...a: unknown[]) => Locator).apply(at, args.map((x) => decode(x)));
    }
    return at as Locator;
  };
  const decode = (v: Data): unknown => {
    if (v === null || typeof v !== "object") return v;
    if (Array.isArray(v)) return v.map(decode);
    switch (v.$) {
      case undefined: return Object.fromEntries(Object.entries(v).map(([k, x]) => [k === "$$" ? "$" : k, decode(x)]));
      case "u": return undefined;
      case "n": return Number(v.s);
      case "i": return BigInt(String(v.s));
      case "d": return new Date(Number(v.s));
      case "r": return new RegExp(String(v.s), String(v.f));
      case "b": return Buffer.from(String(v.s), "base64");
      case "e": return new Error(String(v.s));
      case "f": {
        // It is meant for the page and runs there. Here it stays text: Playwright only asks what it looks like.
        const text = String(v.s);
        const f = () => undefined;
        f.toString = () => text;
        return f;
      }
      case "c": { const id = Number(v.id); return (...a: unknown[]) => callBack(id, a); }
      case "l": return chained(Number(v.base), v.chain);
      case "o": { const o = things.get(Number(v.id)); if (!o) throw new Error("this no longer exists"); return o; }
      case "g": {
        const file = Object.hasOwn(opts.givenFiles ?? {}, String(v.s)) ? opts.givenFiles![String(v.s)] : undefined;
        if (!file) throw new Error(`no file was given for "${String(v.s)}"`);
        return file;
      }
    }
    throw new Error("unknown value");
  };

  const told = (v: Data | undefined): string => {
    if (!v || typeof v !== "object" || Array.isArray(v)) return JSON.stringify(v) ?? "";
    if (v.$ === "r") return `/${String(v.s)}/${String(v.f)}`;
    if (v.$ === "l") return (v.chain as [string, Data[]][]).map(([m, a]) => `${m}(${a.map(told).join(", ")})`).join(".");
    if (v.$ !== undefined) return "";
    return `{ ${Object.entries(v).map(([k, x]) => `${k}: ${told(x)}`).join(", ")} }`;
  };

  /** Files are read and written only through `files`, so a path among the options is a mistake or worse. */
  const withoutPaths = (args: unknown[]): unknown[] => {
    for (const a of args) if (a !== null && typeof a === "object" && !Array.isArray(a) && Object.getPrototypeOf(a) === Object.prototype) for (const k of ["path", "videosPath", "tracesDir"]) if (k in a) throw new Error("the code cannot name a path on this computer. Use files.save(download or bytes, name) and files.given(input)");
    return args;
  };
  const filesOnly = (raw: Data): void => {
    const one = (x: Data): boolean => x !== null && typeof x === "object" && !Array.isArray(x) && (x.$ === "g" || (x.$ === undefined && "buffer" in x));
    if (!(Array.isArray(raw) ? raw.every(one) : one(raw))) throw new Error("only files.given(input) or { name, mimeType, buffer } can be attached, not a path on this computer");
  };
  const mayAsk = async (url: string, isLed = false): Promise<void> => {
    if (!/^https?:\/\//i.test(url)) throw new Error(`only web addresses can be opened, not ${url.slice(0, 80)}`);
    const no = await opts.checkAddress?.(url, isLed);
    if (no) throw new Error(no);
  };
  type Sent = NonNullable<Parameters<APIRequestContext["fetch"]>[1]>;
  /** Where a site leads on to is another address, and is asked about before anything goes there. */
  const askThere = async (through: APIRequestContext, url: string, first: Sent): Promise<APIResponse> => {
    const { failOnStatusCode, ...o } = first;
    let sent: Sent = o;
    for (let at = url, hops = 0; ; hops++) {
      const r = await through.fetch(at, { ...sent, maxRedirects: 0 });
      const to = r.status() >= 300 && r.status() < 400 && first.maxRedirects !== 0 ? r.headers()["location"] : undefined;
      if (!to) {
        if (failOnStatusCode && !r.ok()) throw new Error(`${r.status()} ${r.statusText()}`);
        return r;
      }
      if (hops >= (first.maxRedirects ?? opts.mostRedirects ?? MOST_REDIRECTS)) throw new Error(`${url.slice(0, 200)} leads on too often`);
      const next = new URL(to, at);
      await mayAsk(next.href, true);
      const { params: _p, ...rest } = sent;
      const method = (sent.method ?? "GET").toUpperCase();
      const isAskedAnew = (r.status() === 303 && method !== "HEAD") || (r.status() < 303 && method === "POST");
      const { data: _d, form: _f, multipart: _m, ...bare } = rest;
      const gone = [...(isAskedAnew ? ["content-type", "content-length"] : []), ...(next.origin === new URL(at).origin ? [] : ["authorization", "cookie"])];
      sent = { ...(isAskedAnew ? { ...bare, method: "GET" } : rest), ...(sent.headers ? { headers: Object.fromEntries(Object.entries(sent.headers).filter(([k]) => !gone.includes(k.toLowerCase()))) } : {}) };
      at = next.href;
    }
  };
  const mayLeave = (r: Pick<Asking, "method" | "url" | "body">): void => {
    const why = typeof opts.whyNotByFetch === "function" ? opts.whyNotByFetch(r) : opts.whyNotByFetch;
    if (why) throw new Error(why);
  };
  const mayUse = (...at: string[]): void => {
    for (const url of at) {
      const no = opts.checkPlace?.(url);
      if (no) throw new Error(no);
    }
  };
  /** How often a page has gone to a place that is not to be read. Something that was read meanwhile may come from there. */
  const away = new Map<Page, number>();
  const follow = (page: Page): void => {
    if (!opts.checkPlace || away.has(page)) return;
    away.set(page, 0);
    page.on("framenavigated", (f) => void (f === page.mainFrame() && opts.checkPlace!(f.url()) && away.set(page, away.get(page)! + 1)));
  };
  /** A company's sign-in passes by and leads back. Until it has, nobody reads or presses anything. */
  const PASSES_WITHIN_MS = 10_000;
  const isBack = async (page: Page, until = Date.now() + PASSES_WITHIN_MS): Promise<void> => {
    if (!opts.checkPlace) return;
    follow(page);
    while (!page.isClosed() && opts.checkPlace(page.url()) && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
    mayUse(page.url());
  };
  const readHere = async <T>(page: Page, go: () => Promise<T>): Promise<T> => {
    if (!opts.checkPlace) return go();
    for (const until = Date.now() + PASSES_WITHIN_MS; ; ) {
      await isBack(page, until);
      const before = away.get(page);
      const v = await go().then((x) => ({ x }), (err: unknown) => ({ err }));
      if (away.get(page) === before || page.isClosed()) {
        if ("err" in v) throw v.err;
        return v.x;
      }
    }
  };
  /** A frame of another place may stand inside of a page. What waits for something waits here as well; what only asks whether it is there does not. */
  const isOwnFrame = async (locator: Locator, base: number, chain: unknown, atOnce: boolean): Promise<void> => {
    if (!opts.checkPlace) return;
    const from = things.get(base);
    if (kindOf(from) === "Frame") mayUse((from as import("playwright").Frame).url());
    if (!locator.page().frames().some((f) => opts.checkPlace!(f.url()))) return;
    const parts = chain as [string, Data[]][];
    const isInFrame = parts.some(([m]) => m === "frameLocator" || m === "contentFrame");
    if (!isInFrame) return;
    if (!atOnce) {
      const frame = await (await locator.first().elementHandle())?.ownerFrame();
      return void (frame && mayUse(frame.url()));
    }
    for (const [i, [m]] of parts.entries()) {
      if (m !== "frameLocator" && m !== "contentFrame") continue;
      for (const el of await (chained(base, parts.slice(0, i + 1)) as unknown as FrameLocator).owner().elementHandles()) {
        const frame = await el.contentFrame();
        if (frame) mayUse(frame.url());
      }
    }
  };
  /** What says nothing about what stands on the page, and what leads away from it. */
  const NO_LOOK = /^(?:goto|url|close|isClosed|goBack|goForward|waitForURL|waitForLoadState|waitForNavigation|waitForTimeout|waitForEvent|waitForResponse|waitForRequest|set\w+Timeout|on|once|request\..*|context\..*)$/;
  const absolute = (url: string, page?: Page): string => { try { return new URL(url, page?.url()).href; } catch { return url; } };
  const downloads = (name?: unknown): BinaryDownloadOptions => ({ ...opts.downloads, ...(typeof name === "string" && name.trim() ? { filenameHint: name.split(/[\\/]/).at(-1)! } : {}) });
  const kept = (f: DownloadedFile): Data => { result.files.push(f); return { file: f.savedPath, name: f.filename, bytes: f.bytes, type: f.contentType }; };
  const keepDownload = async (d: PlaywrightDownloadLike, name?: unknown): Promise<Data> => kept(await finalizePlaywrightDownload(d, {}, downloads(name)));

  /** What a script is called by: its own words, what it is given, and what it is run on. */
  const scriptIn = ([script, ...given]: unknown[], on = ""): { words: string; given: unknown[] } => ({ words: [on, String(script)].filter(Boolean).join(" "), given });
  const act = async (page: Page, method: string, target: string | undefined, raw: Data[], locator: Locator | undefined, go: () => Promise<unknown>, element?: ElementHandle): Promise<unknown> => {
    const values = raw.flatMap((x) => (typeof x === "string" || typeof x === "number" ? [String(x)] : Array.isArray(x) ? x.filter((y): y is string => typeof y === "string") : []));
    const last = raw.at(-1);
    const wait = last !== null && typeof last === "object" && !Array.isArray(last) && typeof last.timeout === "number" ? last.timeout : undefined;
    const step: BoxStep = { method, ...(target ? { target } : {}), ...(values.length > 0 ? { values } : {}), ...(locator ? { locator } : {}), ...(element ? { element } : {}), ...(wait !== undefined ? { timeoutMs: wait } : {}), page };
    result.steps.push({ method, ...(target ? { target } : {}) });
    await opts.beforeStep?.(step);
    const v = await go();
    await opts.afterStep?.(step);
    return v;
  };

  const ask = async (m: { t: Data; m: string; a: Data[] }): Promise<unknown> => {
    const target = m.t as { $: string; id?: number; base?: number; chain?: Data };
    const method = String(m.m);
    if (target.$ === "l" || target.id === 1) await openPage();
    if (target.$ === "l") {
      if (!READS.has(method) && !ACTS.has(method)) throw new Error(`locator.${method} is not available in the box`);
      const locator = chained(Number(target.base), target.chain);
      const page = locator.page();
      await isBack(page);
      // Nobody can wait for an element that is to be gone.
      const atOnce = ASKS_AT_ONCE.has(method) || (method === "waitFor" && /"(?:hidden|detached)"/.test(JSON.stringify(m.a)));
      const isOwn = () => isOwnFrame(locator, Number(target.base), target.chain, atOnce);
      await isOwn();
      if (method === "setInputFiles") filesOnly(m.a[0] ?? null);
      const args = withoutPaths(m.a.map(decode));
      const go = () => (locator as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>)[method]!(...args);
      if (method.startsWith("evaluate")) await opts.beforeScript?.(locator.page(), false, scriptIn(args, told(m.t)));
      if (!ACTS.has(method)) {
        const v = await readHere(page, go);
        // Another place may have come into the frame meanwhile.
        if (atOnce) await isOwn();
        return v;
      }
      return act(page, method, told(m.t), m.a, locator, go);
    }
    if (target.id === 0) {
      if (method === "beginSending" || method === "endSending") {
        await opts.onSend?.(method === "beginSending" ? "begin" : "end", await openPage());
        return undefined;
      }
      if (method === "saveFile") {
        if (opts.noFiles) throw new Error(opts.noFiles);
        const [what, name] = [decode(m.a[0] ?? null), decode(m.a[1] ?? null)];
        if (kindOf(what) === "Download") mayUse((what as PlaywrightDownloadLike).url());
        if (kindOf(what) === "Download") return keepDownload(what as PlaywrightDownloadLike, name);
        const bytes = Buffer.isBuffer(what) ? what : typeof what === "string" ? Buffer.from(what) : null;
        if (!bytes) throw new Error("files.save takes a download, bytes or text");
        return kept(writeBinaryFileSafely(bytes, { url: main?.url() ?? "", source: "playwright_response" } as Parameters<typeof writeBinaryFileSafely>[1], downloads(name)));
      }
      if (method === "fetch") {
        const [url, o] = m.a.map(decode) as [string, { method: string; headers: Record<string, string>; body?: string | Buffer; redirect?: string }];
        const full = absolute(url, main);
        await mayAsk(full);
        const isRead = /^(?:GET|HEAD)$/i.test(o.method);
        if (!isRead) mayLeave({ method: o.method.toUpperCase(), url: full, body: o.body === undefined ? null : typeof o.body === "string" ? o.body : o.body.toString("latin1") });
        const told = isRead || !opts.beforeAsking ? null : await opts.beforeAsking({ method: o.method.toUpperCase(), url: full, headers: lower(o.headers), body: o.body === undefined ? null : typeof o.body === "string" ? o.body : o.body.toString("latin1") }, await openPage());
        // Once a page is open its cookies belong to every request, as in a browser.
        const through = main ? main.context().request : await (opts.plainFetch ?? (async () => (await openPage()).context().request))();
        const r = await askThere(through, full, { method: o.method, headers: o.headers, ...(o.body !== undefined ? { data: o.body } : {}), ...(o.redirect === "manual" ? { maxRedirects: 0 } : {}) });
        told?.(r.status(), await r.text().catch(() => ""));
        mayUse(r.url());
        if (!r.ok() && result.refused.length < 5) result.refused.push({ url: full.slice(0, 300), status: r.status() });
        if (r.ok() && isRead) opts.heard?.(full, r);
        if (r.ok() && result.empty.length < 5 && /html/.test(r.headers()["content-type"] ?? "")) {
          const shown = (await r.text().catch(() => "")).replace(/<(script|style|head)\b[^>]*>[^]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
          if (shown.length < 400) result.empty.push(full.slice(0, 300));
        }
        return { id: idOf(r), ok: r.ok(), status: r.status(), statusText: r.statusText(), url: r.url(), headers: r.headers() };
      }
      throw new Error("unknown wish");
    }
    const thing = things.get(Number(target.id));
    const kind = kindOf(thing);
    if (!thing || !kind) throw new Error("this no longer exists");
    if (!ALLOWED[kind].has(method)) throw new Error(`${kind.toLowerCase()}.${method} is not available in the box`);
    if (kind === "Page" || kind === "Frame") {
      const page = kind === "Page" ? (thing as Page) : (thing as import("playwright").Frame).page();
      follow(page);
      if (!NO_LOOK.test(method)) {
        await isBack(page);
        mayUse((thing as Page).url());
      }
      if (method === "goto") {
        const full = absolute(String(decode(m.a[0] ?? null)), page);
        await mayAsk(full);
        await opts.beforeLeaving?.(page);
        return (thing as Page).goto(full, decode(m.a[1] ?? null) as object | undefined ?? undefined);
      }
      if (method.startsWith("request.")) {
        const full = absolute(String(decode(m.a[0] ?? null)), page);
        await mayAsk(full);
        const verb = method.slice(8) as "get";
        const o = (decode(m.a[1] ?? null) ?? {}) as { method?: string; headers?: Record<string, string>; data?: unknown; form?: Record<string, unknown>; multipart?: Record<string, unknown> };
        const wish = (o.method ?? (verb === ("fetch" as string) ? "GET" : verb)).toUpperCase();
        const isRead = wish === "GET" || wish === "HEAD";
        if (!isRead) mayLeave({ method: wish, url: full, body: bodyOf(o).body });
        const told = isRead || !opts.beforeAsking ? null : await opts.beforeAsking({ method: wish, url: full, ...bodyOf(o) }, page);
        const r = await askThere(page.context().request, full, { ...(o as Sent), method: wish });
        told?.(r.status(), await r.text().catch(() => ""));
        mayUse(r.url());
        return r;
      }
      if (method === "context.newPage") return page.context().newPage();
      if (method === "context.pages") return page.context().pages();
      if (method === "on" || method === "once") {
        const name = String(m.a[0]);
        if (!EVENTS.has(name)) throw new Error(`the event ${name} is not available in the box`);
        const f = decode(m.a[1] ?? null) as (v: unknown) => Promise<unknown>;
        (page as unknown as Record<string, (n: string, f: (v: unknown) => void) => void>)[method]!(name, (v) => void f(v).catch(() => {}));
        return undefined;
      }
      if ((method === "waitForEvent" || method === "context.waitForEvent") && !EVENTS.has(String(m.a[0]))) throw new Error(`the event ${String(m.a[0])} is not available in the box`);
      if (method === "setInputFiles") filesOnly(m.a[1] ?? null);
      const [part, name] = method.includes(".") ? (method.split(".") as [string, string]) : ["", method];
      const on = (part === "context" ? page.context() : part ? (page as unknown as Record<string, unknown>)[part] : thing) as Record<string, (...a: unknown[]) => Promise<unknown>>;
      const args = withoutPaths(m.a.map(decode));
      const go = () => on[name]!(...args);
      if (/evaluate|eval$|^waitForFunction$/.test(method)) await opts.beforeScript?.(page, method === "waitForFunction", scriptIn(args));
      if (part === "keyboard" || part === "mouse") return act(page, method, undefined, m.a, undefined, go);
      if (!ACTS.has(method)) return NO_LOOK.test(method) ? go() : readHere(page, go);
      const selector = String(decode(m.a[0] ?? null));
      return act(page, method, `locator(${JSON.stringify(selector)})`, m.a.slice(1), (thing as Page).locator(selector).first(), go);
    }
    if (kind === "Download" && (method === "saveAs" || method === "path")) {
      const f = (await keepDownload(thing as PlaywrightDownloadLike, method === "saveAs" ? decode(m.a[0] ?? null) : undefined)) as { file: string };
      return f.file;
    }
    if (main && (kind === "ElementHandle" || kind === "JSHandle" || kind === "FileChooser")) await isBack(main);
    if (kind === "Response" || kind === "Request" || kind === "Download") mayUse((thing as { url(): string }).url());
    if ((kind === "FileChooser" && method === "setFiles") || method === "setInputFiles") filesOnly(m.a[0] ?? null);
    const args = withoutPaths(m.a.map(decode));
    const go = () => (thing as Record<string, (...a: unknown[]) => Promise<unknown>>)[method]!(...args);
    if (kind === "FileChooser" || (kind === "ElementHandle" && ACTS.has(method))) return act(main!, method, kind, m.a, undefined, go, kind === "ElementHandle" ? (thing as ElementHandle) : undefined);
    if (main && ((kind === "ElementHandle" || kind === "JSHandle") && /evaluate|eval$/.test(method) || (kind === "Dialog" && method === "accept"))) await opts.beforeScript?.(main, false, kind === "Dialog" ? undefined : scriptIn(args, await (thing as ElementHandle).evaluate(nameOfControl).then((c) => c.said, () => kind)));
    return go();
  };

  const state = (): Data => {
    const s: { [k: string]: Data } = {};
    for (const p of pages) s[String(idOf(p))] = now(p, "Page");
    return s;
  };

  return new Promise<BoxResult>((finish) => {
    let isOver = false;
    const over = (r: Partial<BoxResult>): void => {
      if (isOver) return;
      isOver = true;
      clearTimeout(limit);
      opts.signal?.removeEventListener("abort", stop);
      for (const c of calls.values()) c.no(new Error("the run is over"));
      child.kill("SIGKILL");
      finish({ ...result, ...r, ms: Date.now() - t0 });
    };
    const stop = (): void => over({ ok: false, error: "stopped", errorName: "Stopped" });
    const timeoutMs = Math.min(Math.max(opts.timeoutMs ?? 90_000, 1000), 300_000);
    const limit = setTimeout(() => over({ ok: false, error: `no result within ${Math.round(timeoutMs / 1000)} seconds`, errorName: "TimeoutError" }), timeoutMs);
    opts.signal?.addEventListener("abort", stop, { once: true });
    child.on("error", (e) => over({ ok: false, error: `the box could not be started: ${e.message}`, errorName: "BoxError" }));
    child.on("close", () => over({ ok: false, error: "the code ended without a result", errorName: "BoxError" }));
    child.stdin.on("error", () => {});
    let rest = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (d: string) => {
      rest += d;
      if (rest.length > MAX_ANSWER * 2) return over({ ok: false, error: "the code sent too much at once", errorName: "BoxError" });
      let i: number;
      while ((i = rest.indexOf("\n")) >= 0) {
        const text = rest.slice(0, i);
        rest = rest.slice(i + 1);
        let m: Record<string, unknown>;
        try {
          m = JSON.parse(text) as Record<string, unknown>;
        } catch {
          continue;
        }
        if (typeof m.log === "string") { if (result.logs.length < 200) result.logs.push(m.log); continue; }
        if ("done" in m) { try { over({ ok: true, value: decode(m.done as Data) }); } catch (e) { over({ ok: false, error: (e as Error).message }); } continue; }
        if (typeof m.fail === "string") { over({ ok: false, error: m.fail, errorName: String(m.name ?? "Error"), ...(typeof m.line === "number" ? { line: m.line } : {}) }); continue; }
        if (typeof m.r === "number") { const c = calls.get(m.r); calls.delete(m.r); if (m.e !== undefined) c?.no(new Error(String(m.e))); else { try { c?.ok(decode(m.v as Data)); } catch (e) { c?.no(e as Error); } } continue; }
        if (typeof m.i !== "number" || isOver) continue;
        const id = m.i;
        void (async () => {
          try {
            const v = encode(await ask(m as unknown as { t: Data; m: string; a: Data[] }));
            const answer = JSON.stringify({ i: id, v, s: state() });
            if (answer.length > MAX_ANSWER) throw new Error("the answer is too large. Read only the part that is needed");
            if (!isOver && child.stdin.writable) child.stdin.write(`${answer}\n`);
          } catch (e) {
            const err = e as Error;
            if ((err as { endsRun?: boolean }).endsRun) return over({ ok: false, error: err.message, errorName: err.name });
            line({ i: id, e: String(err?.message ?? err).slice(0, 4000), en: err?.name ?? "Error", s: state() });
          }
        })();
      }
    });
    // What a page answers at once, such as its address, is known from the first line of the code on.
    if (typeof opts.page !== "function") ids.set(opts.page, 1);
    const atFirst: Data = typeof opts.page === "function" ? { "1": { url: "about:blank", isClosed: false, frames: [] } } : { "1": now(opts.page, "Page") };
    // It ends by itself a little after webrail would have ended it.
    const about = { ms: timeoutMs + 1000, s: JSON.stringify(atFirst), ...(opts.request ? { request: JSON.stringify(opts.request) } : {}) };
    if (opts.pressed) void openPage().then(() => line({ code: ready, input: JSON.stringify(opts.input), pressed: encode(opts.pressed), ...about }), (e: Error) => over({ ok: false, error: e.message }));
    else line({ code: ready, input: JSON.stringify(opts.input), ...about });
  });
}
