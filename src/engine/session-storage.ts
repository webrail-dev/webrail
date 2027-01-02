import type { BrowserContext, CDPSession, Page, Request } from "playwright";

/** localStorage and sessionStorage of one origin, as needed to restore a signed-in single-page app. */
export interface OriginStorage {
  local?: Record<string, string>;
  session?: Record<string, string>;
}

export type WebStorage = Record<string, OriginStorage>;

/** An auth header the portal's own page sent, e.g. `Authorization: Bearer ...`. */
export interface StoredAuthHeader {
  origin: string;
  name: string;
  value: string;
  capturedAt: number;
}

const MAX_ORIGIN_STORAGE_BYTES = 1_000_000;
const SEEDED_MARKER = "__wr_restored";
/** Stands there while webrail puts something into a tab, before anything of the page runs. So the browser tells that apart from what a page writes. */
const GIVES = "__wr_gives";
const AUTH_HEADER_NAMES = ["authorization", "x-auth-token", "x-access-token", "x-api-key"];
const TOKEN_KEY_RE =
  /^(?:access[-_]?token|auth[-_]?token|id[-_]?token|session[-_]?token|jwt|token|bearer)$/i;
const TOKEN_HOLDER_KEY_RE =
  /(?:token|auth|session|credential|oidc|msal|cognito|@@auth0|firebase:authUser|persist:)/i;
const TOKEN_VALUE_RE = /^[A-Za-z0-9\-._~+/]{16,8192}=*$/;

export function originOf(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.origin : null;
  } catch {
    return null;
  }
}

/** Expiry of a JWT in epoch ms, or null for opaque tokens. */
export function jwtExpiryMs(token: string): number | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf-8")) as {
      exp?: unknown;
    };
    return typeof claims.exp === "number" && Number.isFinite(claims.exp) ? claims.exp * 1000 : null;
  } catch {
    return null;
  }
}

function isLiveToken(token: string, now = Date.now()): boolean {
  const exp = jwtExpiryMs(token);
  return exp === null || exp > now;
}

function findTokenIn(value: unknown, key: string, depth: number, out: string[]): void {
  if (depth > 5 || out.length > 20) return;
  if (typeof value === "string") {
    if (TOKEN_KEY_RE.test(key) && TOKEN_VALUE_RE.test(value)) {
      // An ID token identifies the user; an access token is what APIs accept.
      if (/^id/i.test(key)) out.push(value);
      else out.unshift(value);
      return;
    }
    const trimmed = value.trim();
    if (trimmed.startsWith("{") && trimmed.length < 200_000) {
      try {
        findTokenIn(JSON.parse(trimmed), key, depth + 1, out);
      } catch {
        // not JSON
      }
    }
    return;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      // Refresh tokens must never be sent to an API endpoint.
      if (/refresh/i.test(k)) continue;
      findTokenIn(v, k, depth + 1, out);
    }
  }
}

/** Access token that a single-page app keeps in web storage, newest live one first. */
export function findStoredAccessToken(storage: OriginStorage | undefined): string | null {
  if (!storage) return null;
  const candidates: string[] = [];
  for (const area of [storage.local, storage.session]) {
    for (const [key, value] of Object.entries(area ?? {})) {
      if (/refresh/i.test(key)) continue;
      const lastSegment = key.split(/[.:/]/).pop() ?? key;
      if (!TOKEN_KEY_RE.test(lastSegment) && !TOKEN_HOLDER_KEY_RE.test(key)) continue;
      let unwrapped = value;
      if (/^".*"$/.test(value)) {
        try {
          unwrapped = JSON.parse(value) as string;
        } catch {
          // keep the raw value
        }
      }
      findTokenIn(unwrapped, lastSegment, 0, candidates);
    }
  }
  return candidates.find((t) => isLiveToken(t)) ?? null;
}

function tokenPart(headerValue: string): string {
  return headerValue.replace(/^\s*(?:bearer|token|jwt|basic)\s+/i, "").trim();
}

/**
 * Auth headers for a direct request to `targetUrl`. A header is only ever sent to the origin whose
 * own page sent it. When the app has since refreshed the token in web storage, the fresh one is used.
 */
export function authHeadersForUrl(
  targetUrl: string,
  state: { authHeaders?: StoredAuthHeader[]; webStorage?: WebStorage },
  opts: { hasAuthCookie: boolean; sameSite: (a: string, b: string) => boolean },
): Record<string, string> {
  const origin = originOf(targetUrl);
  if (!origin) return {};
  const out: Record<string, string> = {};
  const storages = Object.entries(state.webStorage ?? {}).filter(([o]) =>
    opts.sameSite(new URL(o).hostname, new URL(origin).hostname),
  );
  const holders = storages
    .sort(([a], [b]) => Number(b === origin) - Number(a === origin))
    .flatMap(([at, s]) => { const token = findStoredAccessToken(s); return token === null ? [] : [{ at, token }]; });
  const freshToken = holders[0]?.token;

  for (const h of state.authHeaders ?? []) {
    if (h.origin !== origin) continue;
    const token = tokenPart(h.value);
    if (isLiveToken(token)) {
      out[h.name] = h.value;
    } else if (h.name === "authorization" && freshToken) {
      out[h.name] = h.value.replace(token, freshToken);
    }
  }
  // No request was observed (for example after importing a storageState file). Only a session that
  // has no sign-in cookie depends on the stored token, so a cookie session is left untouched. The
  // token goes to the app's own origin or to its API host, such as api.example.com or acme-api.example.com for
  // acme.example.com, and never to another one: beside it can stand the address of another customer.
  if (!out.authorization && !opts.hasAuthCookie && freshToken) {
    const { protocol, hostname } = new URL(origin);
    const isLoopback = hostname === "localhost" || hostname === "127.0.0.1";
    const label = hostname.split(".")[0]!;
    const isApiOf = (holder: string): boolean => /^(?:api|gateway|graphql)$/.test(label) || [/^(.+)-(?:api|gateway|graphql)$/, /^(?:api|gateway|graphql)-(.+)$/].some((form) => form.exec(label)?.[1] === new URL(holder).hostname.split(".")[0]);
    const holder = holders.find(({ at }) => at === origin) ?? holders.find(({ at }) => isApiOf(at));
    if (holder && (protocol === "https:" || isLoopback)) out.authorization = `Bearer ${holder.token}`;
  }
  return out;
}

/** True when web storage or a captured header can still sign requests in. */
export function hasLiveStoredAuth(state: {
  authHeaders?: StoredAuthHeader[];
  webStorage?: WebStorage;
}): { present: boolean; live: boolean } {
  const headers = state.authHeaders ?? [];
  const tokens = Object.values(state.webStorage ?? {}).map((s) => findStoredAccessToken(s));
  const expiredToken = Object.values(state.webStorage ?? {}).some((s) => {
    const all: string[] = [];
    for (const area of [s.local, s.session]) {
      for (const [k, v] of Object.entries(area ?? {})) {
        if (!/refresh/i.test(k) && TOKEN_HOLDER_KEY_RE.test(k)) findTokenIn(v, k, 0, all);
      }
    }
    return all.length > 0;
  });
  const live = headers.some((h) => isLiveToken(tokenPart(h.value))) || tokens.some((t) => t !== null);
  return { present: live || headers.length > 0 || expiredToken, live };
}

/** Reads web storage from every open frame that belongs to the portal's site. */
export async function readWebStorage(
  pages: Page[],
  accepts: (host: string) => boolean,
): Promise<WebStorage> {
  const out: WebStorage = {};
  for (const [origin, read] of await readEachTab(pages, accepts)) {
    const prev = out[origin];
    out[origin] = { local: { ...prev?.local, ...read.local }, session: { ...prev?.session, ...read.session } };
  }
  return out;
}

/** The same frame by frame. Two tabs of one address have one `local`, and each a `session` of its own. */
export async function readEachTab(pages: Page[], accepts: (host: string) => boolean): Promise<[string, { local: Record<string, string>; session: Record<string, string> }][]> {
  const out: [string, { local: Record<string, string>; session: Record<string, string> }][] = [];
  for (const page of pages) {
    if (page.isClosed()) continue;
    for (const frame of page.frames()) {
      const origin = originOf(frame.url());
      if (!origin || !accepts(new URL(origin).hostname)) continue;
      const read = await Promise.race([
        frame
          .evaluate(() => {
            const dump = (s: Storage) => {
              const o: Record<string, string> = {};
              for (let i = 0; i < s.length; i++) {
                const k = s.key(i);
                if (k !== null) o[k] = s.getItem(k) ?? "";
              }
              return o;
            };
            return { local: dump(localStorage), session: dump(sessionStorage) };
          })
          .catch(() => null),
        new Promise<null>((r) => setTimeout(() => r(null), 1000).unref?.()),
      ]);
      if (!read) continue;
      delete read.session[SEEDED_MARKER];
      if (JSON.stringify(read).length > MAX_ORIGIN_STORAGE_BYTES) continue;
      out.push([origin, read]);
    }
  }
  return out;
}

/** How often a sign-in was put into this browser. What was put in last goes before what was put in earlier, also in new tabs. */
const timesPut = new WeakMap<object, number>();

/** Runs in the page, before anything of its own. */
const seed = ({ data, marker, nth }: { data: WebStorage; marker: string; nth: number }) => {
  try {
    const saved = data[location.origin];
    const before = Number(sessionStorage.getItem(marker) ?? 0);
    if (!saved || before >= nth) return;
    for (const [k, v] of Object.entries(saved.local ?? {})) {
      if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    }
    for (const [k, v] of Object.entries(saved.session ?? {})) {
      if (before > 0 || sessionStorage.getItem(k) === null) sessionStorage.setItem(k, v);
    }
    sessionStorage.setItem(marker, String(nth));
  } catch {
    // storage is unavailable in this document
  }
};
/** Runs in the page, before anything of its own. */
const seedOnce = ({ origin, saved, gives }: { origin: string; saved: WebStorage[string]; gives: string }) => {
  try {
    if (location.origin !== origin) return;
    for (const [k, v] of Object.entries(saved.local ?? {})) if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
    sessionStorage.setItem(gives, "1");
    try {
      for (const [k, v] of Object.entries(saved.session ?? {})) if (sessionStorage.getItem(k) === null) sessionStorage.setItem(k, v);
    } finally {
      sessionStorage.removeItem(gives);
    }
  } catch {
    // storage is unavailable in this document
  }
};
/** What a tab runs at the first page of each address, as a script for each. */
export const seedsOf = (storage: WebStorage): Record<string, string> =>
  Object.fromEntries(Object.entries(storage).map(([origin, saved]) => [origin, `(${String(seedOnce)})(${JSON.stringify({ origin, saved, gives: GIVES })})`]));

type Ask = Pick<CDPSession, "send" | "on">;
/**
 * One tab, and what is lent to it. It gets that once for each address, at its first page there: when somebody signs out
 * there, the next page finds nothing any more. Until then it can be given something newer, for another tab may have got that.
 */
export interface SeededTab {
  give: (seeds: Record<string, string>) => Promise<void>;
  /** It has not been everywhere yet, so there is something that it can still be given anew. */
  isNew: () => boolean;
}
export async function seededTab(cdp: Ask, url = ""): Promise<SeededTab> {
  const waiting = new Map<string, string>();
  const had = new Set<string>();
  const take = (identifier: string): Promise<unknown> => cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier }).catch(() => {});
  cdp.on("Page.frameNavigated", ({ frame }) => {
    const id = waiting.get(frame.securityOrigin);
    if (id === undefined) return;
    had.add(frame.securityOrigin);
    waiting.delete(frame.securityOrigin);
    void take(id);
  });
  await cdp.send("Page.enable");
  return {
    isNew: () => had.size === 0 || waiting.size > 0,
    give: async (seeds) => {
      for (const [origin, source] of Object.entries(seeds)) {
        if (had.has(origin)) continue;
        if (originOf(url) === origin) {
          had.add(origin);
          await cdp.send("Runtime.evaluate", { expression: source });
          continue;
        }
        const old = waiting.get(origin);
        const { identifier } = await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source });
        waiting.set(origin, identifier);
        if (old !== undefined) await take(old);
      }
    },
  };
}

const MOST_SEEN = 50;
interface StorageId { securityOrigin?: string; storageKey?: string; isLocalStorage: boolean }
/**
 * What pages write down for this visit, as the browser says it at the moment when they do: also when that comes after the
 * answer that brought it, in a frame, or in a tab that is gone or somewhere else a moment later. Of every key the last
 * writing of a page counts, in whatever tab. What webrail itself puts into a tab is no writing of a page (`GIVES`).
 */
export class WrittenForVisit {
  private readonly last = new Map<string, { origin: string; key: string; value: string; tab: number }>();
  private readonly tabs: Ask[] = [];
  /** What was seen of each key, in whatever tab. */
  private readonly seen = new Map<string, string[]>();
  constructor(private readonly isOurs: (origin: string) => boolean, private readonly onNew: () => void = () => {}) {}

  /** From now on this tab is heard. */
  async hear(cdp: Ask): Promise<void> {
    const tab = this.tabs.push(cdp);
    const giving = new Set<string>();
    /** What this tab had last of each, given or written. */
    const had = new Map<string, string>();
    const originOfStore = ({ securityOrigin, storageKey, isLocalStorage }: StorageId): string | null => {
      const origin = isLocalStorage ? undefined : originOf(securityOrigin || (storageKey ?? "").replace(/\/$/, ""));
      return origin && this.isOurs(origin) ? origin : null;
    };
    const nameOf = (origin: string, key: string): string => JSON.stringify([origin, key]);
    const written = ({ storageId, key, newValue }: { storageId: StorageId; key: string; newValue: string }): void => {
      const origin = originOfStore(storageId);
      if (!origin) return;
      if (key === GIVES) return void giving.add(origin);
      const name = nameOf(origin, key);
      const isPutBack = had.get(name) === newValue;
      had.set(name, newValue);
      this.sees(name, newValue);
      // A page that takes something out and puts the same in again has nothing newer than another tab was given since.
      const before = this.last.get(name);
      if (giving.has(origin) || (isPutBack && before && before.tab !== tab)) return;
      this.last.set(name, { origin, key, value: newValue, tab });
      this.onNew();
    };
    cdp.on("DOMStorage.domStorageItemAdded", written);
    cdp.on("DOMStorage.domStorageItemUpdated", written);
    // A page that takes its own writing back has not given anything new.
    cdp.on("DOMStorage.domStorageItemRemoved", ({ storageId, key }: { storageId: StorageId; key: string }) => {
      const origin = originOfStore(storageId);
      if (origin && key === GIVES) giving.delete(origin);
      else if (origin && this.last.get(nameOf(origin, key))?.tab === tab) this.last.delete(nameOf(origin, key));
    });
    cdp.on("DOMStorage.domStorageItemsCleared", ({ storageId }: { storageId: StorageId }) => {
      const origin = originOfStore(storageId);
      for (const [name, w] of this.last) if (w.origin === origin && w.tab === tab) this.last.delete(name);
    });
    // What was written before anybody listened, as in a window that the site has opened. What nobody has seen yet is newer.
    const has = await keptInTab(cdp).catch(() => null);
    if (!has || !this.isOurs(has[0])) return;
    for (const [key, value] of Object.entries(has[1])) {
      const name = nameOf(has[0], key);
      if (key === GIVES || had.has(name)) continue;
      had.set(name, value);
      if (this.last.has(name) && this.seen.get(name)?.includes(value)) continue;
      this.sees(name, value);
      this.last.set(name, { origin: has[0], key, value, tab });
      this.onNew();
    }
  }

  private sees(name: string, value: string): void {
    const all = this.seen.get(name) ?? [];
    if (all.includes(value)) return;
    // Some pages write something down all the time.
    this.seen.set(name, [...all.slice(-MOST_SEEN + 1), value]);
  }

  /** What the tabs have said until now has arrived when this is through. */
  async settle(): Promise<void> {
    await Promise.race([
      Promise.all(this.tabs.map((cdp) => cdp.send("DOMStorage.enable").catch(() => {}))),
      new Promise<void>((r) => setTimeout(r, 1000).unref?.()),
    ]);
  }

  list(): [string, Record<string, string>][] {
    return [...this.last.values()].map(({ origin, key, value }) => [origin, { [key]: value }]);
  }
}

/** What a tab keeps for this visit, and whose that is. The browser says both, for a page could say anything. */
async function keptInTab(cdp: Pick<CDPSession, "send">): Promise<[string, Record<string, string>] | null> {
  const origin = originOf((await cdp.send("Page.getFrameTree")).frameTree.frame.securityOrigin);
  if (!origin) return null;
  await cdp.send("DOMStorage.enable");
  const { entries } = await cdp.send("DOMStorage.getDOMStorageItems", { storageId: { securityOrigin: origin, isLocalStorage: false } });
  return [origin, Object.fromEntries(entries as [string, string][])];
}

/** Restores saved web storage before any page script runs, without undoing a later sign-out. */
export async function seedWebStorage(
  context: Pick<BrowserContext, "addInitScript"> & Partial<Pick<BrowserContext, "pages">>,
  storage: WebStorage,
  isNewer = false,
): Promise<number> {
  const origins = Object.keys(storage);
  if (origins.length === 0) return 0;
  const nth = Math.max(1, (timesPut.get(context) ?? 0) + (isNewer ? 1 : 0));
  timesPut.set(context, nth);
  const arg = { data: storage, marker: SEEDED_MARKER, nth };
  await context.addInitScript(seed, arg);
  for (const page of context.pages?.() ?? []) {
    if (page.isClosed()) continue;
    const at = originOf(page.url()) ?? "";
    // A page that is there already can see what it is given, so it gets its own.
    if (origins.includes(at)) await page.evaluate(seed, { ...arg, data: { [at]: storage[at]! } }).catch(() => {});
  }
  return origins.length;
}

/** A tab in the same place as the others, behind the one that somebody may be looking at. */
async function tabBehind(context: BrowserContext): Promise<Page> {
  const [open, browser] = [context.pages()[0], context.browser()];
  if (open && browser) {
    try {
      const of = async (page: Page) => {
        const cdp = await context.newCDPSession(page);
        const { targetInfo } = await cdp.send("Target.getTargetInfo");
        await cdp.detach();
        return targetInfo;
      };
      const { browserContextId } = await of(open);
      const all = await browser.newBrowserCDPSession();
      const { targetId } = await all.send("Target.createTarget", { url: "about:blank", background: true, ...(browserContextId ? { browserContextId } : {}) });
      await all.detach();
      for (const until = Date.now() + 2000; Date.now() < until; await new Promise((r) => setTimeout(r, 20))) {
        for (const page of context.pages()) if (page.url() === "about:blank" && (await of(page).catch(() => null))?.targetId === targetId) return page;
      }
    } catch {
      // not a Chromium, or one that is steered in another way
    }
  }
  return context.newPage();
}

/**
 * Puts saved values into a browser that is open already, in the place of those of the same name. What else a site keeps there
 * stays. An empty page is shown under the address of the site for it, so nothing is asked of the site and none of its
 * scripts runs. The browser may be left right afterwards.
 */
export async function putWebStorage(context: BrowserContext, storage: WebStorage): Promise<void> {
  const origins = Object.entries(storage).filter(([origin, saved]) => originOf(origin) === origin && Object.keys(saved.local ?? {}).length > 0);
  const put = ([local, session]: Record<string, string>[]) => {
    for (const [k, v] of Object.entries(local ?? {})) localStorage.setItem(k, v);
    for (const [k, v] of Object.entries(session ?? {})) sessionStorage.setItem(k, v);
  };
  // What belongs to one tab only is put into the tabs that are there.
  for (const page of context.pages()) {
    const saved = storage[originOf(page.url()) ?? ""];
    if (saved) await page.evaluate(put, [saved.local ?? {}, saved.session ?? {}]).catch(() => {});
  }
  if (origins.length === 0) return;
  const page = await tabBehind(context);
  try {
    const cdp = await context.newCDPSession(page).catch(() => null);
    // Without the first one the second is not heeded, and a worker of the site would answer with a page of its own.
    await cdp?.send("Network.enable").catch(() => {});
    await cdp?.send("Network.setBypassServiceWorker", { bypass: true }).catch(() => {});
    await page.route("**/*", (route) => route.fulfill({ status: 200, contentType: "text/html", body: "" }));
    for (const [origin, saved] of origins) {
      await page.goto(`${origin}/`, { waitUntil: "commit", timeout: 10_000 });
      await page.evaluate(put, [saved.local ?? {}]);
    }
  } finally {
    await page.close().catch(() => {});
  }
}

const observers = new WeakMap<object, Map<string, StoredAuthHeader>>();

/** Remembers auth headers the portal's page sends, so direct requests can use the same sign-in. */
export function observeAuthHeaders(context: Pick<BrowserContext, "on">): Map<string, StoredAuthHeader> {
  const known = observers.get(context);
  if (known) return known;
  const seen = new Map<string, StoredAuthHeader>();
  observers.set(context, seen);
  context.on("request", (req: Request) => {
    try {
      const origin = originOf(req.url());
      if (!origin) return;
      const headers = req.headers();
      for (const name of AUTH_HEADER_NAMES) {
        const value = headers[name];
        if (!value || value.length > 8192 || /[\r\n]/.test(value)) continue;
        seen.set(`${origin}\0${name}`, { origin, name, value, capturedAt: Date.now() });
      }
    } catch {
      // request belongs to a closed page
    }
  });
  return seen;
}

export function observedAuthHeaders(context: object): StoredAuthHeader[] {
  return Array.from(observers.get(context)?.values() ?? []);
}
