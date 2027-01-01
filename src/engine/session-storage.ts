import type { BrowserContext, Page, Request } from "playwright";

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
  const freshToken = storages
    .sort(([a], [b]) => Number(b === origin) - Number(a === origin))
    .map(([, s]) => findStoredAccessToken(s))
    .find((t) => t !== null);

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
  // token goes to the app's own origin or to its API host, never to an arbitrary sibling host.
  if (!out.authorization && !opts.hasAuthCookie && freshToken) {
    const { protocol, hostname } = new URL(origin);
    const isLoopback = hostname === "localhost" || hostname === "127.0.0.1";
    const trusted =
      storages.some(([o]) => o === origin) || /^(?:[a-z0-9-]*-)?(?:api|gateway|graphql)\b/.test(hostname);
    if (trusted && (protocol === "https:" || isLoopback)) out.authorization = `Bearer ${freshToken}`;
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
      const prev = out[origin];
      out[origin] = {
        local: { ...(prev?.local ?? {}), ...read.local },
        session: { ...(prev?.session ?? {}), ...read.session },
      };
    }
  }
  return out;
}

/** How often a sign-in was put into this browser. What was put in last goes before what was put in earlier, also in new tabs. */
const timesPut = new WeakMap<object, number>();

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
  const arg = { data: storage, marker: SEEDED_MARKER, nth };
  await context.addInitScript(seed, arg);
  for (const page of context.pages?.() ?? []) {
    if (page.isClosed()) continue;
    if (origins.includes(originOf(page.url()) ?? "")) await page.evaluate(seed, arg).catch(() => {});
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
