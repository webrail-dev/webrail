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

/** Restores saved web storage before any page script runs, without undoing a later sign-out. */
export async function seedWebStorage(
  context: Pick<BrowserContext, "addInitScript"> & Partial<Pick<BrowserContext, "pages">>,
  storage: WebStorage,
): Promise<number> {
  const origins = Object.keys(storage);
  if (origins.length === 0) return 0;
  const seed = ({ data, marker }: { data: WebStorage; marker: string }) => {
    try {
      const saved = data[location.origin];
      if (!saved || sessionStorage.getItem(marker)) return;
      for (const [k, v] of Object.entries(saved.local ?? {})) {
        if (localStorage.getItem(k) === null) localStorage.setItem(k, v);
      }
      for (const [k, v] of Object.entries(saved.session ?? {})) {
        if (sessionStorage.getItem(k) === null) sessionStorage.setItem(k, v);
      }
      sessionStorage.setItem(marker, "1");
    } catch {
      // storage is unavailable in this document
    }
  };
  const arg = { data: storage, marker: SEEDED_MARKER };
  await context.addInitScript(seed, arg);
  for (const page of context.pages?.() ?? []) {
    if (page.isClosed()) continue;
    if (origins.includes(originOf(page.url()) ?? "")) await page.evaluate(seed, arg).catch(() => {});
  }
  return origins.length;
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
