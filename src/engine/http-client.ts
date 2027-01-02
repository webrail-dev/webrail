import { hear } from "../registry/heard-answers.js";
import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import zlib from "node:zlib";
import { Impit } from "impit";
import { detectBinaryContent } from "./binary-download.js";
import {
  assertSafePublicUrlWithIps,
  assertTlsOrLoopback,
  isLocalhostAllowedByEnv,
  requireTlsForPublicUrl,
  type VerifiedPublicUrl,
  noteClosed,
  onceMoreWhenClosed,
  pinnedLookup,
} from "./net-guard.js";
import { startEgressProxy, type EgressProxy } from "./egress-proxy.js";
import { isPublicSuffix } from "./public-suffix.js";
import { assertNetworkAllowed } from "./safety-policy.js";
import {
  buildHttpCoalesceKey,
  canCoalesceHttpRequest,
  clonePublicHttpResponse,
  HttpTimeoutError,
  SingleflightGroup,
} from "./singleflight.js";

export interface AgentPassportConfig {
  agentId: string;
  signingSecret: string;
  reputationScore?: number;
}

export interface HttpRequestOptions {
  method: "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE";
  url: string;
  headers?: Record<string, string>;
  body?: string;
  impersonate?: "chrome" | "firefox" | "none";
  timeoutMs?: number;
  /** Strictly transient in-memory cookie header for chaining a single pre-flight/write -> post-action verify step. Never persisted. */
  ephemeralCookieHeader?: string;
  /** Optional origin-scoped initial cookie jar seeded for multi-hop redirects (e.g. SSO re-jumps). Disables singleflight coalescing. */
  /**
   * Browser in which the person signed in, when this request carries that sign-in. The site then sees
   * the same browser as before; under another name it may treat the session as moved and end it.
   */
  signedInBrowser?: { userAgent: string; locale: string };
  initialCookieJar?: TransientCookie[];
  /** Optional signed agent identity header (Webrail-Agent-Passport) for verified publisher rails. */
  passport?: AgentPassportConfig;
  /** Polite 429/503 single retry with jitter (default true for GET). */
  retryOnThrottle?: boolean;
  /** It may change something, also where it is sent like a read. Then it is never sent a second time. */
  isChange?: boolean;
  /** Enforce strict public-host SSRF protection on target URL and every redirect hop (default true outside tests). */
  enforcePublicHost?: boolean;
  /** Maximum response body size in bytes to defend against decompression/memory bombs (default 4MB). */
  maxResponseBytes?: number;
  /** Return the start of an answer that is longer than the limit instead of failing. */
  cutLongAnswer?: boolean;
  /** Optional list of header names injected from LocalBlindVault (always stripped on cross-origin redirect). */
  vaultHeaderNames?: string[];
  /** Optional list of query param names injected from LocalBlindVault (always stripped on cross-origin redirect). */
  vaultQueryParamNames?: string[];
  /** Invoked right before the first packet is dispatched on the wire (after URL + SSRF checks pass). */
  onBeforeTransport?: () => void;
  /** Explicit offline flag (defaults to WEBRAIL_OFFLINE env). When true, blocks ALL network egress. */
  offline?: boolean;
  /** Pin the resolved SSRF-verified IP directly to the TCP socket (eliminates DNS rebinding). Enabled automatically for native transport. */
  pinResolvedIp?: boolean;
  /** Allow cross-origin redirects on mutating requests (default false, rejects 307/308 cross-origin body forwarding). */
  allowCrossOriginWriteRedirect?: boolean;
  /** Maximum redirect hops to follow (default 5; set 0 for webhooks to block all redirects). */
  maxRedirects?: number;
  /** Coalesce simultaneous identical unauthenticated public GET requests with 0ms staleness (default true when eligible). */
  coalesce?: boolean;
  /** Optional caller abort signal to cancel an in-flight request. */
  signal?: AbortSignal;
  /** Optional policy hook evaluated on initial URL and every HTTP 3xx redirect hop before connecting. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** Optional explicit actionKind for policyCheck evaluation (defaults to "read" for GET, "write" otherwise). */
  actionKind?: "read" | "write";
  /** When true, preserves exact raw response bytes in `rawBody` without UTF-8 binary corruption. */
  returnRawBytes?: boolean;
}

/**
 * Generates an RFC-style HMAC-SHA256 signed Webrail-Agent-Passport header value.
 * Used as the cryptographic foundation for verified publisher allowlists and agent reputation.
 */
export function buildAgentPassportHeader(
  method: string,
  url: string,
  passport: AgentPassportConfig,
  timestampSec = Math.floor(Date.now() / 1000),
): string {
  const payload = `${passport.agentId}:${timestampSec}:${method.toUpperCase()}:${url}`;
  const sig = crypto
    .createHmac("sha256", passport.signingSecret)
    .update(payload)
    .digest("hex")
    .slice(0, 32);
  const rep = passport.reputationScore ?? 100;
  return `v1;agent=${passport.agentId};ts=${timestampSec};rep=${rep};sig=${sig}`;
}

export function buildHonestUserAgent(domain: string): string {
  const clean = domain.replace(/[^a-zA-Z0-9.-]/g, "");
  return `WebrailAgent/1.0 (+https://webrail.dev/site/${clean})`;
}

function acceptLanguageFor(locale = "en-US"): string {
  const clean = /^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$/.test(locale) ? locale : "en-US";
  const base = clean.split("-")[0]!;
  return base === clean ? clean : `${clean},${base};q=0.9`;
}

export interface TransientCookie {
  name: string;
  value: string;
  host: string;
  domain?: string;
  path: string;
  secure: boolean;
  httpOnly?: boolean;
  sameSite?: "Strict" | "Lax" | "None";
  /** Unix epoch seconds (0 means delete immediately; -1 or undefined means session cookie). */
  expires?: number;
}

export interface HttpResponse {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  body: string;
  /** Exact raw response bytes (populated when `returnRawBytes: true` or when binary content is detected). */
  rawBody?: Buffer;
  latencyMs: number;
  transport: "impit-chrome" | "impit-firefox" | "native-fetch";
  /** Final URL after following any redirects (used for accurate relative URL resolution). */
  finalUrl?: string;
  /** Transient cookie pairs parsed from Set-Cookie response headers for immediate post-action verification only. */
  ephemeralCookieHeader?: string;
  /** Origin/Path/Secure-scoped transient cookies for safe multi-step HTTP chains. */
  ephemeralCookies?: TransientCookie[];
  /** True when this response was coalesced with an identical in-flight public GET request (0ms staleness). */
  coalesced?: boolean;
}

const impitClients = new Map<string, Impit>();
let impitEgress: Promise<EgressProxy | null> | null = null;

const isLoopbackName = (host: string) => /^(?:localhost|.+\.localhost|127\.[\d.]+|\[::1\])$/i.test(host);

function proxyUrlWithLogin({ proxy }: EgressProxy): string {
  const url = new URL(proxy.server);
  url.username = proxy.username;
  url.password = proxy.password;
  return url.toString();
}

/**
 * Always instantiate Impit with `followRedirects: false` so redirects NEVER bypass
 * hop-by-hop SSRF validation or leak sensitive headers across origins.
 */
async function getImpitClient(browser: "chrome" | "firefox", url: URL): Promise<Impit> {
  // Impit resolves hostnames itself, so public requests go through the egress proxy, which connects
  // only to addresses it has checked. Loopback targets are already literal and skip it.
  impitEgress ??= startEgressProxy().catch(() => null);
  const egress = isLoopbackName(url.hostname) ? null : await impitEgress;
  const key = `${browser} ${egress ? "pinned" : "direct"}`;
  let client = impitClients.get(key);
  if (!client) {
    client = new Impit({
      browser,
      followRedirects: false,
      ...(egress ? { proxyUrl: proxyUrlWithLogin(egress) } : {}),
    });
    impitClients.set(key, client);
  }
  return client;
}

/**
 * Set by a shared server around each run. Waiting for a website costs no memory, its answer does: the server
 * says when there is room for one.
 */
export const answerAdmission = new AsyncLocalStorage<{ waitsForSite(): void; answerArrives(): Promise<void> }>();
/** Answers that say they are shorter than this need no room of their own. */
const SMALL_ANSWER_BYTES = 64 * 1024;

/** Resolves when the server has room for this answer; undefined when nothing has to wait. */
function roomForAnswer(
  headers: Headers,
  admission = answerAdmission.getStore(),
): Promise<void> | undefined {
  const announced = Number(headers.get("content-length") ?? NaN);
  // The length of a compressed answer says little about what comes out of it.
  const isSmall = announced < SMALL_ANSWER_BYTES && /^(?:identity)?$/i.test(headers.get("content-encoding") ?? "");
  return isSmall ? undefined : admission?.answerArrives();
}

/** Some sites send more than the 16 KB that Node accepts by default. Browsers accept 256 KB. */
const MAX_HEADER_BYTES = 256 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4MB cap against decompression OOM bombs

async function readResponseBodyBufferWithCap(
  res: Response,
  maxBytes = DEFAULT_MAX_RESPONSE_BYTES,
  cancelOpts?: { signal?: AbortSignal; getCancelError?: () => Error },
): Promise<Buffer> {
  await roomForAnswer(res.headers);
  const signal = cancelOpts?.signal;
  const makeCancelErr = () => {
    if (cancelOpts?.getCancelError) return cancelOpts.getCancelError();
    if (signal?.reason instanceof Error) return signal.reason;
    const err = new Error(
      typeof signal?.reason === "string" && signal.reason ? signal.reason : "Request aborted",
    );
    err.name = "AbortError";
    return err;
  };
  const cancelBodySilently = async () => {
    try {
      await res.body?.cancel?.();
    } catch {
      // ignore cancel errors
    }
  };
  if (signal?.aborted) {
    await cancelBodySilently();
    throw makeCancelErr();
  }

  const contentLen = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    await cancelBodySilently();
    throw new Error(`Response body exceeds ${maxBytes} byte safety limit`);
  }

  const bodyStream = res.body;
  if (!bodyStream || typeof bodyStream.getReader !== "function") {
    let onAbort: (() => void) | null = null;
    try {
      const bufPromise =
        typeof res.arrayBuffer === "function"
          ? res.arrayBuffer().then((ab) => Buffer.from(ab))
          : res.text().then((t) => Buffer.from(t, "utf-8"));
      bufPromise.catch(() => {});
      const buf = signal
        ? await Promise.race([
            bufPromise,
            new Promise<never>((_, reject) => {
              onAbort = () => {
                void cancelBodySilently();
                reject(makeCancelErr());
              };
              if (signal.aborted) onAbort();
              else signal.addEventListener("abort", onAbort, { once: true });
            }),
          ])
        : await bufPromise;
      if (signal?.aborted) {
        await cancelBodySilently();
        throw makeCancelErr();
      }
      if (buf.byteLength > maxBytes) {
        throw new Error(`Response body exceeds ${maxBytes} byte safety limit`);
      }
      return buf;
    } finally {
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
    }
  }

  const reader = bodyStream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let onAbort: (() => void) | null = null;
  const abortPromise = signal
    ? new Promise<never>((_, reject) => {
        onAbort = () => {
          void reader.cancel().catch(() => {});
          reject(makeCancelErr());
        };
        if (signal.aborted) onAbort();
        else signal.addEventListener("abort", onAbort, { once: true });
      })
    : null;
  // Prevent unhandled rejection if abort fires synchronously between loop iterations
  abortPromise?.catch(() => {});

  try {
    while (true) {
      if (signal?.aborted) {
        await reader.cancel().catch(() => {});
        throw makeCancelErr();
      }
      const readP = reader.read();
      readP.catch(() => {});
      const { done, value } = abortPromise
        ? await Promise.race([readP, abortPromise])
        : await readP;
      if (signal?.aborted) {
        await reader.cancel().catch(() => {});
        throw makeCancelErr();
      }
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`Response body exceeds ${maxBytes} byte safety limit`);
        }
        chunks.push(value);
      }
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore if stream already cancelled/detached
    }
  }

  if (signal?.aborted) {
    throw makeCancelErr();
  }
  return Buffer.concat(chunks);
}

/**
 * Strict safe allowlist of headers permitted to survive a cross-origin redirect.
 * Every credential, Vault-bound custom header (regardless of name), Cookie, Authorization,
 * API key, CSRF token, or Agent Passport header is unconditionally stripped across origins.
 */
const CROSS_ORIGIN_SAFE_HEADERS = new Set([
  "accept",
  "accept-language",
  "user-agent",
  "content-type",
]);

function stripSensitiveHeadersForCrossOrigin(
  headers: Record<string, string>,
  vaultHeaderNames?: string[],
): Record<string, string> {
  const blockedVault = new Set(
    (vaultHeaderNames ?? []).map((h) => h.toLowerCase().trim()),
  );
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase().trim();
    if (blockedVault.has(lower)) continue;
    if (CROSS_ORIGIN_SAFE_HEADERS.has(lower)) {
      out[k] = v;
    }
  }
  return out;
}

function stripVaultQueryParamsFromUrl(
  rawUrl: string,
  vaultQueryParamNames?: string[],
): string {
  if (!vaultQueryParamNames || vaultQueryParamNames.length === 0) return rawUrl;
  try {
    const u = new URL(rawUrl);
    let mutated = false;
    for (const key of vaultQueryParamNames) {
      if (u.searchParams.has(key)) {
        u.searchParams.delete(key);
        mutated = true;
      }
    }
    return mutated ? u.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

/** Maximum safely representable Unix epoch seconds for cookie expiry (9999-12-31T23:59:59Z). */
export const MAX_COOKIE_EXPIRES_SEC = 253_402_300_799;

export function clampCookieExpiresSec(rawExpires: number): number {
  if (!Number.isFinite(rawExpires)) return -1;
  if (rawExpires < 0) return -1;
  if (rawExpires === 0) return 0;
  return Math.min(Math.floor(rawExpires), MAX_COOKIE_EXPIRES_SEC);
}

/**
 * RFC 6265 section 5.1.4 default-path calculation from the request URI pathname.
 */
export function computeDefaultCookiePath(requestPathname: string): string {
  if (!requestPathname || !requestPathname.startsWith("/")) {
    return "/";
  }
  const lastSlash = requestPathname.lastIndexOf("/");
  if (lastSlash <= 0) {
    return "/";
  }
  return requestPathname.slice(0, lastSlash);
}

export function getTransientCookieCanonicalDomain(
  c: Pick<TransientCookie, "host" | "domain">,
): string {
  return (c.domain ?? c.host).replace(/^\.+/, "").toLowerCase();
}

export function getTransientCookieKey(
  c: Pick<TransientCookie, "name" | "host" | "domain" | "path">,
): string {
  return `${c.name}\0${getTransientCookieCanonicalDomain(c)}\0${c.path || "/"}`;
}

/**
 * Applies incoming cookie updates and deletion tombstones (expires === 0 or <= nowSec)
 * to a transient cookie jar keyed by RFC 6265 tuple `(name, canonicalDomain, path)`.
 * Deleting a cookie on one path or domain never removes an unrelated same-name cookie.
 */
export function applyCookieMutations(
  jar: TransientCookie[],
  incoming: TransientCookie[],
  nowSec = Math.floor(Date.now() / 1000),
): TransientCookie[] {
  const map = new Map<string, TransientCookie>();
  const applyOne = (c: TransientCookie) => {
    if (!c.name) return;
    const key = getTransientCookieKey(c);
    const expired = c.expires !== undefined && c.expires >= 0 && c.expires <= nowSec;
    if (expired) {
      map.delete(key);
      return;
    }
    const normalized: TransientCookie = {
      ...c,
      host: c.host.toLowerCase(),
      ...(c.domain ? { domain: c.domain.replace(/^\.+/, "").toLowerCase() } : {}),
      path: c.path && c.path.startsWith("/") ? c.path : "/",
      ...(c.expires !== undefined ? { expires: clampCookieExpiresSec(c.expires) } : {}),
    };
    map.set(key, normalized);
  };
  for (const c of jar) applyOne(c);
  for (const c of incoming) applyOne(c);
  return Array.from(map.values());
}

/** `__Secure-` and `__Host-` names promise attributes that other servers rely on (RFC 6265bis 4.1.3). */
function satisfiesCookieNamePrefix(
  name: string,
  c: { secure: boolean; isHttps: boolean; domain?: string; path: string },
): boolean {
  const lower = name.toLowerCase();
  if (lower.startsWith("__host-")) {
    return c.secure && c.isHttps && c.domain === undefined && c.path === "/";
  }
  if (lower.startsWith("__secure-")) return c.secure && c.isHttps;
  return true;
}

export function parseTransientCookies(
  headers: Headers,
  responseUrl: string,
): TransientCookie[] {
  const rawList: string[] =
    typeof headers.getSetCookie === "function"
      ? headers.getSetCookie()
      : headers.get("set-cookie")
        ? [headers.get("set-cookie")!]
        : [];
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(responseUrl);
  } catch {
    return [];
  }
  const respHost = parsedUrl.hostname.toLowerCase();
  const isHttps = parsedUrl.protocol === "https:";
  const defaultPath = computeDefaultCookiePath(parsedUrl.pathname);
  const cookies: TransientCookie[] = [];
  for (const raw of rawList) {
    const parts = raw.split(";").map((p) => p.trim()).filter(Boolean);
    const first = parts[0];
    if (!first) continue;
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();
    if (!name) continue;

    let domain: string | undefined;
    let domainRejected = false;
    let cookiePath = defaultPath;
    let secure = false;
    let httpOnly = false;
    let sameSite: "Strict" | "Lax" | "None" | undefined;
    let maxAgeExpires: number | undefined;
    let parsedExpires: number | undefined;
    for (let i = 1; i < parts.length; i++) {
      const attr = parts[i];
      const aEq = attr.indexOf("=");
      const aKey = (aEq === -1 ? attr : attr.slice(0, aEq)).trim().toLowerCase();
      const aVal = aEq === -1 ? "" : attr.slice(aEq + 1).trim();
      if (aKey === "secure") secure = true;
      else if (aKey === "httponly") httpOnly = true;
      else if (aKey === "path") {
        cookiePath = aVal.startsWith("/") ? aVal : defaultPath;
      } else if (aKey === "domain" && aVal) {
        const cleanDom = aVal.replace(/^\.+/, "").toLowerCase();
        if (cleanDom && isPublicSuffix(cleanDom)) {
          // RFC 6265 5.3 step 5: a cookie for a shared suffix is kept only as a host-only cookie of
          // that exact host, never handed to the other sites registered under it.
          if (respHost !== cleanDom) domainRejected = true;
        } else if (cleanDom && (respHost === cleanDom || respHost.endsWith(`.${cleanDom}`))) {
          domain = cleanDom;
        } else {
          domainRejected = true;
        }
      } else if (aKey === "samesite" && aVal) {
        const lowerSs = aVal.toLowerCase();
        if (lowerSs === "strict") sameSite = "Strict";
        else if (lowerSs === "lax") sameSite = "Lax";
        else if (lowerSs === "none") sameSite = "None";
      } else if (aKey === "max-age" && aVal && /^-?\d+$/.test(aVal)) {
        if (aVal.startsWith("-") || /^0+$/.test(aVal)) {
          maxAgeExpires = 0;
        } else {
          const maxAgeSec = Number(aVal);
          const nowSec = Math.floor(Date.now() / 1000);
          const rawTarget = Number.isFinite(maxAgeSec)
            ? nowSec + Math.floor(maxAgeSec)
            : MAX_COOKIE_EXPIRES_SEC;
          maxAgeExpires = Math.min(rawTarget, MAX_COOKIE_EXPIRES_SEC);
        }
      } else if (aKey === "expires" && aVal) {
        const parsedMs = Date.parse(aVal);
        if (Number.isFinite(parsedMs)) {
          parsedExpires =
            parsedMs <= 0 ? 0 : Math.min(Math.floor(parsedMs / 1000), MAX_COOKIE_EXPIRES_SEC);
        }
      }
    }
    if (domainRejected) continue;
    if (!satisfiesCookieNamePrefix(name, { secure, isHttps, domain, path: cookiePath })) continue;
    const expires = maxAgeExpires !== undefined ? maxAgeExpires : parsedExpires;
    cookies.push({
      name,
      value,
      host: respHost,
      domain,
      path: cookiePath,
      secure,
      ...(httpOnly ? { httpOnly: true } : {}),
      ...(sameSite ? { sameSite } : {}),
      ...(expires !== undefined ? { expires } : {}),
    });
  }
  return cookies;
}

export function selectTransientCookieHeader(
  jar: TransientCookie[],
  targetUrl: string,
): string | undefined {
  if (jar.length === 0) return undefined;
  let u: URL;
  try {
    u = new URL(targetUrl);
  } catch {
    return undefined;
  }
  const targetHost = u.hostname.toLowerCase();
  const isHttps = u.protocol === "https:";
  const targetPath = u.pathname || "/";
  const nowSec = Math.floor(Date.now() / 1000);

  // Reduce jar entries in arrival order by RFC 6265 tuple (name, canonicalDomain, path)
  // so tombstones only remove their exact tuple and never wipe unrelated same-name cookies.
  const effective = new Map<string, { cookie: TransientCookie; order: number }>();
  let seq = 0;
  for (const c of jar) {
    if (!c.name) continue;
    const key = getTransientCookieKey(c);
    if (c.expires !== undefined && c.expires >= 0 && c.expires <= nowSec) {
      effective.delete(key);
      continue;
    }
    const prev = effective.get(key);
    effective.set(key, { cookie: c, order: prev ? prev.order : seq++ });
  }

  const matched: Array<{ cookie: TransientCookie; order: number }> = [];
  for (const entry of effective.values()) {
    const c = entry.cookie;
    const cleanDom = c.domain ? c.domain.replace(/^\.+/, "").toLowerCase() : undefined;
    const cleanHost = c.host.toLowerCase();
    const hostOk = cleanDom
      ? targetHost === cleanDom || targetHost.endsWith(`.${cleanDom}`)
      : targetHost === cleanHost;
    if (!hostOk) continue;
    const cp = c.path || "/";
    const pathOk =
      targetPath === cp ||
      cp === "/" ||
      targetPath.startsWith(cp.endsWith("/") ? cp : `${cp}/`);
    if (!pathOk) continue;
    if (c.secure && !isHttps) continue;
    matched.push(entry);
  }

  if (matched.length === 0) return undefined;

  // RFC 6265 section 5.4: sort by descending path length, preserving creation/insertion order for ties.
  matched.sort(
    (a, b) => (b.cookie.path || "/").length - (a.cookie.path || "/").length || a.order - b.order,
  );
  return matched.map((m) => `${m.cookie.name}=${m.cookie.value}`).join("; ");
}

function seedJarFromCookieHeader(header: string | undefined, requestUrl: string): TransientCookie[] {
  if (!header) return [];
  let host: string;
  let isHttps: boolean;
  try {
    const u = new URL(requestUrl);
    host = u.hostname.toLowerCase();
    isHttps = u.protocol === "https:";
  } catch {
    return [];
  }
  const seeded: TransientCookie[] = [];
  for (const pair of header.split(";")) {
    const trimmed = pair.trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const name = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1).trim();
    if (!name) continue;
    seeded.push({ name, value, host, path: "/", secure: isHttps });
  }
  return seeded;
}

export const httpClientSingleflight = new SingleflightGroup<HttpResponse>();

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw signal.reason instanceof Error ? signal.reason : new Error("Request aborted");
  }
  await new Promise<void>((resolve, reject) => {
    let onAbort: (() => void) | undefined;
    const timer = setTimeout(() => {
      if (signal && onAbort) signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    if (signal) {
      onAbort = () => {
        clearTimeout(timer);
        reject(signal.reason instanceof Error ? signal.reason : new Error("Request aborted"));
      };
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

async function executeHttpWithThrottleRetry(
  opts: HttpRequestOptions,
): Promise<HttpResponse> {
  if (opts.timeoutMs !== undefined && (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)) {
    throw new HttpTimeoutError(Math.max(0, Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : 0));
  }
  const totalTimeoutMs = opts.timeoutMs ?? 12_000;
  const deadlineAt = Date.now() + totalTimeoutMs;
  const retryOnThrottle = opts.retryOnThrottle ?? opts.method === "GET";
  const first = await executeHttpOnce({ ...opts, timeoutMs: totalTimeoutMs });
  if (retryOnThrottle && (first.status === 429 || first.status === 503)) {
    const rawRetryAfter = first.headers["retry-after"];
    let delayMs: number;
    if (rawRetryAfter !== undefined && rawRetryAfter.trim() !== "") {
      const retryAfterSec = Number(rawRetryAfter.trim());
      if (Number.isFinite(retryAfterSec) && retryAfterSec >= 0 && retryAfterSec <= 2) {
        delayMs = retryAfterSec * 1000;
      } else {
        // Respect long Retry-After (> 2s) or HTTP-date Retry-After by stopping immediately.
        return first;
      }
    } else {
      delayMs = 350 + Math.floor(Math.random() * 250);
    }
    const remBeforeSleep = deadlineAt - Date.now();
    if (remBeforeSleep <= 0) {
      throw new HttpTimeoutError(totalTimeoutMs);
    }
    if (delayMs >= remBeforeSleep) {
      await sleepWithAbort(remBeforeSleep, opts.signal);
      throw new HttpTimeoutError(totalTimeoutMs);
    }
    if (delayMs > 0) {
      await sleepWithAbort(delayMs, opts.signal);
    }
    const remAfterSleep = deadlineAt - Date.now();
    if (remAfterSleep <= 0) {
      throw new HttpTimeoutError(totalTimeoutMs);
    }
    const firstCookies = first.ephemeralCookies ?? [];
    if (firstCookies.length === 0) {
      return executeHttpOnce({ ...opts, timeoutMs: remAfterSleep });
    }
    let headerCookieVal: string | undefined;
    let strippedHeaders: Record<string, string> | undefined = opts.headers;
    if (opts.headers) {
      const nextHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(opts.headers)) {
        if (k.toLowerCase() === "cookie") {
          headerCookieVal = v;
        } else {
          nextHeaders[k] = v;
        }
      }
      strippedHeaders = nextHeaders;
    }
    const baseJar =
      opts.initialCookieJar && opts.initialCookieJar.length > 0
        ? opts.initialCookieJar
        : seedJarFromCookieHeader(opts.ephemeralCookieHeader ?? headerCookieVal, opts.url);
    const retryJar = applyCookieMutations(baseJar, firstCookies);
    const retryHeader = selectTransientCookieHeader(retryJar, opts.url);
    const second = await executeHttpOnce({
      ...opts,
      headers: strippedHeaders,
      timeoutMs: remAfterSleep,
      initialCookieJar: retryJar,
      ephemeralCookieHeader: retryHeader,
    });
    const combinedMutations = [...firstCookies, ...(second.ephemeralCookies ?? [])];
    const finalJar = applyCookieMutations(retryJar, second.ephemeralCookies ?? []);
    const finalHeader = selectTransientCookieHeader(finalJar, second.finalUrl ?? opts.url);
    return {
      ...second,
      ephemeralCookieHeader: finalHeader,
      ephemeralCookies: combinedMutations,
    };
  }
  return first;
}

export async function executeHttp(
  opts: HttpRequestOptions,
): Promise<HttpResponse> {
  answerAdmission.getStore()?.waitsForSite();
  assertNetworkAllowed(`http ${opts.method} ${opts.url}`, opts.offline);
  if (opts.timeoutMs !== undefined && (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)) {
    throw new HttpTimeoutError(Math.max(0, Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : 0));
  }
  if (
    !opts.policyCheck &&
    !opts.returnRawBytes &&
    !(opts.initialCookieJar && opts.initialCookieJar.length > 0) &&
    canCoalesceHttpRequest(opts)
  ) {
    const strictPin =
      opts.pinResolvedIp ?? process.env.WEBRAIL_ALLOW_UNPINNED_IMPIT !== "true";
    const impersonate = strictPin ? "none" : (opts.impersonate ?? "chrome");
    const allowLocalEnv =
      isLocalhostAllowedByEnv();
    const enforcePublicHost = opts.enforcePublicHost ?? !allowLocalEnv;
    const key = buildHttpCoalesceKey({
      ...opts,
      namespace: "http-client",
      impersonate,
      maxResponseBytes: opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      maxRedirects: Math.max(0, Math.min(opts.maxRedirects ?? 5, 10)),
      allowLocalhost: !enforcePublicHost,
      enforcePublicHost,
      pinResolvedIp: strictPin,
      retryOnThrottle: opts.retryOnThrottle ?? opts.method === "GET",
    });
    const timeoutMs = Math.max(1, opts.timeoutMs ?? 12_000);
    const { value } = await httpClientSingleflight.do(
      key,
      timeoutMs,
      (effTimeout, flightSignal) =>
        executeHttpWithThrottleRetry({ ...opts, timeoutMs: effTimeout, signal: flightSignal }),
      { cloneResult: clonePublicHttpResponse },
    );
    return value;
  }
  return executeHttpWithThrottleRetry(opts);
}

interface PinnedResponse {
  status: number;
  ok: boolean;
  headers: Headers;
  bodyText: string;
  rawBody?: Buffer;
}

/**
 * Executes a single HTTP/HTTPS hop over Node's built-in `http`/`https` modules while pinning the
 * TCP connection directly to the SSRF-verified IP address(es) returned by `assertSafePublicUrlWithIps`.
 * TLS SNI & certificate hostname validation remain bound to the original URL hostname,
 * eliminating TOCTOU DNS-rebinding windows between validation and socket connect.
 */
async function executePinnedNativeHop(opts: Parameters<typeof sendOnce>[0]): ReturnType<typeof sendOnce> {
  return onceMoreWhenClosed(opts.isChange ? "POST" : (opts.method ?? "GET"), (isFresh) => sendOnce({ ...opts, isFresh }));
}

async function sendOnce(opts: {
  /** On a connection that nobody has used before. */
  isFresh?: boolean;
  isChange?: boolean;
  url: URL;
  resolvedIps: VerifiedPublicUrl["resolvedIps"];
  method: HttpRequestOptions["method"];
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  totalTimeoutMs?: number;
  maxResponseBytes: number;
  cutLongAnswer?: boolean;
  returnRawBytes?: boolean;
  signal: AbortSignal;
  isDeadlineTimedOut?: () => boolean;
}): Promise<PinnedResponse> {
  const {
    url,
    resolvedIps,
    method,
    headers,
    body,
    timeoutMs,
    totalTimeoutMs = timeoutMs,
    maxResponseBytes,
    cutLongAnswer = false,
    returnRawBytes = false,
    signal,
    isDeadlineTimedOut,
  } = opts;
  const isHttps = url.protocol === "https:";
  const pinned = resolvedIps[0];
  if (!pinned) {
    throw new Error(`No verified IP available for ${url.hostname}`);
  }

  return new Promise<PinnedResponse>((resolve, reject) => {
    const resolveAbortError = (): Error => {
      if (isDeadlineTimedOut?.()) return new HttpTimeoutError(totalTimeoutMs);
      if (signal.reason instanceof Error) return signal.reason;
      return new Error("Request aborted");
    };

    if (signal.aborted) {
      reject(resolveAbortError());
      return;
    }

    const reqHeaders: Record<string, string> = {
      ...headers,
      host: url.host,
    };
    if (!Object.keys(reqHeaders).some((k) => k.toLowerCase() === "accept-encoding")) {
      reqHeaders["accept-encoding"] = "gzip, deflate, br";
    }
    const bodyBuf = body !== undefined ? Buffer.from(body, "utf-8") : undefined;
    if (bodyBuf && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === "content-length")) {
      reqHeaders["content-length"] = String(bodyBuf.byteLength);
    }

    const lookup = pinnedLookup(resolvedIps);

    const reqOpts: https.RequestOptions = {
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port ? Number(url.port) : isHttps ? 443 : 80,
      path: `${url.pathname}${url.search}`,
      method,
      headers: reqHeaders,
      maxHeaderSize: MAX_HEADER_BYTES,
      lookup,
      ...(isHttps ? { servername: url.hostname } : {}),
      ...(opts.isFresh ? { agent: false } : {}),
    };

    const mod = isHttps ? https : http;
    const admission = answerAdmission.getStore();
    let hasAnswer = false;
    let settled = false;
    let activeAbortStreams: (() => void) | null = null;
    const finishErr = (err: unknown) => {
      if (settled) return;
      settled = true;
      activeAbortStreams?.();
      activeAbortStreams = null;
      signal.removeEventListener("abort", onAbort);
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const req = mod.request(reqOpts, (res) => {
      hasAnswer = true;
      const status = res.statusCode ?? 0;
      const outHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) outHeaders.append(k, item);
        } else {
          outHeaders.set(k, v);
        }
      }

      // Redirect, HEAD, 204, and 304 responses do not have a response body to read or decompress.
      // RFC 9110 section 9.3.2: HEAD Content-Length describes representation size, not transmitted bytes.
      if ((status >= 300 && status < 400) || method === "HEAD" || status === 204 || status === 304) {
        settled = true;
        signal.removeEventListener("abort", onAbort);
        // A redirect may still send a body, even an endless one. Nobody reads it, so the connection ends here.
        if (status >= 300 && status < 400 && status !== 304) {
          res.on("error", () => {});
          res.destroy();
        } else {
          res.resume();
        }
        resolve({
          status,
          ok: status >= 200 && status < 300,
          headers: outHeaders,
          bodyText: "",
        });
        return;
      }

      const contentLen = Number(res.headers["content-length"] ?? "0");
      if (!cutLongAnswer && Number.isFinite(contentLen) && contentLen > maxResponseBytes) {
        res.destroy();
        finishErr(new Error(`Response body exceeds ${maxResponseBytes} byte safety limit`));
        return;
      }

      const enc = String(res.headers["content-encoding"] ?? "").toLowerCase().trim();
      if (enc.includes(",")) {
        res.destroy();
        finishErr(new Error(`UNSUPPORTED_CONTENT_ENCODING: Chained content-encoding "${enc}" rejected`));
        return;
      }
      let stream: NodeJS.ReadableStream = res;
      if (enc === "" || enc === "identity") {
        stream = res;
      } else if (enc === "gzip" || enc === "x-gzip") {
        stream = res.pipe(zlib.createGunzip());
      } else if (enc === "deflate") {
        stream = res.pipe(zlib.createInflate());
      } else if (enc === "br") {
        stream = res.pipe(zlib.createBrotliDecompress());
      } else {
        res.destroy();
        finishErr(new Error(`UNSUPPORTED_CONTENT_ENCODING: Unsupported content-encoding "${enc}" rejected`));
        return;
      }

      const abortBoth = () => {
        res.destroy();
        if (stream !== res && "destroy" in stream && typeof stream.destroy === "function") {
          stream.destroy();
        }
      };
      activeAbortStreams = abortBoth;

      stream.on("error", (err) => {
        abortBoth();
        finishErr(err);
      });
      res.on("error", (err) => {
        abortBoth();
        finishErr(err);
      });

      // Nothing is read before there is room: until then the website waits, not this server's memory.
      const chunks: Buffer[] = [];
      let total = 0;
      const readAnswer = () => {
        if (settled) return;
        const finish = () => {
          if (settled) return;
          settled = true;
          activeAbortStreams = null;
          signal.removeEventListener("abort", onAbort);
          const fullBuf = Buffer.concat(chunks);
          const ct = String(res.headers["content-type"] ?? "");
          const cd = String(res.headers["content-disposition"] ?? "");
          const binCheck = detectBinaryContent(ct, cd, fullBuf);
          const shouldDecodeText = !returnRawBytes || status >= 400 || !binCheck.isBinary;
          resolve({
            status,
            ok: status >= 200 && status < 300,
            headers: outHeaders,
            bodyText: shouldDecodeText ? fullBuf.toString("utf-8") : "",
            ...(returnRawBytes || binCheck.isBinary ? { rawBody: fullBuf } : {}),
          });
        };
        stream.on("data", (chunk: Buffer | string) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          total += buf.byteLength;
          if (total > maxResponseBytes) {
            if (cutLongAnswer) {
              chunks.push(buf.subarray(0, buf.byteLength - (total - maxResponseBytes)));
              finish();
              abortBoth();
              return;
            }
            abortBoth();
            finishErr(new Error(`Response body exceeds ${maxResponseBytes} byte safety limit`));
            return;
          }
          chunks.push(buf);
        });
        stream.on("end", finish);
      };
      const room = roomForAnswer(outHeaders, admission);
      if (!room) readAnswer();
      else {
        room.then(readAnswer).catch((err: unknown) => {
          abortBoth();
          finishErr(err);
        });
      }
    });

    const onAbort = () => {
      const err = resolveAbortError();
      req.destroy(err);
      finishErr(err);
    };
    signal.addEventListener("abort", onAbort, { once: true });

    req.setTimeout(Math.max(1, Math.ceil(timeoutMs)), () => {
      const err = new HttpTimeoutError(totalTimeoutMs);
      req.destroy(err);
      finishErr(err);
    });
    req.on("error", (err) => finishErr(noteClosed(req, err, hasAnswer)));

    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function resolveRedirectMethod(
  currentMethod: HttpRequestOptions["method"],
  hopStatus: number,
  isCrossOrigin: boolean,
): { nextMethod: HttpRequestOptions["method"]; dropBody: boolean } {
  // RFC 9110 section 9.3.2: HEAD is safe and bodyless; preserve HEAD across redirects.
  if (currentMethod === "HEAD") {
    return { nextMethod: "HEAD", dropBody: true };
  }
  if (hopStatus === 301 || hopStatus === 302 || hopStatus === 303 || isCrossOrigin) {
    return { nextMethod: "GET", dropBody: true };
  }
  return { nextMethod: currentMethod, dropBody: false };
}

async function executeHttpOnce(
  opts: HttpRequestOptions,
): Promise<HttpResponse> {
  assertNetworkAllowed(`http ${opts.method} ${opts.url}`, opts.offline);

  const start = performance.now();
  opts = { ...opts, url: requireTlsForPublicUrl(opts.url) };
  if (opts.timeoutMs !== undefined && (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)) {
    throw new HttpTimeoutError(Math.max(0, Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : 0));
  }
  const timeoutMs = opts.timeoutMs ?? 12000;
  const maxResponseBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  // Default to DNS-pinned native HTTPS/HTTP sockets across ALL traffic to eliminate DNS-rebinding
  // TOCTOU windows. Opt out only via explicit `pinResolvedIp: false` or `WEBRAIL_ALLOW_UNPINNED_IMPIT=true`.
  const strictPin =
    opts.pinResolvedIp ?? process.env.WEBRAIL_ALLOW_UNPINNED_IMPIT !== "true";
  const impersonate = strictPin ? "none" : (opts.impersonate ?? "chrome");
  // Enforce SSRF guard by default EVERYWHERE (CLI, MCP, server, Docker) unless explicitly
  // running loopback unit tests or opted into local dev via WEBRAIL_ALLOW_LOCALHOST=true.
  const allowLocalEnv =
    isLocalhostAllowedByEnv();
  const enforcePublic = opts.enforcePublicHost ?? !allowLocalEnv;

  const makeOuterAbortErr = (sig: AbortSignal): Error => {
    if (sig.reason instanceof Error) return sig.reason;
    const err = new Error(typeof sig.reason === "string" && sig.reason ? sig.reason : "Request aborted");
    err.name = "AbortError";
    return err;
  };
  if (opts.signal?.aborted) {
    throw makeOuterAbortErr(opts.signal);
  }

  const controller = new AbortController();
  const outerSignal = opts.signal;
  let deadlineTimedOut = false;
  const onOuterAbort = () => controller.abort(outerSignal?.reason);
  if (outerSignal) {
    if (outerSignal.aborted) controller.abort(outerSignal.reason);
    else outerSignal.addEventListener("abort", onOuterAbort, { once: true });
  }
  const deadlineAt = Date.now() + timeoutMs;
  const timer = setTimeout(() => {
    deadlineTimedOut = true;
    controller.abort(new HttpTimeoutError(timeoutMs));
  }, timeoutMs);

  const checkCancelled = () => {
    if (deadlineTimedOut) throw new HttpTimeoutError(timeoutMs);
    if (controller.signal.aborted) throw makeOuterAbortErr(controller.signal);
  };

  try {
    const initialActionKind: "read" | "write" =
      opts.actionKind ?? (opts.method === "GET" || opts.method === "HEAD" ? "read" : "write");
    opts.policyCheck?.(opts.url, initialActionKind);
    let verifiedHop: Awaited<ReturnType<typeof assertSafePublicUrlWithIps>>;
    try {
      verifiedHop = await assertSafePublicUrlWithIps(opts.url, {
        allowLocalhost: !enforcePublic,
        signal: controller.signal,
      });
    } catch (dnsErr) {
      if (deadlineTimedOut) throw new HttpTimeoutError(timeoutMs);
      throw dnsErr;
    }
    checkCancelled();

    const passportHeaders: Record<string, string> = opts.passport
      ? {
          "webrail-agent-passport": buildAgentPassportHeader(
            opts.method,
            opts.url,
            opts.passport,
          ),
        }
      : {};

    let domainForUa = "webrail.dev";
    try {
      domainForUa = new URL(opts.url).hostname.replace(/^www\./, "");
    } catch {
      // ignore malformed URL
    }

    const hasExplicitAccept = Object.keys(opts.headers ?? {}).some(
      (k) => k.toLowerCase() === "accept",
    );
    const initialCookieHeader =
      opts.ephemeralCookieHeader ??
      (opts.initialCookieJar && opts.initialCookieJar.length > 0
        ? selectTransientCookieHeader(opts.initialCookieJar, opts.url)
        : undefined);
    let headers: Record<string, string> = {
      ...(hasExplicitAccept
        ? {}
        : { accept: "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7" }),
      "accept-language": acceptLanguageFor(opts.signedInBrowser?.locale),
      ...(impersonate === "none"
        ? { "user-agent": opts.signedInBrowser?.userAgent ?? buildHonestUserAgent(domainForUa) }
        : {}),
      ...(opts.headers ?? {}),
      ...passportHeaders,
    };
    if (initialCookieHeader) {
      for (const hk of Object.keys(headers)) {
        if (hk.toLowerCase() === "cookie") delete headers[hk];
      }
      headers.cookie = initialCookieHeader;
    }

    let currentUrl = opts.url;
    let currentMethod: HttpRequestOptions["method"] = opts.method;
    let currentBody = opts.method !== "GET" && opts.method !== "HEAD" ? opts.body : undefined;
    let res: Response | null = null;
    let pinnedRes: PinnedResponse | null = null;
    let accumulatedCookies: TransientCookie[] = applyCookieMutations(
      [],
      opts.initialCookieJar ?? [],
    );
    const responseCookies: TransientCookie[] = [];
    const maxHops = Math.max(0, Math.min(opts.maxRedirects ?? 5, 10));

    // Explicit hop-by-hop redirect loop (both Impit and pinned native HTTP run with manual redirects!):
    // - Validates every redirect target against SSRF guard BEFORE connecting (and pins IP on native).
    // - Strips ALL non-allowlisted / Vault headers and Vault query params on cross-origin redirects.
    // - NEVER forwards mutating request bodies across origins (even on 307/308).
    // - Preserves origin/path/secure-scoped transient Set-Cookie values across intermediate hops.
    for (let hop = 0; hop <= maxHops; hop++) {
      checkCancelled();
      assertTlsOrLoopback(verifiedHop);
      if (hop === 0) {
        opts.onBeforeTransport?.();
      }
      if (
        hop > 0 &&
        (accumulatedCookies.length > 0 ||
          responseCookies.length > 0 ||
          (opts.initialCookieJar && opts.initialCookieJar.length > 0))
      ) {
        const hopCookie = selectTransientCookieHeader(accumulatedCookies, currentUrl);
        if (hopCookie) {
          headers = { ...headers, cookie: hopCookie };
        } else {
          for (const hk of Object.keys(headers)) {
            if (hk.toLowerCase() === "cookie") delete headers[hk];
          }
        }
      }

      res = null;
      pinnedRes = null;
      if (impersonate === "none") {
        checkCancelled();
        const remainingMs = deadlineAt - Date.now();
        if (remainingMs <= 0) {
          deadlineTimedOut = true;
          throw new HttpTimeoutError(timeoutMs);
        }
        pinnedRes = await executePinnedNativeHop({
          url: verifiedHop.url,
          resolvedIps: verifiedHop.resolvedIps,
          method: currentMethod,
          isChange: opts.isChange || opts.actionKind === "write",
          headers,
          body: currentBody,
          timeoutMs: remainingMs,
          totalTimeoutMs: timeoutMs,
          maxResponseBytes,
          cutLongAnswer: opts.cutLongAnswer,
          returnRawBytes: opts.returnRawBytes,
          signal: controller.signal,
          isDeadlineTimedOut: () => deadlineTimedOut,
        });
      } else {
        checkCancelled();
        const remainingMs = deadlineAt - Date.now();
        if (remainingMs <= 0) {
          deadlineTimedOut = true;
          throw new HttpTimeoutError(timeoutMs);
        }
        const client = await getImpitClient(impersonate, verifiedHop.url);
        let onImpitAbort: (() => void) | null = null;
        let raceResolved = false;
        try {
          const impitPromise = client.fetch(currentUrl, {
            method: currentMethod,
            headers,
            body: currentBody,
            timeout: remainingMs,
            signal: controller.signal,
          } as Parameters<typeof client.fetch>[1]);
          impitPromise.then(
            (lateRes) => {
              if (!raceResolved && controller.signal.aborted) {
                const bodyObj = (lateRes as unknown as Response | undefined)?.body;
                void bodyObj?.cancel?.().catch(() => {});
              }
            },
            () => {},
          );
          const abortRace = new Promise<never>((_, reject) => {
            onImpitAbort = () => {
              reject(
                deadlineTimedOut
                  ? new HttpTimeoutError(timeoutMs)
                  : makeOuterAbortErr(controller.signal),
              );
            };
            if (controller.signal.aborted) onImpitAbort();
            else controller.signal.addEventListener("abort", onImpitAbort, { once: true });
          });
          res = (await Promise.race([impitPromise, abortRace])) as unknown as Response;
          raceResolved = true;
          checkCancelled();
        } catch (fetchErr) {
          if (deadlineTimedOut) {
            throw new HttpTimeoutError(timeoutMs);
          }
          throw fetchErr;
        } finally {
          if (onImpitAbort) {
            controller.signal.removeEventListener("abort", onImpitAbort);
          }
        }
      }

      const hopStatus = pinnedRes ? pinnedRes.status : res!.status;
      const hopHeaders = pinnedRes
        ? pinnedRes.headers
        : (res!.headers as unknown as Headers);
      const hopCookies = parseTransientCookies(hopHeaders, currentUrl);
      if (hopCookies.length > 0) {
        accumulatedCookies = applyCookieMutations(accumulatedCookies, hopCookies);
        responseCookies.push(...hopCookies);
      }

      if (hopStatus >= 300 && hopStatus < 400) {
        const loc = hopHeaders.get("location");
        if (!loc) break;
        if (res?.body) {
          void res.body.cancel?.().catch(() => {});
        }
        if (hop === maxHops) {
          throw new Error(`Exceeded maximum redirect hops (${maxHops})`);
        }
        checkCancelled();
        const prevOrigin = new URL(currentUrl).origin;
        let nextUrl = requireTlsForPublicUrl(new URL(loc, currentUrl).toString());
        const nextOriginPreCheck = new URL(nextUrl).origin;
        const isCrossOriginPreCheck = nextOriginPreCheck !== prevOrigin;
        const { nextMethod: preNextMethod } = resolveRedirectMethod(
          currentMethod,
          hopStatus,
          isCrossOriginPreCheck,
        );
        // Recompute hopActionKind from the effective outgoing method so a 302/303
        // downgrade to GET followed by a same-origin 307/308 never reuses stale "write".
        const hopActionKind: "read" | "write" =
          preNextMethod === "GET" || preNextMethod === "HEAD"
            ? "read"
            : (opts.actionKind ?? "write");
        // Enforce policy on EVERY 3xx redirect hop BEFORE DNS lookup or TCP connect
        opts.policyCheck?.(nextUrl, hopActionKind);
        try {
          verifiedHop = await assertSafePublicUrlWithIps(nextUrl, {
            allowLocalhost: !enforcePublic,
            signal: controller.signal,
          });
        } catch (dnsErr) {
          if (deadlineTimedOut) throw new HttpTimeoutError(timeoutMs);
          throw dnsErr;
        }
        const nextOrigin = new URL(nextUrl).origin;
        const isCrossOrigin = nextOrigin !== prevOrigin;
        if (isCrossOrigin) {
          const isReadOnlyMethod = currentMethod === "GET" || currentMethod === "HEAD";
          if (
            !opts.allowCrossOriginWriteRedirect &&
            (currentBody !== undefined ||
              (!isReadOnlyMethod && (hopStatus === 307 || hopStatus === 308)))
          ) {
            throw new Error(
              `CROSS_ORIGIN_WRITE_REDIRECT_BLOCKED: Refused to forward ${currentMethod} request body across origin boundary (${prevOrigin} -> ${nextOrigin}) on HTTP ${hopStatus}.`,
            );
          }
          headers = stripSensitiveHeadersForCrossOrigin(headers, opts.vaultHeaderNames);
          nextUrl = stripVaultQueryParamsFromUrl(nextUrl, opts.vaultQueryParamNames);
          verifiedHop = { ...verifiedHop, url: new URL(nextUrl) };
        }
        currentUrl = nextUrl;
        const { nextMethod, dropBody } = resolveRedirectMethod(
          currentMethod,
          hopStatus,
          isCrossOrigin,
        );
        currentMethod = nextMethod;
        if (dropBody) {
          currentBody = undefined;
          // Drop content-type when method drops body or crosses origin
          for (const hk of Object.keys(headers)) {
            if (hk.toLowerCase() === "content-type") delete headers[hk];
          }
        }
        continue;
      }
      break;
    }

    if (!pinnedRes && !res) {
      throw new Error("HTTP request produced no response");
    }
    const finalStatus = pinnedRes ? pinnedRes.status : res!.status;
    const finalOk = pinnedRes ? pinnedRes.ok : res!.ok;
    const finalHeadersObj = pinnedRes ? pinnedRes.headers : (res!.headers as unknown as Headers);
    let body: string;
    let rawBody: Buffer | undefined;
    if (pinnedRes) {
      body = pinnedRes.bodyText;
      rawBody = pinnedRes.rawBody;
    } else if (currentMethod === "HEAD" || finalStatus === 204 || finalStatus === 304) {
      // RFC 9110 section 9.3.2: HEAD/204/304 responses carry no body; skip Content-Length cap.
      try {
        await res!.body?.cancel?.();
      } catch {
        // ignore cancel errors
      }
      body = "";
    } else {
      const fullBuf = await readResponseBodyBufferWithCap(res!, maxResponseBytes, {
        signal: controller.signal,
        getCancelError: () =>
          deadlineTimedOut
            ? new HttpTimeoutError(timeoutMs)
            : makeOuterAbortErr(controller.signal),
      });
      const ct = finalHeadersObj.get("content-type") ?? "";
      const cd = finalHeadersObj.get("content-disposition") ?? "";
      const binCheck = detectBinaryContent(ct, cd, fullBuf);
      const shouldDecodeText = !opts.returnRawBytes || finalStatus >= 400 || !binCheck.isBinary;
      body = shouldDecodeText ? fullBuf.toString("utf-8") : "";
      if (opts.returnRawBytes || binCheck.isBinary) {
        rawBody = fullBuf;
      }
    }
    checkCancelled();
    const respHeaders: Record<string, string> = {};
    finalHeadersObj.forEach((v, k) => {
      respHeaders[k.toLowerCase()] = v;
    });
    const combinedCookieHeader = selectTransientCookieHeader(accumulatedCookies, currentUrl);
    if (finalOk && opts.method === "GET" && !Object.keys(opts.headers ?? {}).some((name) => /^(?:cookie|authorization)$/i.test(name))) hear(opts.url, respHeaders["content-type"] ?? "", body);
    return {
      status: finalStatus,
      ok: finalOk,
      headers: respHeaders,
      body,
      ...(rawBody ? { rawBody } : {}),
      latencyMs: Math.round(performance.now() - start),
      transport:
        impersonate === "none"
          ? "native-fetch"
          : impersonate === "chrome"
            ? "impit-chrome"
            : "impit-firefox",
      finalUrl: currentUrl,
      ephemeralCookieHeader: combinedCookieHeader,
      ephemeralCookies: responseCookies,
    };
  } finally {
    clearTimeout(timer);
    if (outerSignal) outerSignal.removeEventListener("abort", onOuterAbort);
  }
}
