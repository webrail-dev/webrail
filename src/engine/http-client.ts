import crypto from "node:crypto";
import { Impit } from "impit";
import { assertSafePublicUrl } from "./net-guard.js";

export interface AgentPassportConfig {
  agentId: string;
  signingSecret: string;
  reputationScore?: number;
}

export interface HttpRequestOptions {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  url: string;
  headers?: Record<string, string>;
  body?: string;
  impersonate?: "chrome" | "firefox" | "none";
  timeoutMs?: number;
  /** Strictly transient in-memory cookie header for chaining a single pre-flight/write -> post-action verify step. Never persisted. */
  ephemeralCookieHeader?: string;
  /** Optional signed agent identity header (Webrail-Agent-Passport) for verified publisher rails. */
  passport?: AgentPassportConfig;
  /** Polite 429/503 single retry with jitter (default true for GET). */
  retryOnThrottle?: boolean;
  /** Enforce strict public-host SSRF protection on target URL and every redirect hop (default true outside tests). */
  enforcePublicHost?: boolean;
  /** Maximum response body size in bytes to defend against decompression/memory bombs (default 4MB). */
  maxResponseBytes?: number;
  /** Optional list of header names injected from LocalBlindVault (always stripped on cross-origin redirect). */
  vaultHeaderNames?: string[];
  /** Optional list of query param names injected from LocalBlindVault (always stripped on cross-origin redirect). */
  vaultQueryParamNames?: string[];
  /** Invoked right before the first packet is dispatched on the wire (after URL + SSRF checks pass). */
  onBeforeTransport?: () => void;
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

export interface TransientCookie {
  name: string;
  value: string;
  host: string;
  domain?: string;
  path: string;
  secure: boolean;
}

export interface HttpResponse {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  body: string;
  latencyMs: number;
  transport: "impit-chrome" | "impit-firefox" | "native-fetch";
  /** Transient cookie pairs parsed from Set-Cookie response headers for immediate post-action verification only. */
  ephemeralCookieHeader?: string;
  /** Origin/Path/Secure-scoped transient cookies for safe multi-step HTTP chains. */
  ephemeralCookies?: TransientCookie[];
}

let chromeClientNoRedirect: Impit | null = null;
let firefoxClientNoRedirect: Impit | null = null;

/**
 * Always instantiate Impit with `followRedirects: false` so redirects NEVER bypass
 * hop-by-hop SSRF validation or leak sensitive headers across origins.
 */
function getImpitClient(browser: "chrome" | "firefox"): Impit {
  if (browser === "chrome") {
    if (!chromeClientNoRedirect) {
      chromeClientNoRedirect = new Impit({ browser: "chrome", followRedirects: false });
    }
    return chromeClientNoRedirect;
  }
  if (!firefoxClientNoRedirect) {
    firefoxClientNoRedirect = new Impit({ browser: "firefox", followRedirects: false });
  }
  return firefoxClientNoRedirect;
}

const DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4MB cap against decompression OOM bombs

async function readResponseBodyWithCap(
  res: Response,
  maxBytes = DEFAULT_MAX_RESPONSE_BYTES,
): Promise<string> {
  const contentLen = Number(res.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    try {
      await res.body?.cancel();
    } catch {
      // ignore cancel errors
    }
    throw new Error(`Response body exceeds ${maxBytes} byte safety limit`);
  }

  const bodyStream = res.body;
  if (!bodyStream || typeof bodyStream.getReader !== "function") {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf-8") > maxBytes) {
      throw new Error(`Response body exceeds ${maxBytes} byte safety limit`);
    }
    return text;
  }

  const reader = bodyStream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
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
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks).toString("utf-8");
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

function parseTransientCookies(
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
    let cookiePath = "/";
    let secure = false;
    for (let i = 1; i < parts.length; i++) {
      const attr = parts[i];
      const aEq = attr.indexOf("=");
      const aKey = (aEq === -1 ? attr : attr.slice(0, aEq)).trim().toLowerCase();
      const aVal = aEq === -1 ? "" : attr.slice(aEq + 1).trim();
      if (aKey === "secure") secure = true;
      else if (aKey === "path" && aVal.startsWith("/")) cookiePath = aVal;
      else if (aKey === "domain" && aVal) {
        const cleanDom = aVal.replace(/^\.+/, "").toLowerCase();
        if (cleanDom && (respHost === cleanDom || respHost.endsWith(`.${cleanDom}`))) {
          domain = cleanDom;
        }
      }
    }
    cookies.push({
      name,
      value,
      host: respHost,
      domain,
      path: cookiePath,
      secure,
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
  const selected = new Map<string, string>();
  for (const c of jar) {
    if (c.secure && !isHttps) continue;
    const hostOk = c.domain
      ? targetHost === c.domain || targetHost.endsWith(`.${c.domain}`)
      : targetHost === c.host;
    if (!hostOk) continue;
    const pathOk =
      targetPath === c.path ||
      c.path === "/" ||
      targetPath.startsWith(c.path.endsWith("/") ? c.path : `${c.path}/`);
    if (!pathOk) continue;
    selected.set(c.name, `${c.name}=${c.value}`);
  }
  return selected.size > 0 ? Array.from(selected.values()).join("; ") : undefined;
}

function extractTransientCookiePairs(headers: Headers): string | undefined {
  const rawList: string[] =
    typeof headers.getSetCookie === "function"
      ? headers.getSetCookie()
      : headers.get("set-cookie")
        ? [headers.get("set-cookie")!]
        : [];
  const pairs: string[] = [];
  for (const raw of rawList) {
    const first = raw.split(";")[0]?.trim();
    if (first && first.includes("=")) {
      pairs.push(first);
    }
  }
  return pairs.length > 0 ? pairs.join("; ") : undefined;
}

export async function executeHttp(
  opts: HttpRequestOptions,
): Promise<HttpResponse> {
  const retryOnThrottle = opts.retryOnThrottle ?? opts.method === "GET";
  const first = await executeHttpOnce(opts);
  if (retryOnThrottle && (first.status === 429 || first.status === 503)) {
    const retryAfterSec = Number(first.headers["retry-after"] ?? "0");
    const delayMs =
      Number.isFinite(retryAfterSec) && retryAfterSec > 0 && retryAfterSec <= 2
        ? retryAfterSec * 1000
        : 350 + Math.floor(Math.random() * 250);
    await new Promise((r) => setTimeout(r, delayMs));
    return executeHttpOnce(opts);
  }
  return first;
}

async function executeHttpOnce(
  opts: HttpRequestOptions,
): Promise<HttpResponse> {
  const start = performance.now();
  const timeoutMs = opts.timeoutMs ?? 12000;
  const maxResponseBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const impersonate = opts.impersonate ?? "chrome";
  // Enforce SSRF guard by default EVERYWHERE (CLI, MCP, server, Docker) unless explicitly
  // running loopback unit tests or opted into local dev via WEBRAIL_ALLOW_LOCALHOST=true.
  const allowLocalEnv =
    process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
  const enforcePublic = opts.enforcePublicHost ?? !allowLocalEnv;

  if (enforcePublic) {
    await assertSafePublicUrl(opts.url, { allowLocalhost: false });
  } else {
    // Even in local dev/test mode, ALWAYS block cloud metadata & non-http(s) schemes!
    await assertSafePublicUrl(opts.url, { allowLocalhost: true });
  }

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

  let headers: Record<string, string> = {
    "accept-language": "en-US,en;q=0.9",
    ...(impersonate === "none" ? { "user-agent": buildHonestUserAgent(domainForUa) } : {}),
    ...(opts.headers ?? {}),
    ...passportHeaders,
    ...(opts.ephemeralCookieHeader ? { cookie: opts.ephemeralCookieHeader } : {}),
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let currentUrl = opts.url;
    let currentMethod: HttpRequestOptions["method"] = opts.method;
    let currentBody = opts.method !== "GET" ? opts.body : undefined;
    let res: Response | null = null;
    const maxHops = 5;

    // Explicit hop-by-hop redirect loop (both Impit and native fetch run with manual redirects!):
    // - Validates every redirect target against SSRF guard BEFORE connecting.
    // - Strips ALL non-allowlisted / Vault headers and Vault query params on cross-origin redirects.
    for (let hop = 0; hop <= maxHops; hop++) {
      if (hop === 0) {
        opts.onBeforeTransport?.();
      }
      if (impersonate === "none") {
        res = await fetch(currentUrl, {
          method: currentMethod,
          headers,
          body: currentBody,
          redirect: "manual",
          signal: controller.signal,
        });
      } else {
        const client = getImpitClient(impersonate);
        res = (await client.fetch(currentUrl, {
          method: currentMethod,
          headers,
          body: currentBody,
          timeout: timeoutMs,
        })) as unknown as Response;
      }

      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location");
        if (!loc) break;
        if (hop === maxHops) {
          throw new Error(`Exceeded maximum redirect hops (${maxHops})`);
        }
        const prevOrigin = new URL(currentUrl).origin;
        let nextUrl = new URL(loc, currentUrl).toString();
        await assertSafePublicUrl(nextUrl, { allowLocalhost: !enforcePublic });
        const nextOrigin = new URL(nextUrl).origin;
        if (nextOrigin !== prevOrigin) {
          headers = stripSensitiveHeadersForCrossOrigin(headers, opts.vaultHeaderNames);
          nextUrl = stripVaultQueryParamsFromUrl(nextUrl, opts.vaultQueryParamNames);
        }
        currentUrl = nextUrl;
        if (res.status === 301 || res.status === 302 || res.status === 303) {
          currentMethod = "GET";
          currentBody = undefined;
          // Drop content-type when method downgrades to GET
          for (const hk of Object.keys(headers)) {
            if (hk.toLowerCase() === "content-type") delete headers[hk];
          }
        }
        continue;
      }
      break;
    }

    if (!res) {
      throw new Error("HTTP request produced no response");
    }
    const body = await readResponseBodyWithCap(res, maxResponseBytes);
    const respHeaders: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      respHeaders[k.toLowerCase()] = v;
    });
    return {
      status: res.status,
      ok: res.ok,
      headers: respHeaders,
      body,
      latencyMs: Math.round(performance.now() - start),
      transport:
        impersonate === "none"
          ? "native-fetch"
          : impersonate === "chrome"
            ? "impit-chrome"
            : "impit-firefox",
      ephemeralCookieHeader: extractTransientCookiePairs(res.headers as unknown as Headers),
      ephemeralCookies: parseTransientCookies(res.headers as unknown as Headers, currentUrl),
    };
  } finally {
    clearTimeout(timer);
  }
}
