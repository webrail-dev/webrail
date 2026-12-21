import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import zlib from "node:zlib";
import type * as cheerio from "cheerio";
import {
  DEFAULT_MAX_DOWNLOAD_BYTES,
  detectBinaryContent,
  HARD_MAX_DOWNLOAD_BYTES,
} from "./binary-download.js";
import { hasRawUrlUserinfo, isPrivateOrReservedIp } from "./net-guard.js";
import { assertNetworkAllowed } from "./safety-policy.js";
import {
  buildHttpCoalesceKey,
  canCoalesceHttpRequest,
  clonePublicHttpResponse,
  isSensitivePublicParamKey,
  isSensitivePublicSecretValue,
  isTimeoutError,
  PUBLIC_COALESCE_ALLOWED_HEADERS,
  SingleflightGroup,
} from "./singleflight.js";

export const HONEST_BOT_UA = "WebrailAgent/1.0 (+https://webrail.dev/bot)";

export {
  isPrivateOrReservedIp,
  isSensitivePublicParamKey as isSensitiveParamKey,
  isSensitivePublicSecretValue as isSensitiveSecretValue,
};

/**
 * Slices a string prefix of at most `maxLen` UTF-16 code units without splitting surrogate pairs.
 */
export function safeSlicePrefix(input: unknown, maxLen: number): string {
  const s = String(input ?? "");
  if (maxLen <= 0) return "";
  if (s.length <= maxLen) return s;
  let end = maxLen;
  const hi = s.charCodeAt(end - 1);
  const lo = s.charCodeAt(end);
  if (end > 0 && hi >= 0xd800 && hi <= 0xdbff && lo >= 0xdc00 && lo <= 0xdfff) {
    end--;
  }
  return s.slice(0, end);
}

export interface ByteBudgetReservation {
  readonly granted: number;
  readonly held: number;
  readonly remaining: number;
  shrinkTo(newHeld: number): void;
  consumeFromReservation(n: number): void;
  release(): void;
}

export interface ByteBudgetOptions {
  maxDecodedBytes?: number;
}

/**
 * Real-time aggregate byte budget shared across concurrent public fetches.
 * Tracks raw wire bytes, decoded bytes, and accepted bytes separately, supports
 * sibling-aware capacity reservations, and aborts all registered in-flight controllers
 * immediately upon budget exhaustion.
 */
export class ByteBudget {
  readonly maxBytes: number;
  readonly maxDecodedBytes: number;
  rawBytesObserved = 0;
  decodedBytesObserved = 0;
  acceptedBytes = 0;
  reservedBytes = 0;
  exhausted = false;
  private readonly controllers = new Set<AbortController>();
  private readonly waiters: Array<() => void> = [];

  constructor(maxBytes: number, opts: ByteBudgetOptions = {}) {
    this.maxBytes = Math.max(1, Math.floor(Number(maxBytes) || 2.5 * 1024 * 1024));
    this.maxDecodedBytes = Math.max(
      this.maxBytes,
      Math.floor(Number(opts.maxDecodedBytes) || this.maxBytes * 4),
    );
  }

  /** Alias for exact raw wire bytes observed across all transfers. */
  get totalBytes(): number {
    return this.rawBytesObserved;
  }

  get remaining(): number {
    if (this.exhausted) return 0;
    return Math.max(0, this.maxBytes - this.rawBytesObserved - this.reservedBytes);
  }

  get remainingUnreserved(): number {
    if (this.exhausted) return 0;
    return Math.max(0, this.maxBytes - this.rawBytesObserved);
  }

  registerController(controller: AbortController | null | undefined): () => void {
    if (!controller) return () => {};
    if (this.exhausted) {
      controller.abort(
        new Error(`BYTE_BUDGET_EXCEEDED: Aggregate byte budget (${this.maxBytes}) exhausted`),
      );
      return () => {};
    }
    this.controllers.add(controller);
    return () => {
      this.controllers.delete(controller);
    };
  }

  abortAll(): void {
    this.exhausted = true;
    const err = new Error(
      `BYTE_BUDGET_EXCEEDED: Aggregate byte budget (${this.maxBytes}) exhausted`,
    );
    for (const ac of this.controllers) {
      try {
        ac.abort(err);
      } catch {
        // ignore already-aborted controllers
      }
    }
    this.controllers.clear();
    this.wakeWaiters();
  }

  private wakeWaiters(): void {
    const list = this.waiters.splice(0, this.waiters.length);
    for (const resolve of list) resolve();
  }

  private createReservationObject(granted: number): ByteBudgetReservation {
    let held = granted;
    const budget = this;
    const resObj: ByteBudgetReservation = {
      granted,
      get held() {
        return held;
      },
      get remaining() {
        return Math.min(held, budget.availableFor(resObj));
      },
      shrinkTo(newHeld: number) {
        const clamped = Math.max(0, Math.min(held, Math.floor(newHeld)));
        const delta = held - clamped;
        if (delta > 0) {
          held = clamped;
          budget.reservedBytes = Math.max(0, budget.reservedBytes - delta);
          budget.wakeWaiters();
        }
      },
      consumeFromReservation(n: number) {
        const used = Math.min(held, Math.max(0, Math.floor(n)));
        held -= used;
        budget.reservedBytes = Math.max(0, budget.reservedBytes - used);
        if (held === 0) budget.wakeWaiters();
      },
      release() {
        if (held > 0) {
          budget.reservedBytes = Math.max(0, budget.reservedBytes - held);
          held = 0;
          budget.wakeWaiters();
        }
      },
    };
    return resObj;
  }

  async acquireReservation(
    desiredBytes: number,
    signal?: AbortSignal,
  ): Promise<ByteBudgetReservation | null> {
    const want = Math.max(1, Math.floor(Number(desiredBytes) || 1));
    while (true) {
      if (signal?.aborted) {
        throw new Error("Request aborted");
      }
      if (this.exhausted || this.remainingUnreserved <= 0) {
        return null;
      }
      if (this.remaining > 0) {
        const granted = Math.min(want, this.remaining);
        this.reservedBytes += granted;
        return this.createReservationObject(granted);
      }
      if (this.reservedBytes <= 0) {
        return null;
      }
      await new Promise<void>((resolve) => {
        const onAbort = () => {
          const idx = this.waiters.indexOf(done);
          if (idx >= 0) this.waiters.splice(idx, 1);
          resolve();
        };
        const done = () => {
          if (signal) signal.removeEventListener("abort", onAbort);
          resolve();
        };
        if (signal) signal.addEventListener("abort", onAbort, { once: true });
        this.waiters.push(done);
      });
    }
  }

  availableFor(reservation: ByteBudgetReservation | null = null): number {
    if (this.exhausted) return 0;
    const ownHeld = reservation ? reservation.held : 0;
    const otherReserved = Math.max(0, this.reservedBytes - ownHeld);
    return Math.max(0, this.maxBytes - this.rawBytesObserved - otherReserved);
  }

  tryAdmitDeclaredLength(
    contentLen: number,
    reservation: ByteBudgetReservation | null = null,
  ): { ok: boolean; available: number; adHocReservation: ByteBudgetReservation | null } {
    const len = Math.max(0, Math.floor(Number(contentLen) || 0));
    if (this.exhausted) return { ok: false, available: 0, adHocReservation: null };
    const avail = this.availableFor(reservation);
    const maxAllowed = reservation ? Math.min(reservation.held, avail) : avail;
    if (len > maxAllowed) {
      return { ok: false, available: maxAllowed, adHocReservation: null };
    }
    let adHocReservation: ByteBudgetReservation | null = null;
    if (!reservation && len > 0) {
      this.reservedBytes += len;
      adHocReservation = this.createReservationObject(len);
    }
    return { ok: true, available: maxAllowed, adHocReservation };
  }

  recordRaw(bytes: number, reservation: ByteBudgetReservation | null = null): boolean {
    const n = Math.max(0, Math.floor(bytes));
    if (this.exhausted) return false;
    const avail = this.availableFor(reservation);
    const maxForTransfer = reservation ? Math.min(reservation.held, avail) : avail;
    if (n > maxForTransfer) {
      // Do NOT consume into sibling reservations; abortAll only when no sibling reservations hold capacity
      if (!reservation && this.reservedBytes === 0) {
        this.abortAll();
      }
      return false;
    }
    if (reservation) reservation.consumeFromReservation(n);
    this.rawBytesObserved += n;
    if (this.rawBytesObserved > this.maxBytes) {
      this.abortAll();
      return false;
    }
    return true;
  }

  recordDecoded(bytes: number): boolean {
    const n = Math.max(0, Math.floor(bytes));
    this.decodedBytesObserved += n;
    if (this.decodedBytesObserved > this.maxDecodedBytes) {
      this.abortAll();
      return false;
    }
    return true;
  }

  recordAccepted(bytes: number): void {
    this.acceptedBytes += Math.max(0, Math.floor(bytes));
  }

  tryConsume(bytes: number): boolean {
    const n = Math.max(0, Math.floor(bytes));
    if (this.rawBytesObserved + n > this.maxBytes) {
      return false;
    }
    this.rawBytesObserved += n;
    this.decodedBytesObserved += n;
    this.acceptedBytes += n;
    return true;
  }
}

export function sanitizePublicUrlForOutput(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    u.username = "";
    u.password = "";
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      if (isSensitivePublicParamKey(k) || isSensitivePublicSecretValue(v)) {
        u.searchParams.set(k, "[REDACTED]");
      }
    }
    return u.toString();
  } catch {
    return "";
  }
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h === "::ffff:127.0.0.1"
  );
}

function isAlwaysBlockedHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return (
    h === "metadata.google.internal" ||
    h === "metadata.goog" ||
    h === "169.254.169.254" ||
    h === "169.254.170.2" ||
    h === "fd00:ec2::254" ||
    h.endsWith(".internal") ||
    h.endsWith(".local") ||
    h.endsWith(".arpa")
  );
}

export interface PublicUrlCheckOptions {
  allowLocalhost?: boolean;
  deadlineAt?: number;
  timeoutMs?: number;
  totalTimeoutMs?: number;
  signal?: AbortSignal;
  isDeadlineTimedOut?: () => boolean;
  lookupFn?: (
    hostname: string,
    opts: { all: true },
  ) => Promise<Array<{ address: string; family: number }>> | Array<{ address: string; family: number }>;
}

export interface VerifiedPinnedUrl {
  url: URL;
  resolvedIps: Array<{ address: string; family: 4 | 6 }>;
}

export const MAX_USER_INPUT_URL_LENGTH = 2048;

const DISALLOWED_INPUT_SCHEMES_RE =
  /^(?:javascript|data|file|vbscript|ftp|ftps|about|blob|chrome|chrome-extension|edge|ws|wss|gopher|mailto|tel):/i;
const HAS_SCHEME_PREFIX_RE = /^[a-z][a-z0-9+.-]*:/i;
const BARE_HOST_WITH_PORT_RE = /^(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+):\d+(?:[/?#]|$)/i;

export function assertSafePublicUrlSync(
  rawUrl: string,
  opts: { allowLocalhost?: boolean; maxLength?: number } = {},
): URL {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new Error("INVALID_URL: URL cannot be empty");
  }
  if (/[\x00-\x1f\x7f]/.test(rawUrl)) {
    throw new Error("INVALID_URL: URL contains invalid control characters");
  }
  const maxLength = opts.maxLength ?? MAX_USER_INPUT_URL_LENGTH;
  if (rawUrl.length > maxLength) {
    throw new Error(`INVALID_URL: URL exceeds maximum length of ${maxLength} characters`);
  }
  if (hasRawUrlUserinfo(rawUrl)) {
    throw new Error("SSRF_BLOCKED: URL credentials are forbidden");
  }
  const urlObj = new URL(rawUrl);
  if (urlObj.protocol !== "https:" && urlObj.protocol !== "http:") {
    throw new Error(`SSRF_BLOCKED: Unsafe protocol ${urlObj.protocol}`);
  }
  if (urlObj.username || urlObj.password) {
    throw new Error("SSRF_BLOCKED: URL credentials are forbidden");
  }
  const host = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const allowLocal = Boolean(opts.allowLocalhost);
  if (isAlwaysBlockedHost(host)) {
    throw new Error(`SSRF_BLOCKED: Metadata/internal hostname ${host}`);
  }
  if (isLoopbackHost(host)) {
    if (!allowLocal) throw new Error(`SSRF_BLOCKED: Loopback hostname ${host}`);
    return urlObj;
  }
  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    throw new Error(`SSRF_BLOCKED: Private/reserved IP ${host}`);
  }
  return urlObj;
}

/**
 * Normalizes and validates a user-supplied URL across CLI, MCP, and SDK entrypoints.
 * - Rejects control chars / CRLF / whitespace / lengths > 2048 chars.
 * - Rejects non-HTTP(S) schemes (file:, javascript:, ftp:, data:, chrome:, etc.) with SSRF_BLOCKED.
 * - Auto-prepends `https://` for bare public domains (e.g. `example.com`, `en.wikipedia.org/wiki/HTTP`).
 * - Rejects bare loopback/private/metadata hosts (e.g. `localhost:8788/...`, `127.0.0.1/...`,
 *   `169.254.169.254/...`, `[::1]/...`) with unambiguous `SSRF_BLOCKED` errors.
 */
export function normalizeUserInputUrl(
  raw: string,
  opts: { allowLocalhost?: boolean; maxLength?: number } = {},
): string {
  if (typeof raw !== "string") {
    throw new Error("INVALID_URL: URL must be a non-empty string");
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new Error("INVALID_URL: URL contains invalid control characters");
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("INVALID_URL: URL cannot be empty");
  }
  const maxLength = opts.maxLength ?? MAX_USER_INPUT_URL_LENGTH;
  if (trimmed.length > maxLength) {
    throw new Error(`INVALID_URL: URL exceeds maximum length of ${maxLength} characters`);
  }
  if (/\s/.test(trimmed)) {
    throw new Error("INVALID_URL: URL cannot contain whitespace");
  }
  if (DISALLOWED_INPUT_SCHEMES_RE.test(trimmed)) {
    const scheme = trimmed.slice(0, trimmed.indexOf(":") + 1).toLowerCase();
    throw new Error(`SSRF_BLOCKED: Unsafe protocol ${scheme}`);
  }

  const hasExplicitScheme =
    trimmed.includes("://") ||
    (HAS_SCHEME_PREFIX_RE.test(trimmed) && !BARE_HOST_WITH_PORT_RE.test(trimmed));
  const candidate = hasExplicitScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = assertSafePublicUrlSync(candidate, {
      allowLocalhost: opts.allowLocalhost,
      maxLength,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/^(?:SSRF_BLOCKED|INVALID_URL):/.test(msg)) {
      throw err;
    }
    throw new Error(`INVALID_URL: ${msg}`);
  }

  if (!hasExplicitScheme) {
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    const rawHostPart =
      trimmed.split(/[/?#]/)[0]?.replace(/:\d+$/, "").replace(/^\[|\]$/g, "") ?? "";
    const isBareNumeric = /^\d+$/.test(rawHostPart) || /^0x[0-9a-f]+$/i.test(rawHostPart);
    if (isBareNumeric) {
      throw new Error(`INVALID_URL: "${trimmed}" is not a valid URL`);
    }
    const isLoopbackAllowed = Boolean(opts.allowLocalhost) && isLoopbackHost(host);
    if (!isLoopbackAllowed && !net.isIP(host)) {
      const labels = host.split(".").filter(Boolean);
      const tld = labels[labels.length - 1] ?? "";
      if (labels.length < 2 || !/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i.test(tld)) {
        throw new Error(`INVALID_URL: "${trimmed}" is not a valid public URL or domain`);
      }
    }
  }

  return parsed.toString();
}

export function makeTimeoutError(timeoutMs: number): Error & { code: string; isTimeout: boolean } {
  return Object.assign(new Error(`HTTP_TIMEOUT: HTTP request timed out after ${timeoutMs}ms`), {
    code: "ETIMEDOUT",
    isTimeout: true,
  });
}

export async function assertSafePublicUrlWithIps(
  rawUrl: string,
  opts: PublicUrlCheckOptions = {},
): Promise<VerifiedPinnedUrl> {
  const urlObj = assertSafePublicUrlSync(rawUrl, opts);
  const host = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const allowLocal = Boolean(opts.allowLocalhost);
  const totalTimeoutMs = opts.totalTimeoutMs ?? opts.timeoutMs ?? 8000;

  if (opts.deadlineAt !== undefined && Date.now() >= opts.deadlineAt) {
    throw makeTimeoutError(totalTimeoutMs);
  }
  if (opts.signal?.aborted) {
    throw opts.isDeadlineTimedOut?.()
      ? makeTimeoutError(totalTimeoutMs)
      : new Error("Request aborted");
  }

  const lookupFn = opts.lookupFn;
  if (!lookupFn) {
    if (net.isIP(host)) {
      return {
        url: urlObj,
        resolvedIps: [{ address: host, family: net.isIPv6(host) ? 6 : 4 }],
      };
    }
    if (allowLocal && isLoopbackHost(host)) {
      return {
        url: urlObj,
        resolvedIps: [
          { address: "127.0.0.1", family: 4 },
          { address: "::1", family: 6 },
        ],
      };
    }
  }

  const resolvePromise = (
    lookupFn
      ? Promise.resolve().then(() => lookupFn(host, { all: true }))
      : dns.lookup(host, { all: true })
  ).catch((err: unknown) => {
    const e = err as { isTimeout?: boolean; code?: string } | undefined;
    if (e?.isTimeout || e?.code === "ETIMEDOUT") throw err;
    return [] as Array<{ address: string; family: number }>;
  });

  const remainingMs =
    opts.deadlineAt !== undefined
      ? Math.max(0, opts.deadlineAt - Date.now())
      : opts.timeoutMs !== undefined
        ? Math.max(0, opts.timeoutMs)
        : null;

  let addrs: Array<{ address: string; family: number }>;
  if (remainingMs !== null || opts.signal) {
    let timer: ReturnType<typeof setTimeout> | null = null;
    let onAbort: (() => void) | null = null;
    try {
      addrs = await Promise.race([
        resolvePromise,
        new Promise<never>((_, reject) => {
          if (remainingMs !== null) {
            if (remainingMs <= 0) {
              reject(makeTimeoutError(totalTimeoutMs));
              return;
            }
            timer = setTimeout(() => reject(makeTimeoutError(totalTimeoutMs)), remainingMs);
          }
          if (opts.signal) {
            onAbort = () =>
              reject(
                opts.isDeadlineTimedOut?.()
                  ? makeTimeoutError(totalTimeoutMs)
                  : new Error("Request aborted"),
              );
            if (opts.signal.aborted) onAbort();
            else opts.signal.addEventListener("abort", onAbort, { once: true });
          }
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
      if (opts.signal && onAbort) opts.signal.removeEventListener("abort", onAbort);
    }
  } else {
    addrs = await resolvePromise;
  }

  if (!Array.isArray(addrs) || addrs.length === 0) {
    throw new Error(`DNS_FAILED: Could not resolve ${host}`);
  }
  const verified: Array<{ address: string; family: 4 | 6 }> = [];
  for (const addr of addrs) {
    if (isPrivateOrReservedIp(addr.address)) {
      if (allowLocal && isLoopbackHost(addr.address)) {
        verified.push({ address: addr.address, family: addr.family === 6 ? 6 : 4 });
        continue;
      }
      throw new Error(
        `SSRF_BLOCKED: Host ${host} resolved to private/reserved IP ${addr.address}`,
      );
    }
    verified.push({ address: addr.address, family: addr.family === 6 ? 6 : 4 });
  }
  return { url: urlObj, resolvedIps: verified };
}

function isRfc3986Unreserved(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x2d ||
    code === 0x2e ||
    code === 0x5f ||
    code === 0x7e
  );
}

/**
 * RFC 9309 section 2.2.2 + Figure 4 octet-level path/pattern normalization.
 */
export function normalizeRobotsComponent(input: unknown): string {
  const s = String(input ?? "");
  let out = "";
  for (let i = 0; i < s.length; ) {
    if (s[i] === "%" && i + 2 < s.length) {
      const hex = s.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        const code = parseInt(hex, 16);
        if (isRfc3986Unreserved(code)) {
          out += String.fromCharCode(code);
        } else {
          out += `%${hex.toUpperCase()}`;
        }
        i += 3;
        continue;
      }
    }
    const cp = s.codePointAt(i) ?? 0;
    const step = cp > 0xffff ? 2 : 1;
    if (cp >= 0x21 && cp <= 0x7e) {
      out += s[i];
    } else {
      const utf8 = Buffer.from(String.fromCodePoint(cp), "utf-8");
      for (const b of utf8) {
        out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
      }
    }
    i += step;
  }
  return out;
}

/**
 * Deterministic O(N + M) RFC 9309 robots.txt wildcard matcher (supports `*` and trailing `$`).
 * Zero dynamic RegExp compilation (immune to ReDoS).
 */
export function matchRobotsPattern(pathAndQuery: string, pattern: string): boolean {
  if (!pattern) return false;
  const normTarget = normalizeRobotsComponent(pathAndQuery);
  const normPattern = normalizeRobotsComponent(pattern);
  let anchoredEnd = false;
  let pat = normPattern;
  if (pat.endsWith("$")) {
    anchoredEnd = true;
    pat = pat.slice(0, -1);
  }
  let sIdx = 0;
  let pIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (sIdx < normTarget.length) {
    if (pIdx < pat.length && pat[pIdx] === "*") {
      starIdx = pIdx;
      matchIdx = sIdx;
      pIdx++;
    } else if (pIdx < pat.length && pat[pIdx] === normTarget[sIdx]) {
      sIdx++;
      pIdx++;
    } else if (!anchoredEnd && pIdx === pat.length) {
      return true;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx++;
      sIdx = matchIdx;
    } else {
      return false;
    }
  }
  while (pIdx < pat.length && pat[pIdx] === "*") {
    pIdx++;
  }
  return pIdx === pat.length;
}

export interface RobotsPolicy {
  isAllowed(urlPathAndQuery: string): boolean;
}

export function parseRobotsTxt(rawText: string, botName = "webrailagent"): RobotsPolicy {
  const cleaned = String(rawText ?? "")
    .replace(/^\uFEFF/, "")
    .slice(0, 512_000);
  const lines = cleaned.split(/\r?\n/);
  interface RobotsRule {
    allow: boolean;
    pattern: string;
    normalizedPattern: string;
    scoreLen: number;
  }
  interface RobotsGroup {
    agents: string[];
    rules: RobotsRule[];
  }
  const groups: RobotsGroup[] = [];
  let current: RobotsGroup | null = null;
  let seenRuleInGroup = false;

  for (const rawLine of lines) {
    const hashIdx = rawLine.indexOf("#");
    const line = (hashIdx >= 0 ? rawLine.slice(0, hashIdx) : rawLine).trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const field = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (field === "user-agent") {
      if (!current || seenRuleInGroup) {
        current = { agents: [], rules: [] };
        groups.push(current);
        seenRuleInGroup = false;
      }
      if (value) current.agents.push(value.toLowerCase());
    } else if ((field === "disallow" || field === "allow") && current) {
      seenRuleInGroup = true;
      if (value !== "") {
        const normalizedPattern = normalizeRobotsComponent(value);
        current.rules.push({
          allow: field === "allow",
          pattern: value,
          normalizedPattern,
          scoreLen: Buffer.byteLength(normalizedPattern, "utf-8"),
        });
      }
    }
  }

  const targetBot = botName.toLowerCase();
  let matchedSpecificGroup = false;
  const specificRules: RobotsRule[] = [];
  const wildcardRules: RobotsRule[] = [];
  for (const g of groups) {
    const matchesSpecific = g.agents.some(
      (a) => a === targetBot || (a.length >= 4 && targetBot.startsWith(a)),
    );
    const matchesWild = g.agents.includes("*");
    if (matchesSpecific) {
      matchedSpecificGroup = true;
      specificRules.push(...g.rules);
    } else if (matchesWild) {
      wildcardRules.push(...g.rules);
    }
  }
  const activeRules = matchedSpecificGroup ? specificRules : wildcardRules;

  return {
    isAllowed(urlPathAndQuery: string): boolean {
      const target = urlPathAndQuery.startsWith("/") ? urlPathAndQuery : `/${urlPathAndQuery}`;
      let bestLen = -1;
      let bestAllow = true;
      for (const r of activeRules) {
        if (matchRobotsPattern(target, r.normalizedPattern)) {
          if (r.scoreLen > bestLen || (r.scoreLen === bestLen && r.allow)) {
            bestLen = r.scoreLen;
            bestAllow = r.allow;
          }
        }
      }
      return bestAllow;
    },
  };
}

const ROBOTS_CACHE_MAX = 500;
const ROBOTS_CACHE_TTL_MS = 10 * 60 * 1000;
const robotsCache = new Map<
  string,
  { policy: RobotsPolicy; status: number; fetchedAt: number; reason?: string }
>();

interface RobotsFetchOutcome {
  policy: RobotsPolicy;
  status: number;
  bytesRead: number;
  rawBytesRead: number;
  reason?: string;
}

const robotsSingleflight = new SingleflightGroup<RobotsFetchOutcome>();
let robotsCacheGeneration = 0;

export function clearRobotsCache(): void {
  robotsCacheGeneration++;
  robotsCache.clear();
}

export function computeRobotsTimeoutMs(callerTimeoutMs = 8000): number {
  const safeCaller = Math.max(1, Math.min(Number(callerTimeoutMs) || 8000, 20_000));
  const scaled = Math.max(2500, Math.floor(safeCaller * 0.5));
  return Math.min(safeCaller, Math.min(6000, scaled));
}

export interface CheckRobotsOptions {
  timeoutMs?: number;
  deadlineAt?: number;
  allowLocalhost?: boolean;
  offline?: boolean;
  byteBudget?: ByteBudget;
  budgetReservation?: ByteBudgetReservation | null;
  signal?: AbortSignal;
  lookupFn?: PublicUrlCheckOptions["lookupFn"];
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
}

export interface CheckRobotsResult {
  allowed: boolean;
  fetchMs: number;
  status: number;
  bytesRead: number;
  rawBytesRead?: number;
  cached?: boolean;
  timedOut?: boolean;
  reason?: string;
}

/**
 * RFC 9309 compliant robots.txt check:
 * - Follows up to 5 consecutive redirects (RFC 9309 section 2.3.1.2).
 * - 2xx -> parse rules; 4xx -> allow (section 2.3.1.3); 5xx/unreachable -> disallow (section 2.3.1.4).
 * - Always rethrows SSRF_BLOCKED and OFFLINE_BLOCKED (fail closed).
 * - Coalesces concurrent robots.txt fetches with independent per-waiter deadlines and timeout retries.
 */
export async function checkRobotsAllowed(
  targetUrl: string,
  opts: CheckRobotsOptions = {},
): Promise<CheckRobotsResult> {
  const start = performance.now();
  const u = assertSafePublicUrlSync(targetUrl, { allowLocalhost: opts.allowLocalhost });
  const origin = u.origin;
  const pathAndQuery = `${u.pathname || "/"}${u.search || ""}`;
  const now = Date.now();
  const cached = robotsCache.get(origin);
  if (cached && now - cached.fetchedAt < ROBOTS_CACHE_TTL_MS) {
    return {
      allowed: cached.policy.isAllowed(pathAndQuery),
      fetchMs: 0,
      status: cached.status,
      bytesRead: 0,
      cached: true,
      ...(cached.reason ? { reason: cached.reason } : {}),
    };
  }

  const robotsUrl = `${origin}/robots.txt`;
  assertNetworkAllowed(`robots ${robotsUrl}`, opts.offline);
  if (opts.timeoutMs !== undefined && (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)) {
    return {
      allowed: false,
      fetchMs: 0,
      status: 0,
      bytesRead: 0,
      rawBytesRead: 0,
      timedOut: true,
      reason: "robots_timeout: Non-positive timeout budget",
    };
  }
  let effectiveTimeoutMs: number;
  if (opts.deadlineAt !== undefined) {
    const rem = opts.deadlineAt - Date.now();
    if (rem <= 0) {
      return {
        allowed: false,
        fetchMs: 0,
        status: 0,
        bytesRead: 0,
        rawBytesRead: 0,
        timedOut: true,
        reason: "robots_timeout: Deadline exceeded before robots.txt fetch",
      };
    }
    const capped = opts.timeoutMs !== undefined ? Math.min(opts.timeoutMs, rem) : rem;
    if (capped <= 0) {
      return {
        allowed: false,
        fetchMs: 0,
        status: 0,
        bytesRead: 0,
        rawBytesRead: 0,
        timedOut: true,
        reason: "robots_timeout: Deadline exceeded before robots.txt fetch",
      };
    }
    effectiveTimeoutMs = Math.max(1, Math.min(Math.floor(capped), 6000));
  } else {
    effectiveTimeoutMs = Math.max(1, Math.min(Math.floor(opts.timeoutMs ?? 2500), 6000));
  }
  const canShareInFlight = !opts.byteBudget && !opts.lookupFn;
  const startGen = robotsCacheGeneration;

  const fetchAndParseRobots = async (
    effTimeoutMs: number,
    flightSignal?: AbortSignal,
  ): Promise<RobotsFetchOutcome> => {
    const budgetRem = opts.byteBudget
      ? opts.budgetReservation
        ? opts.budgetReservation.remaining
        : opts.byteBudget.availableFor(null)
      : 512 * 1024;
    if (opts.byteBudget && budgetRem <= 0) {
      throw new Error(
        `BYTE_BUDGET_EXCEEDED: Aggregate byte budget (${opts.byteBudget.maxBytes}) exhausted`,
      );
    }
    const res = await fetchPinnedPublicHttp({
      url: robotsUrl,
      timeoutMs: effTimeoutMs,
      deadlineAt: Date.now() + effTimeoutMs,
      maxBytes: Math.min(512 * 1024, budgetRem),
      maxRedirects: 5,
      headers: { accept: "text/plain,*/*;q=0.5" },
      signal: flightSignal ?? opts.signal,
      allowLocalhost: opts.allowLocalhost,
      offline: opts.offline,
      byteBudget: opts.byteBudget,
      budgetReservation: opts.budgetReservation,
      lookupFn: opts.lookupFn,
      policyCheck: opts.policyCheck,
      coalesce: false,
    });
    let policy: RobotsPolicy;
    let reason: string | undefined;
    if (res.status >= 200 && res.status < 300) {
      policy = parseRobotsTxt(res.body);
    } else if (res.status >= 400 && res.status < 500) {
      policy = { isAllowed: () => true };
    } else {
      policy = { isAllowed: () => false };
      reason = `robots_http_${res.status}`;
    }
    if (startGen === robotsCacheGeneration) {
      if (robotsCache.size >= ROBOTS_CACHE_MAX) {
        const oldest = robotsCache.keys().next().value;
        if (oldest !== undefined) robotsCache.delete(oldest);
      }
      robotsCache.set(origin, { policy, status: res.status, fetchedAt: Date.now(), reason });
    }
    return {
      policy,
      status: res.status,
      bytesRead: res.bytesRead ?? 0,
      rawBytesRead: res.rawBytesRead ?? res.bytesRead ?? 0,
      ...(reason ? { reason } : {}),
    };
  };

  try {
    let outcome: RobotsFetchOutcome;
    if (canShareInFlight) {
      const inFlightKey = `${origin}|al=${opts.allowLocalhost ? 1 : 0}|g=${startGen}`;
      const sfRes = await robotsSingleflight.do(
        inFlightKey,
        effectiveTimeoutMs,
        (effTimeout, flightSignal) => fetchAndParseRobots(effTimeout, flightSignal),
        { signal: opts.signal },
      );
      outcome = sfRes.value;
    } else {
      outcome = await fetchAndParseRobots(effectiveTimeoutMs, opts.signal);
    }
    const fetchMs = Math.round(performance.now() - start);
    return {
      allowed: outcome.policy.isAllowed(pathAndQuery),
      fetchMs,
      status: outcome.status,
      bytesRead: outcome.bytesRead,
      rawBytesRead: outcome.rawBytesRead,
      ...(outcome.reason ? { reason: outcome.reason } : {}),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err ?? "");
    if (/SSRF_BLOCKED|OFFLINE_BLOCKED|POLICY_/i.test(msg)) {
      throw err;
    }
    const fetchMs = Math.round(performance.now() - start);
    const timedOut = isTimeoutError(err);
    return {
      allowed: false,
      fetchMs,
      status: 0,
      bytesRead: 0,
      rawBytesRead: 0,
      ...(timedOut ? { timedOut: true } : {}),
      reason: timedOut ? `robots_timeout: ${msg}` : `robots_unreachable: ${msg}`,
    };
  }
}

interface HopResult {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  body: string;
  rawBody?: Buffer;
  isBinary?: boolean;
  bytesRead: number;
  rawBytesRead: number;
}

async function executePinnedNativeHop(opts: {
  url: URL;
  resolvedIps: Array<{ address: string; family: 4 | 6 }>;
  method?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  totalTimeoutMs?: number;
  maxBytes?: number;
  returnRawBytes?: boolean;
  byteBudget?: ByteBudget;
  budgetReservation?: ByteBudgetReservation | null;
  signal?: AbortSignal;
  isDeadlineTimedOut?: () => boolean;
}): Promise<HopResult> {
  const {
    url,
    resolvedIps,
    method = "GET",
    headers = {},
    timeoutMs = 8000,
    totalTimeoutMs = timeoutMs,
    maxBytes = 2 * 1024 * 1024,
    returnRawBytes = false,
    byteBudget,
    budgetReservation = null,
    signal,
    isDeadlineTimedOut,
  } = opts;
  const isHttps = url.protocol === "https:";
  const pinned = resolvedIps[0];
  if (!pinned) throw new Error(`No verified IP for ${url.hostname}`);

  if (byteBudget) {
    const allowedRaw = budgetReservation
      ? budgetReservation.remaining
      : byteBudget.remainingUnreserved;
    if (byteBudget.exhausted || allowedRaw <= 0) {
      throw new Error(
        `BYTE_BUDGET_EXCEEDED: Aggregate byte budget (${byteBudget.maxBytes}) exhausted`,
      );
    }
  }

  return new Promise<HopResult>((resolve, reject) => {
    const timeoutErr = () => makeTimeoutError(totalTimeoutMs);

    if (signal?.aborted) {
      reject(isDeadlineTimedOut?.() ? timeoutErr() : new Error("Request aborted"));
      return;
    }

    const reqHeaders: Record<string, string> = {
      ...headers,
      host: url.host,
    };
    if (!Object.keys(reqHeaders).some((k) => k.toLowerCase() === "accept-encoding")) {
      reqHeaders["accept-encoding"] = "gzip, deflate, br";
    }

    const lookup: NonNullable<http.RequestOptions["lookup"]> = (_hostname, lookupOpts, cb) => {
      if (typeof lookupOpts === "object" && lookupOpts !== null && "all" in lookupOpts && lookupOpts.all) {
        (cb as (err: NodeJS.ErrnoException | null, addresses: Array<{ address: string; family: number }>) => void)(
          null,
          resolvedIps.map((ip) => ({ address: ip.address, family: ip.family })),
        );
      } else {
        (cb as (err: NodeJS.ErrnoException | null, address: string, family: number) => void)(
          null,
          pinned.address,
          pinned.family,
        );
      }
    };

    const mod = isHttps ? https : http;
    let settled = false;
    let adHocRes: ByteBudgetReservation | null = null;
    let activeAbortStreams: (() => void) | null = null;
    const cleanup = () => {
      if (adHocRes) {
        adHocRes.release();
        adHocRes = null;
      }
      if (signal) signal.removeEventListener("abort", onAbort);
    };
    const finishErr = (err: unknown) => {
      if (settled) return;
      settled = true;
      activeAbortStreams?.();
      activeAbortStreams = null;
      cleanup();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const req = mod.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : isHttps ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method,
        headers: reqHeaders,
        lookup,
        ...(isHttps ? { servername: url.hostname } : {}),
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const outHeaders: Record<string, string> = Object.create(null);
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          outHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
        }

        const rawContentLenHeader = res.headers["content-length"];
        const contentLen = rawContentLenHeader !== undefined ? Number(rawContentLenHeader) : NaN;

        if (status >= 300 && status < 400) {
          const bufferedLen = typeof res.readableLength === "number" ? res.readableLength : 0;
          const redirectDeclared =
            Number.isFinite(contentLen) && contentLen > 0 ? contentLen : bufferedLen;
          if (byteBudget && redirectDeclared > 0) {
            const admitted = byteBudget.tryAdmitDeclaredLength(redirectDeclared, budgetReservation);
            if (!admitted.ok) {
              res.destroy();
              finishErr(
                new Error(
                  `BYTE_BUDGET_EXCEEDED: Redirect body length ${redirectDeclared} exceeds available aggregate budget ${admitted.available}`,
                ),
              );
              return;
            }
            adHocRes = admitted.adHocReservation ?? null;
          }
          const activeRedirectRes = budgetReservation ?? adHocRes;
          let redirectRaw = 0;
          const recordRedirectChunk = (chunk: Buffer | string | null) => {
            if (!chunk) return;
            const len = Buffer.isBuffer(chunk)
              ? chunk.byteLength
              : Buffer.byteLength(String(chunk), "utf-8");
            if (len <= 0) return;
            redirectRaw += len;
            if (byteBudget) byteBudget.recordRaw(len, activeRedirectRes);
          };
          if (typeof res.read === "function") {
            let buffered: Buffer | string | null;
            while ((buffered = res.read() as Buffer | string | null) !== null) {
              recordRedirectChunk(buffered);
            }
          }
          res.on("data", recordRedirectChunk);
          res.destroy();
          settled = true;
          cleanup();
          resolve({
            status,
            ok: false,
            headers: outHeaders,
            body: "",
            bytesRead: 0,
            rawBytesRead: redirectRaw,
          });
          return;
        }

        if (method !== "HEAD" && Number.isFinite(contentLen)) {
          if (contentLen > maxBytes) {
            res.destroy();
            finishErr(new Error(`BODY_TOO_LARGE: Content-Length ${contentLen} exceeds ${maxBytes}`));
            return;
          }
          if (byteBudget) {
            const admitted = byteBudget.tryAdmitDeclaredLength(contentLen, budgetReservation);
            if (!admitted.ok) {
              res.destroy();
              finishErr(
                new Error(
                  `BYTE_BUDGET_EXCEEDED: Content-Length ${contentLen} exceeds available aggregate budget ${admitted.available}`,
                ),
              );
              return;
            }
            adHocRes = admitted.adHocReservation ?? null;
          }
        }
        const activeRes = budgetReservation ?? adHocRes;

        const enc = String(res.headers["content-encoding"] ?? "")
          .toLowerCase()
          .trim();
        if (enc.includes(",")) {
          res.destroy();
          finishErr(
            new Error(`UNSUPPORTED_CONTENT_ENCODING: Chained content-encoding "${enc}" rejected`),
          );
          return;
        }

        let rawWireBytes = 0;
        let stream: NodeJS.ReadableStream = res;
        if (method === "HEAD" || enc === "" || enc === "identity") {
          stream = res;
        } else if (enc === "gzip" || enc === "x-gzip") {
          stream = res.pipe(zlib.createGunzip());
        } else if (enc === "deflate") {
          stream = res.pipe(zlib.createInflate());
        } else if (enc === "br") {
          stream = res.pipe(zlib.createBrotliDecompress());
        } else {
          res.destroy();
          finishErr(
            new Error(`UNSUPPORTED_CONTENT_ENCODING: Unsupported content-encoding "${enc}" rejected`),
          );
          return;
        }

        const abortBoth = () => {
          res.destroy();
          if (stream !== res && "destroy" in stream && typeof stream.destroy === "function") {
            stream.destroy();
          }
        };
        activeAbortStreams = abortBoth;

        res.on("data", (rawChunk: Buffer) => {
          const len = rawChunk.byteLength;
          rawWireBytes += len;
          if (byteBudget) {
            const withinBudget = byteBudget.recordRaw(len, activeRes);
            if (!withinBudget) {
              abortBoth();
              finishErr(
                new Error(`BYTE_BUDGET_EXCEEDED: Aggregate byte budget (${byteBudget.maxBytes}) exceeded`),
              );
              return;
            }
          }
          if (rawWireBytes > maxBytes) {
            abortBoth();
            finishErr(new Error(`BODY_TOO_LARGE: Raw stream exceeded ${maxBytes} bytes`));
          }
        });

        const chunks: Buffer[] = [];
        let totalDecoded = 0;
        stream.on("data", (chunk: Buffer | string) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalDecoded += buf.byteLength;
          if (byteBudget && !byteBudget.recordDecoded(buf.byteLength)) {
            abortBoth();
            finishErr(
              new Error(
                `BYTE_BUDGET_EXCEEDED: Aggregate decoded byte budget (${byteBudget.maxDecodedBytes}) exceeded`,
              ),
            );
            return;
          }
          if (totalDecoded > maxBytes) {
            abortBoth();
            finishErr(new Error(`BODY_TOO_LARGE: Decompressed stream exceeded ${maxBytes} bytes`));
            return;
          }
          chunks.push(buf);
        });
        stream.on("end", () => {
          if (settled) return;
          settled = true;
          activeAbortStreams = null;
          cleanup();
          if (byteBudget) byteBudget.recordAccepted(totalDecoded);
          const fullBuf = Buffer.concat(chunks);
          const binDet = detectBinaryContent(
            outHeaders["content-type"],
            outHeaders["content-disposition"],
            fullBuf,
          );
          const isBin = binDet.isBinary;
          // Always decode non-binary responses (HTML, JSON, XML, text) even when returnRawBytes is true!
          const shouldDecode = !isBin;
          resolve({
            status,
            ok: status >= 200 && status < 300,
            headers: outHeaders,
            body: shouldDecode ? fullBuf.toString("utf-8") : "",
            ...(isBin || returnRawBytes ? { rawBody: fullBuf } : {}),
            ...(isBin ? { isBinary: true } : {}),
            bytesRead: totalDecoded,
            rawBytesRead: rawWireBytes,
          });
        });
        stream.on("error", (err) => {
          abortBoth();
          finishErr(err);
        });
        res.on("error", (err) => {
          abortBoth();
          finishErr(err);
        });
      },
    );

    const onAbort = () => {
      const err = isDeadlineTimedOut?.()
        ? timeoutErr()
        : signal?.reason instanceof Error
          ? signal.reason
          : new Error("Request aborted");
      req.destroy(err);
      finishErr(err);
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    req.setTimeout(Math.max(1, Math.ceil(timeoutMs)), () => {
      const err = timeoutErr();
      req.destroy(err);
      finishErr(err);
    });
    req.on("error", finishErr);
    req.end();
  });
}

export interface RedirectCallbackContext {
  remainingMs: number;
  deadlineAt: number;
  signal: AbortSignal;
}

export interface PinnedPublicHttpOptions {
  url: string;
  method?: "GET" | "HEAD" | string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  /** Optional absolute epoch ms deadline propagated from an outer operation (never inflated by min-timeout floor). */
  deadlineAt?: number;
  maxBytes?: number;
  maxRedirects?: number;
  allowLocalhost?: boolean;
  offline?: boolean;
  coalesce?: boolean;
  /** Re-verify RFC 9309 robots.txt on redirect hops without breaking Singleflight coalescing. */
  respectRobotsOnRedirect?: boolean;
  byteBudget?: ByteBudget;
  budgetReservation?: ByteBudgetReservation | null;
  signal?: AbortSignal;
  lookupFn?: PublicUrlCheckOptions["lookupFn"];
  /** Optional policy hook evaluated on initial URL and every HTTP 3xx redirect hop before connecting. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** When true, preserves exact raw bytes in `rawBody` and permits binary downloads up to maxBytes (default 25 MiB). */
  returnRawBytes?: boolean;
  onBeforeRedirect?: (
    nextUrl: string,
    prevOrigin: string,
    nextOrigin: string,
    ctx: RedirectCallbackContext,
  ) => Promise<void> | void;
}

export interface PinnedPublicHttpResponse {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  body: string;
  /** Raw bytes preserved for binary responses (PDF, PNG, ZIP, etc.) or when `returnRawBytes: true`. */
  rawBody?: Buffer;
  /** True when binary content was detected via Content-Type, Content-Disposition, or magic bytes. */
  isBinary?: boolean;
  bytesRead: number;
  rawBytesRead: number;
  finalUrl: string;
  latencyMs: number;
  coalesced?: boolean;
  ephemeralCookieHeader?: string;
  ephemeralCookies?: unknown;
}

export const publicFetchSingleflight = new SingleflightGroup<PinnedPublicHttpResponse>();

function normalizePublicHttpMethod(raw?: string): "GET" | "HEAD" {
  const method = String(raw ?? "GET").trim().toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    throw new Error(
      `UNSUPPORTED_METHOD: fetchPinnedPublicHttp only supports GET and HEAD (received "${method}")`,
    );
  }
  return method;
}

async function fetchPinnedPublicHttpUncoalesced(
  opts: PinnedPublicHttpOptions,
): Promise<PinnedPublicHttpResponse> {
  const method = normalizePublicHttpMethod(opts.method);
  assertNetworkAllowed(`public-fetch ${method} ${opts.url}`, opts.offline);
  const start = performance.now();
  if (opts.timeoutMs !== undefined && (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)) {
    throw makeTimeoutError(Math.max(0, Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : 0));
  }
  let timeoutMs: number;
  let deadlineAt: number;
  const maxTimeoutCap = opts.returnRawBytes ? 60_000 : 20_000;
  if (opts.deadlineAt !== undefined) {
    const rem = opts.deadlineAt - Date.now();
    if (rem <= 0) {
      throw makeTimeoutError(opts.timeoutMs ?? 1);
    }
    const capped = opts.timeoutMs !== undefined ? Math.min(opts.timeoutMs, rem) : rem;
    if (capped <= 0) {
      throw makeTimeoutError(opts.timeoutMs ?? 1);
    }
    timeoutMs = Math.max(1, Math.min(Math.floor(capped), maxTimeoutCap));
    deadlineAt = Math.min(opts.deadlineAt, Date.now() + timeoutMs);
  } else {
    timeoutMs = Math.max(1, Math.min(Math.floor(opts.timeoutMs ?? 8000), maxTimeoutCap));
    deadlineAt = Date.now() + timeoutMs;
  }
  const maxBytes = opts.returnRawBytes
    ? Math.max(1, Math.min(opts.maxBytes ?? DEFAULT_MAX_DOWNLOAD_BYTES, HARD_MAX_DOWNLOAD_BYTES))
    : Math.max(1, Math.min(opts.maxBytes ?? 2 * 1024 * 1024, 4 * 1024 * 1024));
  const maxRedirects = Math.max(0, Math.min(opts.maxRedirects ?? 5, 10));
  const allowLocalhost = Boolean(opts.allowLocalhost);

  const controller = new AbortController();
  const outerSignal = opts.signal;
  let deadlineTimedOut = false;
  const onOuterAbort = () => controller.abort(outerSignal?.reason);
  if (outerSignal) {
    if (outerSignal.aborted) controller.abort(outerSignal.reason);
    else outerSignal.addEventListener("abort", onOuterAbort, { once: true });
  }
  const unregisterBudget = opts.byteBudget
    ? opts.byteBudget.registerController(controller)
    : () => {};
  const timer = setTimeout(() => {
    deadlineTimedOut = true;
    controller.abort(makeTimeoutError(timeoutMs));
  }, timeoutMs);

  const baseHeaders: Record<string, string> = {
    accept:
      "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
    "accept-language": "en-US,en;q=0.9",
    "user-agent": HONEST_BOT_UA,
    ...(opts.headers ?? {}),
  };

  let headers: Record<string, string> = { ...baseHeaders };
  let hopRes: HopResult | null = null;
  let totalHopRawBytes = 0;

  try {
    let currentUrl = opts.url;
    opts.policyCheck?.(currentUrl, "read");
    let verifiedHop = await assertSafePublicUrlWithIps(currentUrl, {
      allowLocalhost,
      deadlineAt,
      totalTimeoutMs: timeoutMs,
      signal: controller.signal,
      isDeadlineTimedOut: () => deadlineTimedOut,
      lookupFn: opts.lookupFn,
    });
    const visitedRedirects = new Set<string>([currentUrl]);

    for (let hop = 0; hop <= maxRedirects; hop++) {
      const remainingMs = deadlineAt - Date.now();
      if (remainingMs <= 0) {
        deadlineTimedOut = true;
        throw makeTimeoutError(timeoutMs);
      }
      hopRes = await executePinnedNativeHop({
        url: verifiedHop.url,
        resolvedIps: verifiedHop.resolvedIps,
        method,
        headers,
        timeoutMs: remainingMs,
        totalTimeoutMs: timeoutMs,
        maxBytes,
        returnRawBytes: opts.returnRawBytes,
        byteBudget: opts.byteBudget,
        budgetReservation: opts.budgetReservation,
        signal: controller.signal,
        isDeadlineTimedOut: () => deadlineTimedOut,
      });
      totalHopRawBytes += hopRes.rawBytesRead ?? 0;

      if (hopRes.status >= 300 && hopRes.status < 400) {
        const loc = hopRes.headers.location;
        if (!loc) break;
        if (hop === maxRedirects) {
          throw new Error(`REDIRECT_LIMIT: Exceeded ${maxRedirects} redirects`);
        }
        const prevOrigin = verifiedHop.url.origin;
        const nextUrl = new URL(loc, currentUrl).toString();
        if (visitedRedirects.has(nextUrl)) {
          throw new Error(`REDIRECT_LOOP: Cyclic redirect detected to ${nextUrl}`);
        }
        visitedRedirects.add(nextUrl);
        opts.policyCheck?.(nextUrl, "read");
        verifiedHop = await assertSafePublicUrlWithIps(nextUrl, {
          allowLocalhost,
          deadlineAt,
          totalTimeoutMs: timeoutMs,
          signal: controller.signal,
          isDeadlineTimedOut: () => deadlineTimedOut,
          lookupFn: opts.lookupFn,
        });
        if (opts.respectRobotsOnRedirect) {
          const hopRem = deadlineAt - Date.now();
          if (hopRem <= 0) {
            deadlineTimedOut = true;
            throw makeTimeoutError(timeoutMs);
          }
          const hopRobots = await checkRobotsAllowed(nextUrl, {
            timeoutMs: Math.min(hopRem, computeRobotsTimeoutMs(timeoutMs)),
            deadlineAt,
            allowLocalhost,
            offline: opts.offline,
            byteBudget: opts.byteBudget,
            budgetReservation: opts.budgetReservation,
            signal: controller.signal,
            lookupFn: opts.lookupFn,
            policyCheck: opts.policyCheck,
          });
          if (!hopRobots.allowed) {
            if (hopRobots.timedOut) {
              deadlineTimedOut = true;
              throw makeTimeoutError(timeoutMs);
            }
            throw Object.assign(
              new Error(
                hopRobots.reason
                  ? `ROBOTS_DISALLOWED_REDIRECT: ${hopRobots.reason}`
                  : "ROBOTS_DISALLOWED_REDIRECT: Disallowed by redirect-target robots.txt",
              ),
              {
                isRobotsBlock: true,
                robotsFinalUrl: nextUrl,
                robotsReason: hopRobots.reason || "Disallowed by redirect-target robots.txt",
              },
            );
          }
        }
        if (opts.onBeforeRedirect) {
          const cbRem = deadlineAt - Date.now();
          if (cbRem <= 0) {
            deadlineTimedOut = true;
            throw makeTimeoutError(timeoutMs);
          }
          let cbTimer: ReturnType<typeof setTimeout> | null = null;
          let cbOnAbort: (() => void) | null = null;
          try {
            await Promise.race([
              Promise.resolve().then(() =>
                opts.onBeforeRedirect!(nextUrl, prevOrigin, verifiedHop.url.origin, {
                  remainingMs: cbRem,
                  deadlineAt,
                  signal: controller.signal,
                }),
              ),
              new Promise<never>((_, reject) => {
                cbTimer = setTimeout(() => {
                  deadlineTimedOut = true;
                  controller.abort(makeTimeoutError(timeoutMs));
                  reject(makeTimeoutError(timeoutMs));
                }, cbRem);
                cbOnAbort = () =>
                  reject(
                    deadlineTimedOut
                      ? makeTimeoutError(timeoutMs)
                      : controller.signal.reason instanceof Error
                        ? controller.signal.reason
                        : new Error("Request aborted"),
                  );
                if (controller.signal.aborted) cbOnAbort();
                else controller.signal.addEventListener("abort", cbOnAbort, { once: true });
              }),
            ]);
          } finally {
            if (cbTimer) clearTimeout(cbTimer);
            if (cbOnAbort) controller.signal.removeEventListener("abort", cbOnAbort);
          }
        }
        if (verifiedHop.url.origin !== prevOrigin) {
          const safe: Record<string, string> = {};
          for (const [k, v] of Object.entries(headers)) {
            if (PUBLIC_COALESCE_ALLOWED_HEADERS.has(k.toLowerCase())) safe[k] = v;
          }
          headers = safe;
        }
        currentUrl = nextUrl;
        continue;
      }
      break;
    }

    return {
      status: hopRes?.status ?? 0,
      ok: Boolean(hopRes?.ok),
      headers: hopRes?.headers ?? Object.create(null),
      body: hopRes?.body ?? "",
      ...(hopRes?.rawBody ? { rawBody: hopRes.rawBody } : {}),
      ...(hopRes?.isBinary ? { isBinary: true } : {}),
      bytesRead: hopRes?.bytesRead ?? 0,
      rawBytesRead: totalHopRawBytes,
      finalUrl: currentUrl,
      latencyMs: Math.round(performance.now() - start),
    };
  } finally {
    clearTimeout(timer);
    unregisterBudget();
    if (outerSignal) outerSignal.removeEventListener("abort", onOuterAbort);
  }
}

export async function fetchPinnedPublicHttp(
  opts: PinnedPublicHttpOptions,
): Promise<PinnedPublicHttpResponse> {
  const method = normalizePublicHttpMethod(opts.method);
  assertNetworkAllowed(`public-fetch ${method} ${opts.url}`, opts.offline);
  if (opts.timeoutMs !== undefined && (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0)) {
    throw makeTimeoutError(Math.max(0, Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : 0));
  }
  if (opts.deadlineAt !== undefined && opts.deadlineAt - Date.now() <= 0) {
    throw makeTimeoutError(opts.timeoutMs ?? 1);
  }
  if (!opts.policyCheck && !opts.returnRawBytes && canCoalesceHttpRequest({ ...opts, method })) {
    const maxBytes = opts.returnRawBytes
    ? Math.max(1, Math.min(opts.maxBytes ?? DEFAULT_MAX_DOWNLOAD_BYTES, HARD_MAX_DOWNLOAD_BYTES))
    : Math.max(1, Math.min(opts.maxBytes ?? 2 * 1024 * 1024, 4 * 1024 * 1024));
    const maxRedirects = Math.max(0, Math.min(opts.maxRedirects ?? 5, 10));
    const allowLocalhost = Boolean(opts.allowLocalhost);
    const key = buildHttpCoalesceKey({
      ...opts,
      namespace: "public-fetch",
      method,
      impersonate: "none",
      maxBytes,
      maxRedirects,
      allowLocalhost,
      enforcePublicHost: !allowLocalhost,
      pinResolvedIp: true,
      retryOnThrottle: false,
      respectRobotsOnRedirect: Boolean(opts.respectRobotsOnRedirect),
    });
    let timeoutMs: number;
    if (opts.deadlineAt !== undefined) {
      const rem = opts.deadlineAt - Date.now();
      if (rem <= 0) {
        throw makeTimeoutError(opts.timeoutMs ?? 1);
      }
      const capped = opts.timeoutMs !== undefined ? Math.min(opts.timeoutMs, rem) : rem;
      if (capped <= 0) {
        throw makeTimeoutError(opts.timeoutMs ?? 1);
      }
      timeoutMs = Math.max(1, Math.min(Math.floor(capped), 20_000));
    } else {
      timeoutMs = Math.max(1, Math.min(Math.floor(opts.timeoutMs ?? 8000), 20_000));
    }
    const { value } = await publicFetchSingleflight.do(
      key,
      timeoutMs,
      (effTimeout, flightSignal) =>
        fetchPinnedPublicHttpUncoalesced({
          ...opts,
          method,
          timeoutMs: effTimeout,
          deadlineAt: Date.now() + effTimeout,
          signal: flightSignal,
        }),
      { cloneResult: clonePublicHttpResponse, signal: opts.signal },
    );
    return value;
  }
  return fetchPinnedPublicHttpUncoalesced({ ...opts, method });
}

const MULTI_TENANT_OR_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.au", "net.au", "org.au", "edu.au",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
  "co.kr", "or.kr", "go.kr", "ac.kr",
  "com.br", "org.br", "gov.br",
  "com.cn", "net.cn", "org.cn", "gov.cn",
  "com.mx", "com.sg", "com.hk", "com.tw", "co.in", "co.nz", "co.za", "com.tr", "com.ua",
]);

const PAAS_SHARED_ROOTS = new Set([
  "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev",
  "workers.dev", "herokuapp.com", "azurewebsites.net", "azurecontainerapps.io",
  "cloudfront.net", "amazonaws.com", "storage.googleapis.com", "appspot.com",
  "firebaseapp.com", "web.app", "fly.dev", "railway.app", "onrender.com",
  "myshopify.com", "wixsite.com", "squarespace.com", "webflow.io",
  "substack.com", "wordpress.com", "blogspot.com", "tumblr.com", "medium.com",
]);

export function getRegistrableSite(hostname: string): string {
  const host = String(hostname ?? "")
    .toLowerCase()
    .replace(/\.+$/, "");
  if (!host || net.isIP(host)) return host;
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join(".");
  if (PAAS_SHARED_ROOTS.has(lastTwo) || MULTI_TENANT_OR_PUBLIC_SUFFIXES.has(lastTwo)) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

export function isSameFirstPartySite(candidateHost: string, pageHost: string): boolean {
  const c = String(candidateHost ?? "")
    .toLowerCase()
    .replace(/\.+$/, "");
  const p = String(pageHost ?? "")
    .toLowerCase()
    .replace(/\.+$/, "");
  if (!c || !p) return false;
  if (c === p) return true;
  if (net.isIP(c) || net.isIP(p)) return false;
  return getRegistrableSite(c) === getRegistrableSite(p);
}

export function hasEmbeddedStructuredState($: cheerio.CheerioAPI): boolean {
  let found = false;
  $('script[type="application/ld+json"]').each((_, el) => {
    if (found) return false;
    const raw = $(el).text().trim();
    if (raw.length > 2) {
      try {
        const parsed: unknown = JSON.parse(raw);
        if (parsed && typeof parsed === "object") found = true;
      } catch {
        // ignore invalid JSON-LD
      }
    }
    return undefined;
  });
  if (found) return true;

  for (const sel of ["#__NEXT_DATA__", "#__NUXT_DATA__"]) {
    const raw = $(sel).first().text().trim();
    if (raw.length > 2) {
      try {
        const parsed: unknown = JSON.parse(raw);
        if (parsed && typeof parsed === "object") return true;
      } catch {
        // ignore invalid payload
      }
    }
  }

  $(
    'script[type="application/json"][id*="Product" i], script[type="application/json"][data-product-json], script[type="application/json"][id*="product-json" i]',
  ).each((_, el) => {
    if (found) return false;
    const raw = $(el).text().trim();
    if (raw.length > 2) {
      try {
        const parsed: unknown = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          if (
            parsed.some((x: unknown) => {
              if (!x || typeof x !== "object") return false;
              const o = x as Record<string, unknown>;
              return Boolean(o.title || o.name || o.handle || Array.isArray(o.variants));
            })
          ) {
            found = true;
          }
        } else if (parsed && typeof parsed === "object") {
          const o = parsed as Record<string, unknown>;
          const prod = o.product as Record<string, unknown> | undefined;
          if (
            o.title ||
            o.name ||
            prod?.title ||
            Array.isArray(o.variants) ||
            Array.isArray(o.products)
          ) {
            found = true;
          }
        }
      } catch {
        // ignore invalid JSON
      }
    }
    return undefined;
  });
  return found;
}

export interface HtmlRenderingEvidence {
  hasRootMount: boolean;
  bodyTextLen: number;
  unrenderedTemplates: number;
  noscriptRequiresJs: boolean;
  domItemSignals: number;
  formsCount: number;
  hasEmbeddedStructuredState: boolean;
}

const MAX_SAFE_DOM_DEPTH = 256;

/**
 * Iteratively flattens pathological HTML/XML DOM nesting beyond `maxDepth` (e.g. 50,000 nested tags)
 * while hoisting leaf text, so downstream Cheerio operations (`.clone()`, `.text()`, `.find()`)
 * NEVER trigger `RangeError: Maximum call stack size exceeded`.
 */
export type CheerioAnyNode = ReturnType<cheerio.CheerioAPI>[number];
type CheerioElement = Extract<CheerioAnyNode, { tagName: string }>;

export function flattenExcessDomDepth(
  root: CheerioAnyNode | undefined,
  maxDepth = MAX_SAFE_DOM_DEPTH,
): void {
  if (!root || !("children" in root) || !Array.isArray(root.children)) return;
  const stack: Array<{ node: CheerioAnyNode; depth: number }> = [{ node: root, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (!("children" in node) || !Array.isArray(node.children) || node.children.length === 0) {
      continue;
    }
    if (depth >= maxDepth) {
      const hoisted: string[] = [];
      let hoistedChars = 0;
      const sub: CheerioAnyNode[] = [];
      for (let i = node.children.length - 1; i >= 0; i--) {
        sub.push(node.children[i]!);
      }
      while (sub.length > 0 && hoistedChars < 4_000) {
        const cur = sub.pop()!;
        if (cur.type === "text") {
          const data = String((cur as { data?: string }).data ?? "");
          if (data) {
            hoisted.push(data);
            hoistedChars += data.length;
          }
        } else if (cur.type === "tag") {
          const el = cur as CheerioElement;
          const tag = String(el.name ?? "").toLowerCase();
          if (
            tag === "script" ||
            tag === "style" ||
            tag === "noscript" ||
            tag === "svg" ||
            tag === "template"
          ) {
            continue;
          }
          if (Array.isArray(el.children)) {
            for (let i = el.children.length - 1; i >= 0; i--) {
              sub.push(el.children[i]!);
            }
          }
        } else if ("children" in cur && Array.isArray(cur.children)) {
          for (let i = cur.children.length - 1; i >= 0; i--) {
            sub.push(cur.children[i]!);
          }
        }
      }
      if (hoisted.length > 0) {
        const textNode = {
          type: "text",
          data: hoisted.join(" ").slice(0, 4_000),
          parent: node,
          prev: null,
          next: null,
        } as unknown as CheerioAnyNode;
        (node as CheerioElement).children = [textNode] as unknown as CheerioElement["children"];
      } else {
        (node as CheerioElement).children = [];
      }
      continue;
    }
    for (let i = node.children.length - 1; i >= 0; i--) {
      const ch = node.children[i];
      if (ch && "children" in ch) {
        stack.push({ node: ch, depth: depth + 1 });
      }
    }
  }
}

export function extractHtmlRenderingEvidence($: cheerio.CheerioAPI): HtmlRenderingEvidence {
  flattenExcessDomDepth($.root()[0]);
  const hasRootMount =
    $("#root, #app, #__next, #__nuxt, app-root, [data-reactroot], [ng-app]").length > 0;
  const noscriptText = $("noscript").text().toLowerCase();
  const noscriptRequiresJs =
    /(?:enable|turn on|requires?)\s+javascript|javascript\s+(?:is\s+)?(?:required|disabled)/i.test(
      noscriptText,
    );
  const bodyCopy = $("body").clone();
  bodyCopy.find("script, style, noscript, template, svg").remove();
  const cleanBodyText = bodyCopy.text().replace(/\s+/g, " ").trim();
  const templateMatches = cleanBodyText.match(/\{\{[^{}]{1,40}\}\}/g) ?? [];
  let domItemSignals = 0;
  bodyCopy
    .find(
      "article, [itemtype*='Product'], [itemtype*='Article'], [itemtype*='NewsArticle'], [itemtype*='JobPosting'], li.story, .card, .product-card, .job-card, .post",
    )
    .slice(0, 60)
    .each((_, el) => {
      const $el = $(el);
      const headingTxt = (
        $el.find("h1, h2, h3, h4").first().text() || $el.find("a[href]").text()
      )
        .replace(/\s+/g, " ")
        .trim();
      if (headingTxt.length >= 3) domItemSignals++;
    });
  const formsCount = $("form").length;
  const structuredState = hasEmbeddedStructuredState($);
  return {
    hasRootMount,
    bodyTextLen: cleanBodyText.length,
    unrenderedTemplates: templateMatches.length,
    noscriptRequiresJs,
    domItemSignals,
    formsCount,
    hasEmbeddedStructuredState: structuredState,
  };
}

export interface RenderingClassification {
  needsBrowser: boolean;
  reason?: string;
}

export function classifyPageRendering(opts: {
  hasRootMount: boolean;
  bodyTextLen: number;
  itemsCount?: number;
  formsCount?: number;
  actionableJsEndpointsCount?: number;
  hasRawApiData?: boolean;
  unrenderedTemplates?: number;
  noscriptRequiresJs?: boolean;
}): RenderingClassification {
  const {
    hasRootMount,
    bodyTextLen,
    itemsCount = 0,
    formsCount = 0,
    actionableJsEndpointsCount = 0,
    hasRawApiData = false,
    unrenderedTemplates = 0,
    noscriptRequiresJs = false,
  } = opts;
  if (unrenderedTemplates >= 2) {
    return { needsBrowser: true, reason: "Unrendered client template expressions detected" };
  }
  const hasActionableStaticData =
    itemsCount > 0 || formsCount > 0 || actionableJsEndpointsCount > 0 || hasRawApiData;
  if (hasRootMount && bodyTextLen < 220 && !hasActionableStaticData) {
    return { needsBrowser: true, reason: "Client-side SPA mount shell with empty SSR body" };
  }
  if (bodyTextLen < 120 && noscriptRequiresJs && !hasActionableStaticData) {
    return { needsBrowser: true, reason: "Page explicitly requires JavaScript execution" };
  }
  return { needsBrowser: false, reason: undefined };
}

/**
 * Single authoritative HTML rendering classifier shared identically by page extraction and site action scanning.
 */
export function classifyHtmlDocumentRendering($: cheerio.CheerioAPI): RenderingClassification {
  const ev = extractHtmlRenderingEvidence($);
  return classifyPageRendering({
    hasRootMount: ev.hasRootMount,
    bodyTextLen: ev.bodyTextLen,
    itemsCount: ev.domItemSignals,
    formsCount: ev.formsCount,
    hasRawApiData: ev.hasEmbeddedStructuredState,
    unrenderedTemplates: ev.unrenderedTemplates,
    noscriptRequiresJs: ev.noscriptRequiresJs,
  });
}

export function computeMedian(values: number[]): number {
  const nums = values
    .filter((v) => typeof v === "number" && Number.isFinite(v))
    .sort((a, b) => a - b);
  if (nums.length === 0) return 0;
  const mid = Math.floor(nums.length / 2);
  return nums.length % 2 === 1
    ? nums[mid]!
    : Number(((nums[mid - 1]! + nums[mid]!) / 2).toFixed(2));
}

export function estimateTokens(text: unknown): number {
  const s = String(text ?? "");
  if (!s) return 0;
  let ascii = 0;
  let nonAscii = 0;
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) < 128) ascii++;
    else nonAscii++;
  }
  return Math.ceil(ascii / 4 + nonAscii * 1.3);
}
