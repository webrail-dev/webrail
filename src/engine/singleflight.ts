import crypto from "node:crypto";
import { hasRawUrlUserinfo } from "./net-guard.js";

export const PUBLIC_COALESCE_ALLOWED_HEADERS = new Set([
  "accept",
  "accept-language",
  "accept-encoding",
  "user-agent",
]);

const SENSITIVE_PUBLIC_PARAM_KEY_RE =
  /(?:^|[_-])(?:token|api[_-]?key|apikey|secret|password|passwd|pwd|auth|authorization|session|sid|cookie|jwt|bearer|access[_-]?token|refresh[_-]?token|client[_-]?secret|signature|sig|key)(?:$|[_-])/i;

const SENSITIVE_PUBLIC_SECRET_VALUE_RE =
  /^(?:sk_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|wr_live_[A-Za-z0-9_-]{16,})$/;

export function isSensitivePublicParamKey(k: unknown): boolean {
  return typeof k === "string" && SENSITIVE_PUBLIC_PARAM_KEY_RE.test(k.trim());
}

export function isSensitivePublicSecretValue(v: unknown): boolean {
  return typeof v === "string" && SENSITIVE_PUBLIC_SECRET_VALUE_RE.test(v.trim());
}

export interface CoalesceableHttpOptions {
  namespace?: string;
  method?: string;
  url: string;
  headers?: Record<string, string>;
  coalesce?: boolean;
  signal?: AbortSignal;
  byteBudget?: unknown;
  onBeforeRedirect?: unknown;
  onBeforeTransport?: unknown;
  lookupFn?: unknown;
  dnsLookup?: unknown;
  ephemeralCookieHeader?: string;
  initialCookieJar?: unknown[];
  passport?: unknown;
  vaultHeaderNames?: string[];
  vaultQueryParamNames?: string[];
  impersonate?: string;
  maxBytes?: number;
  maxResponseBytes?: number;
  maxRedirects?: number;
  allowLocalhost?: boolean;
  enforcePublicHost?: boolean;
  pinResolvedIp?: boolean;
  retryOnThrottle?: boolean;
  respectRobotsOnRedirect?: boolean;
}

export interface PublicCloneableHttpResponse {
  headers?: Record<string, string>;
  rawBody?: Buffer;
  ephemeralCookieHeader?: string;
  ephemeralCookies?: unknown;
  coalesced?: boolean;
}

/**
 * Canonical unauthenticated public-GET eligibility predicate (v2_core_spec.md section 2.2).
 * Returns true ONLY for read-only public GET requests carrying zero auth, cookies, Vault bindings,
 * custom headers, credentials, sensitive query parameters, signals, or per-call hooks.
 */
export function canCoalesceHttpRequest(opts: CoalesceableHttpOptions): boolean {
  if ((opts.method ?? "GET").toUpperCase() !== "GET") return false;
  if (opts.coalesce === false) return false;
  if (opts.signal) return false;
  if (opts.byteBudget) return false;
  if (opts.onBeforeRedirect) return false;
  if (opts.onBeforeTransport) return false;
  if (opts.lookupFn || opts.dnsLookup) return false;
  if (opts.ephemeralCookieHeader || opts.passport) return false;
  if ((opts.initialCookieJar?.length ?? 0) > 0) return false;
  if ((opts.vaultHeaderNames?.length ?? 0) > 0) return false;
  if ((opts.vaultQueryParamNames?.length ?? 0) > 0) return false;
  if (hasRawUrlUserinfo(opts.url)) return false;
  if (opts.headers) {
    for (const k of Object.keys(opts.headers)) {
      if (!PUBLIC_COALESCE_ALLOWED_HEADERS.has(k.toLowerCase().trim())) {
        return false;
      }
    }
  }
  try {
    const u = new URL(opts.url);
    if (u.username || u.password) return false;
    for (const [k, v] of u.searchParams.entries()) {
      if (isSensitivePublicParamKey(k) || isSensitivePublicSecretValue(v)) return false;
    }
  } catch {
    return false;
  }
  return true;
}

/**
 * Canonical Singleflight key preserving exact transmitted raw query representation
 * (`?a=1&b=2` != `?b=2&a=1`, `?q` != `?q=`) so order- or syntax-sensitive endpoints never collide.
 */
export function buildHttpCoalesceKey(opts: CoalesceableHttpOptions): string {
  const u = new URL(opts.url);
  u.hash = "";
  const rawTarget = `${u.protocol}//${u.host}${u.pathname}${u.search}`;

  const normHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    const lk = k.toLowerCase().trim();
    if (PUBLIC_COALESCE_ALLOWED_HEADERS.has(lk)) normHeaders[lk] = String(v).trim();
  }
  const keyObj = {
    ns: opts.namespace ?? "default",
    m: (opts.method ?? "GET").toUpperCase(),
    u: rawTarget,
    imp: opts.impersonate ?? "none",
    mb: opts.maxBytes ?? opts.maxResponseBytes ?? 2 * 1024 * 1024,
    mr: opts.maxRedirects ?? 5,
    al: Boolean(opts.allowLocalhost),
    ep: opts.enforcePublicHost ?? true,
    pr: opts.pinResolvedIp ?? true,
    rt: opts.retryOnThrottle ?? false,
    rr: Boolean(opts.respectRobotsOnRedirect),
    h: normHeaders,
  };
  return crypto.createHash("sha256").update(JSON.stringify(keyObj)).digest("hex");
}

/**
 * Clones a coalesced public HTTP response per waiter, stripping Set-Cookie and ephemeral cookie
 * state so headers can never leak or mutate across concurrent waiters.
 */
export function clonePublicHttpResponse<T extends PublicCloneableHttpResponse>(
  res: T,
  coalesced: boolean,
): T {
  const safeHeaders: Record<string, string> = Object.create(null);
  for (const [k, v] of Object.entries(res.headers ?? {})) {
    const lk = k.toLowerCase();
    if (lk === "set-cookie" || lk === "set-cookie2") continue;
    safeHeaders[k] = v;
  }
  return {
    ...res,
    headers: safeHeaders,
    ...(res.rawBody ? { rawBody: Buffer.from(res.rawBody) } : {}),
    ephemeralCookieHeader: undefined,
    ephemeralCookies: undefined,
    coalesced,
  };
}

export interface SingleflightOptions {
  maxKeys?: number;
  maxWaitersPerKey?: number;
}

export interface SingleflightDoOptions<T> {
  cloneResult?: (value: T, coalesced: boolean) => T;
  signal?: AbortSignal;
}

export interface SingleflightResult<T> {
  value: T;
  coalesced: boolean;
}

export class SingleflightTimeoutError extends Error {
  readonly code = "ETIMEDOUT" as const;
  readonly isTimeout = true as const;
  readonly isFollowerTimeout: boolean;
  readonly timeoutMs: number;

  constructor(timeoutMs: number, isFollowerTimeout = false, message?: string) {
    super(
      message ??
        (isFollowerTimeout
          ? `Shared request timeout (${Math.round(timeoutMs)}ms)`
          : `Request timeout (${Math.round(timeoutMs)}ms)`),
    );
    this.name = "SingleflightTimeoutError";
    this.isFollowerTimeout = isFollowerTimeout;
    this.timeoutMs = timeoutMs;
  }
}

export class HttpTimeoutError extends Error {
  readonly code = "ETIMEDOUT" as const;
  readonly isTimeout = true as const;
  readonly timeoutMs: number;

  constructor(timeoutMs: number, message?: string) {
    super(message ?? `HTTP request timed out after ${Math.round(timeoutMs)}ms`);
    this.name = "HttpTimeoutError";
    this.timeoutMs = timeoutMs;
  }
}

interface TimeoutLikeError extends Error {
  code?: string;
  isTimeout?: boolean;
  isFollowerTimeout?: boolean;
}

export function isTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  if (err instanceof SingleflightTimeoutError || err instanceof HttpTimeoutError) {
    return true;
  }
  const e = err as TimeoutLikeError;
  if (e.isTimeout === true || e.code === "ETIMEDOUT") return true;
  return /timed?\s*out|timeout/i.test(String(e.message ?? ""));
}

interface FlightEntry<T> {
  promise: Promise<T>;
  controller: AbortController;
  waiters: number;
  settled: boolean;
}

function makeAbortError(signal?: AbortSignal): Error {
  if (signal?.reason instanceof Error) return signal.reason;
  const err = new Error("Request aborted") as Error & { code?: string; isAbort?: boolean };
  err.code = "ABORT_ERR";
  err.isAbort = true;
  return err;
}

const MAX_LEADER_TIMEOUT_RETRIES = 2;

/**
 * Generic 0ms-staleness in-flight Promise coalescer (`SingleflightGroup<T>`).
 * - Never caches results after a flight completes (entry deleted immediately on settle).
 * - Caller abort (`opts.signal`) detaches ONLY that waiter; when the LAST waiter detaches,
 *   the abandoned entry is evicted immediately and the flight's AbortController is aborted.
 * - Independent per-waiter timeouts; longer followers coalesce onto a single replacement
 *   flight when a shorter leader times out (no per-follower retry storm).
 * - Bounded `maxKeys` and `maxWaitersPerKey`; overflow executes uncoalesced with identical
 *   caller AbortSignal and deadline enforcement without overwriting active leaders.
 */
export class SingleflightGroup<T> {
  private readonly maxKeys: number;
  private readonly maxWaitersPerKey: number;
  private readonly flights = new Map<string, FlightEntry<T>>();

  constructor(opts: SingleflightOptions = {}) {
    this.maxKeys = Math.max(1, Math.floor(opts.maxKeys ?? 2_000));
    this.maxWaitersPerKey = Math.max(1, Math.floor(opts.maxWaitersPerKey ?? 256));
  }

  get activeCount(): number {
    return this.flights.size;
  }

  private detachWaiter(key: string, entry: FlightEntry<T>, abortReason?: unknown): void {
    entry.waiters = Math.max(0, entry.waiters - 1);
    if (entry.waiters === 0 && !entry.settled) {
      entry.settled = true;
      if (this.flights.get(key) === entry) {
        this.flights.delete(key);
      }
      if (!entry.controller.signal.aborted) {
        entry.controller.abort(abortReason ?? makeAbortError());
      }
    }
  }

  private async runUncoalescedWithGuard(
    timeoutMs: number,
    fn: (effectiveTimeoutMs: number, signal: AbortSignal) => Promise<T>,
    signal: AbortSignal | undefined,
    cloneResult: ((value: T, coalesced: boolean) => T) | undefined,
  ): Promise<SingleflightResult<T>> {
    if (signal?.aborted) {
      throw makeAbortError(signal);
    }
    const localController = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    try {
      const producerPromise = Promise.resolve().then(() => fn(timeoutMs, localController.signal));
      void producerPromise.catch(() => {});
      const val = await Promise.race([
        producerPromise,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            const err = new SingleflightTimeoutError(timeoutMs, false);
            if (!localController.signal.aborted) localController.abort(err);
            reject(err);
          }, timeoutMs);
          if (signal) {
            onAbort = () => {
              const err = makeAbortError(signal);
              if (!localController.signal.aborted) localController.abort(err);
              reject(err);
            };
            if (signal.aborted) onAbort();
            else signal.addEventListener("abort", onAbort, { once: true });
          }
        }),
      ]);
      return {
        value: cloneResult ? cloneResult(val, false) : val,
        coalesced: false,
      };
    } finally {
      if (timer) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener("abort", onAbort);
    }
  }

  async do(
    key: string,
    timeoutMs: number,
    fn: (effectiveTimeoutMs: number, signal: AbortSignal) => Promise<T>,
    opts: SingleflightDoOptions<T> = {},
  ): Promise<SingleflightResult<T>> {
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new SingleflightTimeoutError(
        Math.max(0, Number.isFinite(timeoutMs) ? timeoutMs : 0),
        false,
      );
    }
    const safeTimeoutMs = Math.max(1, Math.ceil(timeoutMs));
    const deadlineAt = performance.now() + safeTimeoutMs;
    return this.doAttempt(key, safeTimeoutMs, deadlineAt, fn, opts, 0);
  }

  private async doAttempt(
    key: string,
    requestedTimeoutMs: number,
    deadlineAt: number,
    fn: (effectiveTimeoutMs: number, signal: AbortSignal) => Promise<T>,
    opts: SingleflightDoOptions<T>,
    attempt: number,
  ): Promise<SingleflightResult<T>> {
    const cloneResult = opts.cloneResult;
    const signal = opts.signal;

    if (signal?.aborted) {
      throw makeAbortError(signal);
    }

    const remainingMs = deadlineAt - performance.now();
    if (remainingMs <= 0) {
      throw new SingleflightTimeoutError(requestedTimeoutMs, attempt > 0);
    }
    const remainingBudget = Math.max(1, Math.ceil(remainingMs));
    const existing = this.flights.get(key);
    if (existing) {
      if (existing.waiters >= this.maxWaitersPerKey) {
        return this.runUncoalescedWithGuard(remainingBudget, fn, signal, cloneResult);
      }
      existing.waiters++;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let onAbort: (() => void) | undefined;
      let callerAborted = false;
      let detached = false;
      let detachReason: unknown = undefined;
      const cleanupWaiter = () => {
        if (timer) {
          clearTimeout(timer);
          timer = undefined;
        }
        if (signal && onAbort) {
          signal.removeEventListener("abort", onAbort);
          onAbort = undefined;
        }
        if (!detached) {
          detached = true;
          this.detachWaiter(key, existing, detachReason);
        }
      };

      try {
        const val = await Promise.race([
          existing.promise,
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              const err = new SingleflightTimeoutError(requestedTimeoutMs, true);
              detachReason = err;
              cleanupWaiter();
              reject(err);
            }, remainingBudget);
            if (signal) {
              onAbort = () => {
                callerAborted = true;
                const err = makeAbortError(signal);
                detachReason = err;
                cleanupWaiter();
                reject(err);
              };
              if (signal.aborted) onAbort();
              else signal.addEventListener("abort", onAbort, { once: true });
            }
          }),
        ]);
        cleanupWaiter();
        return {
          value: cloneResult ? cloneResult(val, true) : val,
          coalesced: true,
        };
      } catch (err) {
        detachReason = err;
        cleanupWaiter();
        if (callerAborted || signal?.aborted) {
          throw err;
        }
        const remaining = deadlineAt - performance.now();
        const tErr = err as TimeoutLikeError | undefined;
        const isLeaderTimeout = !tErr?.isFollowerTimeout && isTimeoutError(err);
        if (
          isLeaderTimeout &&
          remaining > 0 &&
          attempt < MAX_LEADER_TIMEOUT_RETRIES &&
          !signal?.aborted
        ) {
          if (this.flights.get(key) === existing) {
            existing.settled = true;
            this.flights.delete(key);
          }
          return this.doAttempt(
            key,
            requestedTimeoutMs,
            deadlineAt,
            fn,
            opts,
            attempt + 1,
          );
        }
        throw err;
      } finally {
        cleanupWaiter();
      }
    }

    if (this.flights.size >= this.maxKeys) {
      return this.runUncoalescedWithGuard(remainingBudget, fn, signal, cloneResult);
    }

    const flightController = new AbortController();
    const sharedPromise = Promise.resolve().then(() =>
      fn(remainingBudget, flightController.signal),
    );
    const entry: FlightEntry<T> = {
      promise: sharedPromise,
      controller: flightController,
      waiters: 1,
      settled: false,
    };
    this.flights.set(key, entry);

    // Ensure map cleanup ALWAYS happens when the underlying flight settles, even if leader detaches early
    const markSettled = () => {
      entry.settled = true;
      if (this.flights.get(key) === entry) {
        this.flights.delete(key);
      }
    };
    void sharedPromise.then(markSettled, markSettled);

    let timer: ReturnType<typeof setTimeout> | undefined;
    let onLeaderAbort: (() => void) | undefined;
    let leaderDetached = false;
    let detachReason: unknown = undefined;
    const cleanupLeader = () => {
      if (timer) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (signal && onLeaderAbort) {
        signal.removeEventListener("abort", onLeaderAbort);
        onLeaderAbort = undefined;
      }
      if (!leaderDetached) {
        leaderDetached = true;
        this.detachWaiter(key, entry, detachReason);
      }
    };
    try {
      const val = await Promise.race([
        sharedPromise,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            const err = new SingleflightTimeoutError(requestedTimeoutMs, false);
            detachReason = err;
            cleanupLeader();
            reject(err);
          }, remainingBudget);
          if (signal) {
            onLeaderAbort = () => {
              const err = makeAbortError(signal);
              detachReason = err;
              cleanupLeader();
              reject(err);
            };
            if (signal.aborted) onLeaderAbort();
            else signal.addEventListener("abort", onLeaderAbort, { once: true });
          }
        }),
      ]);
      cleanupLeader();
      return {
        value: cloneResult ? cloneResult(val, false) : val,
        coalesced: false,
      };
    } catch (err) {
      detachReason = err;
      cleanupLeader();
      throw err;
    } finally {
      cleanupLeader();
    }
  }
}

export const globalHttpSingleflight = new SingleflightGroup<PublicCloneableHttpResponse>();
