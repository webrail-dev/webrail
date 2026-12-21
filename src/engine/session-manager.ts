import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as cheerio from "cheerio";
import type { BrowserContext } from "playwright";
import { normalizeDomain } from "../registry/store.js";
import { withExclusiveFileLock } from "../config/user-config.js";
import { isLikelyPaymentCard, LocalBlindVault, redactSecrets } from "../vault/local-vault.js";
import {
  clampCookieExpiresSec,
  executeHttp,
  MAX_COOKIE_EXPIRES_SEC,
  selectTransientCookieHeader,
  type TransientCookie,
} from "./http-client.js";
import { assertSafePublicUrl, assertSafePublicUrlSync } from "./net-guard.js";
import { assertNetworkAllowed, isOfflineMode } from "./safety-policy.js";
import { classifyHttpResponseFailure } from "./extractor.js";
import {
  createHumanHandoff,
  loadHumanHandoff,
  redactUrlForLog,
  type HumanHandoffRecord,
} from "./handoff-store.js";
import { HttpTimeoutError } from "./singleflight.js";
import { isSafeCssSelector } from "../schema/blueprint.js";
import { generateTotp, parseTotpSecretOrUri } from "./totp.js";
import { installPageSsrfGuards } from "./cdp-fallback.js";

export type SessionHealthStatus = "active" | "expiring" | "expired" | "needs_mfa" | "empty";

export interface StoredSessionCookie {
  name: string;
  value: string;
  /** Cookie domain (without leading dot for host-only, or domain scope). */
  domain: string;
  /** True when cookie is host-only (must match `domain` strictly, not subdomains). */
  hostOnly?: boolean;
  path: string;
  /** Unix epoch seconds (`-1` for browser session cookie). */
  expires: number;
  httpOnly: boolean;
  secure: boolean;
  sameSite: "Strict" | "Lax" | "None";
}

export interface PinnedDeviceFingerprint {
  userAgent: string;
  viewport: { width: number; height: number };
  locale: string;
  timezoneId?: string;
}

export interface PortalReauthFields {
  /** Form/JSON field name for username (default: "username"). */
  usernameField?: string;
  /** Form/JSON field name for password (default: "password"). */
  passwordField?: string;
  /** Optional form/JSON field name for RFC 6238 TOTP code (e.g. "otp", "totp", "code"). */
  totpField?: string;
  /** Optional dedicated URL for CSRF preflight GET (defaults to `reauthUrl`). */
  csrfUrl?: string;
  /** Optional CSS selector to extract a CSRF token from GET `csrfUrl`/`reauthUrl` before POST. */
  csrfSelector?: string;
  /** Optional form/JSON field name for the extracted CSRF token (default: "_csrf"). */
  csrfField?: string;
  /** Optional static non-secret form fields (e.g. `{ rememberMe: "true" }`). */
  extraFields?: Record<string, string>;
  /** Browser-form CSS selectors when `reauthMode === "browser_form"`. */
  usernameSelector?: string;
  passwordSelector?: string;
  totpSelector?: string;
  submitSelector?: string;
  /** Optional selector confirming successful post-login landing in `browser_form` mode. */
  postLoginSelector?: string;
}

export interface PortalVaultRefs {
  usernameRef?: string;
  passwordRef?: string;
  totpRef?: string;
}

export interface PortalSessionConfig {
  /** Lightweight URL to ping periodically to prevent sliding-window idle timeouts (Layer 2). */
  keepaliveUrl?: string;
  keepaliveMethod?: "GET" | "HEAD" | "POST";
  /** Interval in ms between keepalive pings (default 600_000 = 10 min; validated in [10_000, 86_400_000]). */
  keepaliveIntervalMs?: number;
  /** Parent portal domain for SSO child re-jumps (Layer 3A, e.g. "ntreis.net" -> "realist.com"). */
  ssoParentDomain?: string;
  /** Profile name of the parent portal session (default: matches child profile). */
  ssoParentProfile?: string;
  /** URL on the parent/IdP portal that mints fresh child session cookies via redirect chain. */
  ssoRefreshUrl?: string;
  /** Direct re-authentication strategy for hard TTL expiry (Layer 3B). */
  reauthMode?: "http_form" | "http_json" | "browser_form";
  reauthUrl?: string;
  reauthFields?: PortalReauthFields;
  /** Symbolic LocalBlindVault references ONLY (never plaintext passwords or TOTP secrets). */
  vaultRefs?: PortalVaultRefs;
  /** Optional Slack/Discord/ntfy/custom HTTP webhook URL notified when human MFA is required (Layer 4). */
  webhookUrl?: string;
  /** Optional webhook payload format (default: "generic", compatible with Slack, Discord, and custom JSON endpoints). */
  webhookFormat?: "slack" | "discord" | "generic";
  /** Warn/mark status="expiring" this many ms before earliest cookie expiry (default 15 min). */
  expiryWarnBeforeMs?: number;
  /** Pinned device fingerprint preserving "Trust this device" across browser launches (Layer 4). */
  fingerprint?: PinnedDeviceFingerprint;
}

export interface SessionMetadata {
  domain: string;
  profile: string;
  status: SessionHealthStatus;
  /** Monotonically increasing revision bumped on every persisted write to prevent stale overwrites. */
  revision: number;
  cookieCount: number;
  liveCookieCount: number;
  createdAt: string;
  updatedAt: string;
  lastVerifiedAt?: string;
  lastKeepaliveAt?: string;
  lastReauthAt?: string;
  earliestExpiryAt?: string;
  latestExpiryAt?: string;
  pendingHandoffId?: string;
  pendingHandoffExpiresAt?: string;
  cooldownUntil?: string;
  config: PortalSessionConfig;
}

interface EncryptedSessionPayload {
  cookies: StoredSessionCookie[];
  extraHeaders?: Record<string, string>;
  localStorage?: Record<string, Record<string, string>>;
  /** Persisted recovery failure timestamps (epoch ms) for cross-instance/cross-process cooldown. */
  recoveryFailures?: number[];
}

interface StoredSessionFile {
  version: 1;
  saltHex: string;
  ivHex: string;
  tagHex: string;
  ciphertextHex: string;
  metadata: SessionMetadata;
}

export interface SessionManagerOptions {
  sessionsDir?: string;
  keyPath?: string;
  passphrase?: string;
  vault?: LocalBlindVault;
  handoffsDir?: string;
  /** Minimum permitted keepalive interval in ms (defaults to 10_000; lower allowed in unit tests). */
  minKeepaliveIntervalMs?: number;
  /** Minimum permitted keepalive interval in seconds (defaults to 10; lower allowed in unit tests). */
  minKeepaliveIntervalSeconds?: number;
}

export interface KeepaliveResult {
  ok: boolean;
  domain: string;
  profile: string;
  status: SessionHealthStatus;
  httpStatus?: number;
  rotatedCookies: number;
  recovered?: boolean;
  recoveryMethod?: "sso_rejump" | "vault_reauth";
  handoff?: HumanHandoffRecord;
  webhookDelivered?: boolean;
  stopped?: boolean;
  staleSkipped?: boolean;
  latencyMs: number;
  errorCode?: string;
  error?: string;
}

export interface SessionRecoveryResult {
  ok: boolean;
  domain: string;
  profile: string;
  method?: "sso_rejump" | "vault_reauth" | "human_handoff";
  rotatedCookies: number;
  needsMfa?: boolean;
  handoff?: HumanHandoffRecord;
  resumeCommand?: string;
  webhookDelivered?: boolean;
  latencyMs: number;
  errorCode?: string;
  error?: string;
}

export interface KeepaliveDaemonHandle {
  stop: () => void;
  stopAndWait: () => Promise<void>;
  waitForIdle: () => Promise<void>;
  tickNow: (domain?: string) => Promise<KeepaliveResult[]>;
  isRunning: () => boolean;
  effectiveIntervalsMs: Record<string, number>;
}

export interface SessionNetworkOptions {
  profile?: string;
  timeoutMs?: number;
  /** Optional absolute epoch-ms deadline propagated across recovery, redirects, browser waits, and webhooks. */
  deadlineMs?: number;
  offline?: boolean;
  allowLocalhost?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** Allow automatic Layer 3 recovery when keepalive detects AUTH_REQUIRED (default: true). */
  autoRecover?: boolean;
  /** Bypass circuit breaker cooldown on explicit manual recovery (default: false). */
  force?: boolean;
  /** Override webhook URL for Layer 4 MFA notifications. */
  webhookUrl?: string;
}

export interface StartKeepaliveOptions extends SessionNetworkOptions {
  intervalMs?: number;
  onTick?: (result: KeepaliveResult) => void;
  /** When false, keeps the Node.js event loop alive (used by CLI `--daemon`). Defaults to true. */
  unref?: boolean;
}

export interface CookieUpsertMetrics {
  insertedCount: number;
  updatedCount: number;
  deletedCount: number;
  changedCount: number;
  liveCookieCount: number;
  receivedLiveCount: number;
  revision: number;
  staleSkipped: boolean;
}

export interface CookieUpsertResult extends CookieUpsertMetrics {
  metadata: SessionMetadata;
}

export interface CookieUpsertNullableResult extends CookieUpsertMetrics {
  metadata: SessionMetadata | null;
}

export interface IngestTransientCookiesResult extends CookieUpsertMetrics {
  metadata: SessionMetadata | null;
  rotatedCount: number;
}

export interface ImportStorageStateResult {
  metadata: SessionMetadata;
  importedCount: number;
  acceptedCount: number;
  expiredCount: number;
  invalidCount: number;
  unmatchedCount: number;
  liveCookieCount: number;
}

export const MIN_KEEPALIVE_INTERVAL_SECONDS = 10;
export const MAX_KEEPALIVE_INTERVAL_SECONDS = 86_400; // 24 hours

const SAFE_PROFILE_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const DEFAULT_EXPIRY_WARN_MS = 15 * 60 * 1000; // 15 minutes
const DEFAULT_KEEPALIVE_INTERVAL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_KEEPALIVE_INTERVAL_MS = MAX_KEEPALIVE_INTERVAL_SECONDS * 1000;
const CIRCUIT_BREAKER_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const CIRCUIT_BREAKER_MAX_FAILURES = 2;
const MAX_IMPORT_STATE_BYTES = 5 * 1024 * 1024; // 5 MiB
const DEFAULT_RECOVERY_TIMEOUT_MS = 30_000;
const DEFAULT_KEEPALIVE_TIMEOUT_MS = 12_000;
const MAX_STATIC_SSO_HOPS = 16;

const DEFAULT_FINGERPRINT: PinnedDeviceFingerprint = {
  userAgent:
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
  viewport: { width: 1280, height: 860 },
  locale: "en-US",
};

const COMMON_MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "me.uk",
  "net.uk",
  "com.au",
  "net.au",
  "org.au",
  "edu.au",
  "gov.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "go.jp",
  "ac.jp",
  "co.kr",
  "or.kr",
  "ne.kr",
  "go.kr",
  "co.nz",
  "net.nz",
  "org.nz",
  "co.in",
  "net.in",
  "org.in",
  "com.br",
  "net.br",
  "org.br",
  "com.cn",
  "net.cn",
  "org.cn",
  "com.sg",
  "com.mx",
  "com.tr",
  "com.hk",
  "com.tw",
  "com.ar",
  "co.za",
  "github.io",
  "gitlab.io",
  "vercel.app",
  "netlify.app",
  "herokuapp.com",
  "appspot.com",
  "cloudfront.net",
  "amazonaws.com",
  "azurewebsites.net",
  "pages.dev",
  "workers.dev",
  "onrender.com",
  "fly.dev",
]);

// Process-wide shared recovery coordination keyed by `${resolvedSessionsDir}::${domain}::${profile}`
// so separate SessionManager instances pointing at the same store share singleflight, wait-graph
// deadlock detection, and circuit breaker state.
const SHARED_IN_FLIGHT_RECOVERIES = new Map<string, Promise<SessionRecoveryResult>>();
const ACTIVE_RECOVERY_WAITS = new Map<string, Set<string>>();
const SHARED_FAILURE_HISTORY = new Map<string, number[]>();

const JSON_MFA_BOOL_KEYS = new Set([
  "mfarequired",
  "mfa_required",
  "requiresmfa",
  "requires_mfa",
  "twofactorrequired",
  "two_factor_required",
  "twofactor",
  "two_factor",
  "otprequired",
  "otp_required",
  "challengerequired",
  "challenge_required",
  "mfa",
]);

const JSON_MFA_STATUS_KEYS = new Set([
  "status",
  "error",
  "errorcode",
  "error_code",
  "code",
  "challenge",
  "challengetype",
  "challenge_type",
  "nextstep",
  "next_step",
  "action",
  "state",
  "type",
]);

const JSON_MFA_STATUS_VALUE_RE =
  /^(?:mfa|mfa_required|mfa_challenge|2fa|2fa_required|two_factor|two_factor_required|totp|totp_required|otp|otp_required|sms|sms_code|sms_verification|webauthn|passkey_required|duo_push|okta_verify|human_verification|captcha|captcha_required)$/i;

const HTML_MFA_HEADING_RE =
  /\b(?:two[- ]?factor|multi[- ]?factor|2fa|mfa|verification\s+code|verify\s+your\s+(?:identity|account|login|device)|security\s+verification|duo\s+push|okta\s+verify|one[- ]?time\s+(?:code|passcode)|human\s+verification)\b/i;

const HTML_MFA_ACTIVE_PROMPT_RE =
  /\b(?:enter\s+(?:the\s+|your\s+)?(?:verification\s+|security\s+|sms\s+|6[- ]?digit\s+|one[- ]?time\s+)?(?:code|passcode|otp)|sms\s+code|text\s+message\s+code|verification\s+code\s+(?:sent|emailed|texted)|code\s+(?:has\s+been\s+)?(?:sent|emailed|texted)\s+to\s+your|check\s+your\s+(?:phone|email|inbox|authenticator)|approve\s+(?:the\s+)?(?:push|notification|sign[- ]?in|request)|tap\s+your\s+(?:security\s+key|passkey)|verify\s+you\s+are\s+human|complete\s+(?:the\s+)?(?:captcha|security\s+check))\b/i;

const HTML_MFA_SETTINGS_EXCLUSION_RE =
  /\b(?:manage\s+your\s+account|account\s+settings|security\s+settings|enable\s+two[- ]?factor|set\s+up\s+(?:2fa|two[- ]?factor|passkeys?)|configure\s+(?:2fa|mfa|two[- ]?factor)|learn\s+more\s+about\s+(?:passkeys?|two[- ]?factor))\b/i;

const HTML_OTP_INPUT_ATTR_RE =
  /(?:^|[^a-z0-9])(?:otp|totp|2fa|mfa|verification[-_ ]?code|passcode|auth[-_ ]?code|sms[-_ ]?code|security[-_ ]?code|one[-_ ]?time[-_ ]?code|mfa[-_ ]?code)(?:$|[^a-z0-9])/i;

const HTML_MFA_URL_PATH_RE =
  /(?:^|\/)(?:mfa|2fa|two[-_]?factor|verify[-_]?code|challenge|otp|totp|duo|okta[-_]?verify)(?:\/|$)/i;

const PLAIN_TEXT_MFA_RE =
  /\b(?:mfa\s+required|two[- ]?factor\s+authentication\s+required|enter\s+(?:the\s+|your\s+)?(?:sms\s+|verification\s+)?code|verification\s+code\s+(?:sent|emailed|texted)|captcha\s+required)\b/i;

/**
 * Validates a finite keepalive interval in seconds consistently across CLI and SDK.
 */
export function validateKeepaliveIntervalSeconds(
  val: unknown,
  opts: { minSeconds?: number; maxSeconds?: number } = {},
): number {
  const minSec = opts.minSeconds ?? MIN_KEEPALIVE_INTERVAL_SECONDS;
  const maxSec = opts.maxSeconds ?? MAX_KEEPALIVE_INTERVAL_SECONDS;
  if (typeof val !== "number" || !Number.isFinite(val)) {
    throw new Error(
      `INVALID_KEEPALIVE_INTERVAL: Keepalive interval must be a finite number of seconds between ${minSec} and ${maxSec}.`,
    );
  }
  if (val < minSec || val > maxSec) {
    throw new Error(
      `INVALID_KEEPALIVE_INTERVAL: Keepalive interval ${val}s must be between ${minSec}s and ${maxSec}s.`,
    );
  }
  return val;
}

/**
 * Validates a finite keepalive interval in milliseconds consistently across CLI and SDK.
 */
export function validateKeepaliveIntervalMs(
  val: unknown,
  opts: { minMs?: number; maxMs?: number } = {},
): number {
  const minMs = opts.minMs ?? MIN_KEEPALIVE_INTERVAL_SECONDS * 1000;
  const maxMs = opts.maxMs ?? MAX_KEEPALIVE_INTERVAL_MS;
  if (typeof val !== "number" || !Number.isFinite(val)) {
    throw new Error(
      `INVALID_KEEPALIVE_INTERVAL: Keepalive interval must be a finite number of milliseconds between ${minMs} and ${maxMs}.`,
    );
  }
  if (val < minMs || val > maxMs) {
    throw new Error(
      `INVALID_KEEPALIVE_INTERVAL: Keepalive interval ${val}ms must be between ${minMs}ms and ${maxMs}ms.`,
    );
  }
  return Math.floor(val);
}

export function getDefaultSessionsDir(): string {
  const envDir = process.env.WEBRAIL_SESSIONS_DIR?.trim();
  if (envDir) return path.resolve(envDir);
  return path.join(os.homedir(), ".webrail", "sessions");
}

function sanitizeProfileName(profile?: string): string {
  const clean = (profile ?? "default").trim();
  if (!SAFE_PROFILE_RE.test(clean)) {
    throw new Error(
      `INVALID_SESSION_PROFILE: Profile "${clean}" must match /^[a-zA-Z0-9_-]{1,48}$/.`,
    );
  }
  return clean;
}

function normalizePortalDomain(rawDomain: string): string {
  const trimmed = rawDomain.trim();
  if (!trimmed || trimmed.includes("\0") || /[\r\n\s]/.test(trimmed)) {
    throw new Error("INVALID_SESSION_DOMAIN: Invalid portal domain.");
  }
  if (trimmed.includes("..") || trimmed.includes("\\")) {
    throw new Error("INVALID_SESSION_DOMAIN: Path traversal is not permitted in domain.");
  }
  let clean: string;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      clean = new URL(trimmed).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      throw new Error(`INVALID_SESSION_DOMAIN: Invalid portal domain "${trimmed}".`);
    }
  } else {
    if (trimmed.includes("/")) {
      throw new Error(`INVALID_SESSION_DOMAIN: Invalid portal domain "${trimmed}".`);
    }
    clean = normalizeDomain(trimmed).trim().toLowerCase();
    if (!clean.startsWith("[") && clean.includes(":")) {
      clean = clean.split(":")[0]!;
    }
  }
  if (
    !clean ||
    clean.includes("/") ||
    clean.includes("\\") ||
    clean.includes("..") ||
    !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(clean)
  ) {
    throw new Error(`INVALID_SESSION_DOMAIN: Invalid portal domain "${rawDomain}".`);
  }
  return clean;
}

function isIpOrLocalhost(host: string): boolean {
  return host === "localhost" || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

function isPublicSuffixDomain(domain: string): boolean {
  const clean = domain.replace(/^\.+/, "").toLowerCase();
  if (!clean) return true;
  if (isIpOrLocalhost(clean)) return false;
  const labels = clean.split(".").filter(Boolean);
  if (labels.length < 2) return true;
  if (labels.length === 2 && COMMON_MULTI_LABEL_PUBLIC_SUFFIXES.has(clean)) return true;
  return false;
}

/**
 * Shared RFC 6265 applicability check used consistently across HTTP ingestion,
 * Playwright capture, and storageState import.
 * Accepts exact host matches, valid parent-domain cookies (e.g. `.example.com` for `app.example.com`),
 * and optional portal subdomains while preserving host-only semantics and rejecting public suffixes.
 */
export function cookieAppliesToPortalHost(
  cookieDomain: string,
  hostOnly: boolean,
  portalHost: string,
  opts: { includeSubdomains?: boolean } = {},
): boolean {
  const cd = cookieDomain.replace(/^\.+/, "").toLowerCase();
  const ph = portalHost.replace(/^\.+/, "").toLowerCase();
  if (!cd || !ph) return false;
  if (isIpOrLocalhost(ph) || isIpOrLocalhost(cd)) {
    return cd === ph;
  }
  const allowSubdomains = opts.includeSubdomains !== false;
  if (hostOnly) {
    return cd === ph || (allowSubdomains && cd.endsWith(`.${ph}`));
  }
  if (isPublicSuffixDomain(cd)) {
    return false;
  }
  if (cd === ph) return true;
  if (ph.endsWith(`.${cd}`)) return true;
  if (allowSubdomains && cd.endsWith(`.${ph}`)) return true;
  return false;
}

function assertSafeNotSymlink(targetPath: string): void {
  try {
    const lst = fs.lstatSync(targetPath);
    if (lst.isSymbolicLink()) {
      throw new Error(`INVALID_SESSION_PATH: Symlink "${targetPath}" is not permitted.`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return;
    throw err;
  }
}

function writeAtomicSecureFile(targetPath: string, content: string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  assertSafeNotSymlink(dir);
  assertSafeNotSymlink(targetPath);

  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`,
  );
  const flags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0);
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmpPath, flags, 0o600);
    const buf = Buffer.from(content, "utf-8");
    let offset = 0;
    while (offset < buf.byteLength) {
      offset += fs.writeSync(fd, buf, offset, buf.byteLength - offset);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    assertSafeNotSymlink(targetPath);
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
}

function cookieMatchesHost(cookie: StoredSessionCookie, targetHost: string): boolean {
  const h = targetHost.toLowerCase();
  const cd = cookie.domain.replace(/^\.+/, "").toLowerCase();
  if (!cd) return false;
  if (cookie.hostOnly) {
    return h === cd;
  }
  return h === cd || h.endsWith(`.${cd}`);
}

function cookieMatchesPath(cookiePath: string, targetPath: string): boolean {
  const cp = cookiePath || "/";
  const tp = targetPath || "/";
  if (cp === "/") return true;
  if (tp === cp) return true;
  return tp.startsWith(cp.endsWith("/") ? cp : `${cp}/`);
}

function cookieKey(c: Pick<StoredSessionCookie, "name" | "domain" | "path">): string {
  return `${c.name}\0${c.domain.replace(/^\.+/, "").toLowerCase()}\0${c.path || "/"}`;
}

function cookiesEqual(a: StoredSessionCookie, b: StoredSessionCookie): boolean {
  return (
    a.value === b.value &&
    a.expires === b.expires &&
    a.httpOnly === b.httpOnly &&
    a.secure === b.secure &&
    a.sameSite === b.sameSite &&
    Boolean(a.hostOnly) === Boolean(b.hostOnly)
  );
}

function isCookieExpired(c: StoredSessionCookie, nowSec = Math.floor(Date.now() / 1000)): boolean {
  return c.expires >= 0 && c.expires <= nowSec;
}

function safeEpochSecToIso(sec: number): string | undefined {
  if (!Number.isFinite(sec) || sec <= 0) return undefined;
  const clamped = Math.min(Math.floor(sec), MAX_COOKIE_EXPIRES_SEC);
  const d = new Date(clamped * 1000);
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString();
}

function hasActivePendingHandoff(
  pendingHandoffId?: string,
  pendingHandoffExpiresAt?: string,
  nowMs = Date.now(),
): boolean {
  if (!pendingHandoffId || !pendingHandoffExpiresAt) return false;
  const expMs = Date.parse(pendingHandoffExpiresAt);
  return Number.isFinite(expMs) && expMs > nowMs;
}

function computeSessionHealth(
  cookies: StoredSessionCookie[],
  prevStatus: SessionHealthStatus | undefined,
  config: PortalSessionConfig,
  pendingHandoffId?: string,
  pendingHandoffExpiresAt?: string,
): {
  status: SessionHealthStatus;
  liveCookieCount: number;
  earliestExpiryAt?: string;
  latestExpiryAt?: string;
  pendingHandoffId?: string;
  pendingHandoffExpiresAt?: string;
} {
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const live = cookies.filter((c) => !isCookieExpired(c, nowSec));
  const finiteExpiries = live
    .map((c) => clampCookieExpiresSec(c.expires))
    .filter((exp) => Number.isFinite(exp) && exp > 0)
    .sort((a, b) => a - b);

  const earliestExpiryAt =
    finiteExpiries.length > 0 ? safeEpochSecToIso(finiteExpiries[0]!) : undefined;
  const latestExpiryAt =
    finiteExpiries.length > 0
      ? safeEpochSecToIso(finiteExpiries[finiteExpiries.length - 1]!)
      : undefined;

  const pendingActive = hasActivePendingHandoff(pendingHandoffId, pendingHandoffExpiresAt, nowMs);
  const activePendingId = pendingActive ? pendingHandoffId : undefined;
  const activePendingExp = pendingActive ? pendingHandoffExpiresAt : undefined;

  if (prevStatus === "needs_mfa" && pendingActive) {
    return {
      status: "needs_mfa",
      liveCookieCount: live.length,
      earliestExpiryAt,
      latestExpiryAt,
      pendingHandoffId: activePendingId,
      pendingHandoffExpiresAt: activePendingExp,
    };
  }
  if (cookies.length === 0) {
    return {
      status: "empty",
      liveCookieCount: 0,
      pendingHandoffId: activePendingId,
      pendingHandoffExpiresAt: activePendingExp,
    };
  }
  if (live.length === 0) {
    return {
      status: "expired",
      liveCookieCount: 0,
      pendingHandoffId: activePendingId,
      pendingHandoffExpiresAt: activePendingExp,
    };
  }

  if (prevStatus === "expired") {
    return {
      status: "expired",
      liveCookieCount: live.length,
      earliestExpiryAt,
      latestExpiryAt,
      pendingHandoffId: activePendingId,
      pendingHandoffExpiresAt: activePendingExp,
    };
  }

  const warnBeforeMs = Math.max(
    60_000,
    config.expiryWarnBeforeMs ?? DEFAULT_EXPIRY_WARN_MS,
  );
  if (
    finiteExpiries.length > 0 &&
    finiteExpiries[0]! * 1000 - nowMs <= warnBeforeMs
  ) {
    return {
      status: "expiring",
      liveCookieCount: live.length,
      earliestExpiryAt,
      latestExpiryAt,
      pendingHandoffId: activePendingId,
      pendingHandoffExpiresAt: activePendingExp,
    };
  }
  return {
    status: "active",
    liveCookieCount: live.length,
    earliestExpiryAt,
    latestExpiryAt,
    pendingHandoffId: activePendingId,
    pendingHandoffExpiresAt: activePendingExp,
  };
}

function inspectJsonForMfa(node: unknown, depth = 0): string | null {
  if (depth > 3 || node === null || node === undefined || typeof node !== "object") {
    return null;
  }
  if (Array.isArray(node)) {
    for (const item of node.slice(0, 20)) {
      const hit = inspectJsonForMfa(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const lk = k.toLowerCase();
    if (JSON_MFA_BOOL_KEYS.has(lk) && v === true) {
      return `JSON response set ${k}=true`;
    }
    if (JSON_MFA_STATUS_KEYS.has(lk) && typeof v === "string" && JSON_MFA_STATUS_VALUE_RE.test(v.trim())) {
      return `JSON response set ${k}="${v.trim()}"`;
    }
    if (v && typeof v === "object") {
      const nested = inspectJsonForMfa(v, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

/**
 * Context-aware MFA / human-verification detector that avoids false positives on normal pages
 * and JSON objects like `{"mfa": false}` or account settings mentioning passkeys.
 */
export function detectMfaChallenge(opts: {
  body: string;
  contentType?: string;
  finalUrl?: string;
  status?: number;
}): { detected: boolean; reason?: string } {
  const sample = (opts.body ?? "").slice(0, 65_536);
  const ct = (opts.contentType ?? "").toLowerCase();
  const trimmed = sample.trim();

  // 1. Structured JSON check: never run raw substring regex on valid JSON payloads
  const looksJson =
    /(?:application\/json|\+json)/.test(ct) ||
    trimmed.startsWith("{") ||
    trimmed.startsWith("[");
  if (looksJson) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const hit = inspectJsonForMfa(parsed);
      return hit ? { detected: true, reason: hit } : { detected: false };
    } catch {
      if (/(?:application\/json|\+json)/.test(ct)) {
        return { detected: false };
      }
      // Fall through to HTML/text check if non-JSON content merely started with '{' or '['
    }
  }

  // 2. HTML structural + contextual check
  const looksHtml =
    ct.includes("text/html") ||
    ct.includes("application/xhtml") ||
    /<(?:!doctype\s+html|html|head|body|form|div|h1|h2|input)\b/i.test(trimmed);

  if (looksHtml) {
    const $ = cheerio.load(sample);
    const title = $("title").first().text().trim();
    const headings = $("h1, h2")
      .map((_, el) => $(el).text().trim())
      .get()
      .filter(Boolean)
      .join(" ");

    let hasOtpInput = false;
    $("input").each((_, el) => {
      const type = ($(el).attr("type") ?? "text").trim().toLowerCase();
      if (type === "hidden" || type === "submit" || type === "button" || type === "checkbox" || type === "radio") {
        return;
      }
      const autocomplete = ($(el).attr("autocomplete") ?? "").trim().toLowerCase();
      if (autocomplete === "one-time-code") {
        hasOtpInput = true;
        return false;
      }
      const attrs = [
        $(el).attr("name") ?? "",
        $(el).attr("id") ?? "",
        $(el).attr("placeholder") ?? "",
        $(el).attr("aria-label") ?? "",
      ].join(" ");
      if (HTML_OTP_INPUT_ATTR_RE.test(attrs)) {
        hasOtpInput = true;
        return false;
      }
      return undefined;
    });

    if (hasOtpInput) {
      return { detected: true, reason: "Active OTP/MFA code input field detected" };
    }

    const hasCaptchaWidget =
      $(
        '.g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey], iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="challenges.cloudflare.com"]',
      ).length > 0;

    const hasInteractiveForm = $("form").length > 0 || $("input").length > 0;
    $("script, style, noscript, template").remove();
    const visibleText = $("body").text().replace(/\s+/g, " ").trim().slice(0, 16_000);
    const headerContext = `${title} ${headings}`.trim();

    if (
      hasCaptchaWidget &&
      (visibleText.length < 3000 ||
        /\b(?:verify|captcha|human|sign\s*in|log\s*in|challenge|security\s+check)\b/i.test(
          `${headerContext} ${visibleText.slice(0, 800)}`,
        ))
    ) {
      return { detected: true, reason: "Active CAPTCHA challenge widget detected" };
    }

    const looksLikeSettingsPage = HTML_MFA_SETTINGS_EXCLUSION_RE.test(
      `${headerContext} ${visibleText.slice(0, 1500)}`,
    );
    if (looksLikeSettingsPage) {
      return { detected: false };
    }

    const hasChallengeHeading = HTML_MFA_HEADING_RE.test(headerContext);
    const hasActivePrompt = HTML_MFA_ACTIVE_PROMPT_RE.test(visibleText);
    if (hasChallengeHeading && (hasInteractiveForm || (visibleText.length < 2500 && hasActivePrompt))) {
      return { detected: true, reason: "Active MFA/human verification challenge page detected" };
    }

    if (opts.finalUrl) {
      try {
        const pathname = new URL(opts.finalUrl).pathname;
        if (HTML_MFA_URL_PATH_RE.test(pathname) && (hasActivePrompt || hasChallengeHeading)) {
          return { detected: true, reason: "MFA challenge URL and prompt detected" };
        }
      } catch {
        // ignore invalid URL
      }
    }

    return { detected: false };
  }

  // 3. Short plain-text error responses explicitly naming an MFA challenge
  if (trimmed.length > 0 && trimmed.length < 600 && PLAIN_TEXT_MFA_RE.test(trimmed)) {
    return { detected: true, reason: "MFA challenge text detected" };
  }
  return { detected: false };
}

function wouldCreateWaitCycle(fromKey: string, toKey: string): boolean {
  if (fromKey === toKey) return true;
  const visited = new Set<string>();
  const queue: string[] = [toKey];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (cur === fromKey) return true;
    if (visited.has(cur)) continue;
    visited.add(cur);
    const nextTargets = ACTIVE_RECOVERY_WAITS.get(cur);
    if (nextTargets) {
      for (const nxt of nextTargets) {
        if (!visited.has(nxt)) queue.push(nxt);
      }
    }
  }
  return false;
}

function addWaitEdge(fromKey: string, toKey: string): void {
  let set = ACTIVE_RECOVERY_WAITS.get(fromKey);
  if (!set) {
    set = new Set<string>();
    ACTIVE_RECOVERY_WAITS.set(fromKey, set);
  }
  set.add(toKey);
}

function removeWaitEdge(fromKey: string, toKey: string): void {
  const set = ACTIVE_RECOVERY_WAITS.get(fromKey);
  if (!set) return;
  set.delete(toKey);
  if (set.size === 0) {
    ACTIVE_RECOVERY_WAITS.delete(fromKey);
  }
}

function resolveDeadlineMs(
  opts: { deadlineMs?: number; timeoutMs?: number },
  defaultTimeoutMs: number,
): number {
  if (opts.deadlineMs !== undefined && Number.isFinite(opts.deadlineMs)) {
    return opts.deadlineMs;
  }
  if (opts.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs)) {
    return Date.now() + Math.max(0, opts.timeoutMs);
  }
  return Date.now() + defaultTimeoutMs;
}

function assertWithinDeadline(deadlineMs: number, stage: string): number {
  const rem = deadlineMs - Date.now();
  if (rem <= 0) {
    throw new Error(`SESSION_RECOVERY_TIMEOUT: Execution deadline exceeded before ${stage}.`);
  }
  return rem;
}

function validateConfigNoPlaintextSecrets(config: PortalSessionConfig): void {
  const serialized = JSON.stringify(config);
  if (isLikelyPaymentCard(serialized)) {
    throw new Error("ZERO_PCI_BLOCKED: Payment card data cannot be stored in session configuration.");
  }
  if (config.reauthFields?.extraFields) {
    for (const [k, v] of Object.entries(config.reauthFields.extraFields)) {
      if (/(?:password|passwd|secret|totp|otp|token)/i.test(k) && v.length > 0) {
        throw new Error(
          `SESSION_CONFIG_UNSAFE: Do not place sensitive field "${k}" in extraFields; store it in LocalBlindVault and reference it via vaultRefs.`,
        );
      }
    }
  }
  const selectors = [
    config.reauthFields?.csrfSelector,
    config.reauthFields?.usernameSelector,
    config.reauthFields?.passwordSelector,
    config.reauthFields?.totpSelector,
    config.reauthFields?.submitSelector,
    config.reauthFields?.postLoginSelector,
  ];
  for (const sel of selectors) {
    if (sel && !isSafeCssSelector(sel)) {
      throw new Error(`INVALID_SELECTOR: Unsafe CSS selector "${sel}" in session reauthFields.`);
    }
  }
}

/**
 * Webrail 4-Layer Session Persistence Engine:
 * - Layer 1: Encrypted per-portal cookie store (AES-256-GCM with domain:profile AAD, 0600) with
 *            strict RFC 6265 Direct HTTP <-> Playwright cookie bridge and Set-Cookie rotation.
 * - Layer 2: Zero-RAM background HTTP keepalive daemon preventing sliding-window idle timeouts.
 * - Layer 3: Cross-instance singleflight + disk-backed circuit breaker + deadlock-free SSO re-jump
 *            and Zero-LLM LocalBlindVault + RFC 6238 TOTP auto-reauth (HTTP or browser form).
 * - Layer 4: Pinned device fingerprint + zero-secret SSRF-checked webhook alerts + 1-command
 *            `webrail resume` human handoff for SMS/email/passkey MFA walls.
 */
export class SessionManager {
  readonly sessionsDir: string;
  private readonly keyPath: string;
  private readonly passphraseOverride?: string;
  private readonly vault: LocalBlindVault;
  private readonly handoffsDir?: string;
  private readonly minKeepaliveIntervalMs: number;
  private readonly derivedKeyCache = new Map<string, Buffer>();

  constructor(opts: SessionManagerOptions = {}) {
    this.sessionsDir = opts.sessionsDir ? path.resolve(opts.sessionsDir) : getDefaultSessionsDir();
    this.keyPath = opts.keyPath
      ? path.resolve(opts.keyPath)
      : path.join(this.sessionsDir, "session.key");
    this.passphraseOverride =
      opts.passphrase ??
      process.env.WEBRAIL_SESSION_PASSPHRASE ??
      process.env.WEBRAIL_VAULT_PASSPHRASE;
    this.vault = opts.vault ?? new LocalBlindVault();
    this.handoffsDir = opts.handoffsDir;

    const rawMinMs =
      opts.minKeepaliveIntervalMs ??
      (opts.minKeepaliveIntervalSeconds !== undefined
        ? opts.minKeepaliveIntervalSeconds * 1000
        : MIN_KEEPALIVE_INTERVAL_SECONDS * 1000);
    if (!Number.isFinite(rawMinMs) || rawMinMs < 50 || rawMinMs > MAX_KEEPALIVE_INTERVAL_MS) {
      throw new Error(
        `INVALID_KEEPALIVE_INTERVAL: minKeepaliveIntervalMs must be a finite number between 50 and ${MAX_KEEPALIVE_INTERVAL_MS}.`,
      );
    }
    this.minKeepaliveIntervalMs = Math.floor(rawMinMs);
  }

  private scopeKey(domain: string, profile: string): string {
    return `${path.resolve(this.sessionsDir)}::${domain}::${profile}`;
  }

  private sessionFilePath(domain: string, profile = "default"): string {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const safeFile = `${cleanDomain.replace(/[^a-z0-9.-]/g, "_")}__${cleanProfile}.enc.json`;
    const resolved = path.resolve(this.sessionsDir, safeFile);
    const rel = path.relative(this.sessionsDir, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error("INVALID_SESSION_PATH: Session path escapes sessions directory.");
    }
    return resolved;
  }

  private readExistingKeyFile(): string | null {
    assertSafeNotSymlink(this.keyPath);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(this.keyPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return null;
      throw err;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`INVALID_SESSION_PATH: Session key "${this.keyPath}" must be a regular file.`);
    }
    const content = fs.readFileSync(this.keyPath, "utf-8").trim();
    if (!content) {
      throw new Error(`INVALID_SESSION_KEY: Session key "${this.keyPath}" is empty.`);
    }
    return content;
  }

  /**
   * Serializes first-run `session.key` creation across concurrent processes using a dedicated
   * `session.key.lock` exclusive file lock so simultaneous cold starts on distinct domains
   * never overwrite each other's encryption key.
   */
  private ensureEncryptionKey(): string {
    if (this.passphraseOverride && this.passphraseOverride.trim().length > 0) {
      return this.passphraseOverride;
    }
    const keyDir = path.dirname(this.keyPath);
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    assertSafeNotSymlink(keyDir);

    const existingFast = this.readExistingKeyFile();
    if (existingFast) {
      return existingFast;
    }

    assertSafeNotSymlink(`${this.keyPath}.lock`);
    return withExclusiveFileLock(
      this.keyPath,
      () => {
        const rechecked = this.readExistingKeyFile();
        if (rechecked) {
          return rechecked;
        }
        const generated = crypto.randomBytes(32).toString("hex");
        writeAtomicSecureFile(this.keyPath, generated + "\n");
        return generated;
      },
      { timeoutMs: 5000 },
    );
  }

  private deriveKey(saltHex: string): Buffer {
    const secret = this.ensureEncryptionKey();
    const cacheKey = crypto
      .createHash("sha256")
      .update(secret)
      .update(":")
      .update(saltHex)
      .digest("hex");
    const cached = this.derivedKeyCache.get(cacheKey);
    if (cached) return cached;
    const derived = crypto.scryptSync(secret, Buffer.from(saltHex, "hex"), 32);
    if (this.derivedKeyCache.size >= 64) {
      const oldest = this.derivedKeyCache.keys().next().value;
      if (oldest) this.derivedKeyCache.delete(oldest);
    }
    this.derivedKeyCache.set(cacheKey, derived);
    return derived;
  }

  private buildAad(domain: string, profile: string): Buffer {
    return Buffer.from(`webrail-session-v1:${domain}:${profile}`, "utf-8");
  }

  private encryptPayload(
    payload: EncryptedSessionPayload,
    metadata: SessionMetadata,
    saltHex?: string,
  ): StoredSessionFile {
    const salt = saltHex ?? crypto.randomBytes(16).toString("hex");
    const key = this.deriveKey(salt);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(this.buildAad(metadata.domain, metadata.profile));
    const plaintext = Buffer.from(JSON.stringify(payload), "utf-8");
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      version: 1,
      saltHex: salt,
      ivHex: iv.toString("hex"),
      tagHex: tag.toString("hex"),
      ciphertextHex: ciphertext.toString("hex"),
      metadata,
    };
  }

  private decryptPayload(
    file: StoredSessionFile,
    expectedDomain?: string,
    expectedProfile?: string,
  ): EncryptedSessionPayload {
    const domain = expectedDomain ?? file.metadata.domain;
    const profile = expectedProfile ?? file.metadata.profile;
    if (file.metadata.domain !== domain || file.metadata.profile !== profile) {
      throw new Error(
        `INVALID_SESSION_FILE: Session file metadata (${file.metadata.domain}/${file.metadata.profile}) does not match requested target (${domain}/${profile}).`,
      );
    }
    if (
      typeof file.saltHex !== "string" ||
      !/^[a-f0-9]{16,}$/i.test(file.saltHex) ||
      typeof file.ivHex !== "string" ||
      !/^[a-f0-9]{24}$/i.test(file.ivHex) ||
      typeof file.tagHex !== "string" ||
      !/^[a-f0-9]{32}$/i.test(file.tagHex) ||
      typeof file.ciphertextHex !== "string"
    ) {
      throw new Error("INVALID_SESSION_FILE: Malformed encrypted session envelope.");
    }
    const key = this.deriveKey(file.saltHex);
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(file.ivHex, "hex"),
    );
    decipher.setAAD(this.buildAad(domain, profile));
    decipher.setAuthTag(Buffer.from(file.tagHex, "hex"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(file.ciphertextHex, "hex")),
      decipher.final(),
    ]);
    const parsed = JSON.parse(plaintext.toString("utf-8")) as EncryptedSessionPayload;
    if (!parsed || !Array.isArray(parsed.cookies)) {
      throw new Error("INVALID_SESSION_FILE: Decrypted session payload is malformed.");
    }
    return parsed;
  }

  private readRawFile(domain: string, profile = "default"): StoredSessionFile | null {
    assertSafeNotSymlink(this.sessionsDir);
    const fp = this.sessionFilePath(domain, profile);
    assertSafeNotSymlink(fp);
    if (!fs.existsSync(fp)) return null;
    const raw = fs.readFileSync(fp, "utf-8");
    const parsed = JSON.parse(raw) as StoredSessionFile;
    if (!parsed || parsed.version !== 1 || !parsed.metadata) return null;
    if (typeof parsed.metadata.revision !== "number" || !Number.isFinite(parsed.metadata.revision)) {
      parsed.metadata = { ...parsed.metadata, revision: 1 };
    }
    return parsed;
  }

  private withSessionLock<T>(domain: string, profile: string, fn: () => T): T {
    fs.mkdirSync(this.sessionsDir, { recursive: true, mode: 0o700 });
    assertSafeNotSymlink(this.sessionsDir);
    const fp = this.sessionFilePath(domain, profile);
    assertSafeNotSymlink(fp);
    assertSafeNotSymlink(`${fp}.lock`);
    return withExclusiveFileLock(fp, fn, { timeoutMs: 5000 });
  }

  /**
   * Lists all saved portal sessions with health status and expiry metadata (zero cookie values exposed).
   */
  list(): SessionMetadata[] {
    if (!fs.existsSync(this.sessionsDir)) return [];
    assertSafeNotSymlink(this.sessionsDir);
    const results: SessionMetadata[] = [];
    for (const name of fs.readdirSync(this.sessionsDir)) {
      if (!name.endsWith(".enc.json")) continue;
      const fp = path.join(this.sessionsDir, name);
      try {
        const lst = fs.lstatSync(fp);
        if (lst.isSymbolicLink() || !lst.isFile()) continue;
        const parsed = JSON.parse(fs.readFileSync(fp, "utf-8")) as StoredSessionFile;
        if (!parsed || parsed.version !== 1 || !parsed.metadata) continue;
        const expectedPath = this.sessionFilePath(parsed.metadata.domain, parsed.metadata.profile);
        if (path.resolve(fp) !== expectedPath) continue;
        const payload = this.decryptPayload(parsed, parsed.metadata.domain, parsed.metadata.profile);
        const health = computeSessionHealth(
          payload.cookies,
          parsed.metadata.status,
          parsed.metadata.config,
          parsed.metadata.pendingHandoffId,
          parsed.metadata.pendingHandoffExpiresAt,
        );
        results.push({
          ...parsed.metadata,
          revision: parsed.metadata.revision ?? 1,
          status: health.status,
          cookieCount: payload.cookies.length,
          liveCookieCount: health.liveCookieCount,
          earliestExpiryAt: health.earliestExpiryAt,
          latestExpiryAt: health.latestExpiryAt,
          pendingHandoffId: health.pendingHandoffId,
          pendingHandoffExpiresAt: health.pendingHandoffExpiresAt,
        });
      } catch {
        // skip unreadable or corrupt file
      }
    }
    return results.sort((a, b) => a.domain.localeCompare(b.domain));
  }

  /**
   * Returns current live metadata (including dynamic expiry and handoff reconciliation) for one portal session.
   */
  getStatus(domain: string, profile = "default"): SessionMetadata | null {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) return null;
    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    const health = computeSessionHealth(
      payload.cookies,
      file.metadata.status,
      file.metadata.config,
      file.metadata.pendingHandoffId,
      file.metadata.pendingHandoffExpiresAt,
    );
    return {
      ...file.metadata,
      revision: file.metadata.revision ?? 1,
      status: health.status,
      cookieCount: payload.cookies.length,
      liveCookieCount: health.liveCookieCount,
      earliestExpiryAt: health.earliestExpiryAt,
      latestExpiryAt: health.latestExpiryAt,
      pendingHandoffId: health.pendingHandoffId,
      pendingHandoffExpiresAt: health.pendingHandoffExpiresAt,
    };
  }

  hasSession(domain: string, profile = "default"): boolean {
    try {
      const fp = this.sessionFilePath(domain, profile);
      assertSafeNotSymlink(fp);
      return fs.existsSync(fp);
    } catch {
      return false;
    }
  }

  /**
   * Saves or updates a portal's session survival configuration (keepalive, SSO parent, Vault+TOTP reauth, webhook).
   */
  configure(
    domain: string,
    configPatch: PortalSessionConfig,
    profile = "default",
  ): SessionMetadata {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    validateConfigNoPlaintextSecrets(configPatch);

    if (configPatch.keepaliveIntervalMs !== undefined) {
      validateKeepaliveIntervalMs(configPatch.keepaliveIntervalMs, {
        minMs: this.minKeepaliveIntervalMs,
        maxMs: MAX_KEEPALIVE_INTERVAL_MS,
      });
    }

    if (configPatch.ssoParentDomain) {
      const parentClean = normalizePortalDomain(configPatch.ssoParentDomain);
      if (parentClean === cleanDomain) {
        throw new Error("SSO_CYCLE_DETECTED: ssoParentDomain cannot equal the portal's own domain.");
      }
    }
    const allowLocal =
      process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
    for (const urlField of [
      configPatch.keepaliveUrl,
      configPatch.ssoRefreshUrl,
      configPatch.reauthUrl,
      configPatch.reauthFields?.csrfUrl,
      configPatch.webhookUrl,
    ]) {
      if (urlField) {
        assertSafePublicUrlSync(urlField, { allowLocalhost: allowLocal });
      }
    }

    return this.withSessionLock(cleanDomain, cleanProfile, () => {
      const existing = this.readRawFile(cleanDomain, cleanProfile);
      const payload: EncryptedSessionPayload = existing
        ? this.decryptPayload(existing, cleanDomain, cleanProfile)
        : { cookies: [] };
      const nowIso = new Date().toISOString();
      const mergedConfig: PortalSessionConfig = {
        ...(existing?.metadata.config ?? {}),
        ...configPatch,
        ...(configPatch.reauthFields
          ? {
              reauthFields: {
                ...(existing?.metadata.config.reauthFields ?? {}),
                ...configPatch.reauthFields,
              },
            }
          : {}),
        ...(configPatch.vaultRefs
          ? {
              vaultRefs: {
                ...(existing?.metadata.config.vaultRefs ?? {}),
                ...configPatch.vaultRefs,
              },
            }
          : {}),
        fingerprint:
          configPatch.fingerprint ?? existing?.metadata.config.fingerprint ?? DEFAULT_FINGERPRINT,
      };
      if (mergedConfig.ssoParentDomain) {
        mergedConfig.ssoParentDomain = normalizePortalDomain(mergedConfig.ssoParentDomain);
      }
      if (mergedConfig.keepaliveIntervalMs !== undefined) {
        mergedConfig.keepaliveIntervalMs = validateKeepaliveIntervalMs(
          mergedConfig.keepaliveIntervalMs,
          { minMs: this.minKeepaliveIntervalMs, maxMs: MAX_KEEPALIVE_INTERVAL_MS },
        );
      }
      const health = computeSessionHealth(
        payload.cookies,
        existing?.metadata.status,
        mergedConfig,
        existing?.metadata.pendingHandoffId,
        existing?.metadata.pendingHandoffExpiresAt,
      );
      const nextRevision = (existing?.metadata.revision ?? 0) + 1;
      const metadata: SessionMetadata = {
        domain: cleanDomain,
        profile: cleanProfile,
        status: health.status,
        revision: nextRevision,
        cookieCount: payload.cookies.length,
        liveCookieCount: health.liveCookieCount,
        createdAt: existing?.metadata.createdAt ?? nowIso,
        updatedAt: nowIso,
        lastVerifiedAt: existing?.metadata.lastVerifiedAt,
        lastKeepaliveAt: existing?.metadata.lastKeepaliveAt,
        lastReauthAt: existing?.metadata.lastReauthAt,
        earliestExpiryAt: health.earliestExpiryAt,
        latestExpiryAt: health.latestExpiryAt,
        pendingHandoffId: health.pendingHandoffId,
        pendingHandoffExpiresAt: health.pendingHandoffExpiresAt,
        cooldownUntil: existing?.metadata.cooldownUntil,
        config: mergedConfig,
      };
      const encrypted = this.encryptPayload(payload, metadata, existing?.saltHex);
      writeAtomicSecureFile(
        this.sessionFilePath(cleanDomain, cleanProfile),
        JSON.stringify(encrypted, null, 2) + "\n",
      );
      return metadata;
    });
  }

  /**
   * Merges cookies into the encrypted portal session store with full attribute-level diffing,
   * revision guards, deletion reconciliation, and centralized verification/cooldown handling.
   */
  upsertCookies(
    domain: string,
    incoming: StoredSessionCookie[],
    opts?: {
      profile?: string;
      replaceAll?: boolean;
      verified?: boolean;
      reauthed?: boolean;
      keepalive?: boolean;
      clearPendingHandoff?: boolean;
      expectedRevision?: number;
      allowCreate?: true;
      reconcileDeletions?: boolean;
      reconcileScopeDomains?: string[];
      reconcileIncludeSubdomains?: boolean;
      baselineCookieKeys?: string[];
    },
  ): CookieUpsertResult;
  upsertCookies(
    domain: string,
    incoming: StoredSessionCookie[],
    opts: {
      profile?: string;
      replaceAll?: boolean;
      verified?: boolean;
      reauthed?: boolean;
      keepalive?: boolean;
      clearPendingHandoff?: boolean;
      expectedRevision?: number;
      allowCreate: false;
      reconcileDeletions?: boolean;
      reconcileScopeDomains?: string[];
      reconcileIncludeSubdomains?: boolean;
      baselineCookieKeys?: string[];
    },
  ): CookieUpsertNullableResult;
  upsertCookies(
    domain: string,
    incoming: StoredSessionCookie[],
    opts: {
      profile?: string;
      replaceAll?: boolean;
      verified?: boolean;
      reauthed?: boolean;
      keepalive?: boolean;
      clearPendingHandoff?: boolean;
      expectedRevision?: number;
      allowCreate?: boolean;
      reconcileDeletions?: boolean;
      reconcileScopeDomains?: string[];
      reconcileIncludeSubdomains?: boolean;
      baselineCookieKeys?: string[];
    } = {},
  ): CookieUpsertNullableResult {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    return this.withSessionLock(cleanDomain, cleanProfile, () => {
      const existing = this.readRawFile(cleanDomain, cleanProfile);
      if (!existing && opts.allowCreate === false) {
        return {
          metadata: null,
          insertedCount: 0,
          updatedCount: 0,
          deletedCount: 0,
          changedCount: 0,
          liveCookieCount: 0,
          receivedLiveCount: 0,
          revision: 0,
          staleSkipped: true,
        };
      }

      const payload: EncryptedSessionPayload = existing
        ? this.decryptPayload(existing, cleanDomain, cleanProfile)
        : { cookies: [] };
      const nowSec = Math.floor(Date.now() / 1000);
      const nowIso = new Date().toISOString();
      const existingRevision = existing?.metadata.revision ?? 0;

      if (
        existing &&
        opts.expectedRevision !== undefined &&
        existingRevision > opts.expectedRevision
      ) {
        const existingHealth = computeSessionHealth(
          payload.cookies,
          existing.metadata.status,
          existing.metadata.config,
          existing.metadata.pendingHandoffId,
          existing.metadata.pendingHandoffExpiresAt,
        );
        return {
          metadata: {
            ...existing.metadata,
            revision: existingRevision,
            status: existingHealth.status,
            cookieCount: payload.cookies.length,
            liveCookieCount: existingHealth.liveCookieCount,
            earliestExpiryAt: existingHealth.earliestExpiryAt,
            latestExpiryAt: existingHealth.latestExpiryAt,
            pendingHandoffId: existingHealth.pendingHandoffId,
            pendingHandoffExpiresAt: existingHealth.pendingHandoffExpiresAt,
          },
          insertedCount: 0,
          updatedCount: 0,
          deletedCount: 0,
          changedCount: 0,
          liveCookieCount: existingHealth.liveCookieCount,
          receivedLiveCount: 0,
          revision: existingRevision,
          staleSkipped: true,
        };
      }

      const map = new Map<string, StoredSessionCookie>();
      if (!opts.replaceAll) {
        for (const c of payload.cookies) {
          if (!isCookieExpired(c, nowSec)) {
            map.set(cookieKey(c), {
              ...c,
              expires: clampCookieExpiresSec(c.expires),
            });
          }
        }
      }

      let insertedCount = 0;
      let updatedCount = 0;
      let deletedCount = 0;
      let receivedLiveCount = 0;
      const seenIncomingLiveKeys = new Set<string>();

      for (const raw of incoming) {
        if (!raw.name || !raw.domain) continue;
        const normalizedCookie: StoredSessionCookie = {
          name: raw.name.trim(),
          value: raw.value,
          domain: raw.domain.replace(/^\.+/, "").toLowerCase(),
          ...(raw.hostOnly ? { hostOnly: true } : {}),
          path: raw.path?.startsWith("/") ? raw.path : "/",
          expires: clampCookieExpiresSec(raw.expires),
          httpOnly: Boolean(raw.httpOnly),
          secure: Boolean(raw.secure),
          sameSite: raw.sameSite ?? "Lax",
        };
        if (!normalizedCookie.name || !normalizedCookie.domain) continue;
        const key = cookieKey(normalizedCookie);
        if (isCookieExpired(normalizedCookie, nowSec)) {
          if (map.delete(key)) deletedCount++;
          continue;
        }
        receivedLiveCount++;
        seenIncomingLiveKeys.add(key);
        const prev = map.get(key);
        if (!prev) {
          insertedCount++;
        } else if (!cookiesEqual(prev, normalizedCookie)) {
          updatedCount++;
        }
        map.set(key, normalizedCookie);
      }

      // M8: Deletion reconciliation for authoritative browser snapshots
      if (opts.reconcileDeletions) {
        if (opts.baselineCookieKeys && opts.baselineCookieKeys.length > 0) {
          for (const baseKey of opts.baselineCookieKeys) {
            if (!seenIncomingLiveKeys.has(baseKey) && map.delete(baseKey)) {
              deletedCount++;
            }
          }
        } else {
          const scopeDomains =
            opts.reconcileScopeDomains && opts.reconcileScopeDomains.length > 0
              ? opts.reconcileScopeDomains
              : [cleanDomain];
          for (const [k, stored] of Array.from(map.entries())) {
            if (seenIncomingLiveKeys.has(k)) continue;
            const inScope = scopeDomains.some((d) =>
              cookieAppliesToPortalHost(stored.domain, Boolean(stored.hostOnly), d, {
                includeSubdomains: opts.reconcileIncludeSubdomains,
              }),
            );
            if (inScope && map.delete(k)) {
              deletedCount++;
            }
          }
        }
      }

      const nextCookies = Array.from(map.values());
      const isVerifiedTransition = Boolean(opts.verified || opts.reauthed);
      const shouldClearPending = Boolean(opts.clearPendingHandoff || isVerifiedTransition);
      const nextPayload: EncryptedSessionPayload = {
        ...payload,
        cookies: nextCookies,
        ...(isVerifiedTransition ? { recoveryFailures: [] } : {}),
      };
      const config: PortalSessionConfig = existing?.metadata.config ?? {
        fingerprint: DEFAULT_FINGERPRINT,
      };
      const prevStatus = shouldClearPending ? undefined : existing?.metadata.status;
      const pendingId = shouldClearPending ? undefined : existing?.metadata.pendingHandoffId;
      const pendingExp = shouldClearPending
        ? undefined
        : existing?.metadata.pendingHandoffExpiresAt;

      const health = computeSessionHealth(
        nextCookies,
        prevStatus,
        config,
        pendingId,
        pendingExp,
      );
      const nextRevision = existingRevision + 1;
      const metadata: SessionMetadata = {
        domain: cleanDomain,
        profile: cleanProfile,
        status: health.status,
        revision: nextRevision,
        cookieCount: nextCookies.length,
        liveCookieCount: health.liveCookieCount,
        createdAt: existing?.metadata.createdAt ?? nowIso,
        updatedAt: nowIso,
        lastVerifiedAt: isVerifiedTransition ? nowIso : existing?.metadata.lastVerifiedAt,
        lastKeepaliveAt: opts.keepalive ? nowIso : existing?.metadata.lastKeepaliveAt,
        lastReauthAt: opts.reauthed ? nowIso : existing?.metadata.lastReauthAt,
        earliestExpiryAt: health.earliestExpiryAt,
        latestExpiryAt: health.latestExpiryAt,
        pendingHandoffId: health.pendingHandoffId,
        pendingHandoffExpiresAt: health.pendingHandoffExpiresAt,
        cooldownUntil: isVerifiedTransition ? undefined : existing?.metadata.cooldownUntil,
        config,
      };

      const encrypted = this.encryptPayload(nextPayload, metadata, existing?.saltHex);
      writeAtomicSecureFile(
        this.sessionFilePath(cleanDomain, cleanProfile),
        JSON.stringify(encrypted, null, 2) + "\n",
      );

      if (isVerifiedTransition) {
        SHARED_FAILURE_HISTORY.delete(this.scopeKey(cleanDomain, cleanProfile));
      }

      const changedCount = insertedCount + updatedCount + deletedCount;
      return {
        metadata,
        insertedCount,
        updatedCount,
        deletedCount,
        changedCount,
        liveCookieCount: health.liveCookieCount,
        receivedLiveCount,
        revision: nextRevision,
        staleSkipped: false,
      };
    });
  }

  /**
   * Explicitly marks a session as affirmatively verified (updates `lastVerifiedAt`, sets active/expiring
   * status from live cookies, clears pending MFA handoff metadata, and resets circuit breaker cooldown).
   */
  markVerified(
    domain: string,
    profile = "default",
    opts: {
      reauthed?: boolean;
      keepalive?: boolean;
      expectedRevision?: number;
    } = {},
  ): SessionMetadata | null {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    return this.withSessionLock(cleanDomain, cleanProfile, () => {
      const existing = this.readRawFile(cleanDomain, cleanProfile);
      if (!existing) return null;
      const existingRevision = existing.metadata.revision ?? 0;
      const payload = this.decryptPayload(existing, cleanDomain, cleanProfile);
      if (opts.expectedRevision !== undefined && existingRevision > opts.expectedRevision) {
        return existing.metadata;
      }
      const nowIso = new Date().toISOString();
      const health = computeSessionHealth(
        payload.cookies,
        undefined,
        existing.metadata.config,
        undefined,
        undefined,
      );
      const nextRevision = existingRevision + 1;
      const updatedMeta: SessionMetadata = {
        ...existing.metadata,
        status: health.status,
        revision: nextRevision,
        cookieCount: payload.cookies.length,
        liveCookieCount: health.liveCookieCount,
        updatedAt: nowIso,
        lastVerifiedAt: nowIso,
        ...(opts.keepalive ? { lastKeepaliveAt: nowIso } : {}),
        ...(opts.reauthed ? { lastReauthAt: nowIso } : {}),
        earliestExpiryAt: health.earliestExpiryAt,
        latestExpiryAt: health.latestExpiryAt,
        pendingHandoffId: undefined,
        pendingHandoffExpiresAt: undefined,
        cooldownUntil: undefined,
      };
      const nextPayload: EncryptedSessionPayload = {
        ...payload,
        recoveryFailures: [],
      };
      const encrypted = this.encryptPayload(nextPayload, updatedMeta, existing.saltHex);
      writeAtomicSecureFile(
        this.sessionFilePath(cleanDomain, cleanProfile),
        JSON.stringify(encrypted, null, 2) + "\n",
      );
      SHARED_FAILURE_HISTORY.delete(this.scopeKey(cleanDomain, cleanProfile));
      return updatedMeta;
    });
  }

  /**
   * Ingests `TransientCookie[]` returned by `executeHttp()` (e.g. rotated Set-Cookie headers)
   * using the shared RFC 6265 portal applicability routine (supporting parent-domain cookies).
   */
  ingestTransientCookies(
    domain: string,
    transientCookies: TransientCookie[] | undefined,
    opts: {
      profile?: string;
      allowedHostSuffixes?: string[];
      verify?: boolean;
      verified?: boolean;
      reauthed?: boolean;
      keepalive?: boolean;
      expectedRevision?: number;
      allowCreate?: boolean;
    } = {},
  ): IngestTransientCookiesResult {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const isVerified = opts.verify ?? opts.verified ?? false;

    if (!transientCookies || transientCookies.length === 0) {
      const current = this.getStatus(cleanDomain, cleanProfile);
      return {
        metadata: current,
        rotatedCount: 0,
        insertedCount: 0,
        updatedCount: 0,
        deletedCount: 0,
        changedCount: 0,
        liveCookieCount: current?.liveCookieCount ?? 0,
        receivedLiveCount: 0,
        revision: current?.revision ?? 0,
        staleSkipped: false,
      };
    }

    const portalHosts = [cleanDomain, ...(opts.allowedHostSuffixes ?? []).map(normalizePortalDomain)];
    const converted: StoredSessionCookie[] = [];
    for (const tc of transientCookies) {
      const targetDomain = (tc.domain ?? tc.host).replace(/^\.+/, "").toLowerCase();
      const hostOnly = !tc.domain;
      const allowed = portalHosts.some((host) =>
        cookieAppliesToPortalHost(targetDomain, hostOnly, host),
      );
      if (!allowed) continue;
      converted.push({
        name: tc.name,
        value: tc.value,
        domain: targetDomain,
        hostOnly,
        path: tc.path && tc.path.startsWith("/") ? tc.path : "/",
        expires: tc.expires !== undefined ? clampCookieExpiresSec(tc.expires) : -1,
        httpOnly: Boolean(tc.httpOnly),
        secure: Boolean(tc.secure),
        sameSite: tc.sameSite ?? "Lax",
      });
    }
    if (converted.length === 0) {
      const current = this.getStatus(cleanDomain, cleanProfile);
      return {
        metadata: current,
        rotatedCount: 0,
        insertedCount: 0,
        updatedCount: 0,
        deletedCount: 0,
        changedCount: 0,
        liveCookieCount: current?.liveCookieCount ?? 0,
        receivedLiveCount: 0,
        revision: current?.revision ?? 0,
        staleSkipped: false,
      };
    }

    const commonOpts = {
      profile: cleanProfile,
      verified: isVerified,
      reauthed: opts.reauthed,
      keepalive: opts.keepalive,
      clearPendingHandoff: isVerified || Boolean(opts.reauthed),
      expectedRevision: opts.expectedRevision,
    };
    const res =
      opts.allowCreate === false
        ? this.upsertCookies(cleanDomain, converted, { ...commonOpts, allowCreate: false })
        : this.upsertCookies(cleanDomain, converted, { ...commonOpts, allowCreate: true });
    return {
      ...res,
      rotatedCount: res.insertedCount + res.updatedCount,
    };
  }

  /**
   * Layer 1 Direct HTTP Bridge: returns RFC 6265-scoped `Cookie` header + secret redaction values
   * strictly for `targetUrl` (tuple-preserving, sorted by descending path length then creation order,
   * never sending Secure cookies over http:// or cookies across origins).
   */
  selectCookiesForUrl(
    domain: string,
    targetUrl: string,
    profile = "default",
  ): {
    cookieHeader?: string;
    cookieJar: TransientCookie[];
    redactionValues: string[];
    revision: number;
    sessionExisted: boolean;
  } {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) {
      return { cookieJar: [], redactionValues: [], revision: 0, sessionExisted: false };
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(targetUrl);
    } catch {
      return {
        cookieJar: [],
        redactionValues: [],
        revision: file.metadata.revision ?? 1,
        sessionExisted: true,
      };
    }

    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    const nowSec = Math.floor(Date.now() / 1000);
    const isHttps = parsedUrl.protocol === "https:";
    const targetHost = parsedUrl.hostname.toLowerCase();
    const targetPath = parsedUrl.pathname || "/";

    const selectedEntries: Array<{ cookie: StoredSessionCookie; order: number }> = [];
    const jar: TransientCookie[] = [];
    const redactions = new Set<string>();

    let order = 0;
    for (const c of payload.cookies) {
      if (isCookieExpired(c, nowSec)) continue;
      if (c.value && c.value.length >= 4) redactions.add(c.value);
      jar.push({
        name: c.name,
        value: c.value,
        host: c.domain,
        ...(c.hostOnly ? {} : { domain: c.domain }),
        path: c.path,
        secure: c.secure,
        httpOnly: c.httpOnly,
        sameSite: c.sameSite,
        expires: clampCookieExpiresSec(c.expires),
      });
      if (c.secure && !isHttps) continue;
      if (!cookieMatchesHost(c, targetHost)) continue;
      if (!cookieMatchesPath(c.path, targetPath)) continue;
      selectedEntries.push({ cookie: c, order: order++ });
    }

    // RFC 6265 section 5.4: serialize every matching tuple sorted by descending path length, then insertion order.
    selectedEntries.sort(
      (a, b) => (b.cookie.path || "/").length - (a.cookie.path || "/").length || a.order - b.order,
    );

    return {
      cookieHeader:
        selectedEntries.length > 0
          ? selectedEntries.map((e) => `${e.cookie.name}=${e.cookie.value}`).join("; ")
          : undefined,
      cookieJar: jar,
      redactionValues: Array.from(redactions),
      revision: file.metadata.revision ?? 1,
      sessionExisted: true,
    };
  }

  /**
   * Layer 1 Playwright Bridge: captures live cookies for `domain` from a Playwright `BrowserContext`
   * into the encrypted Webrail session store.
   * Reconciles browser-side cookie deletions by default and separates cookie capture from verification
   * (`verify` defaults to `false`).
   */
  async captureFromPlaywrightContext(
    context: Pick<BrowserContext, "cookies">,
    domain: string,
    opts: {
      profile?: string;
      includeSubdomains?: boolean;
      extraDomains?: string[];
      verify?: boolean;
      reauthed?: boolean;
      reconcileDeletions?: boolean;
      baselineCookieKeys?: string[];
      expectedRevision?: number;
    } = {},
  ): Promise<{
    metadata: SessionMetadata;
    capturedCount: number;
    deletedCount: number;
    liveCookieCount: number;
  }> {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const allCookies = await context.cookies();
    const allowedDomains = [
      cleanDomain,
      ...(opts.extraDomains ?? []).map(normalizePortalDomain),
    ];
    const nowSec = Math.floor(Date.now() / 1000);
    const matched: StoredSessionCookie[] = [];
    for (const c of allCookies) {
      if (!c || typeof c.name !== "string" || !c.name.trim() || typeof c.domain !== "string") {
        continue;
      }
      const rawDom = c.domain.trim();
      const hostOnly = !rawDom.startsWith(".");
      const cDom = rawDom.replace(/^\.+/, "").toLowerCase();
      const ok = allowedDomains.some((d) =>
        cookieAppliesToPortalHost(cDom, hostOnly, d, {
          includeSubdomains: opts.includeSubdomains,
        }),
      );
      if (!ok) continue;
      const exp =
        typeof c.expires === "number" && Number.isFinite(c.expires)
          ? clampCookieExpiresSec(c.expires)
          : -1;
      if (exp >= 0 && exp <= nowSec) continue;
      matched.push({
        name: c.name.trim(),
        value: typeof c.value === "string" ? c.value : "",
        domain: cDom,
        hostOnly,
        path: typeof c.path === "string" && c.path.startsWith("/") ? c.path : "/",
        expires: exp,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite: c.sameSite === "Strict" || c.sameSite === "None" ? c.sameSite : "Lax",
      });
    }
    const shouldVerify = Boolean(opts.verify && matched.length > 0);
    const res = this.upsertCookies(cleanDomain, matched, {
      profile: cleanProfile,
      verified: shouldVerify,
      reauthed: Boolean(opts.reauthed && matched.length > 0),
      clearPendingHandoff: shouldVerify,
      reconcileDeletions: opts.reconcileDeletions !== false,
      reconcileScopeDomains: allowedDomains,
      reconcileIncludeSubdomains: opts.includeSubdomains,
      baselineCookieKeys: opts.baselineCookieKeys,
      expectedRevision: opts.expectedRevision,
    });
    return {
      metadata: res.metadata,
      capturedCount: matched.length,
      deletedCount: res.deletedCount,
      liveCookieCount: res.liveCookieCount,
    };
  }

  /**
   * Layer 1 Playwright Bridge: injects live unexpired encrypted cookies into a Playwright `BrowserContext`.
   */
  async injectIntoPlaywrightContext(
    context: Pick<BrowserContext, "addCookies">,
    domain: string,
    profile = "default",
  ): Promise<{ injectedCount: number; injectedCookieKeys: string[]; revision: number }> {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) return { injectedCount: 0, injectedCookieKeys: [], revision: 0 };
    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    const nowSec = Math.floor(Date.now() / 1000);
    const live = payload.cookies.filter((c) => !isCookieExpired(c, nowSec));
    if (live.length === 0) {
      return { injectedCount: 0, injectedCookieKeys: [], revision: file.metadata.revision ?? 1 };
    }

    await context.addCookies(
      live.map((c) => ({
        name: c.name,
        value: c.value,
        domain: c.hostOnly ? c.domain : `.${c.domain.replace(/^\.+/, "")}`,
        path: c.path || "/",
        expires: clampCookieExpiresSec(c.expires),
        httpOnly: c.httpOnly,
        secure: c.secure,
        sameSite: c.sameSite,
      })),
    );
    return {
      injectedCount: live.length,
      injectedCookieKeys: live.map(cookieKey),
      revision: file.metadata.revision ?? 1,
    };
  }

  /**
   * Imports an existing Playwright `storageState.json` file into the encrypted Webrail session store
   * with strict runtime entry validation and shared parent-domain applicability.
   */
  importStorageState(
    domain: string,
    storageStatePath: string,
    profile = "default",
    opts: { verify?: boolean } = {},
  ): ImportStorageStateResult {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const resolved = path.resolve(storageStatePath);
    const lst = fs.lstatSync(resolved);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new Error(`INVALID_STORAGE_STATE: "${resolved}" must be a regular file (not a symlink).`);
    }
    if (lst.size > MAX_IMPORT_STATE_BYTES) {
      throw new Error("INVALID_STORAGE_STATE: storageState.json exceeds 5 MiB safety limit.");
    }
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(resolved, "utf-8"));
    } catch {
      throw new Error("INVALID_STORAGE_STATE: storageState.json is not valid JSON.");
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("INVALID_STORAGE_STATE: Expected Playwright storageState JSON object.");
    }
    const rawCookies = (raw as { cookies?: unknown }).cookies;
    if (!Array.isArray(rawCookies)) {
      throw new Error("INVALID_STORAGE_STATE: Expected Playwright storageState JSON with a `cookies` array.");
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const matched: StoredSessionCookie[] = [];
    let acceptedCount = 0;
    let expiredCount = 0;
    let invalidCount = 0;
    let unmatchedCount = 0;

    for (const entry of rawCookies) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        invalidCount++;
        continue;
      }
      const c = entry as Record<string, unknown>;
      if (
        typeof c.name !== "string" ||
        c.name.trim().length === 0 ||
        /[\r\n\0]/.test(c.name) ||
        typeof c.value !== "string" ||
        typeof c.domain !== "string" ||
        c.domain.trim().length === 0 ||
        /[\r\n\0]/.test(c.domain)
      ) {
        invalidCount++;
        continue;
      }
      if (c.path !== undefined && typeof c.path !== "string") {
        invalidCount++;
        continue;
      }
      if (c.expires !== undefined && (typeof c.expires !== "number" || !Number.isFinite(c.expires))) {
        invalidCount++;
        continue;
      }

      const rawDom = c.domain.trim();
      const hostOnly = !rawDom.startsWith(".");
      const cDom = rawDom.replace(/^\.+/, "").toLowerCase();
      if (!cDom) {
        invalidCount++;
        continue;
      }
      if (!cookieAppliesToPortalHost(cDom, hostOnly, cleanDomain)) {
        unmatchedCount++;
        continue;
      }

      const expires =
        typeof c.expires === "number" ? clampCookieExpiresSec(c.expires) : -1;
      if (expires >= 0 && expires <= nowSec) {
        expiredCount++;
        continue;
      }

      acceptedCount++;
      matched.push({
        name: c.name.trim(),
        value: c.value,
        domain: cDom,
        hostOnly,
        path: typeof c.path === "string" && c.path.startsWith("/") ? c.path : "/",
        expires,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite: c.sameSite === "Strict" || c.sameSite === "None" ? c.sameSite : "Lax",
      });
    }

    const shouldVerify = acceptedCount > 0 && opts.verify !== false;
    const res = this.upsertCookies(cleanDomain, matched, {
      profile: cleanProfile,
      verified: shouldVerify,
      clearPendingHandoff: shouldVerify,
    });
    return {
      metadata: res.metadata,
      importedCount: acceptedCount,
      acceptedCount,
      expiredCount,
      invalidCount,
      unmatchedCount,
      liveCookieCount: res.liveCookieCount,
    };
  }

  /**
   * Deletes an encrypted session file cleanly and resets its circuit breaker history.
   */
  delete(domain: string, profile = "default"): boolean {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    return this.withSessionLock(cleanDomain, cleanProfile, () => {
      const fp = this.sessionFilePath(cleanDomain, cleanProfile);
      assertSafeNotSymlink(fp);
      SHARED_FAILURE_HISTORY.delete(this.scopeKey(cleanDomain, cleanProfile));
      if (!fs.existsSync(fp)) return false;
      fs.rmSync(fp, { force: true });
      return true;
    });
  }

  private markStatus(
    domain: string,
    profile: string,
    status: SessionHealthStatus,
    extra: {
      pendingHandoffId?: string;
      pendingHandoffExpiresAt?: string;
      clearPendingHandoff?: boolean;
      lastKeepaliveAt?: string;
      lastVerifiedAt?: string;
      expectedRevision?: number;
      preserveActiveNeedsMfa?: boolean;
    } = {},
  ): { metadata: SessionMetadata | null; staleSkipped: boolean } {
    return this.withSessionLock(domain, profile, () => {
      const existing = this.readRawFile(domain, profile);
      if (!existing) return { metadata: null, staleSkipped: true };
      const existingRevision = existing.metadata.revision ?? 0;
      if (extra.expectedRevision !== undefined && existingRevision > extra.expectedRevision) {
        return { metadata: existing.metadata, staleSkipped: true };
      }
      const payload = this.decryptPayload(existing, domain, profile);
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();

      const activeMfa =
        existing.metadata.status === "needs_mfa" &&
        hasActivePendingHandoff(
          existing.metadata.pendingHandoffId,
          existing.metadata.pendingHandoffExpiresAt,
          nowMs,
        );

      const effectiveStatus =
        extra.preserveActiveNeedsMfa && activeMfa && status === "expired"
          ? "needs_mfa"
          : status;

      const nextPendingId = extra.clearPendingHandoff
        ? undefined
        : extra.pendingHandoffId !== undefined
          ? extra.pendingHandoffId
          : hasActivePendingHandoff(
                existing.metadata.pendingHandoffId,
                existing.metadata.pendingHandoffExpiresAt,
                nowMs,
              )
            ? existing.metadata.pendingHandoffId
            : undefined;
      const nextPendingExp = extra.clearPendingHandoff
        ? undefined
        : extra.pendingHandoffExpiresAt !== undefined
          ? extra.pendingHandoffExpiresAt
          : nextPendingId
            ? existing.metadata.pendingHandoffExpiresAt
            : undefined;

      const nextRevision = existingRevision + 1;
      const updatedMeta: SessionMetadata = {
        ...existing.metadata,
        status: effectiveStatus,
        revision: nextRevision,
        updatedAt: nowIso,
        ...(extra.lastKeepaliveAt ? { lastKeepaliveAt: extra.lastKeepaliveAt } : {}),
        ...(extra.lastVerifiedAt ? { lastVerifiedAt: extra.lastVerifiedAt } : {}),
        pendingHandoffId: nextPendingId,
        pendingHandoffExpiresAt: nextPendingExp,
      };
      const encrypted = this.encryptPayload(payload, updatedMeta, existing.saltHex);
      writeAtomicSecureFile(
        this.sessionFilePath(domain, profile),
        JSON.stringify(encrypted, null, 2) + "\n",
      );
      return { metadata: updatedMeta, staleSkipped: false };
    });
  }

  /**
   * Layer 2: Lightweight zero-RAM HTTP keepalive ping + Set-Cookie rotation.
   * Uses revision guards to avoid overwriting newer cookies or resurrecting deleted sessions,
   * respects typed `bot_blocked` vs `auth_required` responses, and propagates one absolute deadline.
   */
  async keepaliveOnce(
    domain: string,
    opts: SessionNetworkOptions = {},
  ): Promise<KeepaliveResult> {
    const start = performance.now();
    let cleanDomain = typeof domain === "string" ? domain.trim() : "";
    let cleanProfile = typeof opts.profile === "string" ? opts.profile.trim() || "default" : "default";
    let lastKnownStatus: SessionHealthStatus = "empty";
    let redactionValues: string[] = [];

    try {
      cleanDomain = normalizePortalDomain(domain);
      cleanProfile = sanitizeProfileName(opts.profile);
      const status = this.getStatus(cleanDomain, cleanProfile);
      if (!status) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          status: "empty",
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "SESSION_NOT_FOUND",
          error: `No saved session found for ${cleanDomain} (profile: ${cleanProfile}).`,
        };
      }
      lastKnownStatus = status.status;
      const keepaliveUrl = status.config.keepaliveUrl;
      if (!keepaliveUrl) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          status: status.status,
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "KEEPALIVE_NOT_CONFIGURED",
          error: `No keepaliveUrl configured for ${cleanDomain}. Run \`webrail session configure ${cleanDomain} --keepalive-url <url>\`.`,
        };
      }

      const deadlineMs = resolveDeadlineMs(opts, DEFAULT_KEEPALIVE_TIMEOUT_MS);
      const offline = isOfflineMode(opts.offline);
      const allowLocal =
        opts.allowLocalhost ??
        (process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true");

      assertNetworkAllowed(`session keepalive ${cleanDomain}`, offline);
      assertSafePublicUrlSync(keepaliveUrl, { allowLocalhost: allowLocal });
      opts.policyCheck?.(keepaliveUrl, "read");
      await assertSafePublicUrl(keepaliveUrl, { allowLocalhost: allowLocal });

      const sel = this.selectCookiesForUrl(cleanDomain, keepaliveUrl, cleanProfile);
      const observedRevision = sel.revision;
      redactionValues = sel.redactionValues;
      const method = status.config.keepaliveMethod ?? "GET";
      const pingBudget = assertWithinDeadline(deadlineMs, "keepalive HTTP ping");

      const resp = await executeHttp({
        method,
        url: keepaliveUrl,
        impersonate: "none",
        timeoutMs: pingBudget,
        ephemeralCookieHeader: sel.cookieHeader,
        initialCookieJar: sel.cookieJar,
        enforcePublicHost: !allowLocal,
        offline,
        coalesce: false,
        policyCheck: opts.policyCheck,
        actionKind: "read",
      });

      const ct = resp.headers["content-type"] ?? "text/html";
      const failure = classifyHttpResponseFailure({
        status: resp.status,
        body: resp.body,
        finalUrl: resp.finalUrl ?? keepaliveUrl,
        contentType: ct,
        checkLoginAndGeo: true,
      });

      const isBotOrRateBlocked =
        failure?.kind === "bot_blocked" ||
        failure?.kind === "rate_limited" ||
        failure?.kind === "geo_restricted";
      const isAuthExpired =
        !isBotOrRateBlocked && (failure?.kind === "auth_required" || resp.status === 401);

      if (!isAuthExpired && !failure && resp.status >= 200 && resp.status < 400) {
        const hasCookies = Boolean(resp.ephemeralCookies && resp.ephemeralCookies.length > 0);
        if (hasCookies) {
          const ingested = this.ingestTransientCookies(cleanDomain, resp.ephemeralCookies, {
            profile: cleanProfile,
            verify: true,
            keepalive: true,
            expectedRevision: observedRevision,
            allowCreate: false,
          });
          if (ingested.staleSkipped) {
            if (!ingested.metadata) {
              return {
                ok: false,
                domain: cleanDomain,
                profile: cleanProfile,
                status: "empty",
                httpStatus: resp.status,
                rotatedCookies: 0,
                staleSkipped: true,
                latencyMs: Math.round(performance.now() - start),
                errorCode: "SESSION_DELETED",
                error: `Session for ${cleanDomain} was deleted while keepalive was in flight.`,
              };
            }
            return {
              ok: true,
              domain: cleanDomain,
              profile: cleanProfile,
              status: ingested.metadata.status,
              httpStatus: resp.status,
              rotatedCookies: 0,
              staleSkipped: true,
              latencyMs: Math.round(performance.now() - start),
            };
          }
          // If response had Set-Cookie headers that were outside portal scope (0 applied), still mark verified!
          if (ingested.changedCount === 0 && ingested.receivedLiveCount === 0) {
            this.markVerified(cleanDomain, cleanProfile, {
              keepalive: true,
              expectedRevision: observedRevision,
            });
          }
          const refreshed = this.getStatus(cleanDomain, cleanProfile);
          return {
            ok: true,
            domain: cleanDomain,
            profile: cleanProfile,
            status: refreshed?.status ?? "active",
            httpStatus: resp.status,
            rotatedCookies: ingested.rotatedCount,
            latencyMs: Math.round(performance.now() - start),
          };
        }

        // Successful keepalive without cookie rotation: mark verified (clears pending handoff & cooldown)
        const verified = this.markVerified(cleanDomain, cleanProfile, {
          keepalive: true,
          expectedRevision: observedRevision,
        });
        if (!verified) {
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            status: "empty",
            httpStatus: resp.status,
            rotatedCookies: 0,
            staleSkipped: true,
            latencyMs: Math.round(performance.now() - start),
            errorCode: "SESSION_DELETED",
            error: `Session for ${cleanDomain} was deleted while keepalive was in flight.`,
          };
        }
        return {
          ok: true,
          domain: cleanDomain,
          profile: cleanProfile,
          status: verified.status,
          httpStatus: resp.status,
          rotatedCookies: 0,
          staleSkipped: verified.revision > observedRevision + 1 ? true : undefined,
          latencyMs: Math.round(performance.now() - start),
        };
      }

      if (isAuthExpired) {
        const marked = this.markStatus(cleanDomain, cleanProfile, "expired", {
          lastKeepaliveAt: new Date().toISOString(),
          expectedRevision: observedRevision,
          preserveActiveNeedsMfa: true,
        });
        if (marked.staleSkipped) {
          if (!marked.metadata) {
            return {
              ok: false,
              domain: cleanDomain,
              profile: cleanProfile,
              status: "empty",
              httpStatus: resp.status,
              rotatedCookies: 0,
              staleSkipped: true,
              latencyMs: Math.round(performance.now() - start),
              errorCode: "SESSION_DELETED",
              error: `Session for ${cleanDomain} was deleted while keepalive was in flight.`,
            };
          }
          // A newer revision landed while this keepalive was in flight; do not downgrade or trigger redundant recovery.
          if (marked.metadata.status === "active" || marked.metadata.status === "expiring") {
            return {
              ok: false,
              domain: cleanDomain,
              profile: cleanProfile,
              status: marked.metadata.status,
              httpStatus: resp.status,
              rotatedCookies: 0,
              staleSkipped: true,
              latencyMs: Math.round(performance.now() - start),
              errorCode: "STALE_KEEPALIVE_SKIPPED",
              error: `Skipped stale keepalive failure for ${cleanDomain} because a newer session revision is active.`,
            };
          }
        }

        if (opts.autoRecover !== false) {
          const rec = await this.recoverSession(cleanDomain, {
            ...opts,
            profile: cleanProfile,
            deadlineMs,
          });
          if (rec.ok) {
            return {
              ok: true,
              domain: cleanDomain,
              profile: cleanProfile,
              status: "active",
              httpStatus: resp.status,
              rotatedCookies: rec.rotatedCookies,
              recovered: true,
              recoveryMethod:
                rec.method === "sso_rejump" || rec.method === "vault_reauth"
                  ? rec.method
                  : undefined,
              latencyMs: Math.round(performance.now() - start),
            };
          }
          const latestStatus = this.getStatus(cleanDomain, cleanProfile)?.status;
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            status: rec.needsMfa || latestStatus === "needs_mfa" ? "needs_mfa" : "expired",
            httpStatus: resp.status,
            rotatedCookies: 0,
            recovered: false,
            handoff: rec.handoff,
            webhookDelivered: rec.webhookDelivered,
            latencyMs: Math.round(performance.now() - start),
            errorCode: rec.errorCode ?? "AUTH_REQUIRED",
            error: rec.error ?? `Session expired for ${cleanDomain}.`,
          };
        }
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          status: marked.metadata?.status ?? "expired",
          httpStatus: resp.status,
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "AUTH_REQUIRED",
          error: failure?.reason ?? `Session expired for ${cleanDomain} (HTTP ${resp.status}).`,
        };
      }

      return {
        ok: false,
        domain: cleanDomain,
        profile: cleanProfile,
        status: status.status,
        httpStatus: resp.status,
        rotatedCookies: 0,
        latencyMs: Math.round(performance.now() - start),
        errorCode:
          failure?.kind === "bot_blocked"
            ? "BOT_BLOCKED"
            : failure?.kind === "rate_limited"
              ? "RATE_LIMITED"
              : failure?.kind === "geo_restricted"
                ? "GEO_RESTRICTED"
                : "KEEPALIVE_FAILED",
        error: failure?.reason ?? `Keepalive returned HTTP ${resp.status} for ${cleanDomain}.`,
      };
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err), redactionValues);
      const explicitCode = msg.match(/^([A-Z][A-Z0-9_]+):/)?.[1];
      const isTimeout =
        err instanceof HttpTimeoutError || explicitCode === "SESSION_RECOVERY_TIMEOUT";
      const isStorageErr =
        !explicitCode &&
        !isTimeout &&
        (err instanceof SyntaxError ||
          Boolean((err as NodeJS.ErrnoException)?.code) ||
          /decrypt|auth|unable to authenticate|ENOENT|EACCES|EPERM|EISDIR/i.test(msg));
      const code = isTimeout
        ? "SESSION_RECOVERY_TIMEOUT"
        : explicitCode ?? (isStorageErr ? "SESSION_STORAGE_ERROR" : "KEEPALIVE_FAILED");
      return {
        ok: false,
        domain: cleanDomain,
        profile: cleanProfile,
        status: lastKnownStatus,
        rotatedCookies: 0,
        latencyMs: Math.round(performance.now() - start),
        errorCode: code,
        error: msg,
      };
    }
  }

  /**
   * Layer 2 Background Daemon: runs lightweight HTTP keepalive loops with real in-flight promise
   * deduplication, central interval validation, optional timer ref (`unref: false` for CLI daemons),
   * and isolated observer error handling.
   */
  startKeepalive(
    domains?: string[],
    opts: StartKeepaliveOptions = {},
  ): KeepaliveDaemonHandle {
    const cleanProfile = sanitizeProfileName(opts.profile);
    if (opts.intervalMs !== undefined) {
      validateKeepaliveIntervalMs(opts.intervalMs, {
        minMs: this.minKeepaliveIntervalMs,
        maxMs: MAX_KEEPALIVE_INTERVAL_MS,
      });
    }
    const targetDomains =
      domains && domains.length > 0
        ? domains.map(normalizePortalDomain)
        : this.list()
            .filter((m) => m.profile === cleanProfile && Boolean(m.config.keepaliveUrl))
            .map((m) => m.domain);

    let running = true;
    const timers: ReturnType<typeof setInterval>[] = [];
    const inFlight = new Map<string, Promise<KeepaliveResult>>();
    const effectiveIntervalsMs: Record<string, number> = {};

    const notifyObserver = (res: KeepaliveResult) => {
      if (!opts.onTick) return;
      try {
        opts.onTick(res);
      } catch {
        // Isolate observer callback exceptions so daemon loop never crashes
      }
    };

    const makeStoppedResult = (d: string): KeepaliveResult => ({
      ok: false,
      stopped: true,
      domain: d,
      profile: cleanProfile,
      status: "empty",
      rotatedCookies: 0,
      latencyMs: 0,
      errorCode: "KEEPALIVE_STOPPED",
      error: `Keepalive daemon for ${d} has been stopped.`,
    });

    const runDomainTick = (d: string): Promise<KeepaliveResult> => {
      if (!running) {
        return Promise.resolve(makeStoppedResult(d));
      }
      const existing = inFlight.get(d);
      if (existing) {
        return existing;
      }
      const tickPromise = (async (): Promise<KeepaliveResult> => {
        let res: KeepaliveResult;
        try {
          res = await this.keepaliveOnce(d, { ...opts, profile: cleanProfile });
        } catch (err) {
          res = {
            ok: false,
            domain: d,
            profile: cleanProfile,
            status: "empty",
            rotatedCookies: 0,
            latencyMs: 0,
            errorCode: "SESSION_STORAGE_ERROR",
            error: err instanceof Error ? err.message : String(err),
          };
        }
        notifyObserver(res);
        return res;
      })().finally(() => {
        if (inFlight.get(d) === tickPromise) {
          inFlight.delete(d);
        }
      });
      inFlight.set(d, tickPromise);
      return tickPromise;
    };

    for (const d of targetDomains) {
      let configuredInterval: number | undefined;
      try {
        configuredInterval = this.getStatus(d, cleanProfile)?.config.keepaliveIntervalMs;
      } catch {
        configuredInterval = undefined;
      }
      const rawInterval =
        opts.intervalMs ?? configuredInterval ?? DEFAULT_KEEPALIVE_INTERVAL_MS;
      const effectiveMs = validateKeepaliveIntervalMs(rawInterval, {
        minMs: this.minKeepaliveIntervalMs,
        maxMs: MAX_KEEPALIVE_INTERVAL_MS,
      });
      effectiveIntervalsMs[d] = effectiveMs;
      const timer = setInterval(() => {
        if (!running) return;
        void runDomainTick(d);
      }, effectiveMs);
      if (opts.unref !== false && typeof timer.unref === "function") {
        timer.unref();
      }
      timers.push(timer);
    }

    const stop = () => {
      running = false;
      for (const t of timers) clearInterval(t);
      timers.length = 0;
    };

    const waitForIdle = async () => {
      if (inFlight.size === 0) return;
      await Promise.allSettled(Array.from(inFlight.values()));
    };

    return {
      stop,
      waitForIdle,
      stopAndWait: async () => {
        stop();
        await waitForIdle();
      },
      tickNow: async (specificDomain?: string) => {
        const list = specificDomain ? [normalizePortalDomain(specificDomain)] : targetDomains;
        if (!running) {
          return list.map(makeStoppedResult);
        }
        const out: KeepaliveResult[] = [];
        for (const d of list) {
          out.push(await runDomainTick(d));
        }
        return out;
      },
      isRunning: () => running,
      effectiveIntervalsMs,
    };
  }

  private loadRecentFailures(cleanDomain: string, cleanProfile: string): number[] {
    const now = Date.now();
    const sKey = this.scopeKey(cleanDomain, cleanProfile);
    const memRecent = (SHARED_FAILURE_HISTORY.get(sKey) ?? []).filter(
      (ts) => Number.isFinite(ts) && now - ts <= CIRCUIT_BREAKER_WINDOW_MS,
    );
    let diskRecent: number[] = [];
    try {
      const file = this.readRawFile(cleanDomain, cleanProfile);
      if (file) {
        const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
        diskRecent = (payload.recoveryFailures ?? []).filter(
          (ts) => Number.isFinite(ts) && now - ts <= CIRCUIT_BREAKER_WINDOW_MS,
        );
      }
    } catch {
      // ignore read errors when checking cooldown
    }
    const merged = Array.from(new Set([...memRecent, ...diskRecent])).sort((a, b) => a - b);
    if (merged.length > 0) {
      SHARED_FAILURE_HISTORY.set(sKey, merged);
    } else {
      SHARED_FAILURE_HISTORY.delete(sKey);
    }
    return merged;
  }

  private checkCircuitBreaker(cleanDomain: string, cleanProfile: string): boolean {
    const recent = this.loadRecentFailures(cleanDomain, cleanProfile);
    return recent.length >= CIRCUIT_BREAKER_MAX_FAILURES;
  }

  private recordRecoveryFailure(cleanDomain: string, cleanProfile: string): void {
    const now = Date.now();
    const sKey = this.scopeKey(cleanDomain, cleanProfile);
    const recent = (SHARED_FAILURE_HISTORY.get(sKey) ?? []).filter(
      (ts) => Number.isFinite(ts) && now - ts <= CIRCUIT_BREAKER_WINDOW_MS,
    );
    recent.push(now);
    SHARED_FAILURE_HISTORY.set(sKey, recent);

    try {
      this.withSessionLock(cleanDomain, cleanProfile, () => {
        const existing = this.readRawFile(cleanDomain, cleanProfile);
        if (!existing) return;
        const payload = this.decryptPayload(existing, cleanDomain, cleanProfile);
        const merged = Array.from(
          new Set([
            ...(payload.recoveryFailures ?? []).filter(
              (ts) => Number.isFinite(ts) && now - ts <= CIRCUIT_BREAKER_WINDOW_MS,
            ),
            now,
          ]),
        ).sort((a, b) => a - b);
        SHARED_FAILURE_HISTORY.set(sKey, merged);
        const cooldownUntil =
          merged.length >= CIRCUIT_BREAKER_MAX_FAILURES
            ? new Date(merged[merged.length - 1]! + CIRCUIT_BREAKER_WINDOW_MS).toISOString()
            : existing.metadata.cooldownUntil;
        const nextMeta: SessionMetadata = {
          ...existing.metadata,
          revision: (existing.metadata.revision ?? 0) + 1,
          updatedAt: new Date(now).toISOString(),
          cooldownUntil,
        };
        const encrypted = this.encryptPayload(
          { ...payload, recoveryFailures: merged },
          nextMeta,
          existing.saltHex,
        );
        writeAtomicSecureFile(
          this.sessionFilePath(cleanDomain, cleanProfile),
          JSON.stringify(encrypted, null, 2) + "\n",
        );
      });
    } catch {
      // keep in-memory circuit breaker even if session file does not exist yet
    }
  }

  private clearRecoveryFailures(cleanDomain: string, cleanProfile: string): void {
    SHARED_FAILURE_HISTORY.delete(this.scopeKey(cleanDomain, cleanProfile));
    try {
      this.withSessionLock(cleanDomain, cleanProfile, () => {
        const existing = this.readRawFile(cleanDomain, cleanProfile);
        if (!existing) return;
        const payload = this.decryptPayload(existing, cleanDomain, cleanProfile);
        if ((!payload.recoveryFailures || payload.recoveryFailures.length === 0) && !existing.metadata.cooldownUntil) {
          return;
        }
        const nextMeta: SessionMetadata = {
          ...existing.metadata,
          revision: (existing.metadata.revision ?? 0) + 1,
          updatedAt: new Date().toISOString(),
          cooldownUntil: undefined,
        };
        const encrypted = this.encryptPayload(
          { ...payload, recoveryFailures: [] },
          nextMeta,
          existing.saltHex,
        );
        writeAtomicSecureFile(
          this.sessionFilePath(cleanDomain, cleanProfile),
          JSON.stringify(encrypted, null, 2) + "\n",
        );
      });
    } catch {
      // ignore if session does not exist on disk
    }
  }

  /**
   * Walks persisted `ssoParentDomain` edges from `(startDomain, startProfile)` to detect
   * static SSO cycles (e.g. A -> B -> A) before awaiting any concurrent recovery flight.
   */
  private detectStaticSsoCycle(
    startDomain: string,
    startProfile: string,
    extraBlockedKeys: Set<string>,
  ): boolean {
    const localVisited = new Set<string>(extraBlockedKeys);
    let curDomain = startDomain;
    let curProfile = startProfile;
    for (let hop = 0; hop < MAX_STATIC_SSO_HOPS; hop++) {
      const k = this.scopeKey(curDomain, curProfile);
      if (localVisited.has(k)) {
        return true;
      }
      localVisited.add(k);
      let raw: StoredSessionFile | null;
      try {
        raw = this.readRawFile(curDomain, curProfile);
      } catch {
        return false;
      }
      const nextParent = raw?.metadata.config.ssoParentDomain;
      if (!nextParent) return false;
      try {
        curDomain = normalizePortalDomain(nextParent);
        curProfile = sanitizeProfileName(raw?.metadata.config.ssoParentProfile ?? curProfile);
      } catch {
        return false;
      }
    }
    return true;
  }

  /**
   * Layer 3 + Layer 4 Recovery:
   * 1) Cross-instance singleflight + wait-graph deadlock guard + disk-backed circuit breaker.
   * 2) Layer 3A: Parent-to-Child SSO re-jump with static & dynamic cycle protection.
   * 3) Layer 3B: Zero-LLM LocalBlindVault + late-generated RFC 6238 TOTP auto-reauth.
   * 4) Layer 4: Context-aware MFA detection -> reusable 0600 handoff + SSRF-safe zero-secret webhook.
   * Always returns a structured `SessionRecoveryResult` (never throws unhandled exceptions).
   */
  async recoverSession(
    domain: string,
    opts: SessionNetworkOptions & { _visited?: Set<string>; _waiterKey?: string } = {},
  ): Promise<SessionRecoveryResult> {
    const start = performance.now();
    let cleanDomain = typeof domain === "string" ? domain.trim() : "";
    let cleanProfile = typeof opts.profile === "string" ? opts.profile.trim() || "default" : "default";

    try {
      cleanDomain = normalizePortalDomain(domain);
      cleanProfile = sanitizeProfileName(opts.profile);
      const sKey = this.scopeKey(cleanDomain, cleanProfile);

      const visited = opts._visited ?? new Set<string>();
      if (visited.has(sKey)) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "SSO_CYCLE_DETECTED",
          error: `SSO_CYCLE_DETECTED: Cyclic ssoParentDomain chain detected involving ${cleanDomain}.`,
        };
      }

      if (opts._waiterKey && wouldCreateWaitCycle(opts._waiterKey, sKey)) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "SSO_CYCLE_DETECTED",
          error: `SSO_CYCLE_DETECTED: Concurrent cyclic SSO recovery wait detected involving ${cleanDomain}.`,
        };
      }

      const existingFlight = SHARED_IN_FLIGHT_RECOVERIES.get(sKey);
      if (existingFlight) {
        if (opts._waiterKey) {
          addWaitEdge(opts._waiterKey, sKey);
          try {
            return await existingFlight;
          } finally {
            removeWaitEdge(opts._waiterKey, sKey);
          }
        }
        return await existingFlight;
      }

      const nextVisited = new Set(visited);
      nextVisited.add(sKey);
      const deadlineMs = resolveDeadlineMs(opts, DEFAULT_RECOVERY_TIMEOUT_MS);

      const task = this.recoverSessionInternal(cleanDomain, cleanProfile, {
        ...opts,
        deadlineMs,
        _visited: nextVisited,
      });
      SHARED_IN_FLIGHT_RECOVERIES.set(sKey, task);
      if (opts._waiterKey) {
        addWaitEdge(opts._waiterKey, sKey);
      }
      try {
        return await task;
      } finally {
        if (opts._waiterKey) {
          removeWaitEdge(opts._waiterKey, sKey);
        }
        if (SHARED_IN_FLIGHT_RECOVERIES.get(sKey) === task) {
          SHARED_IN_FLIGHT_RECOVERIES.delete(sKey);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const code = msg.match(/^([A-Z][A-Z0-9_]+):/)?.[1] ?? "SESSION_RECOVERY_FAILED";
      return {
        ok: false,
        domain: cleanDomain,
        profile: cleanProfile,
        rotatedCookies: 0,
        latencyMs: Math.round(performance.now() - start),
        errorCode: code,
        error: msg,
      };
    }
  }

  private async loadReusablePendingHandoff(
    meta: SessionMetadata | null,
    allowLocal: boolean,
  ): Promise<HumanHandoffRecord | null> {
    if (
      !meta ||
      meta.status !== "needs_mfa" ||
      !hasActivePendingHandoff(meta.pendingHandoffId, meta.pendingHandoffExpiresAt)
    ) {
      return null;
    }
    try {
      const rec = await loadHumanHandoff(meta.pendingHandoffId!, {
        allowLocalhost: allowLocal,
        dir: this.handoffsDir,
      });
      if (rec && !rec.resolvedAt) {
        return rec;
      }
    } catch {
      // handoff missing/expired/invalid -> allow creating a fresh one
    }
    return null;
  }

  private formatResumeCommand(
    cleanDomain: string,
    cleanProfile: string,
    handoff?: HumanHandoffRecord,
  ): string {
    const profileFlag = cleanProfile !== "default" ? ` --profile ${cleanProfile}` : "";
    return handoff
      ? `npx webrail resume ${handoff.id}${profileFlag}`
      : `npx webrail login https://${cleanDomain}${profileFlag}`;
  }

  private async recoverSessionInternal(
    cleanDomain: string,
    cleanProfile: string,
    opts: SessionNetworkOptions & { deadlineMs: number; _visited: Set<string> },
  ): Promise<SessionRecoveryResult> {
    const start = performance.now();
    const offline = isOfflineMode(opts.offline);
    const allowLocal =
      opts.allowLocalhost ??
      (process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true");

    try {
      const meta = this.getStatus(cleanDomain, cleanProfile);
      const config = meta?.config ?? {};

      // M27: If an unresolved unexpired MFA handoff already exists (and not forced), reuse it cleanly
      if (!opts.force) {
        const reusable = await this.loadReusablePendingHandoff(meta, allowLocal);
        if (reusable) {
          const resumeCommand = this.formatResumeCommand(cleanDomain, cleanProfile, reusable);
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            method: "human_handoff",
            rotatedCookies: 0,
            needsMfa: true,
            handoff: reusable,
            resumeCommand,
            webhookDelivered: false,
            latencyMs: Math.round(performance.now() - start),
            errorCode: "MFA_REQUIRED",
            error: `${reusable.reason} Resume locally with: ${resumeCommand}`,
          };
        }
      }

      if (!opts.force && this.checkCircuitBreaker(cleanDomain, cleanProfile)) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "SESSION_RECOVERY_COOLDOWN",
          error: `SESSION_RECOVERY_COOLDOWN: Paused automatic re-auth for ${cleanDomain} after ${CIRCUIT_BREAKER_MAX_FAILURES} consecutive failures to prevent account lockout. Retry later or pass force: true.`,
        };
      }

      try {
        assertNetworkAllowed(`session recovery ${cleanDomain}`, offline);
      } catch (err) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "OFFLINE_BLOCKED",
          error: err instanceof Error ? err.message : String(err),
        };
      }

      assertWithinDeadline(opts.deadlineMs, "session recovery");

      // Layer 3A: Parent-to-Child SSO Re-Jump
      let lastSsoFailure: SessionRecoveryResult | null = null;
      if (config.ssoParentDomain && config.ssoRefreshUrl) {
        const ssoRes = await this.trySsoRejump(cleanDomain, cleanProfile, config, opts, allowLocal);
        if (ssoRes.ok) {
          this.clearRecoveryFailures(cleanDomain, cleanProfile);
          return {
            ...ssoRes,
            latencyMs: Math.round(performance.now() - start),
          };
        }
        if (
          ssoRes.errorCode === "SSO_CYCLE_DETECTED" ||
          ssoRes.errorCode === "SESSION_RECOVERY_TIMEOUT" ||
          ssoRes.errorCode === "BOT_BLOCKED" ||
          ssoRes.needsMfa
        ) {
          if (ssoRes.errorCode !== "BOT_BLOCKED") {
            this.recordRecoveryFailure(cleanDomain, cleanProfile);
          }
          return { ...ssoRes, latencyMs: Math.round(performance.now() - start) };
        }
        lastSsoFailure = ssoRes;
      }

      // Layer 3B: LocalBlindVault + RFC 6238 TOTP Auto-Reauth
      if (
        config.reauthUrl &&
        config.vaultRefs &&
        (config.vaultRefs.usernameRef || config.vaultRefs.passwordRef)
      ) {
        const reauthRes = await this.tryVaultReauth(
          cleanDomain,
          cleanProfile,
          config,
          opts,
          allowLocal,
        );
        if (reauthRes.ok) {
          this.clearRecoveryFailures(cleanDomain, cleanProfile);
          return {
            ...reauthRes,
            latencyMs: Math.round(performance.now() - start),
          };
        }
        this.recordRecoveryFailure(cleanDomain, cleanProfile);
        return {
          ...reauthRes,
          latencyMs: Math.round(performance.now() - start),
        };
      }

      // Layer 4: No automated recovery succeeded -> create reusable human handoff + optional webhook!
      this.recordRecoveryFailure(cleanDomain, cleanProfile);
      const handoffUrl = config.reauthUrl ?? config.keepaliveUrl ?? `https://${cleanDomain}`;
      const reason = lastSsoFailure?.error
        ? lastSsoFailure.error
        : `Session expired for ${cleanDomain} and no automated re-auth credentials or SSO parent are configured.`;
      return await this.triggerMfaHandoff(cleanDomain, {
        profile: cleanProfile,
        url: handoffUrl,
        reason,
        webhookUrl: opts.webhookUrl ?? config.webhookUrl,
        webhookFormat: config.webhookFormat,
        allowLocalhost: allowLocal,
        offline,
        policyCheck: opts.policyCheck,
        deadlineMs: opts.deadlineMs,
        startedAt: start,
        reuseExisting: true,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const explicitCode = msg.match(/^([A-Z][A-Z0-9_]+):/)?.[1];
      const code =
        err instanceof HttpTimeoutError || explicitCode === "SESSION_RECOVERY_TIMEOUT"
          ? "SESSION_RECOVERY_TIMEOUT"
          : explicitCode ?? "SESSION_RECOVERY_FAILED";
      return {
        ok: false,
        domain: cleanDomain,
        profile: cleanProfile,
        rotatedCookies: 0,
        latencyMs: Math.round(performance.now() - start),
        errorCode: code,
        error: msg,
      };
    }
  }

  private async trySsoRejump(
    childDomain: string,
    childProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number; _visited: Set<string> },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult> {
    const parentDomain = normalizePortalDomain(config.ssoParentDomain!);
    const parentProfile = sanitizeProfileName(config.ssoParentProfile ?? childProfile);
    const ssoUrl = config.ssoRefreshUrl!;
    const childKey = this.scopeKey(childDomain, childProfile);
    const parentKey = this.scopeKey(parentDomain, parentProfile);

    interface SsoJumpOutcome {
      ok: boolean;
      rotatedCookies: number;
      parentExpired?: boolean;
      needsMfa?: boolean;
      botBlocked?: boolean;
      timedOut?: boolean;
      mfaReason?: string;
      finalUrl?: string;
      errorCode?: string;
      error?: string;
    }

    const attemptJump = async (): Promise<SsoJumpOutcome> => {
      let redactions: string[] = [];
      try {
        const budget = assertWithinDeadline(opts.deadlineMs, "SSO re-jump");
        assertSafePublicUrlSync(ssoUrl, { allowLocalhost: allowLocal });
        opts.policyCheck?.(ssoUrl, "read");
        await assertSafePublicUrl(ssoUrl, { allowLocalhost: allowLocal });

        const parentSel = this.selectCookiesForUrl(parentDomain, ssoUrl, parentProfile);
        const childSel = this.selectCookiesForUrl(childDomain, `https://${childDomain}/`, childProfile);
        const mergedJar = [...parentSel.cookieJar, ...childSel.cookieJar];
        redactions = [...parentSel.redactionValues, ...childSel.redactionValues];

        const resp = await executeHttp({
          method: "GET",
          url: ssoUrl,
          impersonate: "none",
          timeoutMs: budget,
          maxRedirects: 8,
          ephemeralCookieHeader: parentSel.cookieHeader,
          initialCookieJar: mergedJar,
          enforcePublicHost: !allowLocal,
          offline: isOfflineMode(opts.offline),
          coalesce: false,
          policyCheck: opts.policyCheck,
          actionKind: "read",
        });

        const finalUrl = resp.finalUrl ?? ssoUrl;
        const ct = resp.headers["content-type"] ?? "text/html";

        const mfa = detectMfaChallenge({
          status: resp.status,
          body: resp.body,
          contentType: ct,
          finalUrl,
        });
        if (mfa.detected) {
          return {
            ok: false,
            rotatedCookies: 0,
            needsMfa: true,
            mfaReason: `SSO re-jump from ${parentDomain} to ${childDomain} encountered MFA/human verification (${mfa.reason}).`,
            finalUrl,
            errorCode: "MFA_REQUIRED",
          };
        }

        const failure = classifyHttpResponseFailure({
          status: resp.status,
          body: resp.body,
          finalUrl,
          contentType: ct,
          checkLoginAndGeo: true,
        });

        if (failure?.kind === "bot_blocked") {
          return {
            ok: false,
            rotatedCookies: 0,
            botBlocked: true,
            finalUrl,
            errorCode: "BOT_BLOCKED",
            error: failure.reason,
          };
        }
        if (failure?.kind === "rate_limited" || failure?.kind === "geo_restricted") {
          return {
            ok: false,
            rotatedCookies: 0,
            finalUrl,
            errorCode: failure.kind === "rate_limited" ? "RATE_LIMITED" : "GEO_RESTRICTED",
            error: failure.reason,
          };
        }
        if (failure?.kind === "auth_required" || resp.status === 401) {
          return {
            ok: false,
            rotatedCookies: 0,
            parentExpired: true,
            finalUrl,
            errorCode: "AUTH_REQUIRED",
            error: failure?.reason ?? `SSO jump rejected with HTTP ${resp.status}`,
          };
        }

        // H7: Reject any HTTP 4xx/5xx (e.g. HTTP 500) even if Set-Cookie headers were present
        if (resp.status < 200 || resp.status >= 400 || failure) {
          return {
            ok: false,
            rotatedCookies: 0,
            finalUrl,
            errorCode: "SSO_REJUMP_FAILED",
            error: failure?.reason ?? `SSO re-jump failed with HTTP ${resp.status}.`,
          };
        }

        // Ingest cookie mutations WITHOUT verifying yet so deletion-only responses never verify
        const ingested = this.ingestTransientCookies(childDomain, resp.ephemeralCookies, {
          profile: childProfile,
          verify: false,
          reauthed: false,
        });
        // Also capture any rotated parent cookies without falsely verifying empty/deleted state
        const parentIngested = this.ingestTransientCookies(parentDomain, resp.ephemeralCookies, {
          profile: parentProfile,
          verify: false,
        });
        if (parentIngested.receivedLiveCount > 0 && parentIngested.liveCookieCount > 0) {
          this.markVerified(parentDomain, parentProfile);
        }

        if (ingested.receivedLiveCount > 0 && ingested.liveCookieCount > 0) {
          this.markVerified(childDomain, childProfile, { reauthed: true });
          return {
            ok: true,
            rotatedCookies: Math.max(ingested.rotatedCount, ingested.receivedLiveCount),
            finalUrl,
          };
        }

        return {
          ok: false,
          rotatedCookies: 0,
          parentExpired: ingested.deletedCount === 0,
          finalUrl,
          errorCode: "SSO_REJUMP_FAILED",
          error:
            ingested.deletedCount > 0
              ? `SSO re-jump to ${childDomain} cleared session cookies without minting a live session.`
              : `SSO re-jump to ${childDomain} did not mint any live child session cookies.`,
        };
      } catch (err) {
        const msg = redactSecrets(err instanceof Error ? err.message : String(err), redactions);
        const explicitCode = msg.match(/^([A-Z][A-Z0-9_]+):/)?.[1];
        const timedOut =
          err instanceof HttpTimeoutError || explicitCode === "SESSION_RECOVERY_TIMEOUT";
        return {
          ok: false,
          rotatedCookies: 0,
          timedOut,
          errorCode: timedOut ? "SESSION_RECOVERY_TIMEOUT" : explicitCode ?? "SSO_REJUMP_FAILED",
          error: msg,
        };
      }
    };

    const finalizeJumpOutcome = async (
      outcome: SsoJumpOutcome,
    ): Promise<SessionRecoveryResult> => {
      if (outcome.ok) {
        return {
          ok: true,
          domain: childDomain,
          profile: childProfile,
          method: "sso_rejump",
          rotatedCookies: outcome.rotatedCookies,
          latencyMs: 0,
        };
      }
      if (outcome.needsMfa) {
        return this.triggerMfaHandoff(childDomain, {
          profile: childProfile,
          url: outcome.finalUrl ?? ssoUrl,
          reason: outcome.mfaReason ?? `MFA required during SSO re-jump for ${childDomain}.`,
          webhookUrl: opts.webhookUrl ?? config.webhookUrl,
          webhookFormat: config.webhookFormat,
          allowLocalhost: allowLocal,
          offline: isOfflineMode(opts.offline),
          policyCheck: opts.policyCheck,
          deadlineMs: opts.deadlineMs,
          reuseExisting: true,
        });
      }
      return {
        ok: false,
        domain: childDomain,
        profile: childProfile,
        rotatedCookies: 0,
        latencyMs: 0,
        errorCode: outcome.errorCode ?? "SSO_REJUMP_FAILED",
        error: outcome.error ?? `SSO re-jump from ${parentDomain} to ${childDomain} failed.`,
      };
    };

    const first = await attemptJump();
    if (first.ok || first.needsMfa || first.botBlocked || first.timedOut) {
      return finalizeJumpOutcome(first);
    }

    // Parent session itself may have expired: check static & dynamic cycles BEFORE awaiting parent recovery!
    if (first.parentExpired && this.hasSession(parentDomain, parentProfile)) {
      if (
        opts._visited.has(parentKey) ||
        wouldCreateWaitCycle(childKey, parentKey) ||
        this.detectStaticSsoCycle(parentDomain, parentProfile, opts._visited)
      ) {
        return {
          ok: false,
          domain: childDomain,
          profile: childProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "SSO_CYCLE_DETECTED",
          error: `SSO_CYCLE_DETECTED: Cyclic ssoParentDomain chain detected between ${childDomain} and ${parentDomain}.`,
        };
      }

      const parentRec = await this.recoverSession(parentDomain, {
        ...opts,
        profile: parentProfile,
        _waiterKey: childKey,
      });
      if (parentRec.errorCode === "SSO_CYCLE_DETECTED") {
        return {
          ok: false,
          domain: childDomain,
          profile: childProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "SSO_CYCLE_DETECTED",
          error: parentRec.error,
        };
      }
      if (parentRec.errorCode === "SESSION_RECOVERY_TIMEOUT") {
        return {
          ok: false,
          domain: childDomain,
          profile: childProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "SESSION_RECOVERY_TIMEOUT",
          error: parentRec.error,
        };
      }
      if (parentRec.ok) {
        // M16: Classify the second jump through the exact same handler so MFA/bot/error details are preserved!
        const second = await attemptJump();
        return finalizeJumpOutcome(second);
      }
      if (parentRec.needsMfa) {
        return {
          ok: false,
          domain: childDomain,
          profile: childProfile,
          method: "human_handoff",
          rotatedCookies: 0,
          needsMfa: true,
          handoff: parentRec.handoff,
          resumeCommand: parentRec.resumeCommand,
          webhookDelivered: parentRec.webhookDelivered,
          latencyMs: 0,
          errorCode: "MFA_REQUIRED",
          error: parentRec.error,
        };
      }
    }

    return finalizeJumpOutcome(first);
  }

  private resolveVaultSecretForUrl(ref: string, targetUrl: string): string {
    const res = this.vault.resolveBindings(
      [{ vaultRef: ref, header: "x-webrail-internal" }],
      targetUrl,
    );
    if (res.blockedHostRefs.length > 0) {
      throw new Error(
        `VAULT_HOST_BLOCKED: Vault secret "${ref}" is not permitted for ${redactUrlForLog(targetUrl)}.`,
      );
    }
    if (res.missingRefs.length > 0) {
      throw new Error(
        `VAULT_SECRET_MISSING: Vault secret "${ref}" was not found. Store it via \`npx webrail vault set ${ref}\`.`,
      );
    }
    const val = res.headers["x-webrail-internal"];
    if (!val) {
      throw new Error(`VAULT_SECRET_MISSING: Vault secret "${ref}" is empty.`);
    }
    return val;
  }

  /**
   * M19: Generates a TOTP code right before form submission, cleanly waiting across a <=2s
   * time-step boundary when the remaining recovery deadline allows it.
   */
  private async generateFreshTotpCode(
    totpSecret: string,
    deadlineMs: number,
    redactions: string[],
  ): Promise<string> {
    let generated = generateTotp(totpSecret);
    if (generated.remainingSec <= 2) {
      const waitMs = generated.remainingSec * 1000 + 150;
      const remMs = deadlineMs - Date.now();
      if (remMs > waitMs + 250) {
        await new Promise((r) => setTimeout(r, waitMs));
        generated = generateTotp(totpSecret);
      }
    }
    if (generated.code && generated.code.length >= 3) {
      redactions.push(generated.code);
    }
    return generated.code;
  }

  private async tryVaultReauth(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult> {
    const reauthUrl = config.reauthUrl!;
    const mode = config.reauthMode ?? "http_form";
    const fields = config.reauthFields ?? {};
    const refs = config.vaultRefs ?? {};
    const redactions: string[] = [];

    try {
      assertWithinDeadline(opts.deadlineMs, "vault reauth");
      assertSafePublicUrlSync(reauthUrl, { allowLocalhost: allowLocal });
      opts.policyCheck?.(reauthUrl, "write");
      await assertSafePublicUrl(reauthUrl, { allowLocalhost: allowLocal });

      const username = refs.usernameRef
        ? this.resolveVaultSecretForUrl(refs.usernameRef, reauthUrl)
        : undefined;
      const password = refs.passwordRef
        ? this.resolveVaultSecretForUrl(refs.passwordRef, reauthUrl)
        : undefined;
      const totpSecret = refs.totpRef
        ? this.resolveVaultSecretForUrl(refs.totpRef, reauthUrl)
        : undefined;

      for (const s of [username, password, totpSecret]) {
        if (s && s.length >= 3) redactions.push(s);
      }

      // Validate TOTP secret structure early without generating a potentially stale code yet (M19)
      if (totpSecret) {
        parseTotpSecretOrUri(totpSecret);
      }

      if (mode === "browser_form") {
        return await this.tryBrowserFormReauth(
          cleanDomain,
          cleanProfile,
          config,
          { username, password, totpSecret },
          redactions,
          opts,
          allowLocal,
        );
      }

      // M18: Strict CSRF preflight GET validation
      let csrfValue: string | undefined;
      let preLoginJar: TransientCookie[] = [];
      if (fields.csrfSelector) {
        const csrfUrl = fields.csrfUrl ?? reauthUrl;
        assertSafePublicUrlSync(csrfUrl, { allowLocalhost: allowLocal });
        opts.policyCheck?.(csrfUrl, "read");
        await assertSafePublicUrl(csrfUrl, { allowLocalhost: allowLocal });

        const preBudget = assertWithinDeadline(opts.deadlineMs, "CSRF preflight GET");
        const preResp = await executeHttp({
          method: "GET",
          url: csrfUrl,
          impersonate: "none",
          timeoutMs: preBudget,
          enforcePublicHost: !allowLocal,
          offline: isOfflineMode(opts.offline),
          coalesce: false,
          policyCheck: opts.policyCheck,
          actionKind: "read",
        });
        if (preResp.status < 200 || preResp.status >= 300) {
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            rotatedCookies: 0,
            latencyMs: 0,
            errorCode: "CSRF_EXTRACTION_FAILED",
            error: `CSRF_EXTRACTION_FAILED: Preflight GET to ${redactUrlForLog(csrfUrl)} returned HTTP ${preResp.status}.`,
          };
        }
        preLoginJar = preResp.ephemeralCookies ?? [];
        const $ = cheerio.load(preResp.body);
        const el = $(fields.csrfSelector).first();
        if (el.length === 0) {
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            rotatedCookies: 0,
            latencyMs: 0,
            errorCode: "CSRF_EXTRACTION_FAILED",
            error: `CSRF_EXTRACTION_FAILED: Selector "${fields.csrfSelector}" matched no element on ${redactUrlForLog(csrfUrl)}.`,
          };
        }
        const extracted = (el.attr("value") ?? el.attr("content") ?? el.text() ?? "").trim();
        if (!extracted) {
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            rotatedCookies: 0,
            latencyMs: 0,
            errorCode: "CSRF_EXTRACTION_FAILED",
            error: `CSRF_EXTRACTION_FAILED: Selector "${fields.csrfSelector}" extracted an empty CSRF value.`,
          };
        }
        csrfValue = extracted;
        if (csrfValue.length >= 6) redactions.push(csrfValue);
      }

      // M19: Generate TOTP immediately before constructing and transmitting the login POST
      const totpCode = totpSecret
        ? await this.generateFreshTotpCode(totpSecret, opts.deadlineMs, redactions)
        : undefined;

      const payloadMap: Record<string, string> = {
        ...(fields.extraFields ?? {}),
      };
      if (username !== undefined) payloadMap[fields.usernameField ?? "username"] = username;
      if (password !== undefined) payloadMap[fields.passwordField ?? "password"] = password;
      if (totpCode !== undefined) payloadMap[fields.totpField ?? "totp"] = totpCode;
      if (csrfValue !== undefined) payloadMap[fields.csrfField ?? "_csrf"] = csrfValue;

      const isJson = mode === "http_json";
      const bodyStr = isJson
        ? JSON.stringify(payloadMap)
        : new URLSearchParams(payloadMap).toString();
      const preCookieHeader = selectTransientCookieHeader(preLoginJar, reauthUrl);

      const postBudget = assertWithinDeadline(opts.deadlineMs, "reauth POST");
      const postResp = await executeHttp({
        method: "POST",
        url: reauthUrl,
        headers: {
          "content-type": isJson ? "application/json" : "application/x-www-form-urlencoded",
        },
        body: bodyStr,
        impersonate: "none",
        timeoutMs: postBudget,
        maxRedirects: 5,
        ephemeralCookieHeader: preCookieHeader,
        initialCookieJar: preLoginJar,
        enforcePublicHost: !allowLocal,
        offline: isOfflineMode(opts.offline),
        coalesce: false,
        policyCheck: opts.policyCheck,
        actionKind: "write",
      });

      const finalUrl = postResp.finalUrl ?? reauthUrl;
      const ct = postResp.headers["content-type"] ?? "text/html";
      const bodySample = postResp.body.slice(0, 65_536);

      const mfa = detectMfaChallenge({
        status: postResp.status,
        body: bodySample,
        contentType: ct,
        finalUrl,
      });
      if (mfa.detected) {
        return await this.triggerMfaHandoff(cleanDomain, {
          profile: cleanProfile,
          url: finalUrl,
          reason: `Portal ${cleanDomain} requested human MFA/verification after login (${mfa.reason}).`,
          webhookUrl: opts.webhookUrl ?? config.webhookUrl,
          webhookFormat: config.webhookFormat,
          allowLocalhost: allowLocal,
          offline: isOfflineMode(opts.offline),
          policyCheck: opts.policyCheck,
          deadlineMs: opts.deadlineMs,
          reuseExisting: true,
        });
      }

      const failure = classifyHttpResponseFailure({
        status: postResp.status,
        body: bodySample,
        finalUrl,
        contentType: ct,
        checkLoginAndGeo: true,
      });

      if (postResp.status < 200 || postResp.status >= 400 || failure) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: failure?.kind === "bot_blocked" ? "BOT_BLOCKED" : "REAUTH_FAILED",
          error: redactSecrets(
            failure?.reason ?? `Auto-reauth POST failed with HTTP ${postResp.status}.`,
            redactions,
          ),
        };
      }

      // H7: Persist cookie mutations first WITHOUT marking verified, then confirm live cookies exist
      const ingested = this.ingestTransientCookies(cleanDomain, postResp.ephemeralCookies, {
        profile: cleanProfile,
        verify: false,
        reauthed: false,
      });

      if (ingested.receivedLiveCount === 0 || ingested.liveCookieCount === 0) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_NO_COOKIES",
          error:
            ingested.deletedCount > 0
              ? `Auto-reauth to ${cleanDomain} deleted session cookies without returning a live session.`
              : `Auto-reauth to ${cleanDomain} succeeded (HTTP ${postResp.status}) but returned no live session cookies.`,
        };
      }

      this.markVerified(cleanDomain, cleanProfile, { reauthed: true });
      return {
        ok: true,
        domain: cleanDomain,
        profile: cleanProfile,
        method: "vault_reauth",
        rotatedCookies: Math.max(ingested.rotatedCount, ingested.receivedLiveCount),
        latencyMs: 0,
      };
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err), redactions);
      const explicitCode = msg.match(/^([A-Z][A-Z0-9_]+):/)?.[1];
      const code =
        err instanceof HttpTimeoutError || explicitCode === "SESSION_RECOVERY_TIMEOUT"
          ? "SESSION_RECOVERY_TIMEOUT"
          : explicitCode ?? "REAUTH_FAILED";
      return {
        ok: false,
        domain: cleanDomain,
        profile: cleanProfile,
        rotatedCookies: 0,
        latencyMs: 0,
        errorCode: code,
        error: msg,
      };
    }
  }

  private async tryBrowserFormReauth(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    creds: { username?: string; password?: string; totpSecret?: string },
    redactions: string[],
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult> {
    const reauthUrl = config.reauthUrl!;
    const fields = config.reauthFields ?? {};
    const fp = config.fingerprint ?? DEFAULT_FINGERPRINT;

    assertWithinDeadline(opts.deadlineMs, "browser_form launch");
    const { launchChromiumWithFallback } = await import("./dom-runner.js");
    const browser = await launchChromiumWithFallback({ headless: true });
    let context: BrowserContext | null = null;
    let ssrfGuard: { dispose: () => void } | null = null;
    try {
      assertWithinDeadline(opts.deadlineMs, "browser_form context creation");
      context = await browser.newContext({
        userAgent: fp.userAgent,
        viewport: fp.viewport,
        locale: fp.locale,
        ...(fp.timezoneId ? { timezoneId: fp.timezoneId } : {}),
      });
      const injected = await this.injectIntoPlaywrightContext(context, cleanDomain, cleanProfile).catch(
        () => ({ injectedCount: 0, injectedCookieKeys: [] as string[], revision: 0 }),
      );

      // H5: Snapshot pre-login cookies so pre-existing cookies cannot falsely confirm login success
      const preSnapshot = new Map<string, string>();
      for (const c of await context.cookies().catch(() => [])) {
        const key = cookieKey({
          name: c.name,
          domain: c.domain,
          path: c.path || "/",
        });
        preSnapshot.set(key, `${c.value}\0${c.expires}`);
      }

      const page = await context.newPage();
      let lastMainStatus: number | null = null;
      let trackingSubmitStatus = false;
      const onResponse = (res: {
        status: () => number;
        request: () => { isNavigationRequest: () => boolean };
        frame: () => unknown;
      }) => {
        try {
          if (trackingSubmitStatus && res.request().isNavigationRequest() && res.frame() === page.mainFrame()) {
            lastMainStatus = res.status();
          }
        } catch {
          // ignore
        }
      };
      if (typeof page.on === "function") {
        page.on("response", onResponse as never);
      }

      ssrfGuard = await installPageSsrfGuards(page, {
        isolatedContext: true,
        allowSafePopups: false,
        allowLocalhost: allowLocal,
        policyCheck: opts.policyCheck,
        actionKind: "write",
      });

      const gotoBudget = Math.min(assertWithinDeadline(opts.deadlineMs, "browser_form goto"), 30_000);
      await page.goto(reauthUrl, {
        waitUntil: "domcontentloaded",
        timeout: gotoBudget,
      });

      if (creds.username && fields.usernameSelector) {
        const b = Math.min(assertWithinDeadline(opts.deadlineMs, "browser_form username fill"), 8000);
        await page.fill(fields.usernameSelector, creds.username, { timeout: b });
      }
      if (creds.password && fields.passwordSelector) {
        const b = Math.min(assertWithinDeadline(opts.deadlineMs, "browser_form password fill"), 8000);
        await page.fill(fields.passwordSelector, creds.password, { timeout: b });
      }
      // M19: Generate TOTP immediately before filling the browser TOTP input
      if (creds.totpSecret && fields.totpSelector) {
        const totpCode = await this.generateFreshTotpCode(
          creds.totpSecret,
          opts.deadlineMs,
          redactions,
        );
        const b = Math.min(assertWithinDeadline(opts.deadlineMs, "browser_form TOTP fill"), 8000);
        await page.fill(fields.totpSelector, totpCode, { timeout: b });
      }

      trackingSubmitStatus = true;
      let postLoginMatched = false;
      if (fields.submitSelector) {
        if (fields.postLoginSelector) {
          const clickBudget = Math.min(assertWithinDeadline(opts.deadlineMs, "browser_form submit"), 8000);
          await page.click(fields.submitSelector, { timeout: clickBudget });
          const waitBudget = Math.min(
            assertWithinDeadline(opts.deadlineMs, "browser_form postLoginSelector"),
            8000,
          );
          try {
            await page.waitForSelector(fields.postLoginSelector, { timeout: waitBudget });
            postLoginMatched = true;
          } catch {
            postLoginMatched = false;
          }
        } else {
          const clickBudget = Math.min(assertWithinDeadline(opts.deadlineMs, "browser_form submit"), 8000);
          const navBudget = Math.min(Math.max(1, opts.deadlineMs - Date.now()), 4000);
          const navP = page
            .waitForNavigation({ waitUntil: "domcontentloaded", timeout: navBudget })
            .catch(() => null);
          await page.click(fields.submitSelector, { timeout: clickBudget });
          await navP;
          const idleRem = opts.deadlineMs - Date.now();
          if (idleRem > 50) {
            await page
              .waitForLoadState("networkidle", { timeout: Math.min(idleRem, 1500) })
              .catch(() => {});
          }
        }
      } else if (fields.postLoginSelector) {
        const waitBudget = Math.min(
          assertWithinDeadline(opts.deadlineMs, "browser_form postLoginSelector"),
          8000,
        );
        try {
          await page.waitForSelector(fields.postLoginSelector, { timeout: waitBudget });
          postLoginMatched = true;
        } catch {
          postLoginMatched = false;
        }
      }

      const postHtml = await page.content().catch(() => "");
      const landedUrl = page.url();
      const httpStatus = lastMainStatus ?? 200;

      const mfa = detectMfaChallenge({
        status: httpStatus,
        body: postHtml,
        contentType: "text/html",
        finalUrl: landedUrl,
      });
      if (mfa.detected) {
        return await this.triggerMfaHandoff(cleanDomain, {
          profile: cleanProfile,
          url: landedUrl || reauthUrl,
          reason: `Browser auto-reauth for ${cleanDomain} hit MFA/human verification (${mfa.reason}).`,
          webhookUrl: opts.webhookUrl ?? config.webhookUrl,
          webhookFormat: config.webhookFormat,
          allowLocalhost: allowLocal,
          offline: isOfflineMode(opts.offline),
          policyCheck: opts.policyCheck,
          deadlineMs: opts.deadlineMs,
          reuseExisting: true,
        });
      }

      // H5: If postLoginSelector was explicitly configured, it MUST match!
      if (fields.postLoginSelector && !postLoginMatched) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_FAILED",
          error: `Browser form login for ${cleanDomain} failed: configured postLoginSelector "${fields.postLoginSelector}" did not appear.`,
        };
      }

      if (httpStatus >= 400) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_FAILED",
          error: `Browser form login for ${cleanDomain} failed with HTTP ${httpStatus}.`,
        };
      }

      const failure = classifyHttpResponseFailure({
        status: httpStatus,
        body: postHtml,
        finalUrl: landedUrl || reauthUrl,
        contentType: "text/html",
        checkLoginAndGeo: true,
      });
      if (failure) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: failure.kind === "bot_blocked" ? "BOT_BLOCKED" : "REAUTH_FAILED",
          error: redactSecrets(failure.reason, redactions),
        };
      }

      // Inspect post-login cookies vs pre-login snapshot BEFORE committing verification
      const postCookies = await context.cookies();
      const nowSec = Math.floor(Date.now() / 1000);
      const applicableLive = postCookies.filter((c) => {
        const rawDom = (c.domain ?? "").trim();
        const hostOnly = !rawDom.startsWith(".");
        const cDom = rawDom.replace(/^\.+/, "").toLowerCase();
        const exp = typeof c.expires === "number" && Number.isFinite(c.expires) ? c.expires : -1;
        return (
          Boolean(c.name) &&
          cookieAppliesToPortalHost(cDom, hostOnly, cleanDomain) &&
          !(exp >= 0 && exp <= nowSec)
        );
      });

      if (applicableLive.length === 0) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_NO_COOKIES",
          error: `Browser form login for ${cleanDomain} completed without setting any live session cookies.`,
        };
      }

      let cookiesChangedOrAdded = false;
      for (const c of applicableLive) {
        const key = cookieKey({ name: c.name, domain: c.domain, path: c.path || "/" });
        const sig = `${c.value}\0${c.expires}`;
        if (preSnapshot.get(key) !== sig) {
          cookiesChangedOrAdded = true;
          break;
        }
      }

      if (!postLoginMatched) {
        // Without an explicit postLoginSelector, require affirmative evidence that login left the login form
        const $post = cheerio.load(postHtml);
        const hasPasswordInput = $post('input[type="password"]').length > 0;
        let sameLoginPath = false;
        try {
          const u1 = new URL(reauthUrl);
          const u2 = new URL(landedUrl || reauthUrl);
          sameLoginPath = u1.origin === u2.origin && u1.pathname === u2.pathname;
        } catch {
          sameLoginPath = false;
        }
        if (hasPasswordInput || (sameLoginPath && !cookiesChangedOrAdded)) {
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            rotatedCookies: 0,
            latencyMs: 0,
            errorCode: "REAUTH_FAILED",
            error: `Browser form login for ${cleanDomain} remained on the login page without affirmative post-login confirmation.`,
          };
        }
      }

      const cap = await this.captureFromPlaywrightContext(context, cleanDomain, {
        profile: cleanProfile,
        verify: true,
        reauthed: true,
        reconcileDeletions: true,
        baselineCookieKeys: injected.injectedCookieKeys,
      });

      return {
        ok: true,
        domain: cleanDomain,
        profile: cleanProfile,
        method: "vault_reauth",
        rotatedCookies: cap.capturedCount,
        latencyMs: 0,
      };
    } catch (err) {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err), redactions);
      const explicitCode = msg.match(/^([A-Z][A-Z0-9_]+):/)?.[1];
      const code =
        err instanceof HttpTimeoutError || explicitCode === "SESSION_RECOVERY_TIMEOUT"
          ? "SESSION_RECOVERY_TIMEOUT"
          : explicitCode ?? "REAUTH_FAILED";
      return {
        ok: false,
        domain: cleanDomain,
        profile: cleanProfile,
        rotatedCookies: 0,
        latencyMs: 0,
        errorCode: code,
        error: msg,
      };
    } finally {
      ssrfGuard?.dispose();
      if (context) {
        await context.close().catch(() => {});
      }
      await browser.close().catch(() => {});
    }
  }

  /**
   * Layer 4: Creates (or reuses) a non-secret 0600 human handoff record (`ho_...`) storing
   * structured `sessionDomain` & `sessionProfile` metadata, and optionally delivers a zero-secret
   * SSRF-checked webhook notification (Slack/Discord/ntfy/custom JSON).
   */
  async triggerMfaHandoff(
    domain: string,
    opts: {
      profile?: string;
      url: string;
      reason: string;
      webhookUrl?: string;
      webhookFormat?: "slack" | "discord" | "generic";
      allowLocalhost?: boolean;
      offline?: boolean;
      policyCheck?: (url: string, actionKind: "read" | "write") => void;
      deadlineMs?: number;
      timeoutMs?: number;
      startedAt?: number;
      /** When true, reuses an existing unexpired unresolved pending handoff instead of creating duplicates. */
      reuseExisting?: boolean;
    },
  ): Promise<SessionRecoveryResult> {
    const start = opts.startedAt ?? performance.now();
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const allowLocal =
      opts.allowLocalhost ??
      (process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true");

    const existingMeta = this.getStatus(cleanDomain, cleanProfile);
    if (opts.reuseExisting) {
      const reusable = await this.loadReusablePendingHandoff(existingMeta, allowLocal);
      if (reusable) {
        const resumeCommand = this.formatResumeCommand(cleanDomain, cleanProfile, reusable);
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          method: "human_handoff",
          rotatedCookies: 0,
          needsMfa: true,
          handoff: reusable,
          resumeCommand,
          webhookDelivered: false,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "MFA_REQUIRED",
          error: `${reusable.reason} Resume locally with: ${resumeCommand}`,
        };
      }
    }

    // Collect cookie values so nothing sensitive can ever leak into handoff reason or webhook JSON
    let redactionValues: string[] = [];
    try {
      redactionValues = this.selectCookiesForUrl(cleanDomain, opts.url, cleanProfile).redactionValues;
    } catch {
      // ignore if session unreadable
    }
    const safeReason = redactSecrets(opts.reason, redactionValues).slice(0, 300);

    let handoff: HumanHandoffRecord | undefined;
    try {
      handoff = await createHumanHandoff({
        url: opts.url,
        reason: safeReason,
        kind: "login",
        allowLocalhost: allowLocal,
        dir: this.handoffsDir,
        sessionDomain: cleanDomain,
        sessionProfile: cleanProfile,
      });
    } catch {
      // non-fatal if URL cannot create handoff
    }

    if (handoff) {
      this.markStatus(cleanDomain, cleanProfile, "needs_mfa", {
        pendingHandoffId: handoff.id,
        pendingHandoffExpiresAt: handoff.expiresAt,
      });
    }

    const resumeCommand = this.formatResumeCommand(cleanDomain, cleanProfile, handoff);

    let webhookDelivered = false;
    const savedCfg = existingMeta?.config;
    const targetWebhook =
      opts.webhookUrl ??
      savedCfg?.webhookUrl ??
      process.env.WEBRAIL_SESSION_WEBHOOK_URL?.trim();
    const webhookFormat = opts.webhookFormat ?? savedCfg?.webhookFormat ?? "generic";

    const webhookTimeoutMs =
      opts.deadlineMs !== undefined
        ? Math.min(8000, opts.deadlineMs - Date.now())
        : Math.min(8000, opts.timeoutMs ?? 8000);

    if (targetWebhook && !isOfflineMode(opts.offline) && webhookTimeoutMs > 50) {
      try {
        assertSafePublicUrlSync(targetWebhook, { allowLocalhost: allowLocal });
        opts.policyCheck?.(targetWebhook, "write");
        await assertSafePublicUrl(targetWebhook, { allowLocalhost: allowLocal });

        const summaryLine = `[Webrail] Portal "${cleanDomain}" (${cleanProfile}) needs sign-in/MFA. Run: ${resumeCommand}`;
        const nowIso = new Date().toISOString();
        const baseFields = {
          event: "webrail.session.needs_auth",
          domain: cleanDomain,
          profile: cleanProfile,
          reason: safeReason,
          handoffId: handoff?.id,
          resumeCommand,
          expiresAt: handoff?.expiresAt,
          timestamp: nowIso,
        };
        const webhookPayload =
          webhookFormat === "slack"
            ? {
                ...baseFields,
                text: summaryLine,
                blocks: [
                  {
                    type: "section",
                    text: {
                      type: "mrkdwn",
                      text: `*Webrail Session Alert*\nPortal \`${cleanDomain}\` (${cleanProfile}) requires human verification.\nRun: \`${resumeCommand}\``,
                    },
                  },
                ],
              }
            : webhookFormat === "discord"
              ? {
                  ...baseFields,
                  content: summaryLine,
                  embeds: [
                    {
                      title: `Webrail Session Alert: ${cleanDomain}`,
                      description: safeReason,
                      fields: [
                        { name: "Profile", value: cleanProfile, inline: true },
                        { name: "Resume Command", value: `\`${resumeCommand}\``, inline: false },
                      ],
                      timestamp: nowIso,
                    },
                  ],
                }
              : {
                  ...baseFields,
                  text: summaryLine,
                  content: summaryLine,
                };
        const whResp = await executeHttp({
          method: "POST",
          url: targetWebhook,
          headers: { "content-type": "application/json" },
          body: JSON.stringify(webhookPayload),
          impersonate: "none",
          timeoutMs: webhookTimeoutMs,
          maxRedirects: 0,
          enforcePublicHost: !allowLocal,
          offline: isOfflineMode(opts.offline),
          coalesce: false,
          policyCheck: opts.policyCheck,
          actionKind: "write",
        });
        webhookDelivered = whResp.status >= 200 && whResp.status < 300;
      } catch {
        webhookDelivered = false;
      }
    }

    return {
      ok: false,
      domain: cleanDomain,
      profile: cleanProfile,
      method: "human_handoff",
      rotatedCookies: 0,
      needsMfa: true,
      handoff,
      resumeCommand,
      webhookDelivered,
      latencyMs: Math.round(performance.now() - start),
      errorCode: "MFA_REQUIRED",
      error: `${safeReason} Resume locally with: ${resumeCommand}`,
    };
  }
}
