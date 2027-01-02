import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { SIGN_IN_QUESTION, clearWayToForm, goPastNotices, pressPlace, tickAsBefore, type PressOnTheWay, type SignInQuestion } from "./on-the-way-in.js";
import { WEBRAIL } from "../config/own-command.js";
import { loadPage } from "./bounded-dom.js";
import { carriedInAddress, carriedInHeaders, carries, isFieldInAddress, isPartInAddress, standsInPath, unreadableValues } from "./secret-in-flight.js";
import type { Browser, BrowserContext, Dialog, ElementHandle, Frame, Page } from "playwright";
import { normalizeDomain } from "../registry/store.js";
import { isPidAliveForLock, withExclusiveFileLock } from "../config/user-config.js";
import { isPublicSuffix } from "./public-suffix.js";
import {
  isLikelyPaymentCard,
  isOpaqueTokenValue,
  LocalBlindVault,
  redactSecrets,
  SIGN_IN_REF_PREFIX,
} from "../vault/local-vault.js";
import { isKeyError, loadOrCreateKey, type Keychain } from "../vault/key-store.js";
import {
  clampCookieExpiresSec,
  executeHttp,
  MAX_COOKIE_EXPIRES_SEC,
  selectTransientCookieHeader,
  type TransientCookie,
} from "./http-client.js";
import { assertSafePublicUrl, assertSafePublicUrlSync, isLocalhostAllowedByEnv } from "./net-guard.js";
import { assertNetworkAllowed, isOfflineMode, isStateChangingGetUrl } from "./safety-policy.js";
import { classifyHttpResponseFailure } from "./extractor.js";
import { isSameFirstPartySite } from "./public-fetch.js";
import {
  createHumanHandoff,
  noteTold,
  loadHumanHandoff,
  redactUrlForLog,
  type HumanHandoffRecord,
} from "./handoff-store.js";
import { HttpTimeoutError } from "./singleflight.js";
import { isSafeCssSelector } from "../schema/blueprint.js";
import { areCodesOn, codeFromMailbox, wereCodesTurnedOnAfter } from "./mailed-code.js";
import { generateTotp, parseTotpSecretOrUri } from "./totp.js";
import { installPageSsrfGuards } from "./cdp-fallback.js";
import {
  enterLoginField,
  findLoginField,
  frameDocumentUrl,
  hasSentIt,
  loginFieldSelector,
  acceptStaySignedIn,
  asksForName,
  asksPasswordOf,
  choosePasswordWay,
  isNoSignInStart,
  isSignUpAddress,
  hidesTyping,
  isSignUpForm,
  openLoginField,
  clickLabelled,
  submitButtonState,
  submitLoginStep,
  tickStaySignedIn,
  typeLoginField,
  waitForLoginField,
  type LoginFieldKind,
  type SignInFields,
  codeWanted,
  wantsOnlyCode,
} from "./login-form.js";
import {
  authHeadersForUrl,
  hasLiveStoredAuth,
  observeAuthHeaders,
  observedAuthHeaders,
  readEachTab,
  readWebStorage,
  putWebStorage,
  seededTab,
  seedsOf,
  seedWebStorage,
  type StoredAuthHeader,
  type WebStorage,
  WrittenForVisit,
} from "./session-storage.js";
import {
  detectLoginRejection,
  detectSignedOutJson,
  isHtmlResponse,
  isNonAuthCookieName,
  saysWrongPassword,
  visibleTextHash,
} from "./session-evidence.js";
import {
  learnedIntervalMs,
  noteAlive,
  noteEnded,
  noteSignedIn,
  renewAt,
  type SessionLifetime,
} from "./session-lifetime.js";
import { StepsAgain, keptSteps, stepsAfter, tidyLabel, type SignInStep, type WayIn } from "./provider-steps.js";
import { startAddress, reusableUrl, scoreKeepaliveCandidate, startsSignIn, type LoginObservation } from "./login-observer.js";
import { forgetProfileDomain, leaveInProfile } from "./profile-domains.js";
import { isHeldBack, offersSignIn, pressSignInOffer, showsLoginForm, showsPuzzle } from "./live-login-capture.js";
import { clearSignIn, hasSavedBrowserFor, setSignInAside, visitorIsTurnedAway, visitSignedIn, type SignedInVisit } from "./session-browser.js";
import {
  attachPasskeys,
  parsePasskeys,
  passkeyCovers,
  pressPasskeyButton,
  serializePasskeys,
  type AttachedPasskeys,
  type StoredPasskey,
} from "./passkey.js";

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
  /** Session revision that last changed this cookie (used to merge concurrent rotations). */
  rev?: number;
  /** Epoch ms when the request that produced this value was sent. */
  issuedAt?: number;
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
  /** Passkey created for webrail with `webrail login <url> --add-passkey`. */
  passkeyRef?: string;
}

export interface PortalSessionConfig {
  /** Lightweight URL to ping periodically to prevent sliding-window idle timeouts (Layer 2). */
  keepaliveUrl?: string;
  keepaliveMethod?: "GET" | "HEAD" | "POST";
  /** Text that only a signed-in response contains; a keepalive without it counts as signed out. */
  keepaliveExpectText?: string;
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
  /** Page of the app whose own code renews the session when a browser opens it. */
  appUrl?: string;
  /** `browser`: this site is checked by opening it in the saved browser, because direct requests cannot tell. */
  keepaliveVia?: "http" | "browser";
  /** The site ties its cookies to a key inside the saved browser, which then renews them. */
  deviceBound?: boolean;
  /** Button on the sign-in page that starts the company sign-in, e.g. "Continue with Okta". */
  ssoButton?: string;
  /** The button the person pressed for it, or the one that worked last after the site had changed. */
  ssoPress?: WayIn;
  /** Buttons the person pressed on the provider's pages, as hashes only. */
  ssoSteps?: SignInStep[];
  /** The fields the person typed the name and the password into, to find them again. Never what they typed. */
  signInFields?: SignInFields;
  /** Other addresses that belong to the same service, as the person has said. A function of this site may use the sign-in there too. */
  alsoAt?: string[];
  /** Exact hosts the sign-in went through. Nothing is pressed on any other. */
  ssoHosts?: string[];
  /** Account the person chose, by the exact host that offered it. */
  ssoAccounts?: Record<string, string>;
  /** This session belongs to an identity provider and is used only to renew sign-ins of other sites. */
  ssoOnly?: boolean;
  /** A visitor sees something else than a signed-in person when the site is opened in a browser. */
  browserTellsSignIn?: boolean;
  /** Settings that were learned while signing in. Learning again replaces only these. */
  learned?: string[];
}

export interface SessionMetadata {
  domain: string;
  profile: string;
  status: SessionHealthStatus;
  /** Monotonically increasing revision bumped on every persisted write to prevent stale overwrites. */
  revision: number;
  /**
   * Up to which revision the browser of the person has these cookies. What is stored later came with an answer outside of
   * it, and many sites give a new cookie each time and end the sign-in when the old one comes back.
   */
  browserRevision?: number;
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
  /** What was learned about how long the site keeps this account signed in. */
  lifetime?: SessionLifetime;
  /** Last attempt to sign in again before the session ended. */
  lastRenewalTriedAt?: string;
  /** A planned sign-in failed. No other is tried until the next real one, so an account is not locked. */
  renewalStopped?: boolean;
  /**
   * Since when the site answers this session with an error while visitors get the page. It can be down
   * for people who are signed in, or be unable to read the session. Ends with the next proper answer.
   */
  errorsSince?: string;
  /** How often a new sign-in was tried because of that, and when last. */
  errorTries?: number;
  errorTriedAt?: string;
  /** How often in a row the site turned down the saved password or passkey, and when it last did. */
  rejectedSignIns?: number;
  rejectedAt?: string;
  config: PortalSessionConfig;
}

interface EncryptedSessionPayload {
  cookies: StoredSessionCookie[];
  /** localStorage and sessionStorage per origin, for apps that keep their sign-in there. */
  webStorage?: WebStorage;
  /** Auth headers seen on the portal's own requests, reused only for the same origin. */
  authHeaders?: StoredAuthHeader[];
  /** Settings as sealed by an earlier format. Read once, then saved as part of `meta`. */
  config?: PortalSessionConfig;
  /** Persisted recovery failure timestamps (epoch ms) for cross-instance/cross-process cooldown. */
  recoveryFailures?: number[];
  /** Deleted cookie key -> revision, so an older in-flight response cannot bring it back. */
  deletedCookies?: Record<string, number>;
  /** What the keepalive URL returns to an anonymous visitor, to tell a live session from a public page. */
  keepaliveProbe?: KeepaliveProbe;
  /** Addresses that worked while signed in and may serve to check the session. Not tried yet. */
  keepaliveCandidates?: string[];
  /** Key of the hashes in `ssoSteps`. Kept here because this part of the file is encrypted. */
  stepKey?: string;
  /** What leads from the first page of the site to being signed in, beside the form. Encrypted, because a button can name the person. */
  onTheWay?: PressOnTheWay[];
  /** The page after the password at which the last sign-in stopped, until somebody says which button goes on. */
  signInQuestion?: SignInQuestion;
  /** Authenticated copy of the metadata; the plaintext copy on disk is informational only. */
  meta?: SessionMetadata;
}

interface KeepaliveProbe {
  url: string;
  method: string;
  /** `gated`: anonymous visitors are turned away. `differs`: they see other content. `public`: they see the same page. */
  kind: "gated" | "differs" | "public";
  anonymousHash?: string;
  /** Host and path where a visitor ended up. */
  anonymousAt?: string;
  /** Where a living session ended up while visitors were sent to another place. */
  apart?: { own: string; visitor: string };
  checkedAt: number;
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
  /** Where the key is kept on a Mac. Null keeps it in the key file. Default: the login keychain. */
  keychain?: Keychain | null;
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
  recoveryMethod?: "sso_rejump" | "browser_refresh" | "saved_browser" | "vault_reauth";
  /** True when the session was signed in again before it ended. */
  renewed?: boolean;
  handoff?: HumanHandoffRecord;
  webhookDelivered?: boolean;
  stopped?: boolean;
  staleSkipped?: boolean;
  /** False when the request succeeded but the URL cannot prove that the session is still signed in. */
  verified?: boolean;
  /** The saved browser is open in another window, so the check that only it can make was not made. */
  browserBusy?: boolean;
  warning?: string;
  latencyMs: number;
  errorCode?: string;
  error?: string;
}

export interface SessionRecoveryResult {
  ok: boolean;
  domain: string;
  profile: string;
  method?: "sso_rejump" | "browser_refresh" | "saved_browser" | "vault_reauth" | "human_handoff";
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
  /** Current interval per site. It shrinks when a site turns out to sign out sooner. */
  effectiveIntervalsMs: Record<string, number>;
}

/** A window that the person looks at and goes on in. */
interface PersonsWindow {
  context: BrowserContext;
  page: Page;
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
  /** HTTP status that triggered recovery. A 403 is checked against the live session before signing in again. */
  triggerStatus?: number;
  /** Epoch ms when the rejected request was sent; a sign-in completed after it is reused as is. */
  observedAt?: number;
  /** Sign in again while the session still works. Never asks a person and never counts as a failure. */
  proactive?: boolean;
  /** Renew in the browser the person signed in with, where the provider knows them. */
  ownBrowser?: boolean;
  /** The person has signed in this very moment, so what they have given there they have not taken back. */
  justGiven?: boolean;
  /** `createdAt` of the session this work began with. Nothing is saved once that session was deleted. */
  sessionBorn?: string;
  /** No one is waiting, so a request to sign in stays valid for a day and is sent only once. */
  background?: boolean;
  /** Told when the saved browser was needed and is open in another window. */
  onBrowserBusy?: () => void;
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
  /** Origins whose localStorage was imported along with the cookies. */
  storageOriginCount: number;
}

export const MIN_KEEPALIVE_INTERVAL_SECONDS = 10;
export const MAX_KEEPALIVE_INTERVAL_SECONDS = 86_400; // 24 hours

const SAFE_PROFILE_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const DEFAULT_EXPIRY_WARN_MS = 15 * 60 * 1000; // 15 minutes
const DEFAULT_KEEPALIVE_INTERVAL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_KEEPALIVE_INTERVAL_MS = MAX_KEEPALIVE_INTERVAL_SECONDS * 1000;
const CIRCUIT_BREAKER_MAX_FAILURES = 2;
/** Pause after the 2nd, 3rd, 4th, ... consecutive failure, so a rejected password can never lock the account. */
const CIRCUIT_BREAKER_COOLDOWNS_MS = [30, 120, 360, 1440].map((min) => min * 60_000);
/** A failure streak ends on success, or when nothing was attempted for this long. */
const FAILURE_STREAK_TTL_MS = 48 * 60 * 60 * 1000;
const KEEPALIVE_PROBE_TTL_MS = 24 * 60 * 60 * 1000;
/** A page load in a browser costs more than a request, so it is not repeated more often than this. */
const MIN_BROWSER_KEEPALIVE_MS = 10 * 60 * 1000;
/** Pause between attempts to sign in again before the session ends. */
const RENEWAL_RETRY_MS = 30 * 60 * 1000;
const MAX_KEEPALIVE_CANDIDATES = 6;
const MAX_REJECTED_SIGN_INS = 2;
/** Cookies that hold a sign-in, as opposed to preferences or device recognition. */
const SESSION_COOKIE_RE =
  /sess|auth|token|\bsid\b|(?:^|[._-])sid|jwt|login|identity|\.aspnet|phpsessid|jsessionid|access|refresh|remember/i;
/**
 * A visitor as the site sees one: the same browser, and past its check for robots, but not signed in.
 * Without those cookies the answer can be that check, which says nothing about a sign-in.
 */
function asVisitor<T extends { cookieHeader?: string; cookieJar: Array<{ name: string; httpOnly?: boolean }>; signedInBrowser?: unknown }>(
  sel: T,
  /**
   * Also with the person's settings, such as language and currency. They change a page as well, and that
   * must not look like a sign-in. A sign-in hidden under another name stays in, which only costs a proof.
   */
  withSettings = false,
) {
  const kept = sel.cookieJar.filter((c) =>
    withSettings ? !c.httpOnly && !isSessionCookie(c.name) && !namesUser(c.name) : isNonAuthCookieName(c.name),
  );
  const names = new Set(kept.map((c) => c.name));
  const header = (sel.cookieHeader ?? "").split("; ").filter((c) => names.has(c.split("=")[0] ?? "")).join("; ");
  return {
    ...(header ? { ephemeralCookieHeader: header } : {}),
    initialCookieJar: kept as T["cookieJar"],
    signedInBrowser: sel.signedInBrowser as T["signedInBrowser"],
  };
}

/** Where an address leads, without its parameters. */
const placeOf = (address: string): string => {
  const { host, pathname } = new URL(address);
  return `${host}${pathname.replace(/\/+$/, "")}`.toLowerCase();
};

const isSessionCookie = (name: string) => SESSION_COOKIE_RE.test(name) && !/device|trust|remember|known/i.test(name);
const namesUser = (name: string) => /(?:^|[_.-])(?:users?|uid|member|account)(?:[_.-]|$)/i.test(name) && !/device|trust|remember|known/i.test(name);
/** A 403 this soon after a successful sign-in means missing permission, not an expired session. */
const FORBIDDEN_AFTER_REAUTH_MS = 10 * 60 * 1000;
const RECOVERY_LEASE_STALE_MS = 3 * 60 * 1000;
const MAX_COOKIE_TOMBSTONES = 100;
/** What is learned about the way somebody signs in. */
const SIGN_IN_WAY = ["ssoParentDomain", "ssoRefreshUrl", "ssoButton", "ssoPress", "ssoSteps", "ssoHosts", "ssoAccounts", "signInFields"] as const;
/** Failures no retry can fix: alert on the first one instead of waiting for a second. */
const NON_RETRYABLE_REAUTH_CODES = new Set([
  "VAULT_SECRET_MISSING",
  "VAULT_HOST_BLOCKED",
  "INVALID_TOTP_SECRET",
  "INVALID_TOTP_PARAM",
]);

function recoveryCooldownMs(failureCount: number): number {
  if (failureCount < CIRCUIT_BREAKER_MAX_FAILURES) return 0;
  const idx = Math.min(
    failureCount - CIRCUIT_BREAKER_MAX_FAILURES,
    CIRCUIT_BREAKER_COOLDOWNS_MS.length - 1,
  );
  return CIRCUIT_BREAKER_COOLDOWNS_MS[idx]!;
}

function pruneFailures(failures: number[] | undefined, now: number): number[] {
  return (failures ?? []).filter(
    (ts) => Number.isFinite(ts) && ts <= now && now - ts <= FAILURE_STREAK_TTL_MS,
  );
}
const MAX_IMPORT_STATE_BYTES = 5 * 1024 * 1024; // 5 MiB
/** Going back through an identity provider takes several pages in a browser. */
const DEFAULT_RECOVERY_TIMEOUT_MS = 75_000;
const DEFAULT_KEEPALIVE_TIMEOUT_MS = 12_000;
const MAX_STATIC_SSO_HOPS = 16;

const DEFAULT_FINGERPRINT: PinnedDeviceFingerprint = {
  userAgent:
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
  viewport: { width: 1280, height: 860 },
  locale: "en-US",
};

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

function isSameSite(a: string, b: string): boolean {
  return isSameFirstPartySite(a.replace(/^\.+/, ""), b.replace(/^\.+/, ""));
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
  if (isPublicSuffix(cd)) {
    return false;
  }
  if (cd === ph) return true;
  if (ph.endsWith(`.${cd}`)) return true;
  if (allowSubdomains && cd.endsWith(`.${ph}`)) return true;
  return false;
}

/** Copy of session metadata that is safe to print: webhook URLs carry a secret in their path. */
export function maskSessionMetadata<T extends { config: PortalSessionConfig }>(meta: T): T {
  if (meta.config?.ssoAccounts) {
    const hidden = Object.entries(meta.config.ssoAccounts).map(([host, mail]) => [host, /@/.test(mail) ? mail.replace(/^(.).*(?=@)/, "$1***") : `${mail.slice(0, 1)}***`]);
    meta = { ...meta, config: { ...meta.config, ssoAccounts: Object.fromEntries(hidden) as Record<string, string> } };
  }
  if (!meta.config?.webhookUrl) return meta;
  let masked = "[configured]";
  try {
    masked = `${new URL(meta.config.webhookUrl).origin}/[REDACTED]`;
  } catch {
    // keep generic marker
  }
  return { ...meta, config: { ...meta.config, webhookUrl: masked } };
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

/** A cookie of a browser as the store keeps it. */
function asStored(c: Awaited<ReturnType<BrowserContext["cookies"]>>[number]): StoredSessionCookie {
  return {
    name: c.name.trim(),
    value: typeof c.value === "string" ? c.value : "",
    domain: c.domain.trim().replace(/^\.+/, "").toLowerCase(),
    hostOnly: !c.domain.trim().startsWith("."),
    path: typeof c.path === "string" && c.path.startsWith("/") ? c.path : "/",
    expires: typeof c.expires === "number" && Number.isFinite(c.expires) ? clampCookieExpiresSec(c.expires) : -1,
    httpOnly: Boolean(c.httpOnly),
    secure: Boolean(c.secure),
    sameSite: c.sameSite === "Strict" || c.sameSite === "None" ? c.sameSite : "Lax",
  };
}

export function cookieKey(c: Pick<StoredSessionCookie, "name" | "domain" | "path">): string {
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

function mergeAuthHeaders(
  stored: StoredAuthHeader[] | undefined,
  incoming: StoredAuthHeader[],
): StoredAuthHeader[] {
  const byKey = new Map<string, StoredAuthHeader>();
  for (const h of [...(stored ?? []), ...incoming]) {
    const key = `${h.origin}\0${h.name}`;
    const prev = byKey.get(key);
    if (!prev || h.capturedAt >= prev.capturedAt) byKey.set(key, h);
  }
  return Array.from(byKey.values());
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
  state: Pick<EncryptedSessionPayload, "cookies" | "webStorage" | "authHeaders">,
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
  const { cookies } = state;
  const storedAuth = hasLiveStoredAuth(state);
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const live = cookies.filter((c) => !isCookieExpired(c, nowSec));
  // Load-balancer and analytics cookies say nothing about whether the user is signed in.
  const authCookies = cookies.filter((c) => !isNonAuthCookieName(c.name));
  const liveAuth = authCookies.filter((c) => !isCookieExpired(c, nowSec));
  const finiteExpiries = liveAuth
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
  if (authCookies.length === 0 && !storedAuth.present) {
    return {
      status: "empty",
      liveCookieCount: live.length,
      pendingHandoffId: activePendingId,
      pendingHandoffExpiresAt: activePendingExp,
    };
  }
  if (liveAuth.length === 0 && !storedAuth.live) {
    return {
      status: "expired",
      liveCookieCount: live.length,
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
    const $ = loadPage(sample);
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
      )
        // An invisible check asks nothing of a person; it is on many pages behind a sign-in too.
        .not('[data-size="invisible"], [src*="size=invisible"], [src*="checkbox-invisible"], [src*="/bframe"]').length > 0;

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


function signInSecretRefs(domain: string, profile: string) {
  const base = `${SIGN_IN_REF_PREFIX}${domain.replace(/[^a-z0-9.-]/g, "_")}.${profile}`;
  return { usernameRef: `${base}.username`, passwordRef: `${base}.password`, passkeyRef: `${base}.passkey` };
}

/** A POST can change something on the portal, so a project policy judges it as a write. */
function keepaliveActionKind(config: PortalSessionConfig): "read" | "write" {
  return config.keepaliveMethod === "POST" ? "write" : "read";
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

/** So long after the press a permission counts as given just now. People look around in the window for a moment before they close it. */
const JUST_GIVEN_MS = 5 * 60_000;

/** Takes the lent sign-in home when the browser is about to close. `onTheWay`: before its pages close, for some of it goes with them. */
export type LentSignIn = (() => Promise<void>) & { onTheWay: () => Promise<void>; /** What a tab has to run at its first page of each address, so that it has the newest sign-in as well. */ newTab: () => Promise<Record<string, string> | undefined> };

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
  private readonly keychain?: Keychain | null;
  private readonly vault: LocalBlindVault;
  private readonly handoffsDir?: string;
  /** An agent was shown that the person has to come. */
  readonly noteTold = (id: string): void => noteTold(id, this.handoffsDir);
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
    this.keychain = opts.keychain;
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

  private ensureEncryptionKey(): string {
    if (this.passphraseOverride && this.passphraseOverride.trim().length > 0) {
      return this.passphraseOverride;
    }
    const keyDir = path.dirname(this.keyPath);
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    assertSafeNotSymlink(keyDir);

    assertSafeNotSymlink(`${this.keyPath}.lock`);
    return loadOrCreateKey({
      name: "sessions",
      keyPath: this.keyPath,
      keychain: this.keychain,
      readFile: () => this.readExistingKeyFile(),
      writeFile: (content) => writeAtomicSecureFile(this.keyPath, content),
      hasData: () => fs.readdirSync(this.sessionsDir).some((file) => file.endsWith(".enc.json")),
    });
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
    const { config: _earlierFormat, ...current } = payload;
    const plaintext = Buffer.from(JSON.stringify({ ...current, meta: metadata }), "utf-8");
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      version: 1,
      saltHex: salt,
      ivHex: iv.toString("hex"),
      tagHex: tag.toString("hex"),
      ciphertextHex: ciphertext.toString("hex"),
      // The plaintext copy is only a label for humans. Webhook and login URLs stay encrypted, and
      // every read uses the authenticated copy, so editing this file cannot redirect a login.
      metadata: { ...metadata, config: {} },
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
    parsed.metadata = this.authenticatedMetadata(parsed, domain, profile);
    if (typeof parsed.metadata.revision !== "number" || !Number.isFinite(parsed.metadata.revision)) {
      parsed.metadata = { ...parsed.metadata, revision: 1 };
    }
    return parsed;
  }

  /**
   * Metadata from inside the ciphertext, so editing the file cannot redirect a login. Files saved by
   * an earlier version sealed only the settings, or nothing; they are upgraded on the next save.
   */
  private authenticatedMetadata(file: StoredSessionFile, domain: string, profile: string): SessionMetadata {
    const payload = this.decryptPayload(file, normalizePortalDomain(domain), sanitizeProfileName(profile));
    return payload.meta ?? { ...file.metadata, config: payload.config ?? file.metadata.config ?? {} };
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
  /** `needsKey`: a key that cannot be read is an error, for whoever would else be told that nothing is saved. */
  list(opts: { needsKey?: boolean } = {}): SessionMetadata[] {
    if (!fs.existsSync(this.sessionsDir)) return [];
    assertSafeNotSymlink(this.sessionsDir);
    const results: SessionMetadata[] = [];
    for (const name of fs.readdirSync(this.sessionsDir)) {
      if (!name.endsWith(".enc.json")) continue;
      const fp = path.join(this.sessionsDir, name);
      try {
        const lst = fs.lstatSync(fp);
        if (lst.isSymbolicLink() || !lst.isFile()) continue;
        const onDisk = JSON.parse(fs.readFileSync(fp, "utf-8")) as StoredSessionFile;
        if (!onDisk || onDisk.version !== 1 || !onDisk.metadata) continue;
        const expectedPath = this.sessionFilePath(onDisk.metadata.domain, onDisk.metadata.profile);
        if (path.resolve(fp) !== expectedPath) continue;
        const { domain: fileDomain, profile: fileProfile } = onDisk.metadata;
        const payload = this.decryptPayload(onDisk, fileDomain, fileProfile);
        const parsed = { ...onDisk, metadata: this.authenticatedMetadata(onDisk, fileDomain, fileProfile) };
        const health = computeSessionHealth(
          payload,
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
      } catch (err) {
        if (opts.needsKey && isKeyError(err)) throw err;
        // skip unreadable or corrupt file
      }
    }
    return results.sort((a, b) => a.domain.localeCompare(b.domain));
  }

  /** What signs this person in, out of all saved sign-ins: to hide it in what others get to see, and for nothing else. */
  signInValues(): string[] {
    const values = new Set<string>();
    const collect = (v: unknown): void => {
      if (v !== null && typeof v === "object") return Object.values(v).forEach(collect);
      if (typeof v !== "string") return;
      if (/^\s*[[{]/.test(v)) {
        try { return collect(JSON.parse(v)); } catch { /* It only looks like it. */ }
      }
      for (const part of v.split(/\s+/)) {
        // Nobody is signed in by an address, and whoever repairs something has to see it. What stands in it can be a secret.
        if (/^https?:\/\//i.test(part) && URL.canParse(part)) {
          const { username, password, pathname, searchParams, hash } = new URL(part);
          collect([...pathname.split("/"), ...searchParams.keys(), ...searchParams.values(), ...hash.split(/[#?&=/]/)]);
          // Behind the address and before it a short one can be a secret as well. It is hidden there, and not wherever it stands.
          for (const [name, one] of searchParams) if (one.length >= 4 && !isOpaqueTokenValue(one)) values.add(`${name}=${one}`);
          if (password) values.add(`${username}:${password}@`);
        } else if (isOpaqueTokenValue(part)) values.add(part);
      }
    };
    for (const { domain, profile } of this.list()) {
      const file = this.readRawFile(domain, profile);
      const payload = file && this.decryptPayload(file, domain, profile);
      if (payload) collect([payload.cookies.map((c) => c.value), payload.webStorage, payload.authHeaders?.map((h) => h.value)]);
    }
    return [...values];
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
      payload,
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
   * Picks the saved session to use for a host: its own, or the same-site session whose sign-in also
   * covers it (a login to app.example.com also signs in files.example.com). Returns null when none does.
   */
  resolveSessionDomain(domain: string, profile = "default"): string | null {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const own = this.getStatus(cleanDomain, cleanProfile);
    if (own && !own.config.ssoOnly && (own.cookieCount > 0 || own.status === "active" || own.config.reauthUrl || own.config.ssoParentDomain)) {
      return cleanDomain;
    }
    if (!fs.existsSync(this.sessionsDir)) return null;
    const suffix = `__${cleanProfile}.enc.json`;
    let best: { domain: string; score: number } | null = null;
    for (const name of fs.readdirSync(this.sessionsDir)) {
      if (!name.endsWith(suffix)) continue;
      const candidate = name.slice(0, -suffix.length);
      if (!isSameSite(candidate, cleanDomain)) continue;
      try {
        if (this.getStatus(candidate, cleanProfile)?.config.ssoOnly) continue;
        const sel = this.selectCookiesForUrl(candidate, `https://${cleanDomain}/`, cleanProfile, "look");
        const cookies = sel.cookieJar.filter(
          (c) =>
            !isNonAuthCookieName(c.name) &&
            cookieAppliesToPortalHost(c.domain ?? c.host, !c.domain, cleanDomain, {
              includeSubdomains: false,
            }),
        ).length;
        const score = cookies * 2 + Object.keys(sel.authHeaders).length * 2 + (cleanDomain.endsWith(`.${candidate}`) ? 1 : 0);
        if (score >= 2 && (!best || score > best.score)) best = { domain: candidate, score };
      } catch {
        // unreadable session file
      }
    }
    return best?.domain ?? (own && !own.config.ssoOnly ? cleanDomain : null);
  }

  /** Forgets failures kept in memory for this process. For tests that skip ahead in time. */
  static forgetRecentFailures(): void {
    SHARED_FAILURE_HISTORY.clear();
  }

  /** Deletes every saved portal session (all domains and profiles). Returns how many were removed. */
  deleteAll(): number {
    if (!fs.existsSync(this.sessionsDir)) return 0;
    assertSafeNotSymlink(this.sessionsDir);
    let removed = 0;
    for (const name of fs.readdirSync(this.sessionsDir)) {
      const m = /^(.+)__([a-zA-Z0-9_-]{1,48})\.enc\.json(?:\.lent)?$/.exec(name);
      // Deleting by file name also removes sessions that can no longer be decrypted, and a note without its session.
      if (m && this.delete(m[1]!, m[2]!)) removed++;
    }
    return removed;
  }

  /**
   * Saves or updates a portal's session survival configuration (keepalive, SSO parent, Vault+TOTP reauth, webhook).
   */
  configure(
    domain: string,
    configPatch: PortalSessionConfig,
    profile = "default",
    /** Change only this session; throws SESSION_DELETED when it is gone. */
    sessionBorn?: string,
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
      isLocalhostAllowedByEnv();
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
      if (sessionBorn !== undefined && existing?.metadata.createdAt !== sessionBorn) {
        throw new Error(`SESSION_DELETED: ${cleanDomain} was signed out meanwhile, so nothing was saved.`);
      }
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
        payload,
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
        browserRevision: existing?.metadata.browserRevision,
        lastKeepaliveAt: existing?.metadata.lastKeepaliveAt,
        lastReauthAt: existing?.metadata.lastReauthAt,
        earliestExpiryAt: health.earliestExpiryAt,
        latestExpiryAt: health.latestExpiryAt,
        pendingHandoffId: health.pendingHandoffId,
        pendingHandoffExpiresAt: health.pendingHandoffExpiresAt,
        cooldownUntil: existing?.metadata.cooldownUntil,
        lifetime: existing?.metadata.lifetime,
        lastRenewalTriedAt: existing?.metadata.lastRenewalTriedAt,
        renewalStopped: existing?.metadata.renewalStopped,
        rejectedSignIns: existing?.metadata.rejectedSignIns,
        rejectedAt: existing?.metadata.rejectedAt,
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
      observedAt?: number;
      webStorage?: WebStorage;
      authHeaders?: StoredAuthHeader[];
      allowCreate?: true;
      reconcileDeletions?: boolean;
      reconcileScopeDomains?: string[];
      reconcileIncludeSubdomains?: boolean;
      baselineCookieKeys?: string[];
      hasAsked?: boolean;
      ownBrowser?: boolean;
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
      observedAt?: number;
      webStorage?: WebStorage;
      authHeaders?: StoredAuthHeader[];
      allowCreate: false;
      sessionBorn?: string;
      reconcileDeletions?: boolean;
      reconcileScopeDomains?: string[];
      reconcileIncludeSubdomains?: boolean;
      baselineCookieKeys?: string[];
      hasAsked?: boolean;
      ownBrowser?: boolean;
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
      observedAt?: number;
      webStorage?: WebStorage;
      authHeaders?: StoredAuthHeader[];
      allowCreate?: boolean;
      sessionBorn?: string;
      reconcileDeletions?: boolean;
      reconcileScopeDomains?: string[];
      reconcileIncludeSubdomains?: boolean;
      baselineCookieKeys?: string[];
      hasAsked?: boolean;
      ownBrowser?: boolean;
    } = {},
  ): CookieUpsertNullableResult {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    return this.withSessionLock(cleanDomain, cleanProfile, () => {
      const existing = this.readRawFile(cleanDomain, cleanProfile);
      const replaced = opts.sessionBorn !== undefined && existing?.metadata.createdAt !== opts.sessionBorn;
      if (replaced || (!existing && opts.allowCreate === false)) {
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

      // Another request may have written since this one read the session. Merge cookie by cookie:
      // keep a stored value only when it came from a request sent after this one.
      const observedRev = opts.expectedRevision;
      const isStale =
        Boolean(existing) && observedRev !== undefined && existingRevision > observedRev;
      const storedByKey = new Map(payload.cookies.map((c) => [cookieKey(c), c] as const));
      const tombstones: Record<string, number> = { ...(payload.deletedCookies ?? {}) };
      const storedIsNewer = (key: string): boolean => {
        if (!isStale) return false;
        const stored = storedByKey.get(key);
        if (!stored) return (tombstones[key] ?? 0) > observedRev!;
        if ((stored.rev ?? 0) <= observedRev!) return false;
        return !(
          opts.observedAt !== undefined &&
          stored.issuedAt !== undefined &&
          // In the same millisecond the stored value wins: it was saved after this request began.
          opts.observedAt > stored.issuedAt
        );
      };
      const issuedAt = opts.observedAt ?? Date.now();
      const nextRevision = existingRevision + 1;
      let conflictCount = 0;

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
        const prev = map.get(key);
        if (isCookieExpired(normalizedCookie, nowSec)) {
          if (prev && storedIsNewer(key)) {
            conflictCount++;
            continue;
          }
          if (map.delete(key)) {
            deletedCount++;
            tombstones[key] = nextRevision;
          }
          continue;
        }
        receivedLiveCount++;
        seenIncomingLiveKeys.add(key);
        if (prev && cookiesEqual(prev, normalizedCookie)) continue;
        if (storedIsNewer(key)) {
          conflictCount++;
          continue;
        }
        if (!prev) {
          insertedCount++;
        } else {
          updatedCount++;
        }
        delete tombstones[key];
        map.set(key, { ...normalizedCookie, rev: nextRevision, issuedAt });
      }

      // M8: Deletion reconciliation for authoritative browser snapshots
      if (opts.reconcileDeletions) {
        if (opts.baselineCookieKeys && opts.baselineCookieKeys.length > 0) {
          for (const baseKey of opts.baselineCookieKeys) {
            if (seenIncomingLiveKeys.has(baseKey) || !map.has(baseKey)) continue;
            if (storedIsNewer(baseKey)) continue;
            map.delete(baseKey);
            tombstones[baseKey] = nextRevision;
            deletedCount++;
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
            if (inScope && !storedIsNewer(k) && map.delete(k)) {
              tombstones[k] = nextRevision;
              deletedCount++;
            }
          }
        }
      }

      // The browser throws away the proof of a bound sign-in when it ends. That one is missing has to be known until there is a
      // new one, or the rest would be sent without it (selectCookiesForUrl). A cookie of another name may be the new one.
      if (payload.meta?.config.deviceBound && !opts.reauthed && !opts.hasAsked && ![...map].some(([key, c]) => c.httpOnly && !storedByKey.has(key))) {
        for (const [key, c] of storedByKey) if (c.httpOnly && !map.has(key) && isCookieExpired(c, nowSec) && !isCookieExpired(c, nowSec - 7 * 86_400)) map.set(key, c);
      }

      if (
        existing &&
        isStale &&
        insertedCount + updatedCount + deletedCount === 0 &&
        !opts.authHeaders?.length &&
        (conflictCount > 0 || receivedLiveCount === 0)
      ) {
        const existingHealth = computeSessionHealth(
          payload,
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

      const nextCookies = Array.from(map.values());
      const isVerifiedTransition = Boolean(opts.verified || opts.reauthed);
      const shouldClearPending = Boolean(opts.clearPendingHandoff || isVerifiedTransition);
      const nextPayload: EncryptedSessionPayload = {
        ...payload,
        cookies: nextCookies,
        deletedCookies: Object.fromEntries(
          Object.entries(tombstones)
            .sort((a, b) => b[1] - a[1])
            .slice(0, MAX_COOKIE_TOMBSTONES),
        ),
        ...(isVerifiedTransition ? { recoveryFailures: [] } : {}),
        ...(opts.webStorage && !isStale
          ? { webStorage: { ...(payload.webStorage ?? {}), ...opts.webStorage } }
          : {}),
        ...(opts.authHeaders?.length
          ? { authHeaders: mergeAuthHeaders(payload.authHeaders, opts.authHeaders) }
          : {}),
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
        nextPayload,
        prevStatus,
        config,
        pendingId,
        pendingExp,
      );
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
        // What somebody else has stored meanwhile, the browser does not have yet. A sign-in that was made elsewhere it has not seen at all.
        browserRevision: opts.ownBrowser ? (isStale ? Math.max(observedRev!, existing?.metadata.browserRevision ?? 0) : nextRevision) : existing ? existing.metadata.browserRevision : 0,
        lastKeepaliveAt: opts.keepalive ? nowIso : existing?.metadata.lastKeepaliveAt,
        lastReauthAt: opts.reauthed ? nowIso : existing?.metadata.lastReauthAt,
        earliestExpiryAt: health.earliestExpiryAt,
        latestExpiryAt: health.latestExpiryAt,
        pendingHandoffId: health.pendingHandoffId,
        pendingHandoffExpiresAt: health.pendingHandoffExpiresAt,
        cooldownUntil: isVerifiedTransition ? undefined : existing?.metadata.cooldownUntil,
        lifetime:
          opts.reauthed || (isVerifiedTransition && !existing)
            ? noteSignedIn(existing?.metadata.lifetime)
            : isVerifiedTransition && opts.keepalive
              ? noteAlive(existing?.metadata.lifetime)
              : existing?.metadata.lifetime,
        lastRenewalTriedAt: existing?.metadata.lastRenewalTriedAt,
        renewalStopped: opts.reauthed ? undefined : existing?.metadata.renewalStopped,
        ...(opts.reauthed
          ? {}
          : { rejectedSignIns: existing?.metadata.rejectedSignIns, rejectedAt: existing?.metadata.rejectedAt }),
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
      /** A person has just signed in. */
      signedIn?: boolean;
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
        payload,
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
        errorsSince: undefined,
        errorTries: undefined,
        errorTriedAt: undefined,
        lifetime:
          opts.reauthed || opts.signedIn
            ? noteSignedIn(existing.metadata.lifetime)
            : opts.keepalive
              ? noteAlive(existing.metadata.lifetime)
              : // An action can work without signing in, so its success says nothing about the session.
                existing.metadata.lifetime,
        ...(opts.reauthed || opts.signedIn
          ? { renewalStopped: undefined, rejectedSignIns: undefined, rejectedAt: undefined }
          : {}),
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
      /** Epoch ms when the request that returned these cookies was sent. */
      observedAt?: number;
      allowCreate?: boolean;
      sessionBorn?: string;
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
    // Nothing of a bound sign-in was sent then, so the site has answered a visitor. That answer says nothing about the person.
    const kept = converted.length > 0 ? this.readRawFile(cleanDomain, cleanProfile) : null;
    if (converted.length === 0 || (kept && this.proofHasEnded(this.decryptPayload(kept, cleanDomain, cleanProfile)))) {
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
      observedAt: opts.observedAt,
    };
    const res =
      opts.allowCreate === false || opts.sessionBorn !== undefined
        ? this.upsertCookies(cleanDomain, converted, {
            ...commonOpts,
            allowCreate: false,
            ...(opts.sessionBorn !== undefined ? { sessionBorn: opts.sessionBorn } : {}),
          })
        : this.upsertCookies(cleanDomain, converted, { ...commonOpts, allowCreate: true });
    return {
      ...res,
      rotatedCount: res.insertedCount + res.updatedCount,
    };
  }

  private proofHasEnded(payload: EncryptedSessionPayload, nowSec = Math.floor(Date.now() / 1000)): boolean {
    return payload.meta?.config.deviceBound === true && payload.cookies.some((c) => c.httpOnly && isCookieExpired(c, nowSec + 5));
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
    /** `sso`: read a sign-in that is kept only to renew other sites. Never set it for an agent's request. `look`: only to know whose it is, and nothing is sent. */
    use: "site" | "sso" | "look" = "site",
  ): {
    cookieHeader?: string;
    cookieJar: TransientCookie[];
    /** Auth headers this session holds for the target origin. Strip them on cross-origin redirects. */
    authHeaders: Record<string, string>;
    /** Browser the person signed in with; set only when this request carries that sign-in. */
    signedInBrowser?: { userAgent: string; locale: string };
    redactionValues: string[];
    revision: number;
    sessionExisted: boolean;
  } {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file || (file.metadata.config.ssoOnly && use !== "sso")) {
      return {
        cookieJar: [],
        authHeaders: {},
        redactionValues: [],
        revision: 0,
        sessionExisted: false,
      };
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(targetUrl);
    } catch {
      return {
        cookieJar: [],
        authHeaders: {},
        redactionValues: [],
        revision: file.metadata.revision ?? 1,
        sessionExisted: true,
      };
    }

    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    const nowSec = Math.floor(Date.now() / 1000);
    // The proof beside a bound sign-in is over. Sent without it, the site would take the sign-in for stolen and end it, also in
    // the browser where it belongs. Asked without any, it only says that somebody has to sign in, and that browser is opened.
    if (use !== "look" && this.proofHasEnded(payload)) {
      return { cookieJar: [], authHeaders: {}, redactionValues: payload.cookies.map((c) => c.value).filter((v) => v.length >= 4), revision: file.metadata.revision ?? 1, sessionExisted: true };
    }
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

    const authHeaders = authHeadersForUrl(targetUrl, payload, {
      hasAuthCookie: selectedEntries.some((e) => !isNonAuthCookieName(e.cookie.name)),
      sameSite: isSameSite,
    });
    for (const value of Object.values(authHeaders)) {
      redactions.add(value);
      redactions.add(value.replace(/^\s*\w+\s+/, ""));
    }

    const fp = file.metadata.config.fingerprint;
    const usesSignIn =
      Object.keys(authHeaders).length > 0 || selectedEntries.some((e) => !isNonAuthCookieName(e.cookie.name));
    return {
      authHeaders,
      ...(fp && usesSignIn && file.metadata.config.learned?.includes("fingerprint")
        ? { signedInBrowser: { userAgent: fp.userAgent, locale: fp.locale } }
        : {}),
      cookieHeader:
        selectedEntries.length > 0
          ? selectedEntries.map((e) => `${e.cookie.name}=${e.cookie.value}`).join("; ")
          : undefined,
      cookieJar: jar,
      // A cookie can hold the name of the site itself. Hiding that makes a message unreadable.
      redactionValues: Array.from(redactions).filter((v) => v.length >= 8 || !cleanDomain.includes(v.toLowerCase())),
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
    context: Pick<BrowserContext, "cookies"> & Partial<Pick<BrowserContext, "pages">>,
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
      sessionBorn?: string;
      /** The browser has just asked the site for a page. It renews a proof before it does, so what is not there now was none. */
      hasAsked?: boolean;
      /** What this browser and the store have agreed on, by cookie. Then only what differs from it is taken home. */
      agreed?: Map<string, string>;
      /** This is the browser in which the person signed in, and not another one with copies of the cookies. */
      ownBrowser?: boolean;
      /** The site has been visited with them just now, so nobody else needs to do that for a while. */
      keepalive?: boolean;
    } = {},
  ): Promise<{
    metadata: SessionMetadata;
    capturedCount: number;
    deletedCount: number;
    liveCookieCount: number;
    /** False when only analytics or load balancer cookies were found, so nobody has signed in yet. */
    signedIn: boolean;
    /** Somebody else has stored something since `expectedRevision`, and this browser does not have that yet. */
    isBehind: boolean;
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
      // Sibling hosts of the same site (files.example.com next to app.example.com) belong to the
      // same sign-in. Each cookie is still only ever sent to the hosts it was issued for.
      const ok = allowedDomains.some(
        (d) =>
          cookieAppliesToPortalHost(cDom, hostOnly, d, {
            includeSubdomains: opts.includeSubdomains,
          }) ||
          (opts.includeSubdomains !== false && isSameSite(cDom, d) && !isPublicSuffix(cDom)),
      );
      // What this browser was given with the sign-in belongs to it, also where it stands at another site.
      if (!ok && !opts.agreed?.has(cookieKey(asStored(c)))) continue;
      const exp =
        typeof c.expires === "number" && Number.isFinite(c.expires)
          ? clampCookieExpiresSec(c.expires)
          : -1;
      if (exp >= 0 && exp <= nowSec) continue;
      matched.push(asStored(c));
    }
    const { agreed } = opts;
    const mine = new Set(matched.map(cookieKey));
    const gone = agreed ? [...agreed.keys()].filter((key) => !mine.has(key)) : undefined;
    const changed = agreed ? matched.filter((c) => agreed.get(cookieKey(c)) !== c.value) : matched;
    const accepts = (host: string) => allowedDomains.some((d) => isSameSite(host, d));
    const webStorage =
      typeof context.pages === "function"
        ? await readWebStorage(context.pages(), accepts).catch(() => ({}) as WebStorage)
        : {};
    const authHeaders = observedAuthHeaders(context).filter((h) => accepts(new URL(h.origin).hostname));
    const holdsSignIn =
      matched.some((c) => !isNonAuthCookieName(c.name)) ||
      hasLiveStoredAuth({ webStorage, authHeaders }).live;
    const shouldVerify = Boolean(opts.verify && holdsSignIn);
    const saved = {
      ...(Object.keys(webStorage).length > 0 ? { webStorage } : {}),
      ...(authHeaders.length > 0 ? { authHeaders } : {}),
      profile: cleanProfile,
      verified: shouldVerify,
      reauthed: Boolean(opts.reauthed && holdsSignIn),
      clearPendingHandoff: shouldVerify,
      reconcileDeletions: gone ? gone.length > 0 : opts.reconcileDeletions !== false,
      reconcileScopeDomains: allowedDomains,
      reconcileIncludeSubdomains: opts.includeSubdomains,
      baselineCookieKeys: gone ?? opts.baselineCookieKeys,
      expectedRevision: opts.expectedRevision,
      ...(opts.hasAsked ? { hasAsked: true } : {}),
      ...(opts.ownBrowser ? { ownBrowser: true } : {}),
      ...(opts.keepalive && holdsSignIn ? { keepalive: true } : {}),
    };
    const res =
      opts.sessionBorn === undefined
        ? this.upsertCookies(cleanDomain, changed, saved)
        : this.upsertCookies(cleanDomain, changed, { ...saved, allowCreate: false, sessionBorn: opts.sessionBorn });
    if (!res.metadata) throw new Error(`SESSION_DELETED: ${cleanDomain} was signed out meanwhile, so nothing was saved.`);
    for (const c of changed) agreed?.set(cookieKey(c), c.value);
    for (const key of gone ?? []) agreed?.delete(key);
    return {
      metadata: res.metadata,
      capturedCount: matched.length,
      deletedCount: res.deletedCount,
      liveCookieCount: res.liveCookieCount,
      signedIn: holdsSignIn,
      isBehind: opts.expectedRevision !== undefined && (res.staleSkipped || res.revision > opts.expectedRevision + 1),
    };
  }

  /**
   * Layer 1 Playwright Bridge: injects live unexpired encrypted cookies into a Playwright `BrowserContext`.
   */
  async injectIntoPlaywrightContext(
    context: Pick<BrowserContext, "addCookies"> &
      Partial<Pick<BrowserContext, "addInitScript" | "pages" | "on">>,
    domain: string,
    profile = "default",
    opts: {
      /** Read a sign-in that is kept only to renew other sites. Never set it for an agent's request. */
      use?: "site" | "sso";
      /** Which stored cookies to load (default: all that are live). */
      include?: (cookie: StoredSessionCookie) => boolean;
      /** Only cookies, and nothing of what pages keep for themselves. */
      isCookiesOnly?: boolean;
      /** Somebody has asked for this sign-in in a browser that is open: what it finds there of an older one is replaced. */
      inPlace?: boolean;
    } = {},
  ): Promise<{ injectedCount: number; injectedCookieKeys: string[]; revision: number; notCopied?: string }> {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file || (file.metadata.config.ssoOnly && opts.use !== "sso")) {
      return { injectedCount: 0, injectedCookieKeys: [], revision: 0 };
    }
    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    const nowSec = Math.floor(Date.now() / 1000);
    if (opts.inPlace && file.metadata.config.deviceBound) {
      return { injectedCount: 0, injectedCookieKeys: [], revision: file.metadata.revision ?? 1, notCopied: `${cleanDomain} ties a sign-in to the browser it was made in. In another browser it would end within the hour, here and there, so it was left alone. Run this in the browser of webrail.` };
    }
    // `include` is how the browser of webrail itself is given what it lacks. Everybody else would send the sign-in without its proof.
    if (!opts.include && this.proofHasEnded(payload)) return { injectedCount: 0, injectedCookieKeys: [], revision: file.metadata.revision ?? 1 };
    const live = payload.cookies.filter(
      (c) => !isCookieExpired(c, nowSec) && (opts.include?.(c) ?? true),
    );
    if (typeof context.on === "function") observeAuthHeaders(context as Pick<BrowserContext, "on">);
    if (!opts.isCookiesOnly && payload.webStorage && typeof context.addInitScript === "function") {
      await seedWebStorage(
        context as Pick<BrowserContext, "addInitScript">,
        payload.webStorage,
        opts.inPlace,
      ).catch(() => 0);
    }
    // After the cookies: a page that is open hears of a new token at once, and asks the site with the cookies that are there.
    const inPlace = async (): Promise<void> => void (opts.inPlace && !opts.isCookiesOnly && payload.webStorage && (await putWebStorage(context as BrowserContext, payload.webStorage).catch(() => {})));
    if (live.length === 0) {
      await inPlace();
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
    await inPlace();
    return {
      injectedCount: live.length,
      injectedCookieKeys: live.map(cookieKey),
      revision: file.metadata.revision ?? 1,
    };
  }

  /** Is there while cookies of this sign-in are in the browser of the person. */
  private lentNote(domain: string, profile: string): string {
    return `${this.sessionFilePath(domain, profile)}.lent`;
  }

  /**
   * What a page keeps for one visit is forgotten with the window too, and some sites keep the whole sign-in there. It is lent
   * as those cookies are (see below), and the answer takes home what the site has given in its place. That the page has taken
   * something away is not taken home: a page does so as well when one of its requests was held back here, and then the site
   * still knows the sign-in. When it does not, the site says so itself the next time.
   */
  private async lendVisit(context: BrowserContext, domain: string, profile: string, sessionBorn: string): Promise<{ home: () => Promise<void>; lent: Record<string, Record<string, string>> } | null> {
    const stored = (): WebStorage => {
      const file = this.readRawFile(domain, profile);
      return (file && this.decryptPayload(file, domain, profile).webStorage) || {};
    };
    const lent: Record<string, Record<string, string>> = {};
    const first = this.readRawFile(domain, profile);
    const isSignedInByCookie = Boolean(first && this.decryptPayload(first, domain, profile).cookies.some((c) => !isNonAuthCookieName(c.name)));
    for (const [origin, { local, session }] of Object.entries(stored())) {
      if (!session || Object.keys(session).length === 0) continue;
      const { present } = hasLiveStoredAuth({ webStorage: { [origin]: { session } } });
      // Where the sign-in stands elsewhere, this holds what somebody has looked for and filtered, and the next visit begins
      // without it. One that has run out stands beside what the page renews it with.
      if (present || (!isSignedInByCookie && !hasLiveStoredAuth({ webStorage: { [origin]: { local: local ?? {} } } }).live)) lent[origin] = { ...session };
    }
    if (Object.keys(lent).length === 0 || typeof context.addInitScript !== "function") return null;
    observeAuthHeaders(context);
    const hosts = new Set(Object.keys(lent).map((origin) => new URL(origin).hostname));
    // Where nobody has heard the pages write, a tab that still has one of these has an old one: another tab was given something newer.
    const old = new Set<string>();
    const named = (...of: string[]): string => JSON.stringify(of);
    for (const [origin, session] of Object.entries(lent)) for (const [k, v] of Object.entries(session)) old.add(named(origin, k, v));
    const { writtenForVisit } = context as { writtenForVisit?: () => [string, Record<string, string>][] };
    const written = !writtenForVisit && typeof context.newCDPSession === "function" ? new WrittenForVisit((origin) => Object.hasOwn(lent, origin)) : null;
    if (written) {
      const hear = (page: Page): Promise<void> => context.newCDPSession(page).then((cdp) => written.hear(cdp)).catch(() => {});
      context.on("page", (page) => void hear(page));
      await Promise.all(context.pages().map(hear));
    }
    /** What the pages have written last, or what the tabs have that is not old. */
    const newest = async (): Promise<Record<string, Record<string, string>>> => {
      const now: Record<string, Record<string, string>> = {};
      await written?.settle();
      const heard = writtenForVisit?.() ?? written?.list();
      if (heard) for (const [origin, one] of heard) now[origin] = { ...now[origin], ...one };
      else {
        const tabs = await readEachTab(context.pages(), (host) => hosts.has(host));
        for (const [origin, { session }] of tabs) now[origin] = { ...now[origin], ...Object.fromEntries(Object.entries(session).filter(([k, v]) => !old.has(named(origin, k, v)))) };
        old.clear();
        for (const [origin, { session }] of tabs) for (const [k, v] of Object.entries(session)) old.add(named(origin, k, v));
      }
      return now;
    };
    const home = async (): Promise<void> => {
      const now = await newest();
      const before = stored();
      // Only what was lent, and only what the site has changed of it here. Whatever somebody else has stored meanwhile stays, and
      // what is no longer stored was taken away by a sign-out.
      const changed = Object.entries(lent).flatMap(([origin, was]) => {
        const mine = Object.entries(now[origin] ?? {}).filter(([k, v]) => was[k] !== undefined && was[k] !== v && before[origin]?.session?.[k] !== undefined);
        return mine.length === 0 ? [] : [[origin, Object.fromEntries(mine)] as const];
      });
      if (changed.length === 0) return;
      const authHeaders = observedAuthHeaders(context).filter((h) => h.origin in lent);
      const { metadata } = this.upsertCookies(domain, [], {
        profile,
        allowCreate: false,
        sessionBorn,
        reconcileDeletions: false,
        webStorage: Object.fromEntries(changed.map(([origin, mine]) => [origin, { ...before[origin], session: { ...before[origin]?.session, ...mine } }])),
        ...(authHeaders.length > 0 ? { authHeaders } : {}),
      });
      if (!metadata) return;
      for (const [origin, mine] of changed) Object.assign(lent[origin]!, mine);
    };
    return { home, lent };
  }

  /**
   * There is one sign-in, and the browser that the person signed in with is not the only one who uses it. It gets the newest
   * of it here. On closing it forgets what is meant for one visit, and for many sites that is the sign-in: those cookies are
   * lent to it until it closes. And what a request outside of it was given since then is newer than what it has. Everything
   * else stays as it is: what it would have kept and no longer has was taken away by the site.
   *
   * The answer takes them home again, as the site left them: with a new value, or gone when somebody signed out. While
   * they are out a note says so. When it is still there at the next visit, nobody knows what became of them, and an old
   * one can end the sign-in at a site that gives a new one each time. So they are only lent again after the stored ones
   * have proven themselves since.
   */
  async lendForgotten(context: BrowserContext, url: string, profile = "default"): Promise<LentSignIn | null> {
    const domain = this.resolveSessionDomain(new URL(url).hostname, profile);
    const status = domain ? this.getStatus(domain, profile) : null;
    if (!domain || !status) return null;
    const note = this.lentNote(domain, profile);
    if (fs.existsSync(note)) {
      const last = JSON.parse(fs.readFileSync(note, "utf-8")) as { born?: string; at?: number };
      const provenAt = Date.parse(status.lastVerifiedAt ?? "") || 0;
      // Nor is anything taken home then: what this browser has can be older than what is stored, and the site may take that away.
      if (last.born === status.createdAt && provenAt <= (last.at ?? Number.MAX_SAFE_INTEGER)) return null;
    }
    const visit = await this.lendVisit(context, domain, profile, status.createdAt);
    const file = this.sessionFilePath(domain, profile);
    const changedAt = (): number => fs.statSync(file, { throwIfNoEntry: false })?.mtimeMs ?? 0;
    let seenAt = changedAt();
    const has = new Map((await context.cookies()).map((c) => [cookieKey(asStored(c)), c]));
    const known = status.browserRevision;
    /**
     * What this browser and the store have agreed on, by cookie. Only what differs from it has been changed by the site in
     * this browser, and only that is taken home. So nothing old goes back in the place of something newer, at whatever moment
     * somebody else stores it.
     */
    const agreed = new Map<string, string>();
    const give = async (isWanted: (c: StoredSessionCookie, key: string) => boolean): Promise<number> => {
      const given = new Map<string, string>();
      const { revision } = await this.injectIntoPlaywrightContext(context, domain, profile, { isCookiesOnly: true, include: (c) => {
        const key = cookieKey(c);
        const isGiven = agreed.get(key) !== c.value && isWanted(c, key);
        if (isGiven) given.set(key, c.value);
        return isGiven;
      } });
      for (const [key, value] of given) agreed.set(key, value);
      return revision;
    };
    /** Of some cookie nobody can say which of the two is newer. Then it is not written down either that this browser has all. */
    let isUndecided = false;
    writeAtomicSecureFile(note, JSON.stringify({ born: status.createdAt, at: Date.now() }));
    let revision = await give((c, key) => {
      const mine = has.get(key);
      const value = mine?.value;
      // A version from before did not write down what the browser has. Then the one that lasts longer was given later.
      const longer = known === undefined && mine && c.expires > 0 && mine.expires > 0 ? c.expires - mine.expires : 0;
      const isNewer = known !== undefined ? (c.rev ?? 0) > known : longer > 1;
      // The same in both, or the browser has the newer one, which is taken home.
      if (value !== undefined && (value === c.value || (known !== undefined ? !isNewer : longer < -1))) agreed.set(key, c.value);
      else if (value !== undefined && !isNewer) isUndecided = true;
      if (value === undefined) return !(c.expires > 0) || isNewer;
      // What is tied to this browser can only be renewed by itself.
      return value !== c.value && isNewer && !status.config.deviceBound;
    });
    if ([...agreed.keys()].every((key) => has.has(key))) fs.rmSync(note, { force: true });
    if (agreed.size === 0 && !visit) return null;
    let isHome = false;
    let last: Promise<void> = Promise.resolve();
    const bring = (isEnd: boolean) =>
      (last = last.catch(() => {}).then(async () => {
        if (isHome) return;
        await visit?.home().catch(() => {});
        if (agreed.size > 0) revision = (await this.takeHome(context, domain, profile, agreed, { sessionBorn: status.createdAt, revision, isEnd: isEnd && !isUndecided })) ?? revision;
        if (!isEnd) return;
        isHome = true;
        fs.rmSync(note, { force: true });
      }));
    // The browser can stand open for a while, and somebody else asks the site meanwhile: another program, or an older webrail
    // that knows nothing of this one. What they are given is stored, and the browser gets it from there at once.
    const handOver = async (): Promise<void> => {
      const at = changedAt();
      if (isHome || at === 0 || at === seenAt) return;
      // Nothing, or an error, where the file is being replaced at this moment. It is looked at again then.
      const now = this.getStatus(domain, profile);
      if (!now) return;
      if (now.createdAt === status.createdAt && now.revision > revision && !now.config.deviceBound) {
        const since = revision;
        revision = await give((c) => (c.rev ?? 0) > since);
      }
      seenAt = at;
    };
    let isLooking = false;
    const follow = setInterval(() => {
      if (isLooking || changedAt() === seenAt) return;
      isLooking = true;
      last = last.catch(() => {}).then(handOver).finally(() => (isLooking = false));
      last.catch(() => {});
    }, 250);
    follow.unref();
    // Also on the way, because this program can be ended at any moment and others ask with the stored ones meanwhile. An app
    // that stays on its page is given new ones by what it asks for itself.
    let timer: NodeJS.Timeout | undefined;
    context.on("response", (res) => {
      const isPage = res.request().isNavigationRequest();
      if (isHome || (!isPage && !/^(?:xhr|fetch)$/.test(res.request().resourceType()))) return;
      clearTimeout(timer);
      if (isPage) void bring(false).catch(() => {});
      timer = setTimeout(() => void bring(false).catch(() => {}), 200); // and what the page itself has set
      timer.unref();
    });
    const takeHome = (): Promise<void> => {
      clearInterval(follow);
      clearTimeout(timer);
      return bring(true);
    };
    const newTab = async (): Promise<Record<string, string> | undefined> => {
      if (!visit || isHome) return undefined;
      await bring(false).catch(() => {});
      return seedsOf(Object.fromEntries(Object.entries(visit.lent).map(([origin, session]) => [origin, { session }])));
    };
    // To the tabs that are open and to those that are opened here, and to none that the site itself opens: such a tab has from
    // its browser what it has, and with a sign-in from the beginning it could end the one that the site has given since.
    if (visit && typeof context.newCDPSession === "function") {
      const lendTo = async (page: Page): Promise<void> => {
        const tab = await seededTab(await context.newCDPSession(page), page.url());
        await tab.give((await newTab()) ?? {});
        const go = page.goto.bind(page);
        page.goto = async (...to) => {
          if (tab.isNew()) await tab.give((await newTab()) ?? {}).catch(() => {});
          return go(...to);
        };
      };
      for (const page of context.pages()) if (!page.isClosed()) await lendTo(page);
      const open = context.newPage.bind(context);
      context.newPage = async () => {
        const page = await open();
        if (!isHome) await lendTo(page).catch(() => {});
        return page;
      };
    }
    return Object.assign(takeHome, { onTheWay: () => bring(false), newTab });
  }

  /**
   * The store gets of these cookies what the site has changed in the browser: another value, or that one is gone. No other
   * cookie is added. Returns up to which revision the browser has everything now, or null when the sign-in was replaced or
   * removed meanwhile, or nothing was changed.
   */
  async takeHome(context: Pick<BrowserContext, "cookies">, domain: string, profile: string, agreed: Map<string, string>, opts: { sessionBorn?: string; revision?: number; isEnd?: boolean } = {}): Promise<number | null> {
    let timer: NodeJS.Timeout | undefined;
    const now = await Promise.race([context.cookies(), new Promise<never>((_, no) => (timer = setTimeout(() => no(new Error("The browser did not say what it has.")), 1500)))]).finally(() => clearTimeout(timer));
    const mine = new Map(now.map(asStored).map((c) => [cookieKey(c), c]));
    const changed = [...mine].filter(([key, c]) => agreed.has(key) && agreed.get(key) !== c.value).map(([, c]) => c);
    const gone = [...agreed.keys()].filter((key) => !mine.has(key));
    if (changed.length === 0 && gone.length === 0 && !opts.isEnd) return null;
    const saved = this.upsertCookies(domain, changed, {
      profile,
      allowCreate: false,
      ...(opts.sessionBorn !== undefined ? { sessionBorn: opts.sessionBorn } : {}),
      ...(opts.revision !== undefined ? { expectedRevision: opts.revision } : {}),
      reconcileDeletions: gone.length > 0,
      baselineCookieKeys: gone,
      // Not before it is closed: a browser that is ended by force has not written down what it got last.
      ...(opts.isEnd ? { ownBrowser: true } : {}),
    });
    if (!saved.metadata) return null;
    for (const c of changed) agreed.set(cookieKey(c), c.value);
    for (const key of gone) agreed.delete(key);
    // Where something newer was stored meanwhile, the browser does not have everything up to this revision yet.
    return opts.revision !== undefined && (saved.staleSkipped || saved.revision > opts.revision + 1) ? opts.revision : saved.revision;
  }

  /** What a browser has now of the stored cookies, by name, place and path. */
  async storedIn(context: Pick<BrowserContext, "cookies">, domain: string, profile: string): Promise<Map<string, string>> {
    const file = this.readRawFile(normalizePortalDomain(domain), sanitizeProfileName(profile));
    const stored = new Set(file ? this.decryptPayload(file, normalizePortalDomain(domain), sanitizeProfileName(profile)).cookies.map(cookieKey) : []);
    return new Map((await context.cookies()).map((c): [string, string] => [cookieKey(asStored(c)), c.value]).filter(([key]) => stored.has(key)));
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
      if (
        !cookieAppliesToPortalHost(cDom, hostOnly, cleanDomain) &&
        (!isSameSite(cDom, cleanDomain) || isPublicSuffix(cDom))
      ) {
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

    const webStorage: WebStorage = {};
    const rawOrigins = (raw as { origins?: unknown }).origins;
    for (const entry of Array.isArray(rawOrigins) ? rawOrigins.slice(0, 50) : []) {
      const o = entry as { origin?: unknown; localStorage?: unknown } | null;
      if (!o || typeof o.origin !== "string" || !Array.isArray(o.localStorage)) continue;
      let origin: URL;
      try {
        origin = new URL(o.origin);
      } catch {
        continue;
      }
      if (!isSameSite(origin.hostname, cleanDomain)) continue;
      const local: Record<string, string> = {};
      for (const kv of o.localStorage as Array<{ name?: unknown; value?: unknown } | null>) {
        if (kv && typeof kv.name === "string" && typeof kv.value === "string") local[kv.name] = kv.value;
      }
      if (Object.keys(local).length > 0) webStorage[origin.origin] = { local };
    }

    const holdsSignIn =
      matched.some((c) => !isNonAuthCookieName(c.name)) || hasLiveStoredAuth({ webStorage }).live;
    const shouldVerify = holdsSignIn && opts.verify !== false;
    const res = this.upsertCookies(cleanDomain, matched, {
      ...(Object.keys(webStorage).length > 0 ? { webStorage } : {}),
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
      storageOriginCount: Object.keys(webStorage).length,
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
      // The note about lent cookies has the name of the site.
      fs.rmSync(this.lentNote(cleanDomain, cleanProfile), { force: true });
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
        ...(status === "expired" ? { lifetime: noteEnded(existing.metadata.lifetime) } : {}),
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
  async keepaliveOnce(domain: string, opts: SessionNetworkOptions = {}): Promise<KeepaliveResult> {
    const expiryBefore = opts.autoRecover === false ? undefined : this.signInCookieExpiry(domain, opts.profile);
    let isBusy = false;
    const onBrowserBusy = () => {
      isBusy = true;
      opts.onBrowserBusy?.();
    };
    const res = await this.checkKeepalive(domain, { ...opts, onBrowserBusy });
    if (isBusy && !res.recovered && !res.verified) return { ...res, browserBusy: true };
    if (!res.ok || res.recovered || opts.autoRecover === false) return res;
    // An expiry that has just moved forward is extended by every visit, so it is not an end to plan for.
    const expiry = this.signInCookieExpiry(res.domain, res.profile);
    const fixedExpiry = expiry !== undefined && expiry === expiryBefore ? expiry : undefined;
    const renewed = await this.renewBeforeEnd(res.domain, res.profile, fixedExpiry, opts);
    return renewed ? { ...res, renewed: true, rotatedCookies: res.rotatedCookies + renewed.rotatedCookies } : res;
  }

  /** When the last sign-in cookie with an expiry runs out, in epoch ms. */
  private signInCookieExpiry(domain: string, profile?: string): number | undefined {
    try {
      const cleanDomain = normalizePortalDomain(domain);
      const cleanProfile = sanitizeProfileName(profile);
      const file = this.readRawFile(cleanDomain, cleanProfile);
      if (!file) return undefined;
      const nowSec = Date.now() / 1000;
      // With several sign-in cookies the short one is usually renewed from the long one.
      const expiries = this.decryptPayload(file, cleanDomain, cleanProfile)
        .cookies.filter((c) => c.httpOnly && c.expires > nowSec && SESSION_COOKIE_RE.test(c.name))
        .map((c) => c.expires * 1000);
      return expiries.length > 0 ? Math.max(...expiries) : undefined;
    } catch {
      return undefined;
    }
  }

  /** Signs in again while the session still works, when the site is known to end it soon. */
  private async renewBeforeEnd(
    cleanDomain: string,
    cleanProfile: string,
    cookieExpiresAt: number | undefined,
    opts: SessionNetworkOptions,
  ): Promise<SessionRecoveryResult | null> {
    const meta = this.getStatus(cleanDomain, cleanProfile);
    // The browser renews a device-bound cookie on demand, every few minutes; there is nothing to plan.
    // Without a request that shows whether a session is alive, a renewal could not be checked.
    if (!meta || meta.config.deviceBound || meta.renewalStopped || !meta.config.keepaliveUrl) return null;
    const { lifetime, lastRenewalTriedAt, config } = meta;
    const due = renewAt(lifetime, cookieExpiresAt);
    if (due === undefined || Date.now() < due) return null;
    const age = lifetime?.signedInAt !== undefined ? Date.now() - lifetime.signedInAt : RENEWAL_RETRY_MS;
    const pause = Math.min(RENEWAL_RETRY_MS, Math.max(this.minKeepaliveIntervalMs, age / 20));
    if (lastRenewalTriedAt && Date.now() - Date.parse(lastRenewalTriedAt) < pause) return null;
    this.patchMetadata(cleanDomain, cleanProfile, (m) => ({ ...m, lastRenewalTriedAt: new Date().toISOString() }));
    const res = await this.renewApart(cleanDomain, cleanProfile, config, opts);
    if (res.ok) return res;
    if (config.vaultRefs?.passwordRef || config.vaultRefs?.passkeyRef) {
      this.noteRejectedSignIn(cleanDomain, cleanProfile, res);
      this.patchMetadata(cleanDomain, cleanProfile, (m) => ({ ...m, renewalStopped: true }));
    }
    return null;
  }

  /**
   * Makes the new sign-in in a copy that is thrown away, and takes it over only once the site has
   * confirmed it. The session in use is never touched by an attempt that does not work out.
   */
  private async renewApart(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions,
  ): Promise<SessionRecoveryResult> {
    const deadlineMs = opts.deadlineMs ?? Date.now() + DEFAULT_RECOVERY_TIMEOUT_MS;
    const release = await this.acquireRecoveryLease(cleanDomain, cleanProfile, deadlineMs);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-renewal-"));
    try {
      const copy = new SessionManager({
        sessionsDir: path.join(dir, "sessions"),
        handoffsDir: path.join(dir, "handoffs"),
        passphrase: crypto.randomBytes(32).toString("hex"),
        vault: this.vault,
        minKeepaliveIntervalMs: this.minKeepaliveIntervalMs,
      });
      const parent = config.ssoParentDomain
        ? {
            domain: normalizePortalDomain(config.ssoParentDomain),
            profile: sanitizeProfileName(config.ssoParentProfile ?? cleanProfile),
          }
        : null;
      const born = this.copySessionTo(copy, cleanDomain, cleanProfile);
      const parentBorn = parent ? this.copySessionTo(copy, parent.domain, parent.profile) : undefined;
      const trial = { ...opts, profile: cleanProfile, proactive: true, observedAt: Date.now(), deadlineMs };
      const res = await copy.recoverSession(cleanDomain, trial);
      if (!res.ok) return res;
      const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
      const alive = await copy.probeSessionAlive(cleanDomain, cleanProfile, config, trial, allowLocal);
      if (alive !== true) {
        return { ...res, ok: false, errorCode: "RENEWAL_NOT_CONFIRMED", error: `${cleanDomain} did not confirm the new sign-in.` };
      }
      if (!copy.copySessionTo(this, cleanDomain, cleanProfile, born)) {
        return { ...res, ok: false, errorCode: "SESSION_DELETED", error: `${cleanDomain} was signed out meanwhile.` };
      }
      if (parent && parentBorn) copy.copySessionTo(this, parent.domain, parent.profile, parentBorn);
      this.markVerified(cleanDomain, cleanProfile, { reauthed: true });
      return res;
    } finally {
      release();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  /**
   * Puts the cookies, tokens and settings of a session into another store, replacing what it has.
   * Returns the time the session was created, or undefined when nothing was written.
   */
  private copySessionTo(
    target: SessionManager,
    cleanDomain: string,
    cleanProfile: string,
    /** Replace only this session of the target. */
    sessionBorn?: string,
  ): string | undefined {
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) return undefined;
    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    return target.withSessionLock(cleanDomain, cleanProfile, () => {
      const existing = target.readRawFile(cleanDomain, cleanProfile);
      if (sessionBorn !== undefined && existing?.metadata.createdAt !== sessionBorn) return undefined;
      const metadata: SessionMetadata = {
        ...(existing?.metadata ?? file.metadata),
        revision: Math.max(existing?.metadata.revision ?? 0, file.metadata.revision ?? 0) + 1,
      };
      const before = existing ? target.decryptPayload(existing, cleanDomain, cleanProfile) : payload;
      const next = {
        ...before,
        cookies: payload.cookies.map((c) => ({ ...c, rev: metadata.revision })),
        webStorage: payload.webStorage,
        authHeaders: payload.authHeaders,
        deletedCookies: payload.deletedCookies,
        ...(payload.onTheWay ? { onTheWay: payload.onTheWay } : {}),
      };
      writeAtomicSecureFile(
        target.sessionFilePath(cleanDomain, cleanProfile),
        JSON.stringify(target.encryptPayload(next, metadata, existing?.saltHex), null, 2) + "\n",
      );
      return metadata.createdAt;
    });
  }

  /** Checks a session by opening the site in the saved browser. Returns null when that is not possible. */
  /** The page a visitor with the person's settings gets; without an answer, the one of any visitor. */
  private async hashWithSettings(
    cleanDomain: string,
    cleanProfile: string,
    url: string,
    method: "GET" | "POST" | "HEAD",
    otherwise: string,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<string> {
    const visitor = asVisitor(this.selectCookiesForUrl(cleanDomain, url, cleanProfile), true);
    if (!visitor.ephemeralCookieHeader || method !== "GET") return visibleTextHash(otherwise);
    const resp = await executeHttp({
      method,
      url,
      impersonate: "none",
      cutLongAnswer: true,
      timeoutMs: Math.min(assertWithinDeadline(opts.deadlineMs, "visitor check"), 10_000),
      ...visitor,
      enforcePublicHost: !allowLocal,
      offline: isOfflineMode(opts.offline),
      coalesce: false,
      policyCheck: opts.policyCheck,
      actionKind: "read",
    }).catch(() => null);
    return visibleTextHash(resp && resp.status >= 200 && resp.status < 300 ? resp.body : otherwise);
  }

  /** True when the request is answered instead of refused for its number. */
  private async visitorGetsThrough(
    cleanDomain: string,
    cleanProfile: string,
    url: string,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
    signedIn = false,
  ): Promise<boolean> {
    try {
      const sel = this.selectCookiesForUrl(cleanDomain, url, cleanProfile);
      const resp = await executeHttp({
        method: "GET",
        url,
        impersonate: "none",
        cutLongAnswer: true,
        retryOnThrottle: false,
        timeoutMs: Math.min(assertWithinDeadline(opts.deadlineMs, "visitor check"), 10_000),
        ...(signedIn
          ? { ephemeralCookieHeader: sel.cookieHeader, initialCookieJar: sel.cookieJar, signedInBrowser: sel.signedInBrowser }
          : asVisitor(sel)),
        enforcePublicHost: !allowLocal,
        offline: isOfflineMode(opts.offline),
        coalesce: false,
        policyCheck: opts.policyCheck,
        actionKind: "read",
      });
      return resp.status !== 429 && resp.status < 500;
    } catch {
      return false;
    }
  }

  /**
   * Tries a new sign-in once an error has lasted, quietly: the session in use stays when it does not
   * work out, nobody is asked, and no failure is counted. The saved password waits longer than a
   * provider, and later tries are a day apart. Only an error of more than a day is brought to the person.
   */
  private async afterLastingError(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions,
    allowLocal: boolean,
  ): Promise<Omit<KeepaliveResult, "domain" | "profile" | "latencyMs"> | null> {
    const meta = this.getStatus(cleanDomain, cleanProfile);
    if (!meta) return null;
    const now = Date.now();
    if (!meta.errorsSince) {
      this.patchMetadata(cleanDomain, cleanProfile, (m) => ({ ...m, errorsSince: new Date(now).toISOString() }));
      return null;
    }
    const lasted = now - Date.parse(meta.errorsSince);
    const tries = meta.errorTries ?? 0;
    const since = meta.errorTriedAt ? now - Date.parse(meta.errorTriedAt) : Infinity;
    const due = tries === 0 ? lasted >= 10 * 60_000 : tries === 1 ? lasted >= 60 * 60_000 : since >= 24 * 60 * 60_000;
    if (!due) return null;
    this.patchMetadata(cleanDomain, cleanProfile, (m) => ({ ...m, errorTries: tries + 1, errorTriedAt: new Date(now).toISOString() }));
    const deadlineMs = now + DEFAULT_RECOVERY_TIMEOUT_MS;
    const quiet = { ...opts, profile: cleanProfile, proactive: true, ownBrowser: true, sessionBorn: meta.createdAt, deadlineMs, _visited: new Set<string>() };
    /** The person signed out while this was going on. Nothing may bring the session back then. */
    const signedOut = () => this.getStatus(cleanDomain, cleanProfile)?.createdAt !== meta.createdAt;
    const gone = { ok: false, status: "empty" as const, rotatedCookies: 0, errorCode: "SESSION_DELETED", error: `${cleanDomain} was signed out meanwhile.` };
    const release = await this.acquireRecoveryLease(cleanDomain, cleanProfile, deadlineMs);
    let res: SessionRecoveryResult | null = null;
    try {
      if (config.ssoParentDomain && config.ssoRefreshUrl) res = await this.trySsoRejump(cleanDomain, cleanProfile, config, quiet, allowLocal);
      if (!res?.ok && !signedOut() && lasted >= 60 * 60_000 && config.reauthUrl && (config.vaultRefs?.passwordRef || config.vaultRefs?.passkeyRef)) {
        res = await this.tryVaultReauth(cleanDomain, cleanProfile, config, quiet, allowLocal);
      }
    } finally {
      release();
    }
    if (signedOut()) return gone;
    if (res?.ok) {
      const { method } = res;
      return {
        ok: true,
        status: this.getStatus(cleanDomain, cleanProfile)?.status ?? "active",
        rotatedCookies: res.rotatedCookies,
        verified: true,
        recovered: true,
        ...(method && method !== "human_handoff" ? { recoveryMethod: method } : {}),
      };
    }
    if (tries < 2) return null;
    const asked = await this.triggerMfaHandoff(cleanDomain, {
      profile: cleanProfile,
      url: config.reauthUrl ?? config.appUrl ?? `https://${cleanDomain}/`,
      reason: `${cleanDomain} has answered this session with errors for more than a day while visitors get the page, and a new sign-in did not help.`,
      webhookUrl: opts.webhookUrl ?? config.webhookUrl,
      webhookFormat: config.webhookFormat,
      allowLocalhost: allowLocal,
      offline: isOfflineMode(opts.offline),
      policyCheck: opts.policyCheck,
      reuseExisting: true,
    });
    return { ok: false, status: "needs_mfa", rotatedCookies: 0, errorCode: asked.errorCode, error: asked.error, ...(asked.handoff ? { handoff: asked.handoff } : {}) };
  }

  /**
   * The request that was learned for checks says nothing after all, so from now on the person's own
   * page is opened. Its login form is proof that a session has ended. That it opens is proof of a live
   * one only where a visitor is turned away.
   */
  private async checkByPage(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<KeepaliveResult | null> {
    const { appUrl } = config;
    if (!appUrl || !hasSavedBrowserFor(cleanDomain, cleanProfile)) return null;
    const tells =
      config.browserTellsSignIn ??
      (await visitorIsTurnedAway({
        domain: cleanDomain,
        url: appUrl,
        deadlineMs: Math.min(opts.deadlineMs, Date.now() + 15_000),
        allowLocalhost: allowLocal,
        policyCheck: opts.policyCheck,
      }));
    const meta = this.configure(
      cleanDomain,
      { browserTellsSignIn: tells, keepaliveUrl: appUrl, keepaliveVia: "browser" },
      cleanProfile,
    );
    return this.keepaliveInBrowser(cleanDomain, cleanProfile, meta.config, opts, allowLocal);
  }

  private async keepaliveInBrowser(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions,
    allowLocal: boolean,
  ): Promise<KeepaliveResult | null> {
    if (!hasSavedBrowserFor(cleanDomain, cleanProfile)) return null;
    const deadlineMs = opts.deadlineMs ?? Date.now() + DEFAULT_RECOVERY_TIMEOUT_MS;
    const visit = await this.visitSite(cleanDomain, cleanProfile, config, { ...opts, deadlineMs }, allowLocal, "saved");
    if (!visit) return null;
    const base = { domain: cleanDomain, profile: cleanProfile, rotatedCookies: visit.capturedCount, latencyMs: 0 };
    if (visit.signedInAgain && visit.signedIn !== false) {
      const meta = this.markVerified(cleanDomain, cleanProfile, { reauthed: true });
      return { ...base, ok: true, status: meta?.status ?? "active", verified: true, recovered: true, recoveryMethod: "sso_rejump" };
    }
    if (visit.refused) {
      const status = this.getStatus(cleanDomain, cleanProfile)?.status ?? "active";
      // Some sites answer with an error to a session they cannot read. Being down for everybody who is
      // signed in looks the same, so this is a suspicion and no end of the session.
      const page = config.appUrl ?? config.keepaliveUrl ?? `https://${cleanDomain}/`;
      const suspicious =
        (visit.status ?? 0) >= 500 &&
        (await this.visitorGetsThrough(cleanDomain, cleanProfile, page, { ...opts, deadlineMs: Date.now() + 10_000 }, allowLocal));
      if (suspicious) {
        const back = opts.autoRecover === false ? null : await this.afterLastingError(cleanDomain, cleanProfile, config, opts, allowLocal);
        if (back) return { ...base, ...back };
        return {
          ...base,
          ok: false,
          status,
          errorCode: "SITE_ERROR",
          error: `${cleanDomain} answers this session with HTTP ${visit.status} while visitors get the page. The site may be down, so nothing was changed. If it lasts, a new sign-in is tried.`,
        };
      }
      return {
        ...base,
        ok: false,
        status,
        errorCode: "BOT_BLOCKED",
        error: `${cleanDomain} did not let the background browser in, so this check cannot tell whether the session is still signed in. Nothing was changed; the next check tries again.`,
      };
    }
    if (this.getStatus(cleanDomain, cleanProfile)?.errorsSince) {
      this.patchMetadata(cleanDomain, cleanProfile, (m) => ({ ...m, errorsSince: undefined, errorTries: undefined, errorTriedAt: undefined }));
    }
    if (visit.signedIn === null && !config.browserTellsSignIn) {
      return {
        ...base,
        ok: true,
        status: this.getStatus(cleanDomain, cleanProfile)?.status ?? "active",
        verified: false,
        warning: `${cleanDomain} shows visitors the same page, so opening it cannot confirm that the session is still signed in. Set --keepalive-url to a page or request that only signed-in users can open.`,
      };
    }
    if (visit.signedIn !== false) {
      const meta = this.markVerified(cleanDomain, cleanProfile, { keepalive: true });
      return { ...base, ok: true, status: meta?.status ?? "active", verified: true };
    }
    // Now it is known that this page turns away whoever is not signed in.
    if (config.browserTellsSignIn === false) this.configure(cleanDomain, { browserTellsSignIn: true }, cleanProfile);
    this.markStatus(cleanDomain, cleanProfile, "expired", { preserveActiveNeedsMfa: true });
    if (opts.autoRecover === false) {
      return {
        ...base,
        ok: false,
        status: "expired",
        errorCode: "AUTH_REQUIRED",
        error: `${cleanDomain} shows its login page.`,
      };
    }
    const rec = await this.recoverSession(cleanDomain, { ...opts, profile: cleanProfile, deadlineMs });
    return {
      ...base,
      ok: rec.ok,
      status: this.getStatus(cleanDomain, cleanProfile)?.status ?? "expired",
      rotatedCookies: rec.rotatedCookies,
      recovered: rec.ok,
      ...(rec.method && rec.method !== "human_handoff" ? { recoveryMethod: rec.method } : {}),
      ...(rec.handoff ? { handoff: rec.handoff } : {}),
      ...(rec.ok ? {} : { errorCode: rec.errorCode ?? "AUTH_REQUIRED", error: rec.error }),
    };
  }

  /**
   * Takes the next check of a session, so that of several processes only one sends it. Returns false
   * when `stillDue` no longer holds for the stored state.
   */
  claimKeepalive(domain: string, profile: string, stillDue: (meta: SessionMetadata) => boolean): boolean {
    let claimed = false;
    this.patchMetadata(normalizePortalDomain(domain), sanitizeProfileName(profile), (m) => {
      if (!stillDue(m)) return m;
      claimed = true;
      return { ...m, lastKeepaliveAt: new Date().toISOString() };
    });
    return claimed;
  }

  /** How often this session should be checked, from what is known about the site. */
  keepaliveIntervalFor(meta: SessionMetadata): number {
    const base = meta.config.keepaliveIntervalMs ?? DEFAULT_KEEPALIVE_INTERVAL_MS;
    const learned = learnedIntervalMs(meta.lifetime, base, this.minKeepaliveIntervalMs);
    return meta.config.keepaliveVia === "browser" ? Math.max(learned, MIN_BROWSER_KEEPALIVE_MS) : learned;
  }

  private async checkKeepalive(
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
        isLocalhostAllowedByEnv();

      assertNetworkAllowed(`session keepalive ${cleanDomain}`, offline);
      if (status.config.keepaliveVia === "browser") {
        const visited = await this.keepaliveInBrowser(cleanDomain, cleanProfile, status.config, opts, allowLocal);
        if (visited) return { ...visited, latencyMs: Math.round(performance.now() - start) };
      }
      assertSafePublicUrlSync(keepaliveUrl, { allowLocalhost: allowLocal });
      const actionKind = keepaliveActionKind(status.config);
      opts.policyCheck?.(keepaliveUrl, actionKind);
      await assertSafePublicUrl(keepaliveUrl, { allowLocalhost: allowLocal });

      const sel = this.selectCookiesForUrl(cleanDomain, keepaliveUrl, cleanProfile);
      const observedRevision = sel.revision;
      const observedAt = Date.now();
      redactionValues = sel.redactionValues;
      const pingBudget = assertWithinDeadline(deadlineMs, "keepalive HTTP ping");

      const resp = await executeHttp({
        method: status.config.keepaliveMethod ?? "GET",
        url: keepaliveUrl,
        impersonate: "none",
        cutLongAnswer: true,
        timeoutMs: pingBudget,
        headers: sel.authHeaders,
        vaultHeaderNames: Object.keys(sel.authHeaders),
        ephemeralCookieHeader: sel.cookieHeader,
        initialCookieJar: sel.cookieJar,
        signedInBrowser: sel.signedInBrowser,
        enforcePublicHost: !allowLocal,
        offline,
        coalesce: false,
        policyCheck: opts.policyCheck,
        actionKind,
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
      const succeeded = !failure && resp.status >= 200 && resp.status < 400;
      const signedIn = succeeded
        ? await this.judgeKeepaliveResponse(
            cleanDomain,
            cleanProfile,
            status.config,
            resp,
            { ...opts, deadlineMs },
            allowLocal,
          )
        : null;
      const isAuthExpired =
        !isBotOrRateBlocked &&
        (failure?.kind === "auth_required" || resp.status === 401 || signedIn === false);
      // Some sites answer 400 or 404 to a request with a session they no longer know.
      const unclear =
        !isBotOrRateBlocked && !isAuthExpired && resp.status >= 400 && resp.status < 500 && resp.status !== 403;
      // A site can also answer "too many requests" to a session it no longer takes: because it lets only
      // people who are signed in send such requests, or when a visitor gets the page at the same moment.
      // Then the limit is not what stands in the way. The same goes for an error of the server.
      const onlyThisSession =
        (failure?.kind === "rate_limited" || (resp.status >= 500 && failure?.kind !== "bot_blocked")) &&
        status.config.keepaliveVia !== "browser" &&
        hasSavedBrowserFor(cleanDomain, cleanProfile) &&
        (/(?:suspect|looks? like|appears?|seems?)[^.<]{0,60}\b(?:automated|robot|bot|script)|unusual traffic/i.test(resp.body.slice(0, 60_000)) ||
          await this.visitorGetsThrough(cleanDomain, cleanProfile, keepaliveUrl, { ...opts, deadlineMs }, allowLocal));
      if ((unclear || onlyThisSession) && status.config.keepaliveVia !== "browser") {
        const visited = await this.keepaliveInBrowser(cleanDomain, cleanProfile, status.config, opts, allowLocal);
        if (visited && visited.verified !== false && visited.errorCode !== "BOT_BLOCKED") {
          return { ...visited, latencyMs: Math.round(performance.now() - start) };
        }
        if (onlyThisSession && visited?.ok) {
          // The visit can have renewed the session. The same request passes again then.
          const again = await this.visitorGetsThrough(cleanDomain, cleanProfile, keepaliveUrl, { ...opts, deadlineMs: Date.now() + 10_000 }, allowLocal, true);
          if (again) {
            const meta = this.markVerified(cleanDomain, cleanProfile, { keepalive: true });
            return { ...visited, status: meta?.status ?? "active", verified: true, recovered: true, latencyMs: Math.round(performance.now() - start) };
          }
        }
      }
      if (failure?.kind === "bot_blocked" && status.config.keepaliveVia !== "browser") {
        const visited = await this.keepaliveInBrowser(cleanDomain, cleanProfile, status.config, opts, allowLocal);
        if (visited?.ok) {
          this.patchMetadata(cleanDomain, cleanProfile, (m) => ({
            ...m,
            config: { ...m.config, keepaliveVia: "browser" },
          }));
          return { ...visited, latencyMs: Math.round(performance.now() - start) };
        }
      }

      if (succeeded && signedIn === null && status.config.learned?.includes("keepaliveUrl") && status.config.keepaliveVia !== "browser") {
        // A quick request had a short time. Opening the page, and signing in again, get their own.
        const visited = await this.checkByPage(
          cleanDomain,
          cleanProfile,
          status.config,
          { ...opts, deadlineMs: opts.deadlineMs ?? Date.now() + DEFAULT_RECOVERY_TIMEOUT_MS },
          allowLocal,
        );
        if (visited) return { ...visited, latencyMs: Math.round(performance.now() - start) };
      }
      // The request still slides the idle timeout, but a page everyone can open proves nothing.
      if (succeeded && signedIn === null) {
        const ingested = this.ingestTransientCookies(cleanDomain, resp.ephemeralCookies, {
          profile: cleanProfile,
          keepalive: true,
          expectedRevision: observedRevision,
          observedAt,
          allowCreate: false,
        });
        const current = this.getStatus(cleanDomain, cleanProfile);
        return {
          ok: Boolean(current),
          domain: cleanDomain,
          profile: cleanProfile,
          status: current?.status ?? "empty",
          httpStatus: resp.status,
          rotatedCookies: ingested.rotatedCount,
          verified: false,
          warning: `${redactUrlForLog(keepaliveUrl)} shows signed-out visitors the same page, so it cannot confirm that the session is still signed in. Use a URL that returns 401 when signed out, or set --keepalive-expect "<text only signed-in users see>".`,
          latencyMs: Math.round(performance.now() - start),
          ...(current
            ? {}
            : {
                errorCode: "SESSION_DELETED",
                error: `Session for ${cleanDomain} was deleted while keepalive was in flight.`,
              }),
        };
      }

      if (succeeded && !isAuthExpired) {
        const hasCookies = Boolean(resp.ephemeralCookies && resp.ephemeralCookies.length > 0);
        if (hasCookies) {
          const ingested = this.ingestTransientCookies(cleanDomain, resp.ephemeralCookies, {
            profile: cleanProfile,
            verify: true,
            keepalive: true,
            expectedRevision: observedRevision,
            observedAt,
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
            verified: true,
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
          verified: true,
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
            // Signing in takes longer than a ping, so give it its own budget unless one was set.
            deadlineMs:
              opts.deadlineMs ??
              (opts.timeoutMs !== undefined ? deadlineMs : Date.now() + DEFAULT_RECOVERY_TIMEOUT_MS),
            observedAt,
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
                rec.method === "sso_rejump" ||
                rec.method === "browser_refresh" ||
                rec.method === "saved_browser" ||
                rec.method === "vault_reauth"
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
    const timers = new Map<string, ReturnType<typeof setTimeout>>();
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

    const intervalFor = (d: string): number => {
      let meta: SessionMetadata | null = null;
      try {
        meta = this.getStatus(d, cleanProfile);
      } catch {
        // unreadable session: keep the default pace, the tick reports the problem
      }
      const wanted =
        opts.intervalMs ?? (meta ? this.keepaliveIntervalFor(meta) : DEFAULT_KEEPALIVE_INTERVAL_MS);
      return validateKeepaliveIntervalMs(wanted, {
        minMs: this.minKeepaliveIntervalMs,
        maxMs: MAX_KEEPALIVE_INTERVAL_MS,
      });
    };
    // The interval is asked for again after every check, because a check can teach a shorter one.
    const schedule = (d: string) => {
      effectiveIntervalsMs[d] = intervalFor(d);
      const timer = setTimeout(() => {
        if (!running) return;
        void runDomainTick(d).finally(() => {
          if (running) schedule(d);
        });
      }, effectiveIntervalsMs[d]);
      if (opts.unref !== false && typeof timer.unref === "function") timer.unref();
      timers.set(d, timer);
    };
    for (const d of targetDomains) schedule(d);

    const stop = () => {
      running = false;
      for (const t of timers.values()) clearTimeout(t);
      timers.clear();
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
    const memRecent = pruneFailures(SHARED_FAILURE_HISTORY.get(sKey), now);
    let diskRecent: number[] = [];
    try {
      const file = this.readRawFile(cleanDomain, cleanProfile);
      if (file) {
        const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
        // Disk is authoritative: another process may have signed in and cleared the streak.
        diskRecent = pruneFailures(payload.recoveryFailures, now);
        SHARED_FAILURE_HISTORY.set(sKey, diskRecent);
        return diskRecent;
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
    return this.cooldownUntilMs(cleanDomain, cleanProfile) > Date.now();
  }

  /** Epoch ms until which automatic sign-in is paused (0 when it is allowed). */
  private cooldownUntilMs(cleanDomain: string, cleanProfile: string): number {
    const failures = this.loadRecentFailures(cleanDomain, cleanProfile);
    const pause = recoveryCooldownMs(failures.length);
    return pause > 0 ? failures[failures.length - 1]! + pause : 0;
  }

  /** Records one failed recovery and returns the length of the current failure streak. */
  private recordRecoveryFailure(cleanDomain: string, cleanProfile: string): number {
    const now = Date.now();
    const sKey = this.scopeKey(cleanDomain, cleanProfile);
    const recent = pruneFailures(SHARED_FAILURE_HISTORY.get(sKey), now);
    recent.push(now);
    SHARED_FAILURE_HISTORY.set(sKey, recent);

    try {
      this.withSessionLock(cleanDomain, cleanProfile, () => {
        const existing = this.readRawFile(cleanDomain, cleanProfile);
        if (!existing) return;
        const payload = this.decryptPayload(existing, cleanDomain, cleanProfile);
        const merged = Array.from(
          new Set([
            ...pruneFailures(payload.recoveryFailures, now),
            now,
          ]),
        ).sort((a, b) => a - b);
        SHARED_FAILURE_HISTORY.set(sKey, merged);
        const pauseMs = recoveryCooldownMs(merged.length);
        const cooldownUntil = pauseMs > 0 ? new Date(now + pauseMs).toISOString() : undefined;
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
    return (SHARED_FAILURE_HISTORY.get(sKey) ?? recent).length;
  }

  /**
   * Automatic sign-in stopped working: alert a person once the streak pauses it, or at once when
   * retrying cannot help. The session stays `expired`; only the hand-off and webhook are added.
   */
  private async alertOnReauthFailure(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    failed: SessionRecoveryResult,
    failureCount: number,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult> {
    if (failed.needsMfa) return failed;
    if (
      failureCount < CIRCUIT_BREAKER_MAX_FAILURES &&
      !NON_RETRYABLE_REAUTH_CODES.has(failed.errorCode ?? "")
    ) {
      return failed;
    }
    // One alert per hand-off: later retries stay quiet until that hand-off expires unanswered.
    const pending = this.getStatus(cleanDomain, cleanProfile);
    if (pending && hasActivePendingHandoff(pending.pendingHandoffId, pending.pendingHandoffExpiresAt)) {
      const handoff = await loadHumanHandoff(pending.pendingHandoffId!, {
        allowLocalhost: allowLocal,
        dir: this.handoffsDir,
      }).catch(() => null);
      if (handoff && !handoff.resolvedAt) {
        const resumeCommand = this.formatResumeCommand(cleanDomain, cleanProfile, handoff);
        return {
          ...failed,
          handoff,
          resumeCommand,
          error: `${failed.error ?? failed.errorCode} Sign in manually with: ${resumeCommand}`,
        };
      }
    }
    const alert = await this.triggerMfaHandoff(cleanDomain, {
      profile: cleanProfile,
      url: config.reauthUrl ?? config.keepaliveUrl ?? `https://${cleanDomain}`,
      reason: `Automatic sign-in to ${cleanDomain} failed ${failureCount} time${failureCount === 1 ? "" : "s"} in a row and is paused (${failed.error ?? failed.errorCode ?? "unknown error"}).`,
      webhookUrl: opts.webhookUrl ?? config.webhookUrl,
      webhookFormat: config.webhookFormat,
      allowLocalhost: allowLocal,
      offline: isOfflineMode(opts.offline),
      policyCheck: opts.policyCheck,
      // The sign-in attempt may have used up the budget; the alert must still go out.
      deadlineMs: Math.max(opts.deadlineMs, Date.now() + 8000),
      statusOnHandoff: "expired",
      // Nobody may be watching an unattended job, so the link has to outlast the night.
      handoffTtlMs: 24 * 60 * 60 * 1000,
    });
    return {
      ...failed,
      handoff: alert.handoff,
      resumeCommand: alert.resumeCommand,
      webhookDelivered: alert.webhookDelivered,
      error: `${failed.error ?? failed.errorCode} Sign in manually with: ${alert.resumeCommand}`,
    };
  }

  /**
   * Cross-process lease so only one process signs in to a portal at a time. Others wait, then reuse
   * the session it saved instead of posting the same one-time code again.
   */
  private async acquireRecoveryLease(
    cleanDomain: string,
    cleanProfile: string,
    deadlineMs: number,
  ): Promise<() => void> {
    fs.mkdirSync(this.sessionsDir, { recursive: true, mode: 0o700 });
    assertSafeNotSymlink(this.sessionsDir);
    const leasePath = `${this.sessionFilePath(cleanDomain, cleanProfile)}.recovery`;
    assertSafeNotSymlink(leasePath);
    const token = `${process.pid}:${crypto.randomBytes(8).toString("hex")}`;
    for (;;) {
      try {
        fs.writeFileSync(leasePath, token, { flag: "wx", mode: 0o600 });
        return () => {
          try {
            if (fs.readFileSync(leasePath, "utf-8") === token) fs.unlinkSync(leasePath);
          } catch {
            // already released
          }
        };
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") throw err;
      }
      try {
        const st = fs.statSync(leasePath);
        const ownerPid = Number(fs.readFileSync(leasePath, "utf-8").split(":")[0]);
        const ageMs = Date.now() - st.mtimeMs;
        const ownerGone = ownerPid > 0 ? !isPidAliveForLock(ownerPid) : ageMs > 2000;
        if (ownerGone || ageMs > RECOVERY_LEASE_STALE_MS) {
          if (fs.statSync(leasePath).ino === st.ino) fs.unlinkSync(leasePath);
          continue;
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") continue;
        throw err;
      }
      assertWithinDeadline(deadlineMs, "another process finished signing in");
      await new Promise((r) => setTimeout(r, 60 + Math.floor(Math.random() * 60)));
    }
  }

  /** True when the session was signed in again after `sinceMs`, so a new login would be redundant. */
  private wasReauthedSince(cleanDomain: string, cleanProfile: string, sinceMs: number): boolean {
    try {
      const meta = this.getStatus(cleanDomain, cleanProfile);
      if (!meta?.lastReauthAt) return false;
      const live = meta.status === "active" || meta.status === "expiring";
      return live && Date.parse(meta.lastReauthAt) > sinceMs;
    } catch {
      return false;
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

      // A planned renewal gives up where a real recovery asks for help, so the two never share a result.
      const flightKey = opts.proactive ? `${sKey}::renewal` : sKey;
      const existingFlight = SHARED_IN_FLIGHT_RECOVERIES.get(flightKey);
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

      const failedAt = opts.observedAt ?? Date.now();
      const task = (async (): Promise<SessionRecoveryResult> => {
        const release = await this.acquireRecoveryLease(cleanDomain, cleanProfile, deadlineMs);
        try {
          if (!opts.force && this.wasReauthedSince(cleanDomain, cleanProfile, failedAt)) {
            return {
              ok: true,
              domain: cleanDomain,
              profile: cleanProfile,
              method: "vault_reauth",
              rotatedCookies: 0,
              latencyMs: Math.round(performance.now() - start),
            };
          }
          return await this.recoverSessionInternal(cleanDomain, cleanProfile, {
            ...opts,
            deadlineMs,
            _visited: nextVisited,
          });
        } finally {
          release();
        }
      })();
      SHARED_IN_FLIGHT_RECOVERIES.set(flightKey, task);
      if (opts._waiterKey) {
        addWaitEdge(opts._waiterKey, sKey);
      }
      try {
        return await task;
      } finally {
        if (opts._waiterKey) {
          removeWaitEdge(opts._waiterKey, sKey);
        }
        if (SHARED_IN_FLIGHT_RECOVERIES.get(flightKey) === task) {
          SHARED_IN_FLIGHT_RECOVERIES.delete(flightKey);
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
      // Since then the person can have let webrail take the codes from their mailbox. That is worth another try.
      if (rec && !rec.resolvedAt && !wereCodesTurnedOnAfter(rec.createdAt)) {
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
      ? `${WEBRAIL} resume ${handoff.id}${profileFlag}`
      : `${WEBRAIL} login https://${cleanDomain}${profileFlag}`;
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
      isLocalhostAllowedByEnv();

    try {
      const meta = this.getStatus(cleanDomain, cleanProfile);
      const config = meta?.config ?? {};
      opts = { ...opts, sessionBorn: meta?.createdAt };
      const signedOutMeanwhile = (): SessionRecoveryResult | null =>
        meta && this.getStatus(cleanDomain, cleanProfile)?.createdAt !== meta.createdAt
          ? {
              ok: false,
              domain: cleanDomain,
              profile: cleanProfile,
              rotatedCookies: 0,
              latencyMs: Math.round(performance.now() - start),
              errorCode: "SESSION_DELETED",
              error: `${cleanDomain} was signed out meanwhile.`,
            }
          : null;
      // M27: If an unresolved unexpired MFA handoff already exists (and not forced), reuse it cleanly
      if (!opts.force && !opts.proactive) {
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
        const until = new Date(this.cooldownUntilMs(cleanDomain, cleanProfile)).toISOString();
        const resumeCommand = meta?.pendingHandoffId
          ? `${WEBRAIL} resume ${meta.pendingHandoffId}${cleanProfile !== "default" ? ` --profile ${cleanProfile}` : ""}`
          : this.formatResumeCommand(cleanDomain, cleanProfile);
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          resumeCommand,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "SESSION_RECOVERY_COOLDOWN",
          error: `SESSION_RECOVERY_COOLDOWN: Automatic sign-in to ${cleanDomain} is paused until ${until} after repeated failures, so the account is not locked. Sign in manually with: ${resumeCommand}`,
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

      // A 403 often means "signed in, but not allowed". Signing in again would not help and would
      // repeat on every run, so check the live session first.
      if (opts.triggerStatus === 403 && !opts.force && meta) {
        const alive = await this.probeSessionAlive(cleanDomain, cleanProfile, config, opts, allowLocal);
        const justSignedIn =
          meta.lastReauthAt !== undefined &&
          Date.now() - Date.parse(meta.lastReauthAt) < FORBIDDEN_AFTER_REAUTH_MS;
        if (alive === true || (alive === null && justSignedIn)) {
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            rotatedCookies: 0,
            latencyMs: Math.round(performance.now() - start),
            errorCode: "PERMISSION_DENIED",
            error: `HTTP 403 from ${cleanDomain}, but the session is still signed in. This account does not have access to the requested page.`,
          };
        }
      }

      if (!opts.proactive && !opts.force && meta) {
        this.patchMetadata(cleanDomain, cleanProfile, (m) => ({ ...m, lifetime: noteEnded(m.lifetime) }));
      }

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
          opts.proactive !== true &&
          (ssoRes.errorCode === "SSO_CYCLE_DETECTED" ||
          ssoRes.errorCode === "SESSION_RECOVERY_TIMEOUT" ||
          ssoRes.errorCode === "BOT_BLOCKED" ||
          ssoRes.needsMfa)
        ) {
          let outcome = ssoRes;
          if (ssoRes.errorCode !== "BOT_BLOCKED") {
            const count = this.recordRecoveryFailure(cleanDomain, cleanProfile);
            if (ssoRes.errorCode === "SESSION_RECOVERY_TIMEOUT") {
              outcome = await this.alertOnReauthFailure(
                cleanDomain,
                cleanProfile,
                config,
                ssoRes,
                count,
                opts,
                allowLocal,
              );
            }
          }
          return { ...outcome, latencyMs: Math.round(performance.now() - start) };
        }
        lastSsoFailure = ssoRes;
      }

      // Single-page apps refresh short-lived tokens with their own script: let the page do it once.
      // Then try the browser the person signed in with, which also holds what cannot be copied.
      // Neither makes a new sign-in, so a planned renewal goes straight to the steps that do.
      const refreshed = opts.proactive
        ? null
        : (config.deviceBound
            ? null
            : await this.tryBrowserRefresh(cleanDomain, cleanProfile, config, opts, allowLocal)) ??
          // Without a saved session the person has signed out here, and the browser must not undo that.
          (meta ? await this.trySavedBrowser(cleanDomain, cleanProfile, config, opts, allowLocal) : null);
      const goneAfterRefresh = refreshed ? null : signedOutMeanwhile();
      if (goneAfterRefresh) return goneAfterRefresh;
      if (refreshed) {
        this.clearRecoveryFailures(cleanDomain, cleanProfile);
        return { ...refreshed, latencyMs: Math.round(performance.now() - start) };
      }

      // Layer 3B: LocalBlindVault + RFC 6238 TOTP Auto-Reauth
      const rejected = !opts.force && meta !== null && this.savedSignInRejected(meta);
      if (
        !rejected &&
        config.reauthUrl &&
        config.vaultRefs &&
        (config.vaultRefs.usernameRef || config.vaultRefs.passwordRef || config.vaultRefs.passkeyRef)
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
        const gone = signedOutMeanwhile();
        if (gone) return gone;
        if (opts.proactive) return { ...reauthRes, latencyMs: Math.round(performance.now() - start) };
        this.noteRejectedSignIn(cleanDomain, cleanProfile, reauthRes);
        const failureCount = this.recordRecoveryFailure(cleanDomain, cleanProfile);
        const alerted = await this.alertOnReauthFailure(
          cleanDomain,
          cleanProfile,
          config,
          reauthRes,
          reauthRes.errorCode === "NO_PASSWORD_ASKED" ? MAX_REJECTED_SIGN_INS : failureCount,
          opts,
          allowLocal,
        );
        return {
          ...alerted,
          latencyMs: Math.round(performance.now() - start),
        };
      }

      if (opts.proactive) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: Math.round(performance.now() - start),
          errorCode: "RENEWAL_NOT_AVAILABLE",
          error: `Nothing is set up that could sign in to ${cleanDomain} again without a person.`,
        };
      }

      if (rejected) {
        // The person is told once, by the same alert as for the last rejection.
        const outcome = await this.alertOnReauthFailure(
          cleanDomain,
          cleanProfile,
          config,
          {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            rotatedCookies: 0,
            latencyMs: 0,
            errorCode: "SAVED_SIGN_IN_REJECTED",
            error: `${cleanDomain} did not accept the saved sign-in, so it is not sent again. Sign in once, or save the new password with: ${WEBRAIL} login https://${cleanDomain} --save-password`,
          },
          MAX_REJECTED_SIGN_INS,
          opts,
          allowLocal,
        );
        return { ...outcome, latencyMs: Math.round(performance.now() - start) };
      }

      // Layer 4: No automated recovery succeeded -> create reusable human handoff + optional webhook!
      this.recordRecoveryFailure(cleanDomain, cleanProfile);
      const handoffUrl = config.reauthUrl ?? config.keepaliveUrl ?? `https://${cleanDomain}`;
      const reason = lastSsoFailure?.error
        ? lastSsoFailure.error
        : !meta
          ? `No saved session for ${cleanDomain} (profile: ${cleanProfile}). Sign in once so it can be reused.`
          : `Session expired for ${cleanDomain} and no automated re-auth credentials or SSO parent are configured.`;
      return await this.triggerMfaHandoff(cleanDomain, {
        proactive: opts.proactive,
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
        ...(opts.background ? { handoffTtlMs: 24 * 60 * 60 * 1000 } : {}),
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

  /**
   * Asks the portal whether the stored session is signed in. `null` means it could not be told
   * (no keepalive URL, a public page, or an unrelated server problem).
   */
  private async probeSessionAlive(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<boolean | null> {
    const url = config.keepaliveUrl;
    if (!url) return null;
    try {
      assertSafePublicUrlSync(url, { allowLocalhost: allowLocal });
      const actionKind = keepaliveActionKind(config);
      opts.policyCheck?.(url, actionKind);
      await assertSafePublicUrl(url, { allowLocalhost: allowLocal });
      const sel = this.selectCookiesForUrl(cleanDomain, url, cleanProfile);
      const sentAt = Date.now();
      const resp = await executeHttp({
        method: config.keepaliveMethod ?? "GET",
        url,
        impersonate: "none",
        cutLongAnswer: true,
        timeoutMs: Math.min(assertWithinDeadline(opts.deadlineMs, "session check"), 10_000),
        headers: sel.authHeaders,
        vaultHeaderNames: Object.keys(sel.authHeaders),
        ephemeralCookieHeader: sel.cookieHeader,
        initialCookieJar: sel.cookieJar,
        signedInBrowser: sel.signedInBrowser,
        enforcePublicHost: !allowLocal,
        offline: isOfflineMode(opts.offline),
        coalesce: false,
        policyCheck: opts.policyCheck,
        actionKind,
      });
      const isAlive = await this.judgeKeepaliveResponse(cleanDomain, cleanProfile, config, resp, opts, allowLocal);
      // What the site gives to a guest is no newer sign-in.
      if (isAlive !== false) this.ingestTransientCookies(cleanDomain, resp.ephemeralCookies, {
        profile: cleanProfile,
        expectedRevision: sel.revision,
        observedAt: sentAt,
        allowCreate: false,
      });
      return isAlive;
    } catch {
      return null;
    }
  }

  /** Reads one keepalive response: signed in, signed out, or not provable from this URL. */
  private async judgeKeepaliveResponse(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    resp: { status: number; body: string; headers: Record<string, string>; finalUrl?: string },
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<boolean | null> {
    const url = config.keepaliveUrl!;
    const contentType = resp.headers["content-type"] ?? "";
    const failure = classifyHttpResponseFailure({
      status: resp.status,
      body: resp.body,
      finalUrl: resp.finalUrl ?? url,
      contentType: contentType || "text/html",
      checkLoginAndGeo: true,
    });
    if (failure?.kind === "auth_required" || resp.status === 401) return false;
    if (failure || resp.status < 200 || resp.status >= 400) return null;
    if (detectSignedOutJson(resp.body, contentType)) return false;
    if (config.keepaliveExpectText && (config.keepaliveMethod ?? "GET") !== "HEAD") {
      return resp.body.includes(config.keepaliveExpectText);
    }
    /**
     * Visitors are turned away here. A session that ends up at their sign-in page has ended as well.
     * Any other place proves nothing by itself: some sites send everybody on, for example to a page in
     * their language. Then only a page that says something else than to visitors belongs to somebody
     * signed in, and one that says the same can still be filled by its scripts. Unless a living session
     * was not sent there before, while visitors were.
     */
    const pastTheGate = async (probe: KeepaliveProbe): Promise<boolean | null> => {
      const at = placeOf(resp.finalUrl ?? url);
      if (at === placeOf(url)) {
        const { anonymousAt: place, apart } = probe;
        if (place !== undefined && place !== at && (apart?.own !== at || apart.visitor !== place)) {
          this.saveKeepaliveProbe(cleanDomain, cleanProfile, { ...probe, apart: { own: at, visitor: place } });
        }
        return true;
      }
      const visitor = probe.anonymousAt !== undefined ? probe : await this.loadKeepaliveProbe(cleanDomain, cleanProfile, config, opts, allowLocal, "", true);
      if (visitor?.anonymousAt === undefined) return null;
      if (visitor.anonymousAt === at) {
        const seen = visibleTextHash(resp.body);
        // The site told a living session from visitors by this very place.
        if (startsSignIn(resp.finalUrl ?? url) || (probe.apart?.visitor === at && probe.apart.own !== at)) return false;
        if (seen === visitor.anonymousHash) return null;
        const now = await this.loadKeepaliveProbe(cleanDomain, cleanProfile, config, opts, allowLocal, "", true);
        return now?.anonymousAt === at && now.anonymousHash === visitor.anonymousHash && now.anonymousHash !== seen ? true : null;
      }
      // An address that webrail chose did not send anybody elsewhere who was signed in.
      return config.learned?.includes("keepaliveUrl") ? null : true;
    };
    const method = config.keepaliveMethod ?? "GET";
    const comparable = method === "HEAD" ? /html/i.test(contentType) : isHtmlResponse(resp.body, contentType);
    if (method === "POST") return true;
    if (!comparable) {
      // Data of an address the person named is believed. One that webrail chose has to be closed to
      // visitors; data that visitors get as well proves nothing, also when it is not the same.
      if (method !== "GET" || !config.learned?.includes("keepaliveUrl")) return true;
      const closed = await this.loadKeepaliveProbe(cleanDomain, cleanProfile, config, opts, allowLocal, visibleTextHash(resp.body));
      return closed?.kind === "gated" ? pastTheGate(closed) : null;
    }

    // An HTML page that anyone can open answers 200 whether or not the user is signed in.
    const hash = visibleTextHash(resp.body);
    const probe = await this.loadKeepaliveProbe(cleanDomain, cleanProfile, config, opts, allowLocal, hash);
    if (!probe) return null;
    if (probe.kind === "gated") return pastTheGate(probe);
    if (probe.kind === "public") return null;
    if (probe.anonymousHash === hash) return false;
    // A page that changes by itself differs from what a visitor saw before, whoever looks at it. Only a
    // page that visitors still see as before, and this session does not, belongs to somebody signed in.
    const now = await this.loadKeepaliveProbe(cleanDomain, cleanProfile, config, opts, allowLocal, hash, true);
    if (!now) return null;
    if (now.kind === "gated") return pastTheGate(now);
    if (now.anonymousHash === hash) return false;
    return now.anonymousHash === probe.anonymousHash ? true : null;
  }

  private async loadKeepaliveProbe(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
    currentHash: string,
    /** Ask again, also when the last answer is not old. */
    again = false,
  ): Promise<KeepaliveProbe | null> {
    const url = config.keepaliveUrl!;
    const method = config.keepaliveMethod ?? "GET";
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) return null;
    const saved = this.decryptPayload(file, cleanDomain, cleanProfile).keepaliveProbe;
    const fresh =
      saved &&
      saved.url === url &&
      saved.method === method &&
      Date.now() - saved.checkedAt < KEEPALIVE_PROBE_TTL_MS;
    if (fresh && !again) return saved;

    let probe: KeepaliveProbe;
    try {
      const anon = await executeHttp({
        method,
        url,
        impersonate: "none",
        cutLongAnswer: true,
        timeoutMs: Math.min(assertWithinDeadline(opts.deadlineMs, "anonymous keepalive check"), 10_000),
        ...asVisitor(this.selectCookiesForUrl(cleanDomain, url, cleanProfile)),
        enforcePublicHost: !allowLocal,
        offline: isOfflineMode(opts.offline),
        coalesce: false,
        policyCheck: opts.policyCheck,
        actionKind: keepaliveActionKind(config),
      });
      const failure = classifyHttpResponseFailure({
        status: anon.status,
        body: anon.body,
        finalUrl: anon.finalUrl ?? url,
        contentType: anon.headers["content-type"] ?? "text/html",
        checkLoginAndGeo: true,
      });
      if (failure && failure.kind !== "auth_required") return saved ?? null;
      const refused =
        failure?.kind === "auth_required" ||
        anon.status >= 400 ||
        detectSignedOutJson(anon.body, anon.headers["content-type"] ?? "") !== null;
      const turnedAway = refused || (anon.finalUrl !== undefined && new URL(anon.finalUrl).pathname !== new URL(url).pathname);
      const anonymousHash = refused ? visibleTextHash(anon.body) : await this.hashWithSettings(cleanDomain, cleanProfile, url, method, anon.body, opts, allowLocal);
      const knownToDiffer = saved?.url === url && saved.kind === "differs";
      probe = {
        url,
        method,
        kind: turnedAway
          ? "gated"
          : method !== "HEAD" && (anonymousHash !== currentHash || knownToDiffer)
            ? "differs"
            : "public",
        anonymousHash,
        anonymousAt: placeOf(anon.finalUrl ?? url),
        ...(saved?.url === url && saved.method === method && saved.apart ? { apart: saved.apart } : {}),
        checkedAt: Date.now(),
      };
    } catch {
      return saved ?? null;
    }
    this.saveKeepaliveProbe(cleanDomain, cleanProfile, probe);
    return probe;
  }

  private saveKeepaliveProbe(cleanDomain: string, cleanProfile: string, probe: KeepaliveProbe): void {
    this.withSessionLock(cleanDomain, cleanProfile, () => {
      const existing = this.readRawFile(cleanDomain, cleanProfile);
      if (!existing) return;
      const payload = this.decryptPayload(existing, cleanDomain, cleanProfile);
      const encrypted = this.encryptPayload(
        { ...payload, keepaliveProbe: probe },
        existing.metadata,
        existing.saltHex,
      );
      writeAtomicSecureFile(
        this.sessionFilePath(cleanDomain, cleanProfile),
        JSON.stringify(encrypted, null, 2) + "\n",
      );
    });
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
      /** The answer was a page, so its script or form may still finish the sign-in in a browser. */
      gotPage?: boolean;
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

        const parentSel = this.selectCookiesForUrl(parentDomain, ssoUrl, parentProfile, "sso");
        const childSel = this.selectCookiesForUrl(childDomain, `https://${childDomain}/`, childProfile);
        // While the old sign-in still works the site would just keep it, so a renewal leaves it out.
        const childJar = opts.proactive
          ? childSel.cookieJar.filter((c) => !SESSION_COOKIE_RE.test(c.name))
          : childSel.cookieJar;
        const mergedJar = [...parentSel.cookieJar, ...childJar];
        redactions = [...parentSel.redactionValues, ...childSel.redactionValues];

        const resp = await executeHttp({
          method: "GET",
          url: ssoUrl,
          impersonate: "none",
          timeoutMs: budget,
          maxRedirects: 8,
          ephemeralCookieHeader: parentSel.cookieHeader,
          initialCookieJar: mergedJar,
          ...(config.learned?.includes("fingerprint") && config.fingerprint
            ? { signedInBrowser: config.fingerprint }
            : {}),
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
        const gotPage = resp.status >= 200 && resp.status < 300 && isHtmlResponse(resp.body, ct);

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
            gotPage,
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
            // The site has moved its sign-in page. Its other pages still lead to the new one.
            gotPage: resp.status === 404 || resp.status === 410,
            finalUrl,
            errorCode: "SSO_REJUMP_FAILED",
            error: failure?.reason ?? `SSO re-jump failed with HTTP ${resp.status}.`,
          };
        }

        // Ingest cookie mutations WITHOUT verifying yet so deletion-only responses never verify
        const ingested = this.ingestTransientCookies(childDomain, resp.ephemeralCookies, {
          ...(opts.sessionBorn !== undefined ? { sessionBorn: opts.sessionBorn } : {}),
          profile: childProfile,
          verify: false,
          reauthed: false,
        });
        // Also capture any rotated parent cookies without falsely verifying empty/deleted state
        const parentIngested = this.ingestTransientCookies(parentDomain, resp.ephemeralCookies, {
          allowCreate: false,
          profile: parentProfile,
          verify: false,
        });
        if (parentIngested.receivedLiveCount > 0 && parentIngested.liveCookieCount > 0) {
          this.markVerified(parentDomain, parentProfile);
        }

        // A provider that asks which account to use answers 200 as well, and the site has set its
        // visitor cookies on the way there. Only an answer of the site itself can be a sign-in.
        if (!isSameSite(new URL(finalUrl).hostname, childDomain)) {
          return {
            ok: false,
            rotatedCookies: 0,
            parentExpired: false,
            gotPage,
            finalUrl,
            errorCode: "SSO_REJUMP_FAILED",
            error: `The sign-in at ${new URL(finalUrl).hostname} needs another step before ${childDomain} opens.`,
          };
        }
        const alive =
          ingested.receivedLiveCount > 0
            ? await this.probeSessionAlive(childDomain, childProfile, config, opts, allowLocal)
            : null;
        const onlyBrowserTells = config.keepaliveVia === "browser" || (alive === null && config.browserTellsSignIn);
        if (alive !== false && ingested.receivedLiveCount > 0 && onlyBrowserTells) {
          // Direct requests cannot tell here, and a browser can. New cookies alone are no sign-in.
          return {
            ok: false,
            rotatedCookies: 0,
            gotPage: true,
            finalUrl,
            errorCode: "SSO_REJUMP_FAILED",
            error: `SSO re-jump to ${childDomain} could not be confirmed.`,
          };
        }
        const signedOut = alive === false;
        if (ingested.receivedLiveCount > 0 && ingested.liveCookieCount > 0 && !signedOut) {
          this.markVerified(childDomain, childProfile, { reauthed: true });
          // The old sign-in was left out, so the provider was asked, and let it through without a page.
          if (opts.proactive) this.noteAsked(childDomain, childProfile, config, new Set());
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
          gotPage: gotPage && ingested.deletedCount === 0,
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
          proactive: opts.proactive,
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

    /**
     * Where the sign-in can start, best first. A page to sign up is where a new customer began; the
     * site's own sign-in page, or the app that sends a signed-out person there, comes before it.
     */
    const signInPages = (): string[] => {
      const { origin } = new URL(ssoUrl);
      // An address that leads straight to the provider is the short way. A page with a button comes second.
      const known = config.ssoButton ? [config.ssoPress?.page, ssoUrl] : [ssoUrl, config.ssoPress?.page];
      const pages = [...known, config.reauthUrl, `${origin}/login`, config.appUrl, `${origin}/`].filter((u): u is string => Boolean(u));
      // Earlier versions could learn an address that signs out.
      const own = pages.filter((u) => isSameSite(new URL(u).hostname, childDomain) && !isStateChangingGetUrl(u));
      // An address made for a pop-up does not lead on to the app when it is opened by itself.
      const late = (u: string) => isSignUpAddress(u) || /pop-?up/i.test(new URL(u).pathname);
      return [...new Set([...own.filter((u) => !late(u)), ...own.filter(late)])].slice(0, 6);
    };
    let accountUnknown = false;
    let stuckAt: string | undefined;
    let letGo = false;
    /** The site did not let the browser in. That can pass, so the person is asked only when it lasts. */
    let refused = false;

    // Many identity providers finish the sign-in with a script or a form that only a browser runs.
    const jumpInBrowser = async (): Promise<SessionRecoveryResult | null> => {
      const [start, ...all] = signInPages();
      // A quiet try is one try: the page that worked before, and one more.
      const others = opts.ownBrowser ? all.slice(0, 1) : all;
      const presses = new Map<string, number>();
      const taken = new Set<number>();
      // The browser the person signed in with comes first: the provider knows it.
      for (const browser of opts.proactive ? [opts.ownBrowser ? ("saved" as const) : ("isolated" as const)] : (["saved", "isolated"] as const)) {
        const before = this.signInFingerprint(childDomain, childProfile);
        const visit = await this.visitSite(childDomain, childProfile, config, opts, allowLocal, browser, start, others.length > 0 ? others : [start!], presses, taken);
        if (visit?.accountUnknown) accountUnknown = true;
        if (visit?.stuckAt) stuckAt = visit.stuckAt;
        if (visit?.letGo) letGo = true;
        // A new browser is known to the provider even less.
        if (stuckAt && browser === "saved") break;
        refused = visit?.refused === true;
        if (!visit || visit.signedIn === false || visit.capturedCount === 0) continue;
        // Where only a browser can tell, the visit has just told, and a direct request would say no.
        const alive =
          config.keepaliveVia === "browser"
            ? null
            : await this.probeSessionAlive(childDomain, childProfile, config, opts, allowLocal);
        if (alive === false) continue;
        const changed = this.signInFingerprint(childDomain, childProfile) !== before;
        if (alive === null && !(changed && (visit.viaProvider || config.browserTellsSignIn))) continue;
        this.markVerified(childDomain, childProfile, { reauthed: true });
        this.rememberWay(childDomain, childProfile, config, visit.way);
        if (visit.viaProvider) this.noteAsked(childDomain, childProfile, config, taken);
        return {
          ok: true,
          domain: childDomain,
          profile: childProfile,
          method: "sso_rejump",
          rotatedCookies: visit.capturedCount,
          latencyMs: 0,
        };
      }
      this.leaveOut(childDomain, childProfile, config, taken, !letGo);
      return null;
    };

    const first: SsoJumpOutcome = config.ssoButton || (isStateChangingGetUrl(ssoUrl) && config.learned?.includes("ssoRefreshUrl"))
      ? { ok: false, rotatedCookies: 0, parentExpired: true, gotPage: true, errorCode: "SSO_REJUMP_FAILED" }
      : await attemptJump();
    // A direct request sees a provider's page as a check of the person when a browser would pass it.
    const passable = first.needsMfa && hasSavedBrowserFor(childDomain, childProfile);
    if (first.ok || (first.needsMfa && !passable) || first.botBlocked || first.timedOut) {
      return finalizeJumpOutcome(first);
    }
    if (this.hasSession(parentDomain, parentProfile)) {
      const jumped = first.gotPage || passable || config.reauthUrl ? await jumpInBrowser() : null;
      if (jumped) return jumped;
      if (refused && (opts.proactive || this.recordRecoveryFailure(childDomain, childProfile) < 2)) {
        return finalizeJumpOutcome({
          ...first,
          needsMfa: false,
          errorCode: "BOT_BLOCKED",
          error: `${childDomain} did not let the background browser in, so the sign-in through ${parentDomain} could not finish. The next check tries again.`,
        });
      }
      if (accountUnknown) {
        return finalizeJumpOutcome({
          ...first,
          needsMfa: false,
          errorCode: "SSO_ACCOUNT_UNKNOWN",
          error: `${parentDomain} offers several accounts, and it is not known which one you use for ${childDomain}. Sign in once with \`webrail login ${config.reauthUrl ?? `https://${childDomain}/`}\`; webrail remembers the account you pick.`,
        });
      }
      if (stuckAt && !first.needsMfa) {
        first.error = `The sign-in at ${stuckAt} waits for you: for a password, a code, your agreement, or a page webrail has not seen yet. Sign in once; which buttons you press there is remembered for the next time. Some providers ask at every sign-in. Another way to sign in, such as Google or a password that webrail may keep, avoids that.`;
      }
      // The provider ended its own sign-in too. This site's saved credentials or a person can renew
      // both at once; a sign-in at the provider alone would not bring this site back.
      if (this.getStatus(parentDomain, parentProfile)?.config.ssoOnly) return finalizeJumpOutcome(first);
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
        const second = config.ssoButton ? first : await attemptJump();
        return (second.ok || second.needsMfa || !second.gotPage ? null : await jumpInBrowser()) ?? finalizeJumpOutcome(second);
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
      { forSignIn: true },
    );
    if (res.blockedHostRefs.length > 0) {
      throw new Error(
        `VAULT_HOST_BLOCKED: Vault secret "${ref}" is not permitted for ${redactUrlForLog(targetUrl)}.`,
      );
    }
    if (res.missingRefs.length > 0) {
      throw new Error(
        `VAULT_SECRET_MISSING: Vault secret "${ref}" was not found. Store it via \`${WEBRAIL} vault set ${ref}\`.`,
      );
    }
    const val = res.headers["x-webrail-internal"];
    if (!val) {
      throw new Error(`VAULT_SECRET_MISSING: Vault secret "${ref}" is empty.`);
    }
    return val;
  }

  /**
   * Confirms that the page about to receive a credential is an approved destination. A redirect or
   * a script can move the browser after the login URL was checked, so this runs right before every
   * fill, against the address of the document that holds the field.
   */
  private assertCredentialDestination(ref: string, liveUrl: string, reauthUrl: string): void {
    const host = new URL(liveUrl).hostname;
    const expected = new URL(reauthUrl).hostname;
    const allowedHosts = this.vault.getAllowedHosts(ref);
    let approved = allowedHosts.length > 0 || isSameSite(host, expected);
    if (approved) {
      try {
        // Applies the secret's own host allowlist and the HTTPS requirement.
        this.resolveVaultSecretForUrl(ref, liveUrl);
      } catch (err) {
        if (!(err instanceof Error) || !err.message.startsWith("VAULT_HOST_BLOCKED")) throw err;
        approved = false;
      }
    }
    if (approved) return;
    const hosts = [...new Set([...(allowedHosts.length > 0 ? allowedHosts : [expected]), host])].join(",");
    throw new Error(
      `VAULT_HOST_BLOCKED: The sign-in page is on ${host}, where "${ref}" may not be used. If that is your identity provider, save the secret again with it allowed: \`${WEBRAIL} vault set ${ref} --host ${hosts}\`.`,
    );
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
    opts: SessionNetworkOptions & { deadlineMs: number; inWindow?: PersonsWindow },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult> {
    const reauthUrl = config.reauthUrl!;
    const mode = opts.inWindow ? "browser_form" : (config.reauthMode ?? "http_form");
    const fields = config.reauthFields ?? {};
    const refs = config.vaultRefs ?? {};
    const redactions: string[] = [];

    try {
      assertWithinDeadline(opts.deadlineMs, "vault reauth");
      assertSafePublicUrlSync(reauthUrl, { allowLocalhost: allowLocal });
      opts.policyCheck?.(reauthUrl, "write");
      await assertSafePublicUrl(reauthUrl, { allowLocalhost: allowLocal });

      // A browser sign-in can end on another site. There every field is checked against the live address
      // before it is filled, so here the secret is only read, for a host it is allowed on.
      const read = (ref: string): string => {
        const home = mode === "browser_form" ? this.vault.getAllowedHosts(ref)[0] : undefined;
        try {
          return this.resolveVaultSecretForUrl(ref, reauthUrl);
        } catch (err) {
          if (!home || !String(err).includes("VAULT_HOST_BLOCKED")) throw err;
          return this.resolveVaultSecretForUrl(ref, /^https?:\/\//.test(home) ? home : `https://${home.replace(/^\*\./, "")}/`);
        }
      };
      const username = refs.usernameRef ? read(refs.usernameRef) : undefined;
      const password = refs.passwordRef ? read(refs.passwordRef) : undefined;
      const totpSecret = refs.totpRef ? read(refs.totpRef) : undefined;

      for (const s of [username, password, totpSecret]) {
        if (s && s.length >= 3) redactions.push(s);
      }

      // Validate TOTP secret structure early without generating a potentially stale code yet (M19)
      if (totpSecret) {
        parseTotpSecretOrUri(totpSecret);
      }

      const passkeys = refs.passkeyRef
        ? parsePasskeys(this.resolveVaultSecretForUrl(refs.passkeyRef, reauthUrl))
        : [];
      if (mode === "browser_form" || passkeys.length > 0) {
        return await this.tryBrowserFormReauth(
          cleanDomain,
          cleanProfile,
          config,
          { username, password, totpSecret, passkeys },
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
        const $ = loadPage(preResp.body);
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
          proactive: opts.proactive,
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

      const rejection = detectLoginRejection({
        body: bodySample,
        contentType: ct,
        loginUrl: reauthUrl,
        finalUrl,
      });
      if (rejection) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_REJECTED",
          error: `${cleanDomain} rejected the saved credentials (HTTP ${postResp.status}, ${rejection}).`,
        };
      }
      const setsAuthCookie = (postResp.ephemeralCookies ?? []).some(
        (c) => !isNonAuthCookieName(c.name),
      );

      // H7: Persist cookie mutations first WITHOUT marking verified, then confirm live cookies exist
      const ingested = this.ingestTransientCookies(cleanDomain, postResp.ephemeralCookies, {
        ...(opts.sessionBorn !== undefined ? { sessionBorn: opts.sessionBorn } : {}),
        profile: cleanProfile,
        verify: false,
        reauthed: false,
      });

      if (!setsAuthCookie || ingested.receivedLiveCount === 0 || ingested.liveCookieCount === 0) {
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

      // The login endpoint answered OK; the portal itself has the last word.
      if (
        (await this.probeSessionAlive(cleanDomain, cleanProfile, config, opts, allowLocal)) === false
      ) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_REJECTED",
          error: `Login to ${cleanDomain} returned HTTP ${postResp.status}, but ${redactUrlForLog(config.keepaliveUrl!)} still reports that the session is signed out.`,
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

  /**
   * Remembers an address that worked while signed in, for a session that has none to check itself
   * with. It is tried on the next check, not now.
   */
  offerKeepaliveUrl(domain: string, url: string, profile = "default"): void {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const candidate = scoreKeepaliveCandidate({
      url,
      resourceType: "fetch",
      contentType: "application/json",
      targetHost: cleanDomain,
    });
    if (!candidate) return;
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file || file.metadata.config.keepaliveUrl) return;
    const known = this.decryptPayload(file, cleanDomain, cleanProfile).keepaliveCandidates ?? [];
    if (known.includes(candidate.url) || known.length >= MAX_KEEPALIVE_CANDIDATES) return;
    this.patchMetadata(cleanDomain, cleanProfile, (m, payload) => {
      payload.keepaliveCandidates = [...known, candidate.url];
      return m;
    });
  }

  /**
   * Finds an address that answers a signed-in visitor and turns an anonymous one away, so that it can
   * tell whether the session is alive. Only reads are sent. Returns the address that was chosen.
   */
  async learnKeepaliveUrl(
    domain: string,
    opts: SessionNetworkOptions & { candidates?: string[] } = {},
  ): Promise<string | null> {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) return null;
    const { config } = file.metadata;
    if (config.keepaliveUrl && !config.learned?.includes("keepaliveUrl")) return config.keepaliveUrl;
    const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
    const stored = this.decryptPayload(file, cleanDomain, cleanProfile).keepaliveCandidates ?? [];
    const candidates = [...new Set([...(opts.candidates ?? []), ...stored])].slice(0, MAX_KEEPALIVE_CANDIDATES);
    const deadlineMs = resolveDeadlineMs(opts, DEFAULT_RECOVERY_TIMEOUT_MS);
    let chosen: string | null = null;
    let fallback: string | null = null;
    for (const url of candidates) {
      if (chosen || deadlineMs - Date.now() < 500) break;
      try {
        assertSafePublicUrlSync(url, { allowLocalhost: allowLocal });
        opts.policyCheck?.(url, "read");
        const ask = async (signedIn: boolean) => {
          const own = this.selectCookiesForUrl(cleanDomain, url, cleanProfile);
          const sel = signedIn ? own : null;
          const sentAt = Date.now();
          const resp = await executeHttp({
            method: "GET",
            url,
            impersonate: "none",
            cutLongAnswer: true,
            timeoutMs: Math.min(assertWithinDeadline(deadlineMs, "keepalive check"), 8000),
            ...(sel
              ? {
                  headers: sel.authHeaders,
                  vaultHeaderNames: Object.keys(sel.authHeaders),
                  ephemeralCookieHeader: sel.cookieHeader,
                  initialCookieJar: sel.cookieJar,
                  signedInBrowser: sel.signedInBrowser,
                }
              : asVisitor(own)),
            enforcePublicHost: !allowLocal,
            offline: isOfflineMode(opts.offline),
            coalesce: false,
            policyCheck: opts.policyCheck,
            actionKind: "read",
          });
          const contentType = resp.headers["content-type"] ?? "";
          const failure = classifyHttpResponseFailure({
            status: resp.status,
            body: resp.body,
            finalUrl: resp.finalUrl ?? url,
            contentType: contentType || "text/html",
            checkLoginAndGeo: true,
          });
          const moved = resp.finalUrl !== undefined && new URL(resp.finalUrl).pathname !== new URL(url).pathname;
          // A check for robots, or a limit, turns everybody away.
          const held = failure !== null && failure !== undefined && failure.kind !== "auth_required" && /blocked|limited|restricted/.test(failure.kind);
          const turnedAway =
            !held &&
            (failure?.kind === "auth_required" ||
              resp.status === 401 ||
              resp.status === 403 ||
              moved ||
              detectSignedOutJson(resp.body, contentType) !== null);
          // What the site gives to a guest is no newer sign-in.
          if (sel && failure?.kind !== "auth_required" && resp.status !== 401) {
            this.ingestTransientCookies(cleanDomain, resp.ephemeralCookies, {
              profile: cleanProfile,
              expectedRevision: sel.revision,
              observedAt: sentAt,
              allowCreate: false,
            });
          }
          const usable = !failure && resp.status >= 200 && resp.status < 300;
          return { turnedAway, usable, html: isHtmlResponse(resp.body, contentType), hash: visibleTextHash(resp.body) };
        };
        const signedIn = await ask(true);
        if (signedIn.turnedAway || !signedIn.usable) continue;
        const anonymous = await ask(false);
        if (anonymous.turnedAway) chosen = url;
        else if (!fallback && anonymous.usable && signedIn.html && anonymous.hash !== signedIn.hash) {
          // A page that changes on every visit would always look different from the anonymous one, and so
          // does one that only follows the person's language.
          const sameSettings = await this.hashWithSettings(cleanDomain, cleanProfile, url, "GET", "", { ...opts, deadlineMs }, allowLocal);
          if (sameSettings !== signedIn.hash && (await ask(false)).hash === anonymous.hash) fallback = url;
        }
      } catch {
        // blocked by policy, unreachable, or out of time: try the next one
      }
    }
    chosen ??= fallback;
    this.patchMetadata(cleanDomain, cleanProfile, (m, payload) => {
      delete payload.keepaliveCandidates;
      if (!chosen) return m;
      return {
        ...m,
        config: {
          ...m.config,
          keepaliveUrl: chosen,
          keepaliveVia: "http",
          learned: [...new Set([...(m.config.learned ?? []), "keepaliveUrl"])],
        },
      };
    });
    return chosen;
  }

  /**
   * Learns the same things as a sign-in does, for a session that was saved without them, by opening
   * the site once in a browser. Returns the updated session, or null when the site was not signed in.
   */
  async learnByVisiting(
    domain: string,
    opts: SessionNetworkOptions & { url?: string } = {},
  ): Promise<SessionMetadata | null> {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const meta = this.getStatus(cleanDomain, cleanProfile);
    if (!meta) return null;
    assertNetworkAllowed(`learning from ${cleanDomain}`, isOfflineMode(opts.offline));
    const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
    const deadlineMs = resolveDeadlineMs(opts, DEFAULT_RECOVERY_TIMEOUT_MS);
    const url = opts.url ?? meta.config.appUrl ?? `https://${cleanDomain}/`;
    await assertSafePublicUrl(url, { allowLocalhost: allowLocal });
    for (const browser of ["saved", "isolated"] as const) {
      const visit = await visitSignedIn(this, {
        domain: cleanDomain,
        profile: cleanProfile,
        url,
        browser,
        config: meta.config,
        deadlineMs,
        allowLocalhost: allowLocal,
        policyCheck: opts.policyCheck,
        observe: true,
      });
      if (!visit) continue;
      if (visit.signedIn === false || !visit.seen) return null;
      if (this.getStatus(cleanDomain, cleanProfile)?.createdAt !== meta.createdAt) return null;
      return this.learnFromLogin(cleanDomain, visit.seen, { ...opts, deadlineMs: undefined, timeoutMs: undefined });
    }
    return null;
  }

  /**
   * Keeps what one sign-in showed about a site, so the session can look after itself. Settings a
   * person made are never replaced.
   */
  async learnFromLogin(
    domain: string,
    seen: LoginObservation,
    opts: SessionNetworkOptions = {},
  ): Promise<SessionMetadata | null> {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const before = this.getStatus(cleanDomain, cleanProfile);
    if (!before) return null;
    const born = before.createdAt;
    const learned = new Set(before.config.learned ?? []);
    const patch: PortalSessionConfig = {};
    const learn = <K extends keyof PortalSessionConfig>(key: K, value: PortalSessionConfig[K] | undefined) => {
      if (value === undefined || (before.config[key] !== undefined && !(before.config.learned ?? []).includes(key))) return;
      patch[key] = value;
      learned.add(key);
    };
    // Somebody who signs in another way than before can use another account there. What is known about the
    // old way would lead back to the old one, so it stays only when this sign-in went the same way.
    const provider = seen.identity && !isSameSite(seen.identity.host, cleanDomain) ? seen.identity.host : undefined;
    const passed = provider ? [provider] : (seen.passedProvider ?? []);
    const sameProvider = passed.some((host) => normalizePortalDomain(host) === before.config.ssoParentDomain);
    // Whoever only typed the code that webrail had to ask for finished the sign-in webrail had started.
    if ((provider || (seen.signedInAnew && !seen.continued)) && !sameProvider) {
      if (provider || before.config.ssoParentDomain !== undefined) {
        this.forgetSignIn(cleanDomain, cleanProfile);
        for (const key of SIGN_IN_WAY) learned.delete(key);
      }
      if (provider || !seen.passwordTyped || seen.otherName) this.stopUsingSignInSecrets(cleanDomain, cleanProfile);
    } else if (sameProvider && seen.signedInAnew && !seen.identity?.accounts && learned.delete("ssoAccounts")) {
      // The same provider can hold several accounts, and nothing showed which one it was this time.
      this.patchMetadata(cleanDomain, cleanProfile, (m) => {
        const { ssoAccounts: _accounts, ...config } = m.config;
        return { ...m, config: { ...config, learned: config.learned?.filter((k) => k !== "ssoAccounts") } };
      });
    }
    // This page is opened again in the background, so an address that does something is not kept.
    const reopen = seen.landingUrl ? reusableUrl(seen.landingUrl) : null;
    const landing = reopen && !isStateChangingGetUrl(reopen) && !startsSignIn(reopen) ? reopen : null;
    learn("appUrl", landing ?? undefined);
    learn("reauthUrl", seen.loginUrl);
    if (patch.reauthUrl) learn("reauthMode", "browser_form");
    learn("signInFields", seen.fields);
    // Whoever is quick has signed in before the window was looked at as a visitor.
    if (seen.presses && (seen.signedInAnew || seen.passwordTyped || provider)) {
      const { presses } = seen;
      this.patchMetadata(cleanDomain, cleanProfile, (m, payload) => {
        payload.onTheWay = presses;
        return m;
      });
    }
    if (seen.identity && !isSameSite(seen.identity.host, cleanDomain)) {
      learn("ssoParentDomain", seen.identity.host);
      learn("ssoRefreshUrl", seen.identity.entryUrl);
      if (patch.ssoParentDomain) learn("ssoButton", seen.identity.button);
      learn("ssoPress", seen.identity.press);
      const stepKey = crypto.randomBytes(32).toString("hex");
      const old = before.config.ssoSteps?.length ? this.readRawFile(cleanDomain, cleanProfile) : null;
      learn("ssoSteps", keptSteps(seen.identity.steps ?? [], stepKey, { steps: before.config.ssoSteps, key: old ? this.decryptPayload(old, cleanDomain, cleanProfile).stepKey : undefined }));
      this.patchMetadata(cleanDomain, cleanProfile, (m, payload) => {
        payload.stepKey = stepKey;
        return m;
      });
      learn("ssoHosts", [seen.identity.host, ...seen.identity.otherHosts]);
      learn("ssoAccounts", seen.identity.accounts);
    }
    if (seen.deviceBound) learn("deviceBound", true);
    if (seen.fingerprint) learned.add("fingerprint");
    this.configure(
      cleanDomain,
      {
        ...patch,
        // The default identity is a stand-in; the browser the person used is the real one.
        ...(seen.fingerprint ? { fingerprint: seen.fingerprint } : {}),
        // Signing in to a site on purpose makes it an ordinary session, whatever it was before.
        ssoOnly: false,
        learned: [...learned],
      },
      cleanProfile,
      born,
    );
    const url = await this.learnKeepaliveUrl(cleanDomain, {
      ...opts,
      profile: cleanProfile,
      candidates: [...seen.candidates.map((c) => c.url), ...(landing ? [landing] : [])],
    });
    const replaceable =
      !before.config.keepaliveUrl || (learned.has("keepaliveUrl") && before.config.keepaliveVia === "browser");
    if (!url && replaceable && landing && hasSavedBrowserFor(cleanDomain, cleanProfile)) {
      // No request tells, for example in an app that only posts. The page itself still does.
      learned.add("keepaliveUrl");
      this.configure(
        cleanDomain,
        { keepaliveUrl: landing, keepaliveVia: "browser", learned: [...learned] },
        cleanProfile,
        born,
      );
    }
    if (!url && landing) {
      const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
      const tells = await visitorIsTurnedAway({
        domain: cleanDomain,
        url: landing,
        deadlineMs: Date.now() + 15_000,
        allowLocalhost: allowLocal,
        policyCheck: opts.policyCheck,
      });
      this.configure(cleanDomain, { browserTellsSignIn: tells }, cleanProfile, born);
    }
    // Only what the person has pressed just now, and not when nobody has signed in at all.
    if (Date.now() - (seen.identity?.steppedAt ?? 0) < JUST_GIVEN_MS) await this.comeAgainAtOnce(cleanDomain, cleanProfile, opts);
    return this.getStatus(cleanDomain, cleanProfile);
  }

  /**
   * Whether a provider asks for a permission each time shows only when somebody comes again. So webrail does, quietly and right
   * after the person: nobody has taken back yet what was given a moment ago. When it does not work out, all stays as it is.
   */
  private async comeAgainAtOnce(domain: string, profile: string, opts: SessionNetworkOptions): Promise<void> {
    const meta = this.getStatus(domain, profile);
    if (!meta?.config.ssoRefreshUrl || !meta.config.ssoParentDomain || !meta.config.ssoSteps?.some((s) => s.asks === "unknown") || !hasSavedBrowserFor(domain, profile)) return;
    const deadlineMs = Date.now() + 40_000;
    const release = await this.acquireRecoveryLease(domain, profile, deadlineMs).catch(() => null);
    if (!release) return;
    try {
      await this.trySsoRejump(domain, profile, meta.config, { ...opts, profile, proactive: true, ownBrowser: true, justGiven: true, sessionBorn: meta.createdAt, deadlineMs, _visited: new Set<string>() }, opts.allowLocalhost ?? isLocalhostAllowedByEnv());
    } catch {
      // then it stays unknown, and the person is asked
    } finally {
      release();
    }
  }

  /**
   * Keeps the sign-in at an identity provider, so that the sites behind it can be renewed. Agents
   * cannot use it to open the provider itself, unless the person also signed in there on purpose.
   */
  async captureIdentitySession(
    context: BrowserContext,
    host: string,
    opts: { profile?: string; otherHosts?: string[]; onlyForSso?: boolean } = {},
  ): Promise<void> {
    const cleanDomain = normalizePortalDomain(host);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const existed = this.getStatus(cleanDomain, cleanProfile);
    await this.captureFromPlaywrightContext(context, cleanDomain, {
      profile: cleanProfile,
      extraDomains: opts.otherHosts,
      verify: true,
      reconcileDeletions: false,
    });
    if (!existed || opts.onlyForSso) this.keepOnlyForSso(cleanDomain, cleanProfile);
  }

  /** Marks a sign-in as one that only renews other sites, which agents cannot use to open the provider. */
  keepOnlyForSso(domain: string, profile = "default"): void {
    if (this.hasSession(domain, profile)) this.configure(domain, { ssoOnly: true, learned: ["ssoOnly"] }, profile);
  }

  /** Saves what a person typed to sign in, usable only on this site and where it was typed. */
  saveSignInSecrets(
    domain: string,
    typed: { username?: string; password: string; host: string },
    profile = "default",
  ): SessionMetadata {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    // A password typed at an identity provider belongs there. The site has a form of its own that must
    // never get it.
    const allowedHosts = isSameSite(typed.host, cleanDomain)
      ? [...new Set([cleanDomain, typed.host])]
      : [typed.host];
    const refs = signInSecretRefs(cleanDomain, cleanProfile);
    if (typed.username) this.vault.set(refs.usernameRef, typed.username, { allowedHosts });
    this.vault.set(refs.passwordRef, typed.password, { allowedHosts });
    const config = this.getStatus(cleanDomain, cleanProfile)?.config;
    return this.configure(
      cleanDomain,
      {
        reauthMode: "browser_form",
        reauthUrl: config?.reauthUrl ?? `https://${cleanDomain}/`,
        // Only assumed, so what a later sign-in shows may replace it.
        ...(config?.reauthUrl ? {} : { learned: [...new Set([...(config?.learned ?? []), "reauthUrl"])] }),
        vaultRefs: {
          ...(typed.username ? { usernameRef: refs.usernameRef } : {}),
          passwordRef: refs.passwordRef,
        },
      },
      cleanProfile,
    );
  }

  /** Where its pages keep something, as addresses with their ports. */
  storedOrigins(domain: string, profile = "default"): string[] {
    const [cleanDomain, cleanProfile] = [normalizePortalDomain(domain), sanitizeProfileName(profile)];
    try {
      const file = this.readRawFile(cleanDomain, cleanProfile);
      return file ? Object.keys(this.decryptPayload(file, cleanDomain, cleanProfile).webStorage ?? {}) : [];
    } catch {
      return [];
    }
  }

  /** The hosts at which the saved password may be used: the site, or the provider where it was typed. */
  passwordPlaces(config: PortalSessionConfig): string[] {
    return config.vaultRefs?.passwordRef ? this.vault.getAllowedHosts(config.vaultRefs.passwordRef) : [];
  }

  /** Saves passkeys that a person created for webrail in their account settings on this site. */
  saveSignInPasskeys(domain: string, keys: StoredPasskey[], profile = "default"): SessionMetadata {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const ref = signInSecretRefs(cleanDomain, cleanProfile).passkeyRef;
    this.savePasskeys(ref, keys, [cleanDomain]);
    const config = this.getStatus(cleanDomain, cleanProfile)?.config;
    return this.configure(
      cleanDomain,
      {
        ...(config?.reauthMode ? {} : { reauthMode: "browser_form" }),
        reauthUrl: config?.reauthUrl ?? `https://${cleanDomain}/`,
        vaultRefs: { passkeyRef: ref },
      },
      cleanProfile,
    );
  }

  /** Passkeys already saved for this site, so that a new one is added and not swapped in. */
  loadSignInPasskeys(domain: string, profile = "default"): StoredPasskey[] {
    const ref = signInSecretRefs(normalizePortalDomain(domain), sanitizeProfileName(profile)).passkeyRef;
    const meta = this.getStatus(domain, profile);
    // One of an account that is no longer used here is not mixed with a new one.
    const raw = meta && meta.config.vaultRefs?.passkeyRef !== ref ? undefined : this.vault.get(ref);
    return raw ? parsePasskeys(raw) : [];
  }

  /**
   * Signs out of one site on this machine: its session, what `webrail login` saved to sign in again,
   * and the identity provider's sign-in when no other site needs it.
   */
  signOut(domain: string, profile = "default"): boolean {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    let parent: string | undefined;
    let through: string[] = [];
    try {
      const config = this.getStatus(cleanDomain, cleanProfile)?.config;
      parent = config?.ssoParentDomain;
      through = [...(config?.ssoHosts ?? []), ...(parent ? [parent] : [])];
    } catch {
      // A session that cannot be read is still deleted.
    }
    const deleted = this.delete(cleanDomain, cleanProfile);
    const forgotten = this.forgetSignInSecrets(cleanDomain, cleanProfile);
    if (parent) {
      const rest = this.list().filter((m) => m.profile === cleanProfile);
      const identity = rest.find((m) => m.domain === parent);
      if (identity?.config.ssoOnly && !rest.some((m) => m.config.ssoParentDomain === parent)) {
        this.delete(identity.domain, identity.profile);
      }
    }
    // The browser still knows the account at the provider. Where no other site needs it, it is not there to be used either.
    const needed = this.list().filter((m) => m.profile === cleanProfile).flatMap((m) => [m.domain, m.config.ssoParentDomain ?? m.domain, ...(m.config.ssoHosts ?? [])]);
    if (deleted) leaveInProfile(through.filter((host) => !isSameSite(host, cleanDomain) && !needed.some((n) => isSameSite(n, host))), cleanProfile);
    // The browser profile still holds the cookies. It may be used for this site no longer.
    if (!this.list().some((m) => m.profile === cleanProfile && isSameSite(m.domain, cleanDomain))) {
      forgetProfileDomain(cleanDomain, cleanProfile);
    }
    return deleted || forgotten > 0;
  }

  /**
   * True when the site has turned the saved password or passkey down too often. Many sites lock an
   * account after three to five wrong ones, so it is not sent again until it was saved anew or a
   * person has signed in.
   */
  savedSignInRejected(meta: SessionMetadata): boolean {
    if ((meta.rejectedSignIns ?? 0) < MAX_REJECTED_SIGN_INS || !meta.rejectedAt) return false;
    const refs = Object.values(meta.config.vaultRefs ?? {});
    return !this.vault.list().some((e) => refs.includes(e.ref) && e.updatedAt > meta.rejectedAt!);
  }

  private noteRejectedSignIn(cleanDomain: string, cleanProfile: string, res: SessionRecoveryResult): void {
    const noWay = res.errorCode === "NO_PASSWORD_ASKED";
    const turnedDown =
      noWay ||
      /^REAUTH_(?:REJECTED|FAILED|NO_COOKIES)$/.test(res.errorCode ?? "") &&
      !/HTTP (?:408|429|5\d\d)|net::|ECONN|ENOTFOUND|EAI_AGAIN|fetch failed|timed? ?out/i.test(res.error ?? "");
    if (!turnedDown) return;
    this.patchMetadata(cleanDomain, cleanProfile, (m) => ({
      ...m,
      rejectedSignIns: noWay ? MAX_REJECTED_SIGN_INS : (m.rejectedSignIns ?? 0) + 1,
      rejectedAt: new Date().toISOString(),
    }));
  }

  /**
   * Forgets how the person signed in: the button, the provider, the account and the steps there. The
   * session itself stays. Returns false when nothing had been learned.
   */
  forgetSignIn(domain: string, profile = "default"): boolean {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const keys = SIGN_IN_WAY;
    const config = this.getStatus(cleanDomain, cleanProfile)?.config;
    if (!config || !keys.some((k) => config.learned?.includes(k))) return false;
    const mine = keys.filter((k) => config.learned?.includes(k));
    this.patchMetadata(cleanDomain, cleanProfile, (m) => {
      const next = { ...m.config, learned: m.config.learned?.filter((k) => !(mine as readonly string[]).includes(k)) };
      for (const k of mine) delete next[k];
      return { ...m, config: next };
    });
    return true;
  }

  /** What `webrail login` saved for this site and still uses. Undefined when nothing is saved. */
  savedSignIn(domain: string, profile = "default"): { names: string[]; password?: string } | undefined {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const refs = signInSecretRefs(cleanDomain, cleanProfile);
    const used = this.getStatus(cleanDomain, cleanProfile)?.config.vaultRefs;
    if (used?.passwordRef !== refs.passwordRef && used?.passkeyRef !== refs.passkeyRef) return undefined;
    const names = [
      used.usernameRef === refs.usernameRef ? this.vault.get(refs.usernameRef) : undefined,
      ...this.loadSignInPasskeys(cleanDomain, cleanProfile).map((key) => key.userName),
    ];
    const password = used.passwordRef === refs.passwordRef ? this.vault.get(refs.passwordRef) : undefined;
    return { names: names.filter((name): name is string => Boolean(name)), ...(password ? { password } : {}) };
  }

  /**
   * The password and passkey that `webrail login` saved stay in the vault, and this session does not use
   * them any more. Returns false when it used none.
   */
  stopUsingSignInSecrets(domain: string, profile = "default"): boolean {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(profile);
    const own = new Set<string>(Object.values(signInSecretRefs(cleanDomain, cleanProfile)));
    const used = Object.entries(this.getStatus(cleanDomain, cleanProfile)?.config.vaultRefs ?? {});
    if (!used.some(([, ref]) => own.has(ref))) return false;
    const rest = Object.fromEntries(used.filter(([, ref]) => !own.has(ref)));
    this.patchMetadata(cleanDomain, cleanProfile, (m) => {
      const { vaultRefs: _refs, ...config } = m.config;
      return { ...m, config: Object.keys(rest).length > 0 ? { ...config, vaultRefs: rest } : config };
    });
    return true;
  }

  /** What a browser holds of the sign-in at a site, to notice when the site gives a new one. */
  async signInCookiesIn(context: BrowserContext, domain: string): Promise<Set<string>> {
    const cookies = await context.cookies().catch(() => []);
    return new Set(
      cookies
        .filter((c) => isSessionCookie(c.name) && isSameSite(c.domain.replace(/^\./, ""), normalizePortalDomain(domain)))
        .map((c) => `${c.domain}\0${c.path}\0${c.name}\0${c.value}`),
    );
  }

  /** Deletes the passwords and passkeys that `webrail login` saved. Returns how many were removed. */
  forgetSignInSecrets(domain?: string, profile = "default"): number {
    const own = domain
      ? new Set(Object.values(signInSecretRefs(normalizePortalDomain(domain), sanitizeProfileName(profile))))
      : null;
    const refs = this.vault.list().map((e) => e.ref);
    return refs
      .filter((ref) => (own ? own.has(ref) : ref.startsWith(SIGN_IN_REF_PREFIX)))
      .filter((ref) => this.vault.delete(ref)).length;
  }

  /** Offers the saved passkeys to a sign-in page. Returns true when the site accepted one. */
  private async signInWithPasskey(
    page: Page,
    attached: AttachedPasskeys,
    keys: StoredPasskey[],
    findField: (kind: LoginFieldKind) => Promise<Frame | null>,
    stepBudget: (stage: string, max?: number) => number,
  ): Promise<boolean> {
    const until = Date.now() + stepBudget("passkey", 15_000);
    let nameSent = false;
    while (Date.now() < until) {
      const host = URL.canParse(page.url()) ? new URL(page.url()).hostname : "";
      if (attached.uses() > 0) {
        await page.waitForLoadState("networkidle", { timeout: stepBudget("passkey result", 4000) }).catch(() => {});
        return true;
      }
      // Some pages ask for the passkey by themselves; others have a button, or want the name first.
      if (!(await pressPasskeyButton(page)) && !nameSent) {
        const name = keys.find((k) => k.userName && passkeyCovers(k.rpId, host))?.userName;
        const frame = name ? await findField("username") : null;
        if (name && frame && attached.uses() === 0 && !(await findField("password"))) {
          // A page that asks for the passkey by itself can sign in and move on right here. The field is
          // gone then, which is no failure.
          const found = await frame.$(loginFieldSelector("username")).catch(() => null);
          const field = found && (await enterLoginField(found, "username", stepBudget("passkey name", 1000)).catch(() => null));
          const assertPlace = () => {
            if (new URL(page.url()).hostname !== host) throw new Error("The page has gone on.");
          };
          nameSent = field !== null && (await typeLoginField(page, field, name, { kind: "username", timeoutMs: stepBudget("passkey name", 2000), assertPlace }).catch(() => "gone")) === "right";
          if (nameSent) await submitLoginStep(frame, "username", stepBudget("passkey name step")).catch(() => {});
        }
      }
      await new Promise((r) => setTimeout(r, 300));
    }
    return false;
  }

  /** Stores passkeys so that they can be used only on their own sites and where they were created. */
  savePasskeys(ref: string, keys: StoredPasskey[], extraHosts: string[] = []): void {
    const hosts = new Set([...this.vault.getAllowedHosts(ref), ...extraHosts]);
    // Another process may have signed in meanwhile. A site refuses a counter that goes backwards.
    const raw = this.vault.get(ref);
    const merged = new Map((raw ? parsePasskeys(raw) : []).map((k) => [k.credentialId, k] as const));
    for (const k of keys) {
      merged.set(k.credentialId, { ...k, signCount: Math.max(k.signCount, merged.get(k.credentialId)?.signCount ?? 0) });
    }
    for (const k of merged.values()) {
      hosts.add(k.rpId);
      if (k.rpId.includes(".") && !/^[\d.]+$/.test(k.rpId)) hosts.add(`*.${k.rpId}`);
    }
    this.vault.set(ref, serializePasskeys([...merged.values()]), { allowedHosts: [...hosts] });
  }

  /** Lets the browser the person signed in with renew the session, and copies the result. */
  private async trySavedBrowser(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult | null> {
    if (!hasSavedBrowserFor(cleanDomain, cleanProfile)) return null;
    const before = this.signInFingerprint(cleanDomain, cleanProfile);
    const visit = await this.visitSite(cleanDomain, cleanProfile, config, opts, allowLocal, "saved");
    if (!visit || visit.refused || visit.signedIn === false) return null;
    const alive = await this.probeSessionAlive(cleanDomain, cleanProfile, config, opts, allowLocal);
    if (alive === false) return null;
    const changed = this.signInFingerprint(cleanDomain, cleanProfile) !== before;
    // A new cookie alone can be the one that every visitor gets.
    if (alive === null && !(changed && config.browserTellsSignIn)) return null;
    this.markVerified(cleanDomain, cleanProfile, { reauthed: changed });
    return {
      ok: true,
      domain: cleanDomain,
      profile: cleanProfile,
      method: "saved_browser",
      rotatedCookies: visit.capturedCount,
      latencyMs: 0,
    };
  }

  /** The site changed its sign-in and another button worked: the next return starts with that one. */
  private rememberWay(domain: string, profile: string, config: PortalSessionConfig, way: WayIn | undefined): void {
    const before = config.ssoPress;
    // A provider's own button with a name on it says nothing about itself, see `pressProviderButton`.
    if (!way || (!way.label && !way.id && !way.to)) return;
    const page = way.page ? startAddress(way.page) : null;
    if (before && before.label === way.label && before.id === way.id && before.to === way.to && (!page || before.page === page)) return;
    const { page: _page, ...button } = way;
    this.configure(
      domain,
      {
        ssoPress: { ...button, ...(page ? { page } : {}) },
        learned: [...new Set([...(config.learned ?? []), "ssoPress"])],
      },
      profile,
    );
  }

  private visitSite(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
    browser: "saved" | "isolated",
    url = config.appUrl ?? config.keepaliveUrl ?? config.ssoRefreshUrl ?? `https://${cleanDomain}/`,
    signInPages: string[] = [],
    presses?: Map<string, number>,
    taken?: Set<number>,
  ): Promise<SignedInVisit | null> {
    const stepKey = taken && this.stepsOf(cleanDomain, cleanProfile, config, opts).key;
    return visitSignedIn(this, {
      domain: cleanDomain,
      profile: cleanProfile,
      url,
      browser,
      config,
      deadlineMs: opts.deadlineMs,
      allowLocalhost: allowLocal,
      policyCheck: opts.policyCheck,
      onBusy: opts.onBrowserBusy,
      // A sign-in at the provider starts as a signed-out person. What tells the site that it knows this
      // device stays, or it asks for a code.
      ...(opts.proactive || signInPages.length > 0
        ? {
            // An app that still finds the name of the person without a session signs out once more.
            include: (c) => !isSessionCookie(c.name) && (opts.proactive || !namesUser(c.name)),
            withoutSession: !opts.proactive || opts.ownBrowser === true,
            isSessionCookie: (name: string) => isSessionCookie(name) || namesUser(name),
          }
        : {}),
      ...(config.ssoParentDomain
        ? {
            parent: {
              domain: normalizePortalDomain(config.ssoParentDomain),
              profile: sanitizeProfileName(config.ssoParentProfile ?? cleanProfile),
            },
          }
        : {}),
      ...(config.ssoButton ? { button: config.ssoButton } : {}),
      signInAgain: signInPages.length > 0 || opts.proactive === true,
      providerHosts: config.ssoHosts ?? (config.ssoParentDomain ? [config.ssoParentDomain] : []),
      ...(presses ? { presses } : {}),
      ...(stepKey ? { stepKey, taken, justGiven: opts.justGiven } : {}),
      signInPages,
    });
  }

  /** Changes when any sign-in cookie or stored token changes. */
  private signInFingerprint(cleanDomain: string, cleanProfile: string): string {
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) return "";
    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    return JSON.stringify([
      payload.cookies
        .filter((c) => !isNonAuthCookieName(c.name))
        .map((c) => `${cookieKey(c)}\0${c.value}\0${c.expires}`)
        .sort(),
      payload.webStorage ?? {},
    ]);
  }

  /** What was pressed on the way in, by the person or by webrail. */
  onTheWay(cleanDomain: string, cleanProfile: string): PressOnTheWay[] {
    const file = this.readRawFile(cleanDomain, cleanProfile);
    return (file && this.decryptPayload(file, cleanDomain, cleanProfile).onTheWay) || [];
  }

  /** The page at which the last sign-in stopped, see `goPastNotices`. */
  signInQuestion(domain: string, profile = "default"): SignInQuestion | undefined {
    const [at, own] = [this.resolveSessionDomain(domain, profile), sanitizeProfileName(profile)];
    const file = at ? this.readRawFile(at, own) : null;
    return file && at ? this.decryptPayload(file, at, own).signInQuestion : undefined;
  }

  /** Keeps which button goes on there, and signs in with it. */
  async answerSignIn(domain: string, press: string, profile = "default", opts: SessionNetworkOptions = {}): Promise<SessionRecoveryResult> {
    const [at, own] = [this.resolveSessionDomain(domain, profile) ?? domain, sanitizeProfileName(profile)];
    const open = this.signInQuestion(domain, profile);
    const label = open?.buttons.find((b) => tidyLabel(b) === tidyLabel(press));
    if (!open || label === undefined) {
      const error = open ? `press is one of: ${open.buttons.map((b) => `"${b}"`).join(", ")}.` : `The sign-in at ${at} has no open question.`;
      return { ok: false, domain: at, profile: own, rotatedCookies: 0, latencyMs: 0, errorCode: "INVALID_PARAMS", error };
    }
    this.keepOnTheWay(at, own, [{ ...pressPlace(open.url), label, isNamed: true, ...(open.isBefore ? { isBefore: true } : {}) }]);
    this.setSignInQuestion(at, own, undefined);
    return this.recoverSession(at, { ...opts, profile: own, force: true });
  }

  /** The site let somebody in after all. */
  closeSignInQuestion(domain: string, profile = "default"): void {
    this.setSignInQuestion(this.resolveSessionDomain(domain, profile) ?? domain, sanitizeProfileName(profile), undefined);
  }

  setSignInQuestion(cleanDomain: string, cleanProfile: string, open: SignInQuestion | undefined): void {
    this.patchMetadata(cleanDomain, cleanProfile, (m, payload) => {
      if (open) payload.signInQuestion = open;
      else delete payload.signInQuestion;
      return m;
    });
  }

  /** Goes on past what the site shows after the sign-in, and keeps what led on. */
  async passNotices(
    page: Page,
    domain: string,
    profile: string,
    o: { goal?: string; asksToSignIn: () => Promise<boolean>; left: () => number; allowLocalhost: boolean; policyCheck?: SessionNetworkOptions["policyCheck"] },
  ): Promise<{ hasPressed: boolean; asks?: SignInQuestion }> {
    const { pressed, isThrough, asks, failed } = await goPastNotices(page, {
      goal: o.goal && isSameSite(new URL(o.goal).hostname, domain) && !isStateChangingGetUrl(o.goal) ? o.goal : undefined,
      known: this.onTheWay(domain, profile),
      open: async (url) => {
        o.policyCheck?.(url, "read");
        await assertSafePublicUrl(url, { allowLocalhost: o.allowLocalhost });
        return (await page.goto(url, { waitUntil: "domcontentloaded", timeout: Math.max(1000, Math.min(o.left(), 12_000)) }).catch(() => null)) !== null;
      },
      isOwn: (url) => URL.canParse(url) && isSameSite(new URL(url).hostname, domain),
      asksToSignIn: o.asksToSignIn,
      left: o.left,
    });
    if (pressed.length > 0) this.keepOnTheWay(domain, profile, isThrough ? pressed : [], failed);
    return { hasPressed: pressed.length > 0, ...(asks ? { asks } : {}) };
  }

  /** Keeps what led on, and lets go of what did not. */
  keepOnTheWay(cleanDomain: string, cleanProfile: string, led: PressOnTheWay[], failed?: PressOnTheWay): void {
    const isSame = (a: PressOnTheWay, b: PressOnTheWay) => a.host === b.host && a.path === b.path && a.label === b.label && (a.id === b.id || (a.label !== undefined && (!a.id || !b.id)));
    const known = this.onTheWay(cleanDomain, cleanProfile);
    const named = led.filter((p) => p.isNamed);
    const next = [...known.filter((k) => !named.some((p) => isSame(k, p))), ...led.filter((p) => p.isNamed || !known.some((k) => isSame(k, p)))].filter((p) => !failed || !isSame(p, failed)).slice(-40);
    if (JSON.stringify(next) === JSON.stringify(known)) return;
    this.patchMetadata(cleanDomain, cleanProfile, (m, payload) => {
      payload.onTheWay = next;
      return m;
    });
  }

  /** Changes metadata in place. The revision stays, because no cookie changes. */
  private patchMetadata(
    cleanDomain: string,
    cleanProfile: string,
    change: (meta: SessionMetadata, payload: EncryptedSessionPayload) => SessionMetadata,
  ): SessionMetadata | null {
    return this.withSessionLock(cleanDomain, cleanProfile, () => {
      const existing = this.readRawFile(cleanDomain, cleanProfile);
      if (!existing) return null;
      const payload = this.decryptPayload(existing, cleanDomain, cleanProfile);
      const metadata = change(existing.metadata, payload);
      writeAtomicSecureFile(
        this.sessionFilePath(cleanDomain, cleanProfile),
        JSON.stringify(this.encryptPayload(payload, metadata, existing.saltHex), null, 2) + "\n",
      );
      return metadata;
    });
  }

  /**
   * Opens the app headlessly with the saved cookies and web storage so its own code can renew an
   * expired access token. Returns null when this session has no stored token or nothing was renewed.
   */
  private async tryBrowserRefresh(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    opts: SessionNetworkOptions & { deadlineMs: number },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult | null> {
    const file = this.readRawFile(cleanDomain, cleanProfile);
    if (!file) return null;
    const payload = this.decryptPayload(file, cleanDomain, cleanProfile);
    if (!hasLiveStoredAuth(payload).present) return null;
    const appOrigin =
      Object.keys(payload.webStorage ?? {}).find((o) => new URL(o).hostname.replace(/^www\./, "") === cleanDomain) ??
      Object.keys(payload.webStorage ?? {})[0];
    if (!appOrigin || opts.deadlineMs - Date.now() < 3000) return null;
    const before = JSON.stringify([
      ...(payload.authHeaders ?? []).map((h) => h.value),
      ...Object.values(authHeadersForUrl(appOrigin, payload, { hasAuthCookie: false, sameSite: isSameSite })),
    ]);
    const fp = config.fingerprint ?? DEFAULT_FINGERPRINT;
    let browser: Browser | null = null;
    let guard: { dispose: () => void } | null = null;
    try {
      const { launchChromiumWithFallback } = await import("./dom-runner.js");
      browser = await launchChromiumWithFallback({ headless: true });
      const context = await browser.newContext({
        userAgent: fp.userAgent,
        viewport: fp.viewport,
        locale: fp.locale,
      });
      const injected = await this.injectIntoPlaywrightContext(context, cleanDomain, cleanProfile);
      const page = await context.newPage();
      guard = await installPageSsrfGuards(page, {
        isolatedContext: true,
        allowSafePopups: false,
        allowLocalhost: allowLocal,
        policyCheck: opts.policyCheck,
        actionKind: "read",
      });
      const budget = Math.min(opts.deadlineMs - Date.now(), 12_000);
      await page.goto(`${appOrigin}/`, { waitUntil: "domcontentloaded", timeout: budget });
      await page.waitForLoadState("networkidle", { timeout: Math.min(budget, 5000) }).catch(() => {});
      const now = observedAuthHeaders(context).filter((h) => isSameSite(new URL(h.origin).hostname, cleanDomain));
      const storage = await readWebStorage(context.pages(), (h) => isSameSite(h, cleanDomain));
      const token = authHeadersForUrl(
        appOrigin,
        { webStorage: storage },
        { hasAuthCookie: false, sameSite: isSameSite },
      ).authorization;
      const renewed = [...now.map((h) => h.value), ...(token ? [token] : [])].filter(
        (v) => !before.includes(JSON.stringify(v).slice(1, -1)),
      );
      if (renewed.length === 0) return null;
      const cap = await this.captureFromPlaywrightContext(context, cleanDomain, {
        profile: cleanProfile,
        verify: true,
        reauthed: true,
        baselineCookieKeys: injected.injectedCookieKeys,
        ...(opts.sessionBorn !== undefined ? { sessionBorn: opts.sessionBorn } : {}),
      });
      return {
        ok: true,
        domain: cleanDomain,
        profile: cleanProfile,
        method: "browser_refresh",
        rotatedCookies: cap.capturedCount,
        latencyMs: 0,
      };
    } catch {
      return null;
    } finally {
      guard?.dispose();
      await browser?.close().catch(() => {});
    }
  }

  /**
   * In a window that stands before the person webrail does of the sign-in what it can do with the password that it may
   * keep, and the person does the rest, such as a code. "no": nothing was done, or the site did not take it.
   */
  async signInWithThePerson(domain: string, opts: PersonsWindow & { profile?: string; allowLocalhost?: boolean; policyCheck?: SessionNetworkOptions["policyCheck"]; timeoutMs?: number; /** Called when webrail is about to type. */ begins?: () => void }): Promise<"signed in" | "asks the person" | "no"> {
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    const config = this.getStatus(cleanDomain, cleanProfile)?.config;
    if (!config?.reauthUrl || !config.vaultRefs?.passwordRef) return "no";
    opts.begins?.();
    const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
    const r = await this.tryVaultReauth(cleanDomain, cleanProfile, config, { ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}), deadlineMs: Date.now() + (opts.timeoutMs ?? 60_000), inWindow: { context: opts.context, page: opts.page } }, allowLocal);
    return r.ok ? "signed in" : r.needsMfa ? "asks the person" : "no";
  }

  /** What the person pressed at their provider. A planned renewal in another browser has no person near it, so nothing of it is pressed there. */
  private stepsOf(domain: string, profile: string, config: PortalSessionConfig, opts: { proactive?: boolean; ownBrowser?: boolean }): { steps?: SignInStep[]; key?: string } {
    const file = config.ssoSteps?.length && (!opts.proactive || opts.ownBrowser) ? this.readRawFile(domain, profile) : null;
    const key = file ? this.decryptPayload(file, domain, profile).stepKey : undefined;
    return key ? { steps: config.ssoSteps, key } : {};
  }

  /** What this way back has shown about the permissions that the provider asks for. */
  private noteAsked(domain: string, profile: string, config: PortalSessionConfig, taken: ReadonlySet<number>): void {
    if (config.ssoSteps?.some((s) => s.asks || s.missed)) this.configure(domain, { ssoSteps: stepsAfter(config.ssoSteps, taken) }, profile);
  }

  /**
   * These steps did not lead back. Pressing them at every check could ask somebody for something each time. When the provider
   * has let go and the site has not taken it, such as for an error of a moment, they are taken once more.
   */
  private leaveOut(domain: string, profile: string, config: PortalSessionConfig, taken: ReadonlySet<number>, isStillThere: boolean): void {
    if (taken.size > 0) this.configure(domain, { ssoSteps: config.ssoSteps?.map((step, n) => (taken.has(n) ? { ...step, ...(isStillThere || step.missed ? { off: true } : { missed: true }) } : step)) }, profile);
  }

  private async tryBrowserFormReauth(
    cleanDomain: string,
    cleanProfile: string,
    config: PortalSessionConfig,
    creds: { username?: string; password?: string; totpSecret?: string; passkeys?: StoredPasskey[] },
    redactions: string[],
    opts: SessionNetworkOptions & { deadlineMs: number; inWindow?: PersonsWindow },
    allowLocal: boolean,
  ): Promise<SessionRecoveryResult> {
    const reauthUrl = config.reauthUrl!;
    const fields = config.reauthFields ?? {};
    const fp = config.fingerprint ?? DEFAULT_FINGERPRINT;

    assertWithinDeadline(opts.deadlineMs, "browser_form launch");
    // The browser the person signed in with is the one the site knows. A new one is asked for a code, or
    // taken for a robot.
    const saved = await import("./cdp-fallback.js");
    const own = opts.inWindow
      ? { ...opts.inWindow, release: async () => {} }
      : hasSavedBrowserFor(cleanDomain, cleanProfile) && (!opts.proactive || opts.ownBrowser)
        ? await saved
            .launchPersistentProfilePage({ headless: true, requireExisting: true, brief: true, site: cleanDomain, profileDir: saved.chromeProfileDirFor(cleanProfile) })
            .catch(() => null)
        : null;
    const { launchChromiumWithFallback } = await import("./dom-runner.js");
    const browser = own ? null : await launchChromiumWithFallback({ headless: true });
    let context: BrowserContext | null = own?.context ?? null;
    /** What happens to the person's own browser at the end, and whether there is a new sign-in in it. */
    let leaveBehind: (() => Promise<void>) | undefined;
    let madeSignIn = false;
    /** Puts the cookies back that were taken out of it. */
    const putBack: Array<() => Promise<void>> = [];
    let ssrfGuard: { dispose: () => void } | null = null;
    /** The person goes on in the same window. What listens there for the time of this sign-in goes before that. */
    const leaveWindow: Array<() => unknown> = [];
    let isWithPerson = false;
    const toThePerson = async (o: Parameters<SessionManager["triggerMfaHandoff"]>[1]): Promise<SessionRecoveryResult> =>
      opts.inWindow && (isWithPerson = true)
        ? { ok: false, domain: cleanDomain, profile: cleanProfile, rotatedCookies: 0, needsMfa: true, latencyMs: 0, errorCode: "MFA_REQUIRED", error: o.reason }
        : this.triggerMfaHandoff(cleanDomain, o);
    try {
      assertWithinDeadline(opts.deadlineMs, "browser_form context creation");
      context ??= await browser!.newContext({
        userAgent: fp.userAgent,
        viewport: fp.viewport,
        locale: fp.locale,
        ...(fp.timezoneId ? { timezoneId: fp.timezoneId } : {}),
      });
      const pages = [reauthUrl, ...(config.appUrl ? [config.appUrl] : []), `${new URL(reauthUrl).origin}/`];
      const present = own && config.deviceBound ? new Set((await context.cookies().catch(() => [])).map((c) => `${c.name}\0${c.domain.replace(/^\./, "")}\0${c.path}`)) : null;
      if (own && !opts.inWindow) {
        const inUse = context;
        // A sign-in that is tied to this browser can only be renewed here, so it is never taken out.
        if (!config.deviceBound) putBack.push(await setSignInAside(inUse, pages, (name) => isSessionCookie(name) || namesUser(name)));
        leaveBehind = async () => {
          const signedOut = opts.sessionBorn !== undefined && this.getStatus(cleanDomain, cleanProfile)?.createdAt !== opts.sessionBorn;
          if (signedOut) await clearSignIn(inUse, pages);
          else if (!madeSignIn) for (const back of putBack.reverse()) await back();
        };
      }
      // In the window of the person nothing was taken out yet. What is taken out on the way goes back when it led nowhere.
      if (opts.inWindow) leaveWindow.push(async () => { if (!madeSignIn && !isWithPerson) for (const back of putBack.reverse()) await back(); });
      // Signing in again while still signed in would only land on the app, so the old sign-in stays out.
      // Cookies that mark this device as known are kept, or the site would ask for a code.
      const injected = await this.injectIntoPlaywrightContext(context, cleanDomain, cleanProfile, {
        ...(present
          ? { include: (c) => !present.has(`${c.name}\0${c.domain.replace(/^\./, "")}\0${c.path || "/"}`) }
          : own ? { include: (c) => !isSessionCookie(c.name) && !namesUser(c.name) } : opts.proactive ? { include: (c) => !SESSION_COOKIE_RE.test(c.name) } : {}),
      }).catch(
        () => ({ injectedCount: 0, injectedCookieKeys: [] as string[], revision: 0 }),
      );

      const identity = config.ssoParentDomain
        ? {
            domain: normalizePortalDomain(config.ssoParentDomain),
            profile: sanitizeProfileName(config.ssoParentProfile ?? cleanProfile),
          }
        : null;
      const identityBorn = identity ? this.getStatus(identity.domain, identity.profile)?.createdAt : undefined;
      if (identity) {
        // Its cookies include the one that marks this device as known, which avoids a code request.
        await this.injectIntoPlaywrightContext(context, identity.domain, identity.profile, { use: "sso" }).catch(
          () => null,
        );
      }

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

      // What the person pressed at the provider after the password, such as a permission that it asks for each time.
      const taken = new Set<number>();
      const steps = this.stepsOf(cleanDomain, cleanProfile, config, { ...opts, ownBrowser: Boolean(own) });
      const again = new StepsAgain(context, { hosts: config.ssoHosts ?? [], ...steps, accounts: config.ssoAccounts, taken, justGiven: opts.justGiven });
      const page = own?.page ?? (await context.newPage());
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
      const passkeys = creds.passkeys?.length ? await attachPasskeys(page, creds.passkeys) : null;
      const ownFields = Boolean(fields.usernameSelector || fields.passwordSelector);
      /** From the first moment the page has the password. It can send it before any button is pressed. */
      let given = false;
      /** The password left the page. It is not filled in a second time then, and not sent by a press. */
      let carried = false;
      /** Something left the page that can have been the sign-in. It is not tried again then. */
      let sent = false;
      /**
       * A page that does not listen yet lets the browser send the form its own way, with the password in the
       * address, where it would stand in the logs of the site. That is stopped before it leaves.
       */
      let stoppedPlain = false;
      /** What the page has had of the password so far, the newest first. It gets it letter by letter. */
      const givenParts: string[] = [];
      /** From its first letter until the form is sent. Later an address can have a short word in it that the password begins with. */
      let isTyping = false;
      const stops = (address: string) => given && !ownFields && (isFieldInAddress(creds.password, address) || (isTyping && isPartInAddress(givenParts[0] ?? "", address)));
      /** The page sends the password off before all of it is there. A few letters alone are part of anything. */
      let isLeaving = false;
      /** Some sites say in a small window that the password is wrong, and nowhere on the page. */
      let refusal = false;
      const onDialog = (d: Dialog): void => {
        // A page can ask whether to leave it while its form is full. The sign-in leads away from it.
        if (d.type() === "beforeunload") return void d.accept().catch(() => {});
        refusal ||= given && saysWrongPassword(d.message());
        void d.dismiss().catch(() => {});
      };
      page.on("dialog", onDialog);
      if (opts.inWindow) leaveWindow.push(() => page.off("dialog", onDialog));
      /**
       * Some pages tell their server every letter that is typed, and sign in only at the button. Such a page
       * has sent the name before, to the same place, without the password. There the button is still pressed once.
       */
      const toldName = new Set<unknown>();
      let onlyTold = false;
      const noteCarried = (place: unknown) => {
        onlyTold = (carried ? onlyTold : true) && toldName.has(place);
        carried = sent = true;
      };
      const valuesBefore = new Set<string>();
      page.on("request", (req) => {
        const address = req.url();
        const place = `${req.method()} ${address.split(/[?#]/)[0]}`;
        const strange = /^(?:fetch|xhr|script)$/.test(req.resourceType()) ? unreadableValues(creds.password, address).filter((value) => !valuesBefore.has(value)) : [];
        for (const value of strange) valuesBefore.add(value);
        if (given && req.isNavigationRequest() && stops(address)) return;
        const holds = (secret: string | undefined) => carriedInAddress(secret, address) || carries(secret, req.postData()) || carriedInHeaders(secret, req.headers());
        if (given && holds(creds.password)) return noteCarried(place);
        // That a request has left is heard of a moment later, and the next letters can be there by then.
        const part = given ? givenParts.find(holds) : undefined;
        isLeaving ||= part !== undefined && part.length >= 4 && !toldName.has(place);
        if (!part && holds(creds.username)) toldName.add(place);
        if (!given) return;
        sent ||= !/^(?:GET|HEAD|OPTIONS)$/.test(req.method()) || carriedInAddress(creds.username, address) || standsInPath(creds.password, address) || strange.length > 0;
      });
      page.on("websocket", (ws) =>
        ws.on("framesent", ({ payload }) => {
          const text = payload.toString();
          if (given && carries(creds.password, text)) return noteCarried(ws);
          if (carries(creds.username, text)) toldName.add(ws);
          sent ||= given;
        }),
      );
      if (creds.password && !ownFields) {
        const inAddress = (url: URL): boolean => stops(url.href);
        if (opts.inWindow) leaveWindow.push(() => page.unroute(inAddress));
        await page.route(
          inAddress,
          (route) => {
            if (!route.request().isNavigationRequest()) return route.fallback();
            stoppedPlain = true;
            // The page stays as it is. Any other reason would put an error page in its place.
            return route.abort("aborted");
          },
        );
      }
      // Earlier versions could learn an address that signs out.
      await page.goto(isStateChangingGetUrl(reauthUrl) && config.learned?.includes("reauthUrl") ? new URL(reauthUrl).origin : reauthUrl, {
        waitUntil: "domcontentloaded",
        timeout: gotoBudget,
      });

      const stepBudget = (stage: string, max = 8000) =>
        Math.min(assertWithinDeadline(opts.deadlineMs, `browser_form ${stage}`), max);
      // A code that came by mail may go where the password may go, and nowhere else.
      const refFor = (kind: LoginFieldKind) => config.vaultRefs?.[`${kind}Ref`] ?? (kind === "totp" ? config.vaultRefs?.passwordRef : undefined) ?? "";
      const accepts = (kind: LoginFieldKind) => (frame: Frame) => {
        try {
          this.assertCredentialDestination(refFor(kind), frameDocumentUrl(frame), reauthUrl);
          return true;
        } catch {
          return false;
        }
      };
      /** Nobody looks at this page, and the person has shown which fields to use. */
      const how = { alone: true, noted: config.signInFields };
      const findField = (kind: LoginFieldKind) => findLoginField(page, kind, accepts(kind), how);
      const waitForField = (kinds: LoginFieldKind[], timeoutMs: number) => waitForLoginField(page, kinds, timeoutMs, accepts(kinds[0]!), how);
      const makesAccount = (frame?: Frame) => isSignUpForm(page, frame, true);
      /** The field for the password shows what is typed into it, so nothing was. */
      let wouldShow = false;
      const open = async (kind: LoginFieldKind, timeoutMs: number) => {
        const at = await openLoginField(page, kind, accepts(kind), how, timeoutMs);
        if (kind === "password") wouldShow = !at.frame && at.shows;
        return at.frame ? at : null;
      };
      const openNamed = async (kind: LoginFieldKind, selector: string) => {
        const found = await page.waitForSelector(selector, { timeout: stepBudget(`${kind} field`) });
        const field = (await enterLoginField(found, kind, stepBudget(`${kind} field`), true)) ?? found;
        if (kind === "password" && (wouldShow = !(await hidesTyping(field)))) return null;
        return { frame: page.mainFrame(), field };
      };
      const fillField = async (
        kind: LoginFieldKind,
        value: string | (() => Promise<string>),
        selector?: string,
        isRepeat = false,
      ): Promise<Frame | null> => {
        // What the page does on the click has happened before anything about it is decided.
        const at = selector ? await openNamed(kind, selector) : await open(kind, stepBudget(`${kind} field`, 6000));
        if (!at) return null;
        const { frame, field } = at;
        const budget = stepBudget(`${kind} fill`);
        // A field of one line holds no line breaks, and typing one would send the form.
        const text = (typeof value === "string" ? value : await value()).replace(/[\r\n]+/g, "");
        // Any step before this one can have led to the page where a new account is made.
        if (!ownFields && kind !== "totp" && (await makesAccount(frame))) return null;
        this.assertCredentialDestination(refFor(kind), frameDocumentUrl(frame), reauthUrl);
        if (kind === "password") {
          // Whatever happens on the page, there is an end to it.
          if (sent || timesFilled >= 3) return null;
          timesFilled++;
          given = trackingSubmitStatus = isTyping = true;
          isLeaving = false;
        }
        // Everything goes through the element and not the selector, and fails if the page has moved on since the check.
        if (kind === "totp") {
          // With a box for each digit the page itself moves on to the next one.
          if ((await codeWanted(frame)).hasBoxes) await page.keyboard.type(text, { delay: 40 });
          else await field.fill(text, { timeout: budget });
          return frame;
        }
        const typed = await typeLoginField(page, field, text, {
          kind,
          timeoutMs: budget,
          isAtOnce: isRepeat,
          assertPlace: () => this.assertCredentialDestination(refFor(kind), frameDocumentUrl(frame), reauthUrl),
          ...(kind === "password"
            ? {
                onGiven: (part) => void givenParts.unshift(part),
                isLeaving: () => isLeaving,
                isSent: (isEmpty) => (carried && !onlyTold) || (sent && isEmpty),
                mayRepeat: () => timesFilled < 3 && ++timesFilled > 0,
              }
            : {}),
        });
        if (typed === "shows") wouldShow = true;
        if (typed === "wrong") changedByPage = kind;
        if (typed === "shows" || typed === "wrong") return null;
        if (typed === "redrawn") return fillField(kind, text, selector, true);
        if (!ownFields) filled.set(kind, text);
        return frame;
      };
      const filled = new Map<LoginFieldKind, string>();
      let timesFilled = 0;
      /** The page makes something else of what is typed into this field, so nothing is sent. */
      let changedByPage: LoginFieldKind | undefined;
      /**
       * Many pages are drawn first and listen a moment later. What was filled in before that is gone then,
       * so it is looked at twice before the form is sent, and filled in again when it is not there.
       */
      const keepFilled = async () => {
        const until = Date.now() + stepBudget("filled fields", 6000);
        for (let steady = 0; steady < 2 && Date.now() < until; ) {
          await page.waitForTimeout(250);
          steady++;
          for (const [kind, text] of [...filled]) {
            const frame = await findField(kind);
            if (!frame) continue;
            const now = await frame.inputValue(loginFieldSelector(kind), { timeout: 1000 }).catch(() => "");
            if (now !== "") continue;
            // A page that sent the password by itself, and was turned down, empties the field as well.
            if (kind === "password" && (await hasSentIt(() => sent))) return;
            steady = 0;
            if (!(await fillField(kind, text))) return;
          }
        }
      };
      const fillTotp = async () => {
        const secret = creds.totpSecret;
        if (!secret) return null;
        // M19: the code is generated once the field is ready, so a slow page cannot make it expire
        return fillField(
          "totp",
          () => this.generateFreshTotpCode(secret, opts.deadlineMs, redactions),
          fields.totpSelector,
        );
      };
      const startedAt = Date.now();
      /** When the name and the password left for the site. It sends a code after that. */
      let submittedAt = startedAt;
      /** The field that a code from the mailbox went into, when the site asked for nothing else. */
      let mailed: Frame | null = null;
      const mailedCodes: string[] = [];
      /** The site sends the code by mail, and the person lets webrail take it out of their mailbox. */
      const fillMailedCode = async (): Promise<Frame | null> => {
        const at = creds.totpSecret || ownFields || opts.proactive || mailedCodes.length > 1 || !areCodesOn() ? null : await findField("totp");
        if (!at || (await findField("password")) || !(await wantsOnlyCode(at))) return null;
        this.assertCredentialDestination(refFor("totp"), frameDocumentUrl(at), reauthUrl);
        const { length, digitsOnly } = await codeWanted(at);
        const site = new URL(frameDocumentUrl(at)).hostname;
        // What comes after it, the answer of the site and the way back, takes some seconds as well.
        const code = await codeFromMailbox({ site, since: submittedAt, until: opts.deadlineMs - 12_000, length, digitsOnly, name: creds.username, refused: mailedCodes });
        if (!code) return null;
        redactions.push(code);
        mailedCodes.push(code);
        // The mailbox took a while. It goes only into the page that asked for it.
        const now = await findField("totp");
        return now && new URL(frameDocumentUrl(now)).hostname === site ? fillField("totp", code) : null;
      };
      /** The page shows such a field, and no click reaches it. */
      const isCovered = async (kind: LoginFieldKind) => !(await findField(kind)) && (await findLoginField(page, kind, accepts(kind))) !== null;
      /** The field that was covered on the known page, before the site's other pages were tried. */
      let coveredAt = "";
      const missingField = async (kind: LoginFieldKind): Promise<SessionRecoveryResult> => {
        const place = `the ${kind} field on ${redactUrlForLog(page.url() || reauthUrl)}`;
        const byHand = `Sign in yourself with: npx webrail login ${redactUrlForLog(reauthUrl)}`;
        const covered = (await isCovered(kind)) ? place : coveredAt;
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "LOGIN_FIELD_NOT_FOUND",
          error: wouldShow
            ? `What is typed into ${place} can be read there, so the saved password was not put into it. ${byHand}`
            : changedByPage
              ? `The page makes something else of what is typed into ${place.replace(kind, changedByPage)}, so the form was not sent. ${byHand}`
              : covered
                ? `Something lies over ${covered}, such as a question about cookies. ${byHand}`
                : `Could not find ${place}. Set it with --${kind}-selector.`,
        };
      };

      /** A site can remember that only the code is missing, and shows nothing else then. That takes the person, or their mailbox. */
      const noNameAsked = async (): Promise<SessionRecoveryResult | null> => {
        if ((mailed = await fillMailedCode())) return null;
        const at = creds.totpSecret || ownFields ? null : await findField("totp");
        const onlyCode = at && !(await findField("username")) && !(await findField("password")) && (await wantsOnlyCode(at));
        if (!onlyCode) return missingField("username");
        return await toThePerson({
          proactive: opts.proactive,
          profile: cleanProfile,
          url: reauthUrl,
          reason: `${cleanDomain} asks for a one-time code to finish the sign-in.`,
          webhookUrl: opts.webhookUrl ?? config.webhookUrl,
          webhookFormat: config.webhookFormat,
          allowLocalhost: allowLocal,
          offline: isOfflineMode(opts.offline),
          policyCheck: opts.policyCheck,
          deadlineMs: opts.deadlineMs,
          reuseExisting: true,
        });
      };

      const either = (ms: number) => waitForField(["username", "password"], stepBudget("login form", ms));
      /** Where the sign-in could be started, when that was not at the known address. */
      let foundAt: string | null = null;
      /** Some checks of the browser end by themselves after a few seconds, for everybody who waits. */
      const letThrough = async () => {
        const until = Date.now() + stepBudget("browser check", 12_000);
        while ((heldUp = await isHeldBack(page)) && !(await showsPuzzle(page)) && Date.now() < until) await page.waitForTimeout(500);
        everHeldUp ||= heldUp;
      };
      let heldUp = false;
      let everHeldUp = false;
      if (!ownFields) await letThrough();
      const misplaced = isNoSignInStart(reauthUrl) || isStateChangingGetUrl(reauthUrl) || (await makesAccount());
      // A field for a name is on many pages: a search, a newsletter. It counts only where a sign-in is asked for.
      // The site's own "Log in" or "Sign in with email" leads there as well, when the field is new after it.
      const ready = async (ms: number, ledThere = false) => {
        const at = await either(ms);
        return at !== null && (ledThere || at.isNoted || (await asksForName(page)) || (await showsLoginForm(page))) && !(await makesAccount());
      };
      // An address the person set themselves is believed.
      const chosen = Boolean(config.reauthUrl) && !config.learned?.includes("reauthUrl") && reauthUrl !== `https://${cleanDomain}/`;
      const opens = async (ms: number) => (chosen ? (await either(ms)) !== null : ready(ms));
      const known = this.onTheWay(cleanDomain, cleanProfile);
      const isCoveredNow = async () => (await isCovered("username")) || (await isCovered("password"));
      /** Presses what stands before the form, as the person did or until one button leads to it. */
      const clearWay = async (at: string) => {
        if (!own && !(await isCoveredNow())) {
          // Whoever is still signed in is led on to the app from here.
          await setSignInAside(context!, pages, (name) => isSessionCookie(name) || namesUser(name));
          if (!(await page.goto(at, { waitUntil: "domcontentloaded", timeout: stepBudget("sign-in page", 12_000) }).catch(() => null))) return false;
          await letThrough();
          if (await opens(2500)) return true;
        }
        const { led, asks: open } = await clearWayToForm(page, {
          known,
          isCovered: isCoveredNow,
          isFree: () => opens(2500),
          again: async () => (await page.goto(at, { waitUntil: "domcontentloaded", timeout: stepBudget("sign-in page", 12_000) }).catch(() => null)) !== null && ((await letThrough()), true),
          left: () => opts.deadlineMs - Date.now() - 15_000,
        });
        if (led) this.keepOnTheWay(cleanDomain, cleanProfile, led);
        if (open || this.signInQuestion(cleanDomain, cleanProfile)) this.setSignInQuestion(cleanDomain, cleanProfile, open);
        return led !== undefined;
      };
      /** The page leads to its form when its own "Log in" or "Sign in with email" is pressed. */
      const offered = async () => {
        const fresh = !(await either(1));
        const press = (await isCoveredNow()) ? "reached" : undefined;
        const byName = async () => Boolean(creds.password) && (await choosePasswordWay(page, "name", creds.username, press)) && (await ready(5000, fresh));
        return (await byName()) || ((await pressSignInOffer(page, press)) && ((await ready(5000, fresh)) || (await byName())));
      };
      const isKnownPlace = () => {
        const { host, path } = pressPlace(page.url());
        return known.some((p) => p.isBefore && p.host === host && p.path === path);
      };
      const isOpen = isNoSignInStart(reauthUrl) || isStateChangingGetUrl(reauthUrl) || (await either(2500)) !== null || (((await isCoveredNow()) || isKnownPlace()) && (await clearWay(reauthUrl)));
      /** It was waited for once by now. */
      const firstWait = isOpen ? 2500 : 200;
      if (!ownFields && !config.ssoButton && (misplaced || (creds.password && !passkeys && !(await opens(firstWait))))) {
        if (!misplaced && (await isCovered("username"))) coveredAt = `the username field on ${redactUrlForLog(page.url())}`;
        // The known page does not ask to sign in, or not any more. The site's other pages lead there.
        const { origin } = new URL(reauthUrl);
        // The page the person uses sends a signed-out visitor to the sign-in, or offers it at the top.
        const own = config.appUrl && isSameSite(new URL(config.appUrl).hostname, cleanDomain) && !isStateChangingGetUrl(config.appUrl) ? [config.appUrl] : [];
        for (const start of new Set([reauthUrl, ...own, `${origin}/login`, `${origin}/`])) {
          if (start !== reauthUrl) {
            opts.policyCheck?.(start, "read");
            await assertSafePublicUrl(start, { allowLocalhost: allowLocal });
            const answer = await page.goto(start, { waitUntil: "domcontentloaded", timeout: stepBudget("sign-in page", 12_000) }).catch(() => null);
            if (!answer) continue;
            await letThrough();
            if (await ready(2500)) foundAt = start;
          } else if (misplaced) continue;
          if (foundAt === null && !(await offered())) continue;
          foundAt = start;
          coveredAt = "";
          break;
        }
        if (!foundAt && (everHeldUp || (await isHeldBack(page)))) {
          return {
            ok: false,
            domain: cleanDomain,
            profile: cleanProfile,
            rotatedCookies: 0,
            latencyMs: 0,
            errorCode: "BOT_BLOCKED",
            error: `${cleanDomain} did not let the background browser in, so the saved sign-in could not be used.`,
          };
        }
        // No page of the site has a form. The first one can ask for something before it shows it.
        if (!foundAt && !misplaced && (await page.goto(reauthUrl, { waitUntil: "domcontentloaded", timeout: stepBudget("sign-in page", 12_000) }).catch(() => null)) && (await clearWay(reauthUrl))) {
          foundAt = reauthUrl;
          coveredAt = "";
        }
        const stop = !foundAt && !chosen && !passkeys ? await noNameAsked() : null;
        if (stop) return stop;
      }
      if (!mailed && !ownFields && (await makesAccount())) {
        const stop = await noNameAsked();
        if (stop) return stop;
      }

      // The site may show a login form of its own next to the button for the company sign-in.
      if (config.ssoButton && ((await showsLoginForm(page)) || (await offersSignIn(page)))) {
        if (await clickLabelled(page, config.ssoButton)) {
          await page
            .waitForURL((u) => !isSameSite(u.hostname, cleanDomain), {
              waitUntil: "domcontentloaded",
              timeout: stepBudget("company sign-in", 8000),
            })
            .catch(() => {});
        }
      }
      const passkeyUsed = passkeys
        ? await this.signInWithPasskey(page, passkeys, creds.passkeys!, findField, stepBudget)
        : false;
      if (passkeys && passkeyUsed && this.vault.get(config.vaultRefs!.passkeyRef!) !== undefined) {
        this.savePasskeys(config.vaultRefs!.passkeyRef!, passkeys.current());
      } else if (passkeys && !creds.password) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_REJECTED",
          error: `${cleanDomain} did not accept the saved passkey. Create a new one with: ${WEBRAIL} login ${reauthUrl} --add-passkey`,
        };
      }

      // Some sites show only buttons first: "Continue with Google", "Sign in with email".
      if (creds.password && !passkeyUsed && !ownFields) {
        if (!(await either(2500)) && (await choosePasswordWay(page, "name", creds.username, (await isCovered("username")) ? "reached" : undefined))) await either(5000);
      }

      // Tracks which field was filled last, because that field's form is the one to submit.
      let lastField: { kind: LoginFieldKind; frame: Frame } | null = null;
      /**
       * A site that signs people in can remember who was there last, and asks only for the password then. It gets that
       * when it says that it is for the saved account. Otherwise the password could go to another one, so the site is
       * asked anew without what it knows the person by: first as after a sign-out, then as a stranger.
       */
      const isNamedThere = async (): Promise<boolean | SessionRecoveryResult> => {
        const forgets = config.deviceBound ? [] : [(name: string) => isSessionCookie(name) || namesUser(name), () => true];
        for (;;) {
          const at = await findField("password");
          if (!at || (await findField("username"))) return false;
          if (await asksPasswordOf(at, creds.username!)) return true;
          // The field for the name can be drawn a moment later, or something lies over it.
          if ((await isCovered("username")) || (await waitForField(["username"], stepBudget("login form", 1500)))) return false;
          const isForgotten = forgets.shift();
          if (!isForgotten) break;
          putBack.push(await setSignInAside(context!, [frameDocumentUrl(at)], isForgotten));
          if (!(await page.goto(foundAt ?? reauthUrl, { waitUntil: "domcontentloaded", timeout: stepBudget("sign-in page", 12_000) }).catch(() => null))) return false;
          await letThrough();
          if (!(await opens(5000))) await offered();
        }
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "LOGIN_FIELD_NOT_FOUND",
          error: `${redactUrlForLog(page.url())} asks only for a password and does not say that it is for the saved account, so the password was not sent. Sign in yourself with: ${WEBRAIL} login ${redactUrlForLog(reauthUrl)}`,
        };
      };
      const isNamed = creds.username && creds.password && !passkeyUsed && !mailed && !ownFields ? await isNamedThere() : false;
      if (typeof isNamed === "object") return isNamed;
      if (creds.username && !passkeyUsed && !mailed && !isNamed) {
        const frame = await fillField("username", creds.username, fields.usernameSelector);
        const stop = frame ? null : await noNameAsked();
        if (stop) return stop;
        if (frame) lastField = { kind: "username", frame };
      }
      if (creds.password && !passkeyUsed && !mailed) {
        const passwordVisible = fields.passwordSelector
          ? await page.isVisible(fields.passwordSelector).catch(() => false)
          : (await open("password", 0)) !== null;
        if (!passwordVisible && lastField) {
          // Identifier-first login: the password is asked for only after the first step.
          if (!fields.usernameSelector || (await findField("username"))) {
            await keepFilled();
            if (await makesAccount((await findField("username")) ?? lastField.frame)) return missingField("password");
            submittedAt = Date.now();
            await submitLoginStep((await findField("username")) ?? lastField.frame, "username", stepBudget("identifier step"));
          }
          // After the name a site can offer to send a code, with the password as another way.
          const asked = await waitForField(["password"], stepBudget("password step", 3500));
          const way = !asked && (await choosePasswordWay(page, "password"));
          if (!fields.passwordSelector && (!asked || (await makesAccount(asked.frame)))) {
            // The site mails a link or a code, or wants to make a new account for this name. Trying
            // again would only send the person more mail.
            const late = asked || (await waitForField(["password"], stepBudget("password step", way ? 6000 : 3000)));
            if (wouldShow) return missingField("password");
            if (!late) mailed = await fillMailedCode();
            if (!mailed && (!late || (await makesAccount(late.frame)))) {
              return {
                ok: false,
                domain: cleanDomain,
                profile: cleanProfile,
                rotatedCookies: 0,
                latencyMs: 0,
                errorCode: "NO_PASSWORD_ASKED",
                error: `${cleanDomain} did not ask for the password after the name, so the saved one is not used there again.`,
              };
            }
          }
        }
        // The name shows whether the page listens by now, so that the password is filled in only once.
        if (!mailed && !ownFields && filled.size > 0) {
          await page.waitForLoadState("networkidle", { timeout: stepBudget("login page", 1500) }).catch(() => {});
          await keepFilled();
        }
        const frame = mailed ? null : await fillField("password", creds.password, fields.passwordSelector);
        if (!frame && !mailed) return missingField("password");
        if (frame) lastField = { kind: "password", frame };
      }
      if (mailed) lastField = { kind: "totp", frame: mailed };
      let totpFilled = false;
      if (creds.totpSecret && !passkeyUsed) {
        const totpVisible = fields.totpSelector
          ? await page.isVisible(fields.totpSelector).catch(() => false)
          : Boolean(await findField("totp"));
        if (totpVisible) {
          const frame = await fillTotp();
          if (frame) {
            totpFilled = true;
            lastField = { kind: "totp", frame };
          }
        }
      }

      trackingSubmitStatus = true;
      let postLoginMatched = false;
      /** The site had not answered yet when the time was up. That is no refusal. */
      let stillWorking = false;
      let puzzle = false;
      let newAccount = false;
      const settle = async (frame: Frame | null, kind: LoginFieldKind | null) => {
        if (kind === "password") submittedAt = Date.now();
        const navP = page
          .waitForNavigation({ waitUntil: "domcontentloaded", timeout: stepBudget("navigation", 4000) })
          .catch(() => null);
        await tickStaySignedIn(page, accepts("password"));
        // The page can have changed since it was filled in. A password is never sent to make a new account.
        if (frame && kind && kind !== "totp" && !ownFields && (await makesAccount(frame))) {
          newAccount = true;
          return;
        }
        // A page that has gone on has no such field any more. One that something lies over is still seen where it was marked.
        const isGone = async () => (await waitForField(["password"], stepBudget("password field", 1000))) === null && !(await frame!.isVisible(loginFieldSelector("password")).catch(() => false));
        const alreadySent = async () =>
          kind === "password" && !ownFields && ((carried && (!onlyTold || (await isGone()))) || (sent && (await frame!.inputValue(loginFieldSelector("password"), { timeout: 1000 }).catch(() => "-")) === ""));
        if (frame && kind) {
          isTyping = false;
          if (kind === "password" && !(await alreadySent())) await tickAsBefore(page, known, async () => (await findField("password")) !== null);
          if (!(await alreadySent())) await submitLoginStep(frame, kind, stepBudget("submit"));
        } else {
          isTyping = false;
          await page.click(fields.submitSelector!, { timeout: stepBudget("submit") });
        }
        await navP;
        if (frame && kind === "password") {
          // Some sites check the browser for several seconds first, and the page waits as a person would.
          const until = Date.now() + stepBudget("answer", 20_000);
          const busy = async () => {
            const now = await submitButtonState(frame);
            return now !== null && now.asking && (now.off || now.text === "");
          };
          while ((stillWorking = await busy()) && !(puzzle = await showsPuzzle(page)) && Date.now() < until) await page.waitForTimeout(400);
        }
        const idleRem = opts.deadlineMs - Date.now();
        if (idleRem > 50) {
          await page.waitForLoadState("networkidle", { timeout: Math.min(idleRem, 1500) }).catch(() => {});
        }
      };
      // A one-time code can be asked for on its own page after the password was accepted.
      const completeTotpStep = async () => {
        if (!creds.totpSecret && areCodesOn() && !opts.proactive && !puzzle) {
          // A site that asks again has turned the code down. There can be a newer one.
          for (let frame: Frame | null; (await waitForField(["totp"], stepBudget("code step", 2500))) && (frame = await fillMailedCode()); ) await settle(frame, "totp");
          return;
        }
        if (!creds.totpSecret || totpFilled) return;
        const asked = fields.totpSelector
          ? await page
              .waitForSelector(fields.totpSelector, { timeout: stepBudget("TOTP step", 4000) })
              .then(() => true, () => false)
          : Boolean(await waitForField(["totp"], stepBudget("TOTP step", 2500)));
        if (!asked) return;
        const frame = await fillTotp();
        if (!frame) return;
        totpFilled = true;
        if (!(await findField("totp"))) {
          await page.press(fields.totpSelector!, "Enter", { timeout: stepBudget("TOTP submit") });
          await page.waitForLoadState("networkidle", { timeout: stepBudget("TOTP result", 4000) }).catch(() => {});
          return;
        }
        await settle(frame, "totp");
      };

      if (!fields.submitSelector && lastField) {
        // Mark the field again: a filled page may have re-rendered it.
        await keepFilled();
        await settle((await findField(lastField.kind)) ?? lastField.frame, lastField.kind);
        // Nothing left the page, so the site has not turned anything down: the button did nothing yet.
        for (let again = 0; again < 2 && lastField.kind === "password" && !ownFields && !sent && !newAccount && !changedByPage && !puzzle && !stillWorking && (await findField("password")); again++) {
          await page.waitForTimeout(800);
          if (creds.username && (await findField("username")) && !(await fillField("username", creds.username))) break;
          const frame = await fillField("password", creds.password!);
          if (!frame) break;
          await keepFilled();
          await settle(frame, "password");
        }
        await completeTotpStep();
        if (fields.postLoginSelector) {
          postLoginMatched = await page
            .waitForSelector(fields.postLoginSelector, { timeout: stepBudget("postLoginSelector") })
            .then(() => true, () => false);
        }
      } else if (fields.submitSelector && !passkeyUsed) {
        isTyping = false;
        await tickStaySignedIn(page, accepts("password"));
        if (fields.postLoginSelector) {
          const clickBudget = Math.min(assertWithinDeadline(opts.deadlineMs, "browser_form submit"), 8000);
          await page.click(fields.submitSelector, { timeout: clickBudget });
          await completeTotpStep();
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
          await completeTotpStep();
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

      if (newAccount || changedByPage) return missingField("password");
      if (puzzle) {
        return await toThePerson({
          proactive: opts.proactive,
          profile: cleanProfile,
          url: reauthUrl,
          reason: `${cleanDomain} wants a person to solve a puzzle before it accepts the saved sign-in.`,
          webhookUrl: opts.webhookUrl ?? config.webhookUrl,
          webhookFormat: config.webhookFormat,
          allowLocalhost: allowLocal,
          offline: isOfflineMode(opts.offline),
          policyCheck: opts.policyCheck,
          deadlineMs: opts.deadlineMs,
          reuseExisting: true,
        });
      }
      if (stillWorking) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_NO_ANSWER",
          error: `${cleanDomain} was still checking the sign-in when the time was up, so it is not known whether it accepts it.`,
        };
      }
      // Such a window can also tell somebody who is in now about earlier mistakes. It is a refusal only while
      // the page still asks for the password and the site has given no new sign-in.
      const refused = async () => {
        if (!(await findField("password"))) return false;
        const live = await context!.cookies().catch(() => []);
        return !live.some((c) => isSessionCookie(c.name) && isSameSite(c.domain.replace(/^\./, ""), cleanDomain) && preSnapshot.get(cookieKey({ name: c.name, domain: c.domain, path: c.path || "/" })) !== `${c.value}\0${c.expires}`);
      };
      if (stoppedPlain && !sent && (await findField("password"))) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_FAILED",
          error: `${cleanDomain} would put the password into the address of a page, so webrail did not send it. Sign in yourself with: ${WEBRAIL} login ${redactUrlForLog(reauthUrl)}`,
        };
      }
      if (refusal && (await refused())) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_REJECTED",
          error: `${cleanDomain} says that the saved name or password is wrong. Sign in once more to save the right one: ${WEBRAIL} login ${redactUrlForLog(reauthUrl)} --save-password`,
        };
      }
      if (await acceptStaySignedIn(page)) {
        await page.waitForLoadState("networkidle", { timeout: stepBudget("stay signed in", 3000) }).catch(() => {});
      }
      // A sign-in on another site ends with a redirect back to this one.
      const landedHost = URL.canParse(page.url()) ? new URL(page.url()).hostname : "";
      if (landedHost && !isSameSite(landedHost, cleanDomain) && !(await findField("password"))) {
        const isAway = () => URL.canParse(page.url()) && !isSameSite(new URL(page.url()).hostname, cleanDomain);
        for (const until = Date.now() + stepBudget("steps at the provider", 8000); steps.key && isAway() && Date.now() < until; ) await page.waitForTimeout((await again.take(page)) ? 700 : 300);
        if (isAway()) this.leaveOut(cleanDomain, cleanProfile, config, taken, true);
        await page
          .waitForURL((u) => isSameSite(u.hostname, cleanDomain), {
            waitUntil: "domcontentloaded",
            timeout: stepBudget("return to the site", 6000),
          })
          .catch(() => {});
      }

      let postHtml = await page.content().catch(() => "");
      let landedUrl = page.url();
      let httpStatus = lastMainStatus ?? 200;

      const mfa = detectMfaChallenge({
        status: httpStatus,
        body: postHtml,
        contentType: "text/html",
        finalUrl: landedUrl,
      });
      if (mfa.detected) {
        return await toThePerson({
          proactive: opts.proactive,
          profile: cleanProfile,
          url: landedUrl || reauthUrl,
          reason:
            `Browser auto-reauth for ${cleanDomain} hit MFA/human verification (${mfa.reason}).` +
            (creds.passkeys?.length || creds.totpSecret
              ? ""
              : (areCodesOn() ? ` \`${WEBRAIL} codes\` says why the mailbox gave no code.` : ` If it comes by mail, \`${WEBRAIL} codes on\` lets webrail take it from your mailbox.`) +
                ` With a passkey none is asked: \`${WEBRAIL} login ${redactUrlForLog(reauthUrl)} --add-passkey\`.`),
          webhookUrl: opts.webhookUrl ?? config.webhookUrl,
          webhookFormat: config.webhookFormat,
          allowLocalhost: allowLocal,
          offline: isOfflineMode(opts.offline),
          policyCheck: opts.policyCheck,
          deadlineMs: opts.deadlineMs,
          reuseExisting: true,
        });
      }

      let asks: SignInQuestion | undefined;
      if (httpStatus < 400 && !fields.postLoginSelector) {
        const notices = await this.passNotices(page, cleanDomain, cleanProfile, {
          goal: config.appUrl,
          asksToSignIn: async () => (await findField("password")) !== null || (await showsLoginForm(page)),
          left: () => opts.deadlineMs - Date.now() - 6000,
          allowLocalhost: allowLocal,
          policyCheck: opts.policyCheck,
        });
        asks = notices.asks;
        if (notices.hasPressed) {
          [postHtml, landedUrl, httpStatus] = [await page.content().catch(() => ""), page.url(), lastMainStatus ?? 200];
        }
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
          !isNonAuthCookieName(c.name) &&
          cookieAppliesToPortalHost(cDom, hostOnly, cleanDomain) &&
          !(exp >= 0 && exp <= nowSec)
        );
      });

      const storedAuthAfterLogin = hasLiveStoredAuth({
        webStorage: await readWebStorage(context.pages(), (h) => isSameSite(h, cleanDomain)),
        authHeaders: observedAuthHeaders(context),
      }).live;
      if (applicableLive.length === 0 && !storedAuthAfterLogin) {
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

      let cookiesChangedOrAdded = storedAuthAfterLogin && preSnapshot.size === 0;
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
        const $post = loadPage(postHtml);
        const hasPasswordInput = $post('input[type="password"]').length > 0 || (await showsLoginForm(page)) || Boolean(await findField("password"));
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
        verify: false,
        reconcileDeletions: true,
        baselineCookieKeys: injected.injectedCookieKeys,
        ...(own ? { ownBrowser: true } : {}),
        ...(opts.sessionBorn !== undefined ? { sessionBorn: opts.sessionBorn } : {}),
      });
      const isAlive = await this.probeSessionAlive(cleanDomain, cleanProfile, config, opts, allowLocal);
      // It is shown only when something does not work after this: many sites lead to another page and let everybody in.
      if (asks || this.signInQuestion(cleanDomain, cleanProfile)) this.setSignInQuestion(cleanDomain, cleanProfile, asks);
      if (asks && isAlive === false) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "SIGN_IN_ASKS",
          error: `After the password ${cleanDomain} shows a page that webrail has not passed before. Press it once yourself with: ${WEBRAIL} login ${redactUrlForLog(reauthUrl)}, or name the button that goes on: ${WEBRAIL} answer ${cleanDomain} <action> ${SIGN_IN_QUESTION} --press "<button>"`,
        };
      }
      if (isAlive === false) {
        return {
          ok: false,
          domain: cleanDomain,
          profile: cleanProfile,
          rotatedCookies: 0,
          latencyMs: 0,
          errorCode: "REAUTH_REJECTED",
          error: `Browser login for ${cleanDomain} finished, but ${redactUrlForLog(config.keepaliveUrl!)} still reports that the session is signed out.`,
        };
      }
      if (identity && this.hasSession(identity.domain, identity.profile)) {
        await this.captureFromPlaywrightContext(context, identity.domain, {
          profile: identity.profile,
          verify: true,
          reconcileDeletions: false,
          sessionBorn: identityBorn ?? "none",
        }).catch(() => null);
      }
      madeSignIn = true;
      this.markVerified(cleanDomain, cleanProfile, { reauthed: true });
      // In the window of the person they may have answered there themselves.
      if (again.wasThere && !opts.inWindow) this.noteAsked(cleanDomain, cleanProfile, config, taken);
      if (foundAt && foundAt !== reauthUrl && config.learned?.includes("reauthUrl")) {
        // The next return starts where this one worked.
        this.configure(cleanDomain, { reauthUrl: foundAt }, cleanProfile);
      }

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
      for (const leave of leaveWindow) await Promise.resolve(leave()).catch(() => {});
      ssrfGuard?.dispose();
      if (own) {
        await leaveBehind?.().catch(() => {});
        await own.release().catch(() => {});
      } else {
        await context?.close().catch(() => {});
        await browser?.close().catch(() => {});
      }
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
      /** Session status to store with the hand-off (default: "needs_mfa"). */
      statusOnHandoff?: "needs_mfa" | "expired";
      /** How long the resume link works (default: 30 minutes). */
      handoffTtlMs?: number;
      /** The session still works, so nobody is asked and its status stays. */
      proactive?: boolean;
    },
  ): Promise<SessionRecoveryResult> {
    const start = opts.startedAt ?? performance.now();
    const cleanDomain = normalizePortalDomain(domain);
    const cleanProfile = sanitizeProfileName(opts.profile);
    if (opts.proactive) {
      return {
        ok: false,
        domain: cleanDomain,
        profile: cleanProfile,
        rotatedCookies: 0,
        latencyMs: Math.round(performance.now() - start),
        errorCode: "RENEWAL_NOT_AVAILABLE",
        error: opts.reason,
      };
    }
    const allowLocal =
      opts.allowLocalhost ??
      isLocalhostAllowedByEnv();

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
          handoff: { ...reusable, ...(reusable.toldAt ? { askedAt: reusable.toldAt } : {}) },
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
        ...(opts.handoffTtlMs !== undefined ? { ttlMs: opts.handoffTtlMs } : {}),
        ...(existingMeta?.lastVerifiedAt ? { heldAt: existingMeta.lastVerifiedAt } : {}),
      });
    } catch {
      // non-fatal if URL cannot create handoff
    }

    if (handoff) {
      this.markStatus(cleanDomain, cleanProfile, opts.statusOnHandoff ?? "needs_mfa", {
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

    // Who was called for this site already is not called once more.
    if (targetWebhook && !handoff?.askedAt && !isOfflineMode(opts.offline) && webhookTimeoutMs > 50) {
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
        if (webhookDelivered && handoff) this.noteTold(handoff.id);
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
