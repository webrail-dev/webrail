import net from "node:net";
import {
  DEFAULT_BROWSER_RAM_MB,
  estimateBrowserStepUsd,
  estimateRunSavings,
  formatDurationCompact,
  SAVINGS_MODEL,
  type LocalUsageStats,
} from "../config/local-stats.js";
import {
  isInternalDomain,
  verifyFlightTraceIntegrity,
  type FlightTraceRecord,
} from "../engine/flight-recorder.js";
import { hasRawUrlUserinfo, isPrivateOrReservedIp } from "../engine/net-guard.js";
import {
  isBenignNonSecretIdentifier,
  isNumericPaymentCard,
  isSensitiveSecretValueStrict,
  scrubSensitiveParamsForVcr,
  scrubStringForVcr,
} from "../engine/vcr.js";
import { normalizeDomain } from "../registry/store.js";
import {
  FORBIDDEN_HEADERS,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSensitiveParamKey,
  SENSITIVE_PATH_PREFIX_RE,
} from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";

export type AgentReadinessGradeLetter = "A+" | "A" | "B" | "C" | "D" | "F";

export interface AgentReadinessInput {
  domain: string;
  url?: string;
  title?: string;
  httpStatus?: number;
  accessBoundary: string;
  needsBrowser?: boolean;
  rawHtmlTokens?: number;
  outputTokens?: number;
  compressionRatio?: number;
  directLatencyMs?: number;
  browserLatencyMs?: number;
  browserRamMb?: number;
  structuredSignalsCount?: number;
  discoveredActionsCount?: number;
  extractedItemsCount?: number;
  /** The site publishes at least one valid action in /.well-known/webrail.json. */
  hasWellKnownManifest?: boolean;
  /** Why a file that exists cannot be used. */
  wellKnownProblem?: string;
  hasStructuredData?: boolean;
  blockedReason?: string;
}

export interface AgentReadinessReport {
  domain: string;
  url: string;
  title?: string;
  httpStatus?: number;
  accessBoundary: string;
  grade: AgentReadinessGradeLetter;
  score: number;
  headline: string;
  agentTaxLabel: string;
  siteOwnerCta: string;
  shareText: string;
  rawHtmlTokens: number;
  outputTokens: number;
  compressionRatio: number;
  directLatencyMs: number;
  browserLatencyMs: number;
  browserRamMb: number;
  webrailRamMb: number;
  browserEstUsd: number;
  webrailEstUsd: number;
  structuredSignalsCount: number;
  discoveredActionsCount: number;
  extractedItemsCount: number;
  hasWellKnownManifest: boolean;
}

export interface SavingsReceiptMetrics {
  runsAccelerated: number;
  directCalls: number;
  vcrReplayCalls: number;
  browserFallbackCalls: number;
  chromeTabsAvoided: number;
  ramAvoidedMb: number;
  ramAvoidedLabel: string;
  tokensSaved: number;
  tokensSavedLabel: string;
  costAvoidedUsd: number;
  costAvoidedLabel: string;
  timeSavedMs: number;
  timeSavedLabel: string;
  avgLatencyMs: number;
  uniqueSites: number;
  verifiedWrites: number;
  shareBlurb: string;
}

export type ReplayShareErrorCode =
  | "REPLAY_SHARE_WRITE_BLOCKED"
  | "REPLAY_SHARE_INTERNAL_BLOCKED"
  | "REPLAY_SHARE_AUTHENTICATED_BLOCKED"
  | "REPLAY_SHARE_INTEGRITY_FAILED"
  | "REPLAY_SHARE_SECRET_BLOCKED";

export type ReplayShareValidationResult =
  | {
      ok: true;
      trace: FlightTraceRecord;
      safeSavings: PublicReplaySavings;
      checks: {
        readOnly: true;
        publicDomain: true;
        integrityVerified: true;
        zeroSecretsVerified: true;
      };
    }
  | {
      ok: false;
      errorCode: ReplayShareErrorCode;
      reason: string;
    };

export interface PublicReplaySavings {
  counted: boolean;
  browserEstUsd: number;
  directUsd: number;
  savedUsd: number;
  tokensSaved: number;
  timeSavedMs: number;
}

export interface PublicReplayGradeSummary {
  grade: AgentReadinessGradeLetter;
  score: number;
  tone: "ok" | "accent" | "warn" | "err";
  headline: string;
  agentTaxLabel: string;
  siteOwnerCta: string;
}

export interface PublicReplayHighlight {
  title: string;
  detail: string;
  aside: string;
  url?: string;
}

export interface PublicReplayTraceDto {
  version: 1;
  traceId: string;
  recordedAt: string;
  frontDoor: FlightTraceRecord["frontDoor"];
  domain: string;
  intent: string;
  actionKind: "read";
  mode: FlightTraceRecord["mode"];
  ok: boolean;
  request: {
    method: "GET" | "HEAD";
    url: string;
    params?: Record<string, string | number | boolean>;
  };
  response: {
    httpStatus?: number;
    latencyMs: number;
    itemCount: number;
    title?: string;
    accessBoundary?: string;
    rawHtmlTokens?: number;
    outputTokens?: number;
    compressionRatio?: number;
    output: Record<string, unknown>;
    truncated?: boolean;
  };
  policy: {
    decision: "allow";
    enforced: boolean;
    policySource: FlightTraceRecord["policy"]["policySource"];
  };
  guardrails: {
    zeroPci: "pass";
    ssrf: "pass";
    robotsTxt?: "allowed" | "disallowed" | "skipped";
  };
  savings: PublicReplaySavings;
  payloadHash: string;
  payloadSha256: string;
}

export interface PublicReplayPrivacyProof {
  publicReadOnly: true;
  cookiesCount: 0;
  tokensCount: 0;
  authTokensCount: 0;
  secretsCount: 0;
  paymentDataCount: 0;
  integrityVerified: true;
  localOnly: true;
  payloadSha256: string;
  badge: string;
  checks: string[];
}

export interface PublicReplayExportSuccess {
  ok: true;
  traceId: string;
  filename: string;
  grade: PublicReplayGradeSummary;
  report: AgentReadinessReport;
  highlights: PublicReplayHighlight[];
  html: string;
  scrubbedTrace: PublicReplayTraceDto;
  publicUrl: string;
  shareUrl: string;
  cliCommand: string;
  summary: {
    domain: string;
    intent: string;
    title?: string;
    directLatencyMs: number;
    browserLatencyMs: number;
    rawHtmlTokens: number;
    outputTokens: number;
    compressionRatio: number;
    browserRamMb: number;
    savings: PublicReplaySavings;
    itemCount: number;
  };
  privacyProof: PublicReplayPrivacyProof;
}

export interface PublicReplayExportFailure {
  ok: false;
  code: ReplayShareErrorCode;
  errorCode: ReplayShareErrorCode;
  message: string;
  statusCode: number;
}

export type PublicReplayExportResult =
  | PublicReplayExportSuccess
  | PublicReplayExportFailure;

const PRIVACY_BADGE_TEXT =
  "Public read-only · 0 cookies · 0 auth tokens · 0 secrets · SHA-256 verified";

const STRICT_REPLAY_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';";

const XML_UNSAFE_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\uFFFE\uFFFF]/g;
const ANSI_CSI_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const SHELL_CONTROL_RE = /[\x00-\x1f\x7f\u2028\u2029]/g;

const RESERVED_PRIVATE_SUFFIXES = new Set([
  "localhost",
  "local",
  "internal",
  "intranet",
  "corp",
  "lan",
  "home",
  "arpa",
  "private",
  "test",
  "invalid",
  "onion",
  "localdomain",
]);

const RESERVED_EXACT_HOSTS = new Set([
  "metadata.google.internal",
  "metadata.goog",
]);

const RESIDUAL_HEADER_RE =
  /\b(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)\s*[:=]\s*[^\r\n;]+/i;

const RESIDUAL_SECRET_TOKEN_RE =
  /(?:^|[^a-zA-Z0-9])(?:sk_(?:live|test)_[a-zA-Z0-9_-]{6,}|rk_(?:live|test)_[a-zA-Z0-9_-]{6,}|whsec_[a-zA-Z0-9_-]{10,}|sk-[a-zA-Z0-9_-]{20,}|sk-(?:ant|proj)-[a-zA-Z0-9_-]{8,}|gh[pousr]_[a-zA-Z0-9_-]{10,}|github_pat_[a-zA-Z0-9_-]{16,}|wr_(?:live|test)_[a-zA-Z0-9_-]{6,}|wrs_[a-zA-Z0-9_-]{8,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[A-Za-z0-9_-]{35}|xox[baprs]-[a-zA-Z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/i;

const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/i;

const RESIDUAL_COOKIE_PAIR_RE =
  /(?:^|[;,\s"'?&#])(?:sessionid|session_id|connect\.sid|jsessionid|phpsessid|_session|csrftoken|auth_token|access_token|refresh_token|id_token|sid)\s*=\s*([^\s;&"'<>}{)\]]{3,})/i;

const INLINE_SECRET_KV_RE =
  /(?:^|[?&#\s,;'"(\[{])(?:api[_-]?key|apikey|token|access[_-]?token|refresh[_-]?token|sig|signature|secret|password|passwd|auth|jwt|sid|credential|oauth|client[_-]?secret)\s*=\s*([^\s&#"'<>}{)\]]+)/gi;

const LOCAL_FILESYSTEM_PATH_RE =
  /(?:(?:^|[\s"'`(=:,;\[{]|file:\/\/)\/(?:Users|home)\/[A-Za-z0-9._-]+(?=[\/\\\s"'`),;\]}.]|$)|(?:^|[\s"'`(=:,;\[{]|file:\/\/\/?)[A-Za-z]:(?:\\\\|\\|\/)Users(?:\\\\|\\|\/)[A-Za-z0-9._-]+(?=[\\\/\s"'`),;\]}.]|$))/i;

const EMAIL_CANDIDATE_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

const BENIGN_PUBLIC_EMAILS = new Set([
  "hello@webrail.dev",
  "support@webrail.dev",
  "security@webrail.dev",
]);

const EXTRA_SENSITIVE_URL_KEYS = new Set([
  "api_key",
  "api-key",
  "apikey",
  "token",
  "access_token",
  "access-token",
  "refresh_token",
  "refresh-token",
  "sig",
  "signature",
  "secret",
  "password",
  "passwd",
  "auth",
  "jwt",
  "sid",
  "credential",
  "oauth",
  "client_secret",
  "client-secret",
  "email",
  "user_email",
  "mail",
]);

const SENSITIVE_PATH_SEGMENT_RE =
  /^(?:token|tokens|session|sessions|auth|oauth|secret|secrets|ticket|tickets|key|keys|jwt|verify|reset|reset[-_]?password|magic[-_]?link|invite|code|callback|cvv|cvc|csc|card|pan|iban|ssn|api[-_]?key|access[-_]?token|auth[-_]?token)$/i;

const BENIGN_AUTH_DOC_SEGMENTS = new Set([
  "overview",
  "guide",
  "docs",
  "documentation",
  "index",
  "about",
  "help",
  "faq",
  "reference",
  "concepts",
  "intro",
  "introduction",
  "getting-started",
  "quickstart",
  "home",
  "login",
  "signin",
  "signup",
  "register",
  "logout",
  "oauth",
  "callback",
  "saml",
  "sso",
  "v1",
  "v2",
  "v3",
]);

const REDACTION_SENTINEL_RE = /^\[(?:REDACTED(?:_[A-Z0-9]+)?|TRUNCATED)\]$/;
const PURE_TEMPLATE_PLACEHOLDER_RE = /^\{\{[a-zA-Z0-9_.-]+\}\}$/;

function plural(count: number, singular: string, pluralForm?: string): string {
  return count === 1 ? singular : (pluralForm ?? `${singular}s`);
}

function safeFiniteNonNeg(raw: unknown, fallback = 0): number {
  const n = typeof raw === "number" ? raw : Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export function escapeXml(raw: unknown): string {
  return String(raw ?? "")
    .replace(XML_UNSAFE_CHARS_RE, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function escapeHtml(raw: unknown): string {
  return escapeXml(raw);
}

/**
 * POSIX-safe single-token shell quoting: strips ANSI & C0/Unicode line controls,
 * keeps safe bare tokens `[A-Za-z0-9._:/-]+` unquoted, and wraps everything else
 * in single quotes with `'` escaped as `'\''`.
 */
export function shellQuoteSafe(value: string): string {
  const cleaned = String(value ?? "")
    .replace(ANSI_CSI_RE, "")
    .replace(SHELL_CONTROL_RE, "")
    .trim();
  if (!cleaned) return "''";
  if (/^[A-Za-z0-9._:/-]+$/.test(cleaned)) {
    return cleaned;
  }
  return `'${cleaned.replace(/'/g, "'\\''")}'`;
}

function cleanSingleLine(raw: unknown, maxLen: number): string {
  const collapsed = String(raw ?? "")
    .replace(ANSI_CSI_RE, "")
    .replace(XML_UNSAFE_CHARS_RE, "")
    .replace(/[\r\n\t\u2028\u2029]+/g, " ")
    .replace(/\u2014/g, "-")
    .replace(/\s+/g, " ")
    .trim();
  if (collapsed.length <= maxLen) return collapsed;
  return `${collapsed.slice(0, Math.max(1, maxLen - 3)).trimEnd()}...`;
}

function middleTruncate(text: string, maxLen: number): string {
  const clean = cleanSingleLine(text, 2000);
  if (clean.length <= maxLen) return clean;
  if (maxLen <= 5) return clean.slice(0, maxLen);
  const avail = maxLen - 3;
  const head = Math.ceil(avail * 0.55);
  const tail = Math.floor(avail * 0.45);
  return `${clean.slice(0, head)}...${clean.slice(clean.length - tail)}`;
}

function formatCompactTokens(tokens: number): string {
  const n = Math.max(0, Math.round(Number.isFinite(tokens) ? tokens : 0));
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString("en-US");
}

function formatRamMb(mb: number): string {
  const clean = Math.max(0, Math.round(Number.isFinite(mb) ? mb : 0));
  if (clean >= 1024) {
    return `${(clean / 1024).toFixed(1)} GB`;
  }
  return `${clean.toLocaleString("en-US")} MB`;
}

function formatUsd(usd: number): string {
  const val = Number.isFinite(usd) && usd > 0 ? usd : 0;
  if (val > 0 && val < 0.01) {
    return `$${val.toFixed(3)}`;
  }
  return `$${val.toFixed(2)}`;
}

function formatRatioDisplay(ratio: number): string {
  if (!Number.isFinite(ratio) || ratio < 1.1) return "1x";
  if (ratio >= 10) return `${Math.round(ratio)}x`;
  return `${ratio.toFixed(1)}x`;
}

function formatHonestSpeedLabel(browserMs: number, directMs: number): string {
  const b = safeFiniteNonNeg(browserMs, 0);
  const d = safeFiniteNonNeg(directMs, 0);
  if (d > 0 && b > d * 1.15) {
    const ratio = b / d;
    return `${ratio >= 10 ? Math.round(ratio) : ratio.toFixed(1)}x faster`;
  }
  if (d > 0) {
    return `${Math.round(d)}ms direct`;
  }
  return "Direct HTTP";
}

function isSafeHttpUrl(raw: unknown): raw is string {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  if (hasRawUrlUserinfo(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) return false;
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function extractNonRootUrlPath(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    const p = parsed.pathname || "/";
    if (p === "/" && !parsed.search) return "";
    return `${p}${parsed.search}`;
  } catch {
    return "";
  }
}

function buildReportCliTarget(domain: string, rawUrl?: string): string {
  const cleanDomain = cleanSingleLine(domain || "example.com", 180);
  if (rawUrl && isSafeHttpUrl(rawUrl)) {
    try {
      const parsed = new URL(rawUrl);
      parsed.hash = "";
      const hasNonRoot = parsed.pathname !== "/" || parsed.search.length > 0;
      if (hasNonRoot) {
        return cleanSingleLine(parsed.toString(), 240);
      }
    } catch {
      // fall back to domain
    }
  }
  return cleanDomain;
}

function scoreToGrade(score: number): AgentReadinessGradeLetter {
  if (score >= 92) return "A+";
  if (score >= 80) return "A";
  if (score >= 68) return "B";
  if (score >= 55) return "C";
  if (score >= 35) return "D";
  return "F";
}

function gradeTone(grade: AgentReadinessGradeLetter): "ok" | "accent" | "warn" | "err" {
  if (grade === "A+" || grade === "A") return "ok";
  if (grade === "B") return "accent";
  if (grade === "C") return "warn";
  return "err";
}

function gradePalette(grade: AgentReadinessGradeLetter): {
  bg: string;
  border: string;
  ink: string;
  label: string;
} {
  if (grade === "A+" || grade === "A") {
    return { bg: "#ecfdf3", border: "#abefc6", ink: "#15803d", label: "Agent-ready" };
  }
  if (grade === "B") {
    return { bg: "#f4f1ff", border: "#d9ccff", ink: "#6c47ff", label: "Good direct read" };
  }
  if (grade === "C") {
    return { bg: "#fffaeb", border: "#fedf89", ink: "#b54708", label: "High HTML tax" };
  }
  return { bg: "#fef3f2", border: "#fecdca", ink: "#d92d20", label: "Agent friction" };
}

/**
 * Official Webrail black `#` rail-track SVG mark (embedded inside an outer `<svg>`).
 */
function renderWebrailMarkSvgGroup(x: number, y: number, size: number): string {
  const scale = Number((size / 32).toFixed(4));
  return `<g transform="translate(${x} ${y}) scale(${scale})">
    <rect width="32" height="32" rx="7" fill="#111111"/>
    <path d="M11 6v20M21 6v20" stroke="#ffffff" stroke-width="2.6" stroke-linecap="round"/>
    <path d="M7.5 11.5h17M7.5 16h17M7.5 20.5h17" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.72"/>
  </g>`;
}

/**
 * Official Webrail black `#` rail-track inline `<svg>` for standalone HTML reports.
 */
function renderWebrailMarkInlineHtml(size = 28): string {
  return `<svg width="${size}" height="${size}" viewBox="0 0 32 32" aria-hidden="true" style="display:block;flex:0 0 auto"><rect width="32" height="32" rx="7" fill="#111111"/><path d="M11 6v20M21 6v20" stroke="#ffffff" stroke-width="2.6" stroke-linecap="round"/><path d="M7.5 11.5h17M7.5 16h17M7.5 20.5h17" stroke="#ffffff" stroke-width="2" stroke-linecap="round" opacity="0.72"/></svg>`;
}

/**
 * Canonical 6-tier (`A+ | A | B | C | D | F`) deterministic Agent-Readiness grader.
 */
export function computeAgentReadinessGrade(input: AgentReadinessInput): AgentReadinessReport {
  const rawDomain = cleanSingleLine(input.domain || "unknown", 180);
  const domain = normalizeDomain(rawDomain) || rawDomain || "unknown";
  const url = cleanSingleLine(
    input.url && input.url.trim() ? input.url : `https://${domain}/`,
    260,
  );
  const title = input.title ? cleanSingleLine(input.title, 160) : undefined;
  const boundary = String(input.accessBoundary || "public_ok").trim().toLowerCase();

  const rawHtmlTokens =
    typeof input.rawHtmlTokens === "number" &&
    Number.isFinite(input.rawHtmlTokens) &&
    input.rawHtmlTokens > 0
      ? Math.round(input.rawHtmlTokens)
      : 0;
  const outputTokens =
    typeof input.outputTokens === "number" &&
    Number.isFinite(input.outputTokens) &&
    input.outputTokens > 0
      ? Math.round(input.outputTokens)
      : 0;
  const computedRatio =
    typeof input.compressionRatio === "number" &&
    Number.isFinite(input.compressionRatio) &&
    input.compressionRatio > 0
      ? Number(input.compressionRatio.toFixed(1))
      : rawHtmlTokens > 0 && outputTokens > 0
        ? Number((rawHtmlTokens / outputTokens).toFixed(1))
        : 1;

  const latencyProvided =
    typeof input.directLatencyMs === "number" &&
    Number.isFinite(input.directLatencyMs) &&
    input.directLatencyMs >= 0;
  const directLatencyMs = latencyProvided ? Math.round(input.directLatencyMs as number) : 0;

  const browserLatencyMs =
    typeof input.browserLatencyMs === "number" &&
    Number.isFinite(input.browserLatencyMs) &&
    input.browserLatencyMs > 0
      ? Math.round(input.browserLatencyMs)
      : SAVINGS_MODEL.defaultBrowserStepMs;
  const browserRamMb =
    typeof input.browserRamMb === "number" &&
    Number.isFinite(input.browserRamMb) &&
    input.browserRamMb > 0
      ? Math.round(input.browserRamMb)
      : DEFAULT_BROWSER_RAM_MB;

  const structuredSignalsCount = Math.max(0, Math.floor(Number(input.structuredSignalsCount) || 0));
  const discoveredActionsCount = Math.max(0, Math.floor(Number(input.discoveredActionsCount) || 0));
  const extractedItemsCount = Math.max(0, Math.floor(Number(input.extractedItemsCount) || 0));
  const hasWellKnownManifest = input.hasWellKnownManifest === true;
  const hasStructuredData = input.hasStructuredData === true || structuredSignalsCount > 0;

  const baselineTokens =
    rawHtmlTokens > 0 ? rawHtmlTokens : SAVINGS_MODEL.defaultBrowserInputTokens;
  const browserEstUsd = estimateBrowserStepUsd(baselineTokens);
  const webrailEstUsd = 0;
  const webrailRamMb = 0;

  let score: number;
  let grade: AgentReadinessGradeLetter;
  let headline: string;
  let agentTaxLabel: string;

  if (boundary === "robots_disallowed") {
    score = 10;
    grade = "F";
    headline =
      "Disallowed by robots.txt. Webrail respects RFC 9309 and stops without scraping.";
    agentTaxLabel = "Blocked: robots.txt disallows automated reads";
  } else if (boundary === "bot_or_waf_block") {
    score = 15;
    grade = "F";
    headline =
      "Anti-bot or WAF challenge blocks direct HTTP agents. Webrail never bypasses bot walls.";
    agentTaxLabel = "Blocked: anti-bot / WAF challenge";
  } else if (boundary === "http_error") {
    score = 20;
    grade = "F";
    const statusLabel = input.httpStatus ? `HTTP ${input.httpStatus}` : "HTTP error";
    headline = `Upstream ${statusLabel} prevented clean automated reading over direct HTTP.`;
    agentTaxLabel = `Unavailable: upstream ${statusLabel}`;
  } else if (boundary === "login_wall") {
    score = 35;
    grade = "D";
    headline =
      "Content sits behind a login wall. Public agents cannot read without a local session.";
    agentTaxLabel = "Gated: login wall blocks public agents";
  } else if (boundary === "rate_limited") {
    score = 40;
    grade = "D";
    headline = "Upstream HTTP 429 throttled direct automated reads.";
    agentTaxLabel = "Throttled: HTTP 429 rate limit";
  } else if (boundary === "spa_shell" || input.needsBrowser === true) {
    score = 45;
    grade = "D";
    headline = `Client-side JavaScript shell requires a headless browser (~${browserRamMb} MB RAM) to render content.`;
    agentTaxLabel = `High Agent Tax: JS shell requires ~${browserRamMb} MB browser`;
  } else {
    // Public direct-HTTP readable page (`public_ok`)
    let pts = 55;

    // 1) Latency points
    if (latencyProvided) {
      if (directLatencyMs <= 150) pts += 25;
      else if (directLatencyMs <= 300) pts += 20;
      else if (directLatencyMs <= 600) pts += 14;
      else if (directLatencyMs <= 1200) pts += 8;
      else if (directLatencyMs <= 2500) pts += 3;
    } else {
      pts += 10;
    }

    // 2) Official /.well-known/webrail.json manifest
    if (hasWellKnownManifest) pts += 15;

    // 3) Discovered actions
    if (discoveredActionsCount >= 8) pts += 12;
    else if (discoveredActionsCount >= 3) pts += 8;
    else if (discoveredActionsCount >= 1) pts += 5;

    // 4) Semantic compression ratio
    if (computedRatio >= 15) pts += 15;
    else if (computedRatio >= 6) pts += 10;
    else if (computedRatio >= 2) pts += 6;

    // 5) Structured richness (items / forms / tables / structured metadata)
    if (extractedItemsCount > 0 || structuredSignalsCount > 0 || hasStructuredData) {
      pts += 5;
    }

    score = Math.max(0, Math.min(100, Math.round(pts)));
    grade = scoreToGrade(score);

    const ratioDisplay = formatRatioDisplay(computedRatio);
    if (rawHtmlTokens >= 40_000) {
      agentTaxLabel = `Heavy HTML Tax: ${formatCompactTokens(rawHtmlTokens)} raw tokens (${ratioDisplay} compressed)`;
    } else if (rawHtmlTokens >= 15_000) {
      agentTaxLabel = `Moderate HTML Tax: ${formatCompactTokens(rawHtmlTokens)} raw tokens (${ratioDisplay} compressed)`;
    } else if (rawHtmlTokens > 0) {
      agentTaxLabel = `Lean HTML Tax: ${formatCompactTokens(rawHtmlTokens)} raw tokens (${ratioDisplay} compressed)`;
    } else {
      agentTaxLabel = "Direct HTTP readable (0 MB browser RAM)";
    }

    if (grade === "A+") {
      headline = `Fast direct HTTP page with clean structure (${directLatencyMs}ms, 0 MB RAM, ${ratioDisplay} token reduction).`;
    } else if (grade === "A") {
      headline = `Clean direct HTTP access in ${directLatencyMs}ms with 0 MB browser RAM (${ratioDisplay} fewer tokens).`;
    } else if (grade === "B") {
      headline = `Readable over direct HTTP (${directLatencyMs}ms, 0 MB RAM), with room for richer structured metadata.`;
    } else if (grade === "C") {
      headline = `Public HTML carries high token bloat or latency for agents; direct extraction still avoids ${browserRamMb} MB Chrome RAM.`;
    } else {
      headline = "Public page exhibits heavy agent overhead over standard HTML parsing.";
    }
  }

  const siteOwnerCta = hasWellKnownManifest
    ? "/.well-known/webrail.json detected (official Grade A+ agent manifest)"
    : input.wellKnownProblem
      ? `/.well-known/webrail.json was found but does not count yet: ${input.wellKnownProblem}`
    : grade === "A+"
      ? "Own this site? Publish /.well-known/webrail.json to declare official agent endpoints."
      : "Own this site? Add /.well-known/webrail.json to boost agent-readiness (+15 pts).";

  const reportCliTarget = buildReportCliTarget(domain, url);
  const reportCmd = `npx -y webrail report ${shellQuoteSafe(reportCliTarget)}`;
  const isPublicOk = boundary === "public_ok" && input.needsBrowser !== true;
  const shareText = isPublicOk
    ? `Agent-Readiness Grade for ${domain}: ${grade} (${score}/100). Standard browser: ~${formatCompactTokens(baselineTokens)} tokens (~${formatUsd(browserEstUsd)}). Webrail direct HTTP: ${formatCompactTokens(outputTokens)} tokens in ${directLatencyMs}ms (0 MB RAM, $0.00). Check any site: ${reportCmd}`
    : `Agent-Readiness Grade for ${domain}: ${grade} (${score}/100). ${headline} Check any site: ${reportCmd}`;

  return {
    domain,
    url,
    ...(title ? { title } : {}),
    ...(input.httpStatus !== undefined ? { httpStatus: input.httpStatus } : {}),
    accessBoundary: boundary,
    grade,
    score,
    headline,
    agentTaxLabel,
    siteOwnerCta,
    shareText,
    rawHtmlTokens: baselineTokens,
    outputTokens,
    compressionRatio: computedRatio,
    directLatencyMs,
    browserLatencyMs,
    browserRamMb,
    webrailRamMb,
    browserEstUsd,
    webrailEstUsd,
    structuredSignalsCount,
    discoveredActionsCount,
    extractedItemsCount,
    hasWellKnownManifest,
  };
}

/**
 * Formats a punchy side-by-side terminal Agent-Readiness Report Card.
 */
export function formatAgentReportCardText(report: AgentReadinessReport): string {
  const isPublicOk = report.accessBoundary === "public_ok";
  const ratioStr =
    report.compressionRatio >= 1.5
      ? `${formatRatioDisplay(report.compressionRatio)} fewer tokens`
      : "Direct HTTP check";
  const browserSec = (report.browserLatencyMs / 1000).toFixed(1);
  const webrailTokensLabel = isPublicOk
    ? `${formatCompactTokens(report.outputTokens)} tokens`
    : report.accessBoundary.replace(/_/g, " ");
  const webrailLatencyLabel = `${report.directLatencyMs}ms`;
  const nonRootPath = extractNonRootUrlPath(report.url);
  const headerTarget = nonRootPath ? `${report.domain}${nonRootPath}` : report.domain;

  const lines = [
    `Agent-Readiness Report Card: ${headerTarget}`,
    `Grade:        ${report.grade} (${report.score}/100)  |  ${report.agentTaxLabel}`,
    `Summary:      ${report.headline}`,
    "",
    "  Metric               Standard browser            webrail (Direct HTTP)",
    "  ------------------------------------------------------------------------",
    `  Tokens               ${`~${formatCompactTokens(report.rawHtmlTokens)} tokens`.padEnd(28)}${webrailTokensLabel}`,
    `  Browser RAM          ${`~${report.browserRamMb} MB RAM`.padEnd(28)}0 MB RAM`,
    `  Latency              ${`~${browserSec}s`.padEnd(28)}${webrailLatencyLabel}`,
    `  Est. LLM cost        ${`~${formatUsd(report.browserEstUsd)}`.padEnd(28)}$0.00`,
    `  Compression          ${"1x (raw HTML / DOM)".padEnd(28)}${isPublicOk ? ratioStr : "Stopped cleanly"}`,
    "",
    `Site owner:   ${report.siteOwnerCta}`,
    `Share:        ${report.shareText}`,
  ];
  return lines.join("\n");
}

/**
 * Renders a 1200x630 OG-ready SVG Agent Cost Report Card matching Studio Canvas.
 * Strictly XML-escapes every dynamic string (zero XSS/injection, zero external assets, zero em dashes).
 */
export function renderAgentReportCardSvg(report: AgentReadinessReport): string {
  const palette = gradePalette(report.grade);
  const domainText = escapeXml(cleanSingleLine(report.domain, 40));
  const rawNonRootPath = extractNonRootUrlPath(report.url);
  const pathSubtitleText = rawNonRootPath ? escapeXml(middleTruncate(rawNonRootPath, 54)) : "";
  const headlineText = escapeXml(cleanSingleLine(report.headline, 82));
  const ctaText = escapeXml(cleanSingleLine(report.siteOwnerCta, 96));

  const cliTargetFull = buildReportCliTarget(report.domain, report.url);
  const fullCmdText = `$ npx -y webrail report ${shellQuoteSafe(cliTargetFull)}`;
  let footerCmdLine: string;
  if (fullCmdText.length <= 58) {
    footerCmdLine = fullCmdText;
  } else {
    const cleanOriginDomain = cleanSingleLine(report.domain || "example.com", 180);
    let originTarget = `https://${cleanOriginDomain}`;
    if (report.url && isSafeHttpUrl(report.url)) {
      try {
        originTarget = new URL(report.url).origin;
      } catch {
        // fall back to https://<domain>
      }
    }
    const originCmd = `$ npx -y webrail report ${shellQuoteSafe(originTarget)}`;
    if (originCmd.length <= 58) {
      footerCmdLine = originCmd;
    } else {
      const bareDomainCmd = `$ npx -y webrail report ${shellQuoteSafe(cleanOriginDomain)}`;
      footerCmdLine =
        bareDomainCmd.length <= 58 ? bareDomainCmd : "$ npx -y webrail report <url>";
    }
  }
  const footerCmdXml = escapeXml(footerCmdLine);

  const isPublicOk = report.accessBoundary === "public_ok";
  const rawTokens = Math.max(0, Math.round(safeFiniteNonNeg(report.rawHtmlTokens, 0)));
  const outTokens = Math.max(0, Math.round(safeFiniteNonNeg(report.outputTokens, 0)));
  const maxTok = Math.max(rawTokens, outTokens, 1);
  const browserBarW = Math.max(24, Math.min(474, Math.round((rawTokens / maxTok) * 474)));
  const webrailBarW = isPublicOk
    ? Math.max(12, Math.min(474, Math.round((outTokens / maxTok) * 474)))
    : 18;

  const browserTokensVal = escapeXml(formatCompactTokens(rawTokens));
  const browserRamVal = escapeXml(`~${Math.round(safeFiniteNonNeg(report.browserRamMb, DEFAULT_BROWSER_RAM_MB))} MB`);
  const browserTimeVal = escapeXml(`~${(safeFiniteNonNeg(report.browserLatencyMs, SAVINGS_MODEL.defaultBrowserStepMs) / 1000).toFixed(1)}s`);
  const browserCostVal = escapeXml(`~${formatUsd(report.browserEstUsd)}`);

  const directMs = Math.round(safeFiniteNonNeg(report.directLatencyMs, 0));
  const webrailTokensVal = escapeXml(
    isPublicOk
      ? formatCompactTokens(outTokens)
      : cleanSingleLine(report.accessBoundary.replace(/_/g, " "), 20),
  );
  const webrailTimeVal = escapeXml(`${directMs}ms`);
  const honestSpeedSub = escapeXml(
    isPublicOk ? formatHonestSpeedLabel(report.browserLatencyMs, directMs) : "stopped cleanly",
  );
  const webrailBadge = escapeXml(
    isPublicOk
      ? "direct HTTP"
      : report.accessBoundary === "spa_shell"
        ? "JS shell"
        : "access boundary",
  );

  const ratioStr = formatRatioDisplay(report.compressionRatio);
  const heroStat = escapeXml(
    isPublicOk && report.compressionRatio >= 1.5
      ? ratioStr
      : isPublicOk
        ? `${directMs}ms`
        : `${report.grade}`,
  );
  const heroSub = escapeXml(
    isPublicOk && report.compressionRatio >= 1.5
      ? `fewer tokens · ${honestSpeedSub}`
      : isPublicOk
        ? "direct HTTP · 0 MB RAM"
        : `${report.score}/100 · ${palette.label}`,
  );

  const verdictLine = escapeXml(
    isPublicOk && report.compressionRatio >= 1.5
      ? `${ratioStr} fewer tokens · 0 MB RAM · ${formatUsd(report.browserEstUsd)} avoided / call`
      : isPublicOk
        ? `Direct HTTP in ${directMs}ms · 0 MB RAM · $0.00 LLM cost`
        : cleanSingleLine(report.agentTaxLabel, 56),
  );

  const gradePillText = escapeXml(`Agent-Readiness · Grade ${report.grade} (${report.score}/100)`);
  const checkHost = cleanSingleLine(report.domain, 34);
  const checkUrlLabel = escapeXml(`webrail.dev/?check=${encodeURIComponent(checkHost)}`);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Agent Cost Report Card for ${domainText}">
  <title>Agent Cost Report Card: ${domainText} (${escapeXml(report.grade)})</title>
  <defs>
    <linearGradient id="bgTint" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#f7f7fb"/>
      <stop offset="50%" stop-color="#f4f5f8"/>
      <stop offset="100%" stop-color="#f3f1fb"/>
    </linearGradient>
    <filter id="outerShadow" x="-4%" y="-6%" width="108%" height="116%">
      <feDropShadow dx="0" dy="8" stdDeviation="14" flood-color="#131316" flood-opacity="0.07"/>
    </filter>
    <clipPath id="reportCmdClip">
      <rect x="614" y="470" width="494" height="38" rx="6"/>
    </clipPath>
  </defs>

  <!-- Subtle tinted backdrop -->
  <rect width="1200" height="630" fill="url(#bgTint)"/>

  <!-- Crisp white outer card -->
  <g filter="url(#outerShadow)">
    <rect x="36" y="28" width="1128" height="574" rx="20" fill="#ffffff" stroke="#e4e4ea"/>
  </g>

  <!-- Top Header Row -->
  ${renderWebrailMarkSvgGroup(68, 49, 30)}
  <text x="108" y="70" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="700" fill="#131316">webrail</text>
  <rect x="184" y="52" width="1" height="24" fill="#dfdfe4"/>
  <rect x="200" y="51" width="196" height="26" rx="6" fill="#f4f1ff" stroke="#e4dcff"/>
  <text x="298" y="68" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11" font-weight="700" letter-spacing="0.5" fill="#6c47ff">AGENT COST REPORT CARD</text>

  <!-- Grade Pill (top-right) -->
  <rect x="814" y="45" width="318" height="38" rx="10" fill="${palette.bg}" stroke="${palette.border}" stroke-width="1.2"/>
  <text x="973" y="69" text-anchor="middle" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14.5" font-weight="700" fill="${palette.ink}">${gradePillText}</text>

  <line x1="37" y1="102" x2="1163" y2="102" stroke="#ececee"/>

  <!-- Hero Domain + Path Subtitle + Compression Multiplier -->
  <text x="68" y="150" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="35" font-weight="700" letter-spacing="-0.8" fill="#131316">${domainText}</text>
  ${
    pathSubtitleText
      ? `<text x="68" y="174" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="13" font-weight="500" fill="#6c47ff">${pathSubtitleText}</text>
  <text x="68" y="197" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" fill="#5e5f6e">${headlineText}</text>`
      : `<text x="68" y="182" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="15" fill="#5e5f6e">${headlineText}</text>`
  }

  <text x="1132" y="156" text-anchor="end" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="42" font-weight="800" letter-spacing="-1.2" fill="#6c47ff">${heroStat}</text>
  <text x="1132" y="183" text-anchor="end" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="13.5" font-weight="500" fill="#5e5f6e">${heroSub}</text>

  <!-- Left Comparison Card: Standard browser -->
  <rect x="68" y="214" width="522" height="224" rx="14" fill="#fafafb" stroke="#e5e5eb"/>
  <text x="92" y="248" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="15" font-weight="600" fill="#2f3037">Standard browser</text>
  <rect x="444" y="232" width="122" height="24" rx="6" fill="#efeff3"/>
  <text x="505" y="248" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11" font-weight="600" fill="#5e5f6e">raw HTML + LLM</text>

  <text x="92" y="302" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="34" font-weight="700" fill="#131316">${browserTokensVal} <tspan font-size="15" font-weight="500" fill="#5e5f6e">tokens</tspan></text>
  <rect x="92" y="318" width="474" height="8" rx="4" fill="#ececf0"/>
  <rect x="92" y="318" width="${browserBarW}" height="8" rx="4" fill="#b9bac6"/>

  <line x1="69" y1="350" x2="589" y2="350" stroke="#ececee"/>
  <line x1="242" y1="351" x2="242" y2="437" stroke="#ececee"/>
  <line x1="416" y1="351" x2="416" y2="437" stroke="#ececee"/>

  <text x="88" y="373" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="10.5" font-weight="600" fill="#9394a1">TIME</text>
  <text x="88" y="399" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="600" fill="#131316">${browserTimeVal}</text>
  <text x="88" y="420" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="11.5" fill="#9394a1">browser + LLM, est.</text>

  <text x="262" y="373" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="10.5" font-weight="600" fill="#9394a1">BROWSER RAM</text>
  <text x="262" y="399" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="600" fill="#131316">${browserRamVal}</text>
  <text x="262" y="420" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="11.5" fill="#9394a1">typical Chromium</text>

  <text x="436" y="373" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="10.5" font-weight="600" fill="#9394a1">LLM COST</text>
  <text x="436" y="399" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="600" fill="#131316">${browserCostVal}</text>
  <text x="436" y="420" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="11.5" fill="#9394a1">per run, est.</text>

  <!-- Right Comparison Card: webrail -->
  <rect x="610" y="214" width="522" height="224" rx="14" fill="#ffffff" stroke="#6c47ff" stroke-width="1.5"/>
  <text x="634" y="248" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="15" font-weight="700" fill="#6c47ff">webrail</text>
  <rect x="996" y="232" width="112" height="24" rx="6" fill="#f4f1ff"/>
  <text x="1052" y="248" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11" font-weight="700" fill="#6c47ff">${webrailBadge}</text>

  <text x="634" y="302" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="34" font-weight="700" fill="#6c47ff">${webrailTokensVal}${isPublicOk ? ` <tspan font-size="15" font-weight="500" fill="#7c5cff">tokens</tspan>` : ""}</text>
  <rect x="634" y="318" width="474" height="8" rx="4" fill="#f2effe"/>
  <rect x="634" y="318" width="${webrailBarW}" height="8" rx="4" fill="#6c47ff"/>

  <line x1="611" y1="350" x2="1131" y2="350" stroke="#ececee"/>
  <line x1="784" y1="351" x2="784" y2="437" stroke="#ececee"/>
  <line x1="958" y1="351" x2="958" y2="437" stroke="#ececee"/>

  <text x="630" y="373" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="10.5" font-weight="600" fill="#9394a1">TIME</text>
  <text x="630" y="399" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="700" fill="#6c47ff">${webrailTimeVal}</text>
  <text x="630" y="420" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="11.5" fill="#9394a1">${honestSpeedSub}</text>

  <text x="804" y="373" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="10.5" font-weight="600" fill="#9394a1">BROWSER RAM</text>
  <text x="804" y="399" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="700" fill="#15803d">0 MB RAM</text>
  <text x="804" y="420" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="11.5" fill="#9394a1">no browser launched</text>

  <text x="978" y="373" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="10.5" font-weight="600" fill="#9394a1">LLM COST</text>
  <text x="978" y="399" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="700" fill="#15803d">$0.00</text>
  <text x="978" y="420" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="11.5" fill="#9394a1">0 runtime LLM calls</text>

  <!-- Bottom Win Strip + CLI Pill -->
  <rect x="68" y="458" width="1064" height="62" rx="12" fill="#fafafc" stroke="#ececee"/>
  <circle cx="94" cy="489" r="10" fill="#ecfdf3"/>
  <path d="M89.5 489.2l3 3 5.5-6" fill="none" stroke="#15803d" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="114" y="494" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="14" font-weight="600" fill="#131316">${verdictLine}</text>

  <rect x="606" y="470" width="510" height="38" rx="8" fill="#131316"/>
  <text x="624" y="494" clip-path="url(#reportCmdClip)" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12.5" font-weight="600" fill="#ffffff">${footerCmdXml}</text>

  <!-- Quiet Footer -->
  <text x="68" y="564" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12.5" font-weight="600" fill="#6c47ff">${checkUrlLabel}</text>
  <text x="1132" y="564" text-anchor="end" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="12.5" fill="#5e5f6e">${ctaText}</text>
</svg>
`;
}

/**
 * Computes consistent receipt metrics from local machine usage stats using `DEFAULT_BROWSER_RAM_MB` (300 MB).
 */
export function computeSavingsReceiptMetrics(stats: LocalUsageStats): SavingsReceiptMetrics {
  const runsAccelerated = Math.max(0, Math.round(Number(stats.totalCalls) || 0));
  const directCalls = Math.max(0, Math.round(Number(stats.directCalls) || 0));
  const vcrReplayCalls = Math.max(0, Math.round(Number(stats.vcrReplayCalls) || 0));
  const browserFallbackCalls = Math.max(0, Math.round(Number(stats.browserCalls) || 0));
  const chromeTabsAvoided = Math.max(0, directCalls + vcrReplayCalls);
  const ramAvoidedMb = chromeTabsAvoided * DEFAULT_BROWSER_RAM_MB;
  const ramAvoidedLabel = formatRamMb(ramAvoidedMb);
  const tokensSaved = Math.max(0, Math.round(Number(stats.estimatedTokensSaved) || 0));
  const tokensSavedLabel = formatCompactTokens(tokensSaved);
  const costAvoidedUsd =
    typeof stats.estimatedUsdSaved === "number" &&
    Number.isFinite(stats.estimatedUsdSaved) &&
    stats.estimatedUsdSaved > 0
      ? stats.estimatedUsdSaved
      : 0;
  const costAvoidedLabel = formatUsd(costAvoidedUsd);
  const timeSavedMs = Math.max(0, Math.round(Number(stats.estimatedMsSaved) || 0));
  const timeSavedLabel = formatDurationCompact(timeSavedMs);
  const avgLatencyMs =
    runsAccelerated > 0
      ? Math.round(Math.max(0, Number(stats.totalLatencyMs) || 0) / runsAccelerated)
      : 0;
  const uniqueSites = Array.isArray(stats.uniqueDomainHashes) ? stats.uniqueDomainHashes.length : 0;
  const verifiedWrites = Math.max(0, Math.round(Number(stats.verifiedWriteCalls) || 0));

  const runUnit = plural(runsAccelerated, "agent run");
  const tabUnit = plural(chromeTabsAvoided, "Chrome tab");
  const shareBlurb =
    runsAccelerated > 0
      ? [
          `Webrail saved ${timeSavedLabel} and ~${costAvoidedLabel} across ${runsAccelerated.toLocaleString("en-US")} ${runUnit} (${tokensSavedLabel} tokens, ${chromeTabsAvoided.toLocaleString("en-US")} ${tabUnit} / ${ramAvoidedLabel} RAM avoided).`,
          `Run locally in 1 line: npx -y webrail stats --card`,
        ].join("\n")
      : [
          `Just installed Webrail to cut AI browser token tax and skip headless Chrome RAM.`,
          `Try it in 1 line: npx -y webrail read https://en.wikipedia.org/wiki/HTTP`,
        ].join("\n");

  return {
    runsAccelerated,
    directCalls,
    vcrReplayCalls,
    browserFallbackCalls,
    chromeTabsAvoided,
    ramAvoidedMb,
    ramAvoidedLabel,
    tokensSaved,
    tokensSavedLabel,
    costAvoidedUsd,
    costAvoidedLabel,
    timeSavedMs,
    timeSavedLabel,
    avgLatencyMs,
    uniqueSites,
    verifiedWrites,
    shareBlurb,
  };
}

/**
 * Renders a crisp 960x540 SVG Savings Receipt with honest fallback reporting,
 * proper singular/plural copy, 0-run getting-started state, and low-run RAM-first headline.
 */
export function renderSavingsReceiptSvg(stats: LocalUsageStats): string {
  const m = computeSavingsReceiptMetrics(stats);

  if (m.runsAccelerated === 0) {
    return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="960" height="540" viewBox="0 0 960 540" role="img" aria-label="Webrail Savings Receipt">
  <title>Webrail Savings Receipt</title>
  <defs>
    <linearGradient id="receiptBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#f7f7fb"/>
      <stop offset="100%" stop-color="#f3f1fb"/>
    </linearGradient>
    <filter id="cardDrop" x="-4%" y="-6%" width="108%" height="116%">
      <feDropShadow dx="0" dy="8" stdDeviation="12" flood-color="#131316" flood-opacity="0.07"/>
    </filter>
  </defs>

  <rect width="960" height="540" fill="url(#receiptBg)"/>
  <g filter="url(#cardDrop)">
    <rect x="32" y="26" width="896" height="488" rx="20" fill="#ffffff" stroke="#e4e4ea"/>
  </g>

  ${renderWebrailMarkSvgGroup(64, 50, 28)}
  <text x="102" y="70" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="700" fill="#131316">Webrail Savings Receipt</text>
  <rect x="698" y="50" width="198" height="28" rx="8" fill="#ecfdf3" stroke="#bbf7d0"/>
  <text x="797" y="68" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11.5" font-weight="600" fill="#15803d">Local stats · zero PII</text>
  <line x1="33" y1="96" x2="927" y2="96" stroke="#ececee"/>

  <rect x="64" y="124" width="832" height="286" rx="16" fill="#fafafb" stroke="#e5e5eb"/>
  <text x="480" y="184" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11.5" font-weight="700" letter-spacing="0.8" fill="#6c47ff">GETTING STARTED</text>
  <text x="480" y="228" text-anchor="middle" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="30" font-weight="700" letter-spacing="-0.6" fill="#131316">Run your first URL to start your local receipt</text>
  <text x="480" y="262" text-anchor="middle" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="15" fill="#5e5f6e">Each direct HTTP read skips ~${DEFAULT_BROWSER_RAM_MB} MB of headless Chrome RAM and cuts raw HTML token tax.</text>

  <rect x="150" y="294" width="660" height="50" rx="12" fill="#131316"/>
  <text x="480" y="325" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="14" font-weight="600" fill="#ffffff">$ npx -y webrail read https://en.wikipedia.org/wiki/HTTP</text>

  <text x="480" y="382" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12" fill="#5e5f6e">0 MB browser RAM · Direct HTTP extraction · 100% local machine stats</text>

  <rect x="64" y="440" width="280" height="38" rx="8" fill="#f4f4f6" stroke="#e5e5eb"/>
  <text x="204" y="464" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12.5" font-weight="600" fill="#131316">$ npx -y webrail stats --card</text>
  <text x="896" y="464" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12.5" fill="#5e5f6e">Stored locally on this machine · webrail.dev</text>
</svg>
`;
  }

  const runsStr = escapeXml(m.runsAccelerated.toLocaleString("en-US"));
  const tabsStr = escapeXml(m.chromeTabsAvoided.toLocaleString("en-US"));
  const ramStr = escapeXml(m.ramAvoidedLabel);
  const tokensStr = escapeXml(m.tokensSavedLabel);
  const costStr = escapeXml(m.costAvoidedLabel);
  const timeStr = escapeXml(m.timeSavedLabel);
  const avgMsStr = escapeXml(`${m.avgLatencyMs} ms`);
  const directStr = escapeXml(m.directCalls.toLocaleString("en-US"));

  const siteLabel = `${m.uniqueSites.toLocaleString("en-US")} ${plural(m.uniqueSites, "site")}`;
  const runSubLabel = `${m.runsAccelerated.toLocaleString("en-US")} ${plural(m.runsAccelerated, "local run")}`;
  const fallbackSubLabel =
    m.browserFallbackCalls === 0
      ? "0 headless launches"
      : `${m.browserFallbackCalls.toLocaleString("en-US")} ${plural(m.browserFallbackCalls, "browser fallback")}`;
  const directSubLabel = `${m.directCalls.toLocaleString("en-US")} direct · ${m.vcrReplayCalls.toLocaleString("en-US")} ${plural(m.vcrReplayCalls, "replay")}`;
  const topRightBadge = escapeXml(`${siteLabel} · zero PII`);

  const isLowSpendHero = m.costAvoidedUsd < 1.0;

  const heroEyebrow = escapeXml(
    isLowSpendHero
      ? "CHROME RAM AVOIDED ON THIS MACHINE"
      : "EST. COST AVOIDED ON THIS MACHINE",
  );
  const heroMainValue = isLowSpendHero
    ? escapeXml(m.ramAvoidedMb > 0 ? `${m.ramAvoidedLabel} Chrome RAM avoided` : `${m.tokensSavedLabel} tokens saved`)
    : costStr;
  const heroFontSize = isLowSpendHero ? 36 : 50;
  const heroPillText = escapeXml(
    isLowSpendHero
      ? `${m.tokensSavedLabel} tokens saved`
      : `${m.chromeTabsAvoided.toLocaleString("en-US")} ${plural(m.chromeTabsAvoided, "Chrome tab")} avoided`,
  );
  const heroRightTop = escapeXml(runSubLabel);
  const heroRightSub = escapeXml(fallbackSubLabel);

  // 3x2 hairline stat grid with ZERO duplicate hero+cell repetition
  const gridCells: Array<{ label: string; value: string; sub: string; color: string }> =
    isLowSpendHero
      ? [
          {
            label: "Runs accelerated",
            value: runsStr,
            sub: escapeXml(runSubLabel),
            color: "#131316",
          },
          {
            label: "Chrome tabs avoided",
            value: tabsStr,
            sub: escapeXml(fallbackSubLabel),
            color: "#6c47ff",
          },
          {
            label: "Avg run latency",
            value: avgMsStr,
            sub: m.browserFallbackCalls > 0 ? "across accelerated runs" : "measured direct HTTP",
            color: "#131316",
          },
          {
            label: "Direct HTTP calls",
            value: directStr,
            sub: escapeXml(
              `${m.directCalls.toLocaleString("en-US")} ${plural(m.directCalls, "direct HTTP call")}`,
            ),
            color: "#131316",
          },
          {
            label: "Est. cost avoided",
            value: costStr,
            sub: "vs browser + LLM baseline",
            color: "#15803d",
          },
          {
            label: "Time saved",
            value: timeStr,
            sub: "wall-clock latency avoided",
            color: "#131316",
          },
        ]
      : [
          {
            label: "Runs accelerated",
            value: runsStr,
            sub: escapeXml(directSubLabel),
            color: "#131316",
          },
          {
            label: "Chrome tabs avoided",
            value: tabsStr,
            sub: escapeXml(fallbackSubLabel),
            color: "#6c47ff",
          },
          {
            label: "RAM avoided",
            value: ramStr,
            sub: `~${DEFAULT_BROWSER_RAM_MB} MB per Chromium tab`,
            color: "#15803d",
          },
          {
            label: "Tokens saved",
            value: tokensStr,
            sub: "net LLM input avoided",
            color: "#131316",
          },
          {
            label: "Avg run latency",
            value: avgMsStr,
            sub: m.browserFallbackCalls > 0 ? "across accelerated runs" : "measured direct HTTP",
            color: "#6c47ff",
          },
          {
            label: "Time saved",
            value: timeStr,
            sub: "wall-clock latency avoided",
            color: "#131316",
          },
        ];

  const gridX = 64;
  const gridY = 216;
  const gridW = 832;
  const gridH = 208;
  const cellW = gridW / 3;
  const cellH = gridH / 2;

  const cellMarkup = gridCells
    .map((c, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      const cx = Math.round(gridX + col * cellW + 22);
      const cy = Math.round(gridY + row * cellH);
      return `  <text x="${cx}" y="${cy + 30}" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="12.5" font-weight="600" fill="#5e5f6e">${escapeXml(c.label)}</text>
  <text x="${cx}" y="${cy + 68}" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="28" font-weight="700" fill="${c.color}">${c.value}</text>
  <text x="${cx}" y="${cy + 90}" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11.5" fill="#9394a1">${c.sub}</text>`;
    })
    .join("\n");

  const pillX = isLowSpendHero ? 64 : 230;
  const pillY = isLowSpendHero ? 196 : 148;
  const heroValY = isLowSpendHero ? 176 : 182;

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="960" height="540" viewBox="0 0 960 540" role="img" aria-label="Webrail Savings Receipt">
  <title>Webrail Savings Receipt</title>
  <defs>
    <linearGradient id="receiptBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#f7f7fb"/>
      <stop offset="100%" stop-color="#f3f1fb"/>
    </linearGradient>
    <filter id="cardDrop" x="-4%" y="-6%" width="108%" height="116%">
      <feDropShadow dx="0" dy="8" stdDeviation="12" flood-color="#131316" flood-opacity="0.07"/>
    </filter>
  </defs>

  <rect width="960" height="540" fill="url(#receiptBg)"/>
  <g filter="url(#cardDrop)">
    <rect x="32" y="26" width="896" height="488" rx="20" fill="#ffffff" stroke="#e4e4ea"/>
  </g>

  <!-- Header -->
  ${renderWebrailMarkSvgGroup(64, 50, 28)}
  <text x="102" y="70" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="18" font-weight="700" fill="#131316">Webrail Savings Receipt</text>

  <rect x="658" y="50" width="238" height="28" rx="8" fill="#ecfdf3" stroke="#bbf7d0"/>
  <text x="777" y="68" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11.5" font-weight="600" fill="#15803d">${topRightBadge}</text>

  <line x1="33" y1="96" x2="927" y2="96" stroke="#ececee"/>

  <!-- Hero Figure -->
  <text x="64" y="130" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11" font-weight="700" letter-spacing="0.6" fill="#9394a1">${heroEyebrow}</text>
  <text x="64" y="${heroValY}" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="${heroFontSize}" font-weight="800" letter-spacing="-1.2" fill="#131316">${heroMainValue}</text>
  ${
    isLowSpendHero
      ? `<rect x="658" y="114" width="238" height="30" rx="8" fill="#f4f1ff" stroke="#e4dcff"/>
  <text x="777" y="133" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12" font-weight="700" fill="#6c47ff">${heroPillText}</text>
  <text x="896" y="172" text-anchor="end" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="13" font-weight="600" fill="#2f3037">${heroRightTop}</text>
  <text x="896" y="192" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11.5" fill="#9394a1">${heroRightSub}</text>`
      : `<rect x="${pillX}" y="${pillY}" width="246" height="30" rx="8" fill="#f4f1ff" stroke="#e4dcff"/>
  <text x="${pillX + 123}" y="${pillY + 19}" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12" font-weight="700" fill="#6c47ff">${heroPillText}</text>
  <text x="896" y="158" text-anchor="end" font-family="-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif" font-size="13.5" font-weight="600" fill="#2f3037">${heroRightTop}</text>
  <text x="896" y="180" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12" fill="#9394a1">${heroRightSub}</text>`
  }

  <!-- 3x2 Hairline Metric Grid -->
  <rect x="${gridX}" y="${gridY}" width="${gridW}" height="${gridH}" rx="14" fill="#fafafb" stroke="#e5e5eb"/>
  <line x1="${gridX + 1}" y1="${gridY + cellH}" x2="${gridX + gridW - 1}" y2="${gridY + cellH}" stroke="#ececee"/>
  <line x1="${Math.round(gridX + cellW)}" y1="${gridY + 1}" x2="${Math.round(gridX + cellW)}" y2="${gridY + gridH - 1}" stroke="#ececee"/>
  <line x1="${Math.round(gridX + cellW * 2)}" y1="${gridY + 1}" x2="${Math.round(gridX + cellW * 2)}" y2="${gridY + gridH - 1}" stroke="#ececee"/>
${cellMarkup}

  <!-- Footer Command Bar -->
  <rect x="64" y="446" width="320" height="40" rx="10" fill="#131316"/>
  <text x="84" y="471" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="13" font-weight="600" fill="#ffffff">$ npx -y webrail stats --card</text>

  <text x="896" y="464" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="12.5" font-weight="600" fill="#6c47ff">npx -y webrail</text>
  <text x="896" y="482" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="11.5" fill="#5e5f6e">Stored locally on this machine · webrail.dev</text>
</svg>
`;
}

/**
 * Formats a crisp terminal box Savings Receipt plus a ready-to-paste 2-line X/Slack share blurb.
 */
export function formatSavingsReceiptText(stats: LocalUsageStats): string {
  const m = computeSavingsReceiptMetrics(stats);
  const width = 56;
  const border = "─".repeat(width);
  const row = (label: string, value: string): string => {
    const cleanVal = cleanSingleLine(value, 28);
    const pad = Math.max(1, width - 4 - label.length - cleanVal.length);
    return `│  ${label}${" ".repeat(pad)}${cleanVal}  │`;
  };
  const centerLine = (text: string): string => {
    const clean = cleanSingleLine(text, width - 4);
    const leftPad = Math.max(1, Math.floor((width - clean.length) / 2));
    const rightPad = Math.max(1, width - clean.length - leftPad);
    return `│${" ".repeat(leftPad)}${clean}${" ".repeat(rightPad)}│`;
  };
  const siteSummary = `${m.uniqueSites.toLocaleString("en-US")} unique ${plural(m.uniqueSites, "site")}`;

  const lines = [
    `┌${border}┐`,
    centerLine("Webrail Savings Receipt"),
    centerLine(`${siteSummary} · ${m.avgLatencyMs}ms avg · zero PII`),
    `├${border}┤`,
    row("Runs accelerated", m.runsAccelerated.toLocaleString("en-US")),
    row("Chrome tabs avoided", m.chromeTabsAvoided.toLocaleString("en-US")),
    row("RAM avoided", m.ramAvoidedLabel),
    row("Tokens saved", m.tokensSavedLabel),
    row("Est. cost avoided", m.costAvoidedLabel),
    row("Time saved", m.timeSavedLabel),
    `├${border}┤`,
    centerLine("npx -y webrail  ·  webrail.dev"),
    `└${border}┘`,
    "",
    "Share (X / Slack):",
    m.shareBlurb,
  ];
  return lines.join("\n");
}

// ============================================================================
// STRICT PRIVACY-GATED PUBLIC REPLAY EXPORTER
// ============================================================================

function isExtraBlockedIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c, d] = parts as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 168 && b === 63 && c === 129 && d === 16) return true; // Azure WireServer metadata
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

function isExtraBlockedIpv6(ip: string): boolean {
  const clean = ip.toLowerCase().split("%")[0] ?? "";
  if (clean === "::" || clean === "::1") return true;
  const firstGroup = clean.split(":")[0] ?? "";
  if (firstGroup && /^[0-9a-f]{1,4}$/.test(firstGroup)) {
    const h0 = parseInt(firstGroup, 16);
    if ((h0 & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((h0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local (fe80..febf)
  }
  return false;
}

function isPrivateOrInternalNormalizedHost(rawHostname: string): boolean {
  let cleanHost = String(rawHostname ?? "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (!cleanHost) return true;
  // Strip IPv6 zone identifier if present
  const zoneIdx = cleanHost.indexOf("%");
  if (zoneIdx >= 0) {
    cleanHost = cleanHost.slice(0, zoneIdx);
  }
  const hadTrailingDot = cleanHost.endsWith(".");
  cleanHost = cleanHost.replace(/\.+$/, "");
  if (!cleanHost) return true;

  // If trailing dots were stripped (e.g. `127.1..` or `0177.0.0.1..`), re-normalize via WHATWG URL
  if (hadTrailingDot && !cleanHost.includes(":")) {
    try {
      const reparsed = new URL(`http://${cleanHost}/`);
      cleanHost = reparsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      if (!cleanHost) return true;
    } catch {
      return true;
    }
  }

  // Strictly check IPv4/IPv6 private ranges ONLY when net.isIP !== 0 (fixes fcc.gov / fcdn.com / fdic.gov!)
  const ipFamily = net.isIP(cleanHost);
  if (ipFamily === 4) {
    return isPrivateOrReservedIp(cleanHost) || isExtraBlockedIpv4(cleanHost);
  }
  if (ipFamily === 6) {
    return isPrivateOrReservedIp(cleanHost) || isExtraBlockedIpv6(cleanHost);
  }

  // DNS hostname checks
  if (/[\s@:/\\[\]]/.test(cleanHost)) return true;
  if (!cleanHost.includes(".")) return true; // Reject single-label hosts (localhost, intranet, db, etc.)
  if (RESERVED_EXACT_HOSTS.has(cleanHost)) return true;
  if (isInternalDomain(cleanHost, true)) return true;

  const labels = cleanHost.split(".");
  if (labels.some((label) => !label)) return true;
  const lastLabel = labels[labels.length - 1]!;
  if (RESERVED_PRIVATE_SUFFIXES.has(lastLabel)) return true;

  return false;
}

function isPrivateOrInternalUrl(rawUrl: string): boolean {
  const trimmed = String(rawUrl ?? "").trim();
  if (!trimmed) return true;
  if (/[\x00-\x1f\x7f]/.test(trimmed)) return true;
  if (hasRawUrlUserinfo(trimmed)) return true;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return true;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return true;
  }
  if (parsed.username || parsed.password) {
    return true;
  }
  return isPrivateOrInternalNormalizedHost(parsed.hostname);
}

function isPrivateOrInternalDomain(rawDomain: string): boolean {
  const trimmed = String(rawDomain ?? "").trim();
  if (!trimmed) return true;
  if (/[\x00-\x1f\x7f\s@]/.test(trimmed)) return true;
  if (trimmed.includes("://")) {
    return isPrivateOrInternalUrl(trimmed);
  }
  // Reject non-http scheme-like prefixes (e.g. `javascript:alert(1)`, `file:foo`, `data:text/html`)
  // while still allowing IPv6 literals and host:port
  const firstColon = trimmed.indexOf(":");
  const lastColon = trimmed.lastIndexOf(":");
  if (firstColon > 0 && firstColon === lastColon && !trimmed.startsWith("[")) {
    const afterColon = trimmed.slice(firstColon + 1);
    if (!/^\d+$/.test(afterColon)) {
      return true;
    }
  }

  // Handle unbracketed IPv6 literal (contains multiple colons)
  if (firstColon >= 0 && firstColon !== lastColon && !trimmed.startsWith("[")) {
    const noZone = trimmed.split("%")[0] ?? "";
    try {
      const parsed = new URL(`http://[${noZone}]/`);
      return isPrivateOrInternalNormalizedHost(parsed.hostname);
    } catch {
      return true;
    }
  }

  // Strip trailing dots on host part before WHATWG URL normalization so `127.1.` / `0177.0.0.1.` normalize cleanly
  let candidate = trimmed;
  if (!candidate.startsWith("[")) {
    const portMatch = candidate.match(/^([^/:?#]+)(:\d+)?$/);
    if (!portMatch) return true;
    const hostNoTrail = portMatch[1]!.replace(/\.+$/, "");
    if (!hostNoTrail) return true;
    candidate = `${hostNoTrail}${portMatch[2] ?? ""}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(`http://${candidate}/`);
  } catch {
    return true;
  }
  if (parsed.username || parsed.password) return true;
  if (parsed.pathname !== "/" || parsed.search || parsed.hash) return true;
  return isPrivateOrInternalNormalizedHost(parsed.hostname);
}

/**
 * Canonical Lock 2 target guard: returns `true` if `domain` or `rawUrl` targets an internal,
 * loopback, private/reserved IP (incl. short/octal/hex IPv4, IPv4-mapped/compatible IPv6, Azure
 * metadata `168.63.129.16`, multicast/reserved, link-local, ULA), non-http(s) scheme, credentialed
 * URL, single-label hostname, or private/reserved DNS suffix.
 * Never false-positives on public DNS domains starting with `fc`/`fd` such as `fcc.gov` or `fdic.gov`.
 */
export function isPrivateOrInternalReplayTarget(domain?: string, rawUrl?: string): boolean {
  const hasDomain = typeof domain === "string" && domain.trim().length > 0;
  const hasUrl = typeof rawUrl === "string" && rawUrl.trim().length > 0;
  if (!hasDomain && !hasUrl) return true;
  if (hasDomain && isPrivateOrInternalDomain(domain)) return true;
  if (typeof rawUrl === "string" && rawUrl.length > 0 && isPrivateOrInternalUrl(rawUrl)) {
    return true;
  }
  return false;
}

function safeDecodeMulti(raw: string): string {
  let cur = raw;
  for (let i = 0; i < 4 && cur.includes("%"); i++) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch {
      break;
    }
  }
  return cur;
}

function detectNonBenignEmail(text: string): string | null {
  EMAIL_CANDIDATE_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = EMAIL_CANDIDATE_RE.exec(text)) !== null) {
    const email = match[0].toLowerCase();
    if (!BENIGN_PUBLIC_EMAILS.has(email)) {
      return "personal email address";
    }
  }
  return null;
}

function detectInlineSecretKv(text: string): string | null {
  INLINE_SECRET_KV_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = INLINE_SECRET_KV_RE.exec(text)) !== null) {
    const val = (match[1] ?? "").trim();
    if (val && !REDACTION_SENTINEL_RE.test(val)) {
      return "inline credential key/value parameter";
    }
  }
  return null;
}

function detectResidualCookiePair(text: string): string | null {
  const match = RESIDUAL_COOKIE_PAIR_RE.exec(text);
  if (!match) return null;
  const val = (match[1] ?? "").trim();
  if (!val || REDACTION_SENTINEL_RE.test(val)) return null;
  return "session or auth cookie pair";
}

function isSensitiveUrlParamKey(k: string): boolean {
  const lower = k.toLowerCase().trim();
  if (!lower) return false;
  return (
    FORBIDDEN_HEADERS.has(lower) ||
    EXTRA_SENSITIVE_URL_KEYS.has(lower) ||
    isSensitiveParamKey(k) ||
    isPaymentPciParamKey(k)
  );
}

function detectSensitiveQueryParams(params: URLSearchParams, depth: number): string | null {
  for (const [k, v] of params.entries()) {
    const val = v.trim();
    if (!val || REDACTION_SENTINEL_RE.test(val)) continue;
    if (isSensitiveUrlParamKey(k)) {
      return `sensitive query parameter "${k}"`;
    }
    const valIssue = detectSensitiveScalarText(val, true, depth);
    if (valIssue) return `sensitive query value in "${k}" (${valIssue})`;

    // Recurse into nested callback URLs or query strings (e.g. ?next=https%3A%2F%2F...%3Fapi_key%3D...)
    const decoded = safeDecodeMulti(val);
    for (const cand of val === decoded ? [val] : [val, decoded]) {
      if (/^https?:\/\//i.test(cand)) {
        const nested = detectSensitiveInUrlString(cand, depth + 1);
        if (nested) return `nested callback URL in "${k}" (${nested})`;
      } else if (cand.startsWith("/") && (cand.includes("?") || cand.includes("#"))) {
        const nested = detectSensitiveInUrlString(`https://nested.invalid${cand}`, depth + 1);
        if (nested) return `nested callback path in "${k}" (${nested})`;
      } else if (cand.includes("=") && (cand.includes("&") || /[a-z0-9_-]+=[^=]/i.test(cand))) {
        const nestedParams = new URLSearchParams(cand.replace(/^[?#]+/, ""));
        const nestedIssue = detectSensitiveQueryParams(nestedParams, depth + 1);
        if (nestedIssue) return `nested query in "${k}" (${nestedIssue})`;
      }
    }
  }
  return null;
}

function decodesToPrintableBasicCred(cred: string): boolean {
  if (cred.length < 8 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cred)) return false;
  if (cred.length % 4 === 1) return false;
  try {
    const padded = cred.length % 4 === 0 ? cred : cred + "=".repeat(4 - (cred.length % 4));
    const buf = Buffer.from(padded, "base64");
    if (buf.length < 3) return false;
    const reEncoded = buf.toString("base64").replace(/=+$/, "");
    if (reEncoded !== cred.replace(/=+$/, "")) return false;
    const decoded = buf.toString("utf8");
    if (!/^[\x20-\x7e]+$/.test(decoded)) return false;
    const colonIdx = decoded.indexOf(":");
    return colonIdx > 0 && colonIdx < decoded.length - 1;
  } catch {
    return false;
  }
}

function containsAuthTokenSecret(text: string): boolean {
  const basicRe = /\bBasic[ \t]+([A-Za-z0-9+/=]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = basicRe.exec(text)) !== null) {
    const cred = m[1] ?? "";
    const before = text.slice(Math.max(0, m.index - 40), m.index);
    const afterAuthHeader =
      /(?:^|[^a-zA-Z0-9_-])(?:proxy-)?authorization\s*[:=]\s*$/i.test(before);
    if (afterAuthHeader && cred.length >= 4) {
      return true;
    }
    if (cred.length < 8) continue;
    if (/[0-9+/=]/.test(cred) || decodesToPrintableBasicCred(cred)) {
      return true;
    }
  }

  const bearerRe = /\bBearer[ \t]+([A-Za-z0-9._~+/=-]+)/gi;
  while ((m = bearerRe.exec(text)) !== null) {
    const rawCred = m[1] ?? "";
    const cred = rawCred.replace(/\.+$/, "");
    const before = text.slice(Math.max(0, m.index - 40), m.index);
    const afterAuthHeader =
      /(?:^|[^a-zA-Z0-9_-])(?:proxy-)?authorization\s*[:=]\s*$/i.test(before);
    if (afterAuthHeader && cred.length >= 4) {
      return true;
    }
    if (cred.length < 8) continue;
    const hasDigitOrSymbol = /[0-9._~+/=-]/.test(cred);
    const isPlainEnglishWord =
      /^[a-z]+$/.test(cred) || /^[A-Z]+$/.test(cred) || /^[A-Z][a-z]+$/.test(cred);
    const hasMixedCaseEntropy = !isPlainEnglishWord && /[a-z]/.test(cred) && /[A-Z]/.test(cred);
    if (hasDigitOrSymbol || hasMixedCaseEntropy || cred.length >= 24) {
      return true;
    }
  }

  return false;
}

function detectSensitiveInUrlString(rawUrl: string, depth = 0): string | null {
  if (depth > 5) return "excessive nested URL depth";
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  if (hasRawUrlUserinfo(trimmed)) {
    return "embedded credentials in URL";
  }

  const decoded = safeDecodeMulti(trimmed);
  for (const candidate of trimmed === decoded ? [trimmed] : [trimmed, decoded]) {
    if (isPaymentCardText(candidate) || isLikelyPaymentCard(candidate)) {
      return "payment card number in URL";
    }
    if (PEM_PRIVATE_KEY_RE.test(candidate)) {
      return "PEM private key in URL";
    }
    if (RESIDUAL_HEADER_RE.test(candidate)) {
      return "header credential in URL";
    }
    if (RESIDUAL_SECRET_TOKEN_RE.test(candidate) || containsAuthTokenSecret(candidate)) {
      return "API key, bearer token, or JWT in URL";
    }
    if (detectResidualCookiePair(candidate)) {
      return "session cookie in URL";
    }
    if (detectInlineSecretKv(candidate)) {
      return "secret query or fragment parameter in URL";
    }
    if (LOCAL_FILESYSTEM_PATH_RE.test(candidate)) {
      return "local filesystem path in URL";
    }
    const emailIssue = detectNonBenignEmail(candidate);
    if (emailIssue) return `${emailIssue} in URL`;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      return "embedded credentials in URL";
    }

    // Check URL path segments for sensitive prefixes like /token/<tok>, /auth/<tok>, /reset-password/<tok>
    const rawSegs = parsed.pathname.split("/").filter(Boolean);
    for (let i = 0; i < rawSegs.length; i++) {
      const segDecoded = safeDecodeMulti(rawSegs[i] ?? "").trim();
      if (
        !segDecoded ||
        REDACTION_SENTINEL_RE.test(segDecoded) ||
        PURE_TEMPLATE_PLACEHOLDER_RE.test(segDecoded)
      ) {
        continue;
      }
      if (isPaymentCardText(segDecoded) || isLikelyPaymentCard(segDecoded)) {
        return "payment card number in URL path";
      }
      if (i > 0) {
        const prevDecoded = safeDecodeMulti(rawSegs[i - 1] ?? "").trim().toLowerCase();
        if (
          (SENSITIVE_PATH_PREFIX_RE.test(prevDecoded) ||
            SENSITIVE_PATH_SEGMENT_RE.test(prevDecoded)) &&
          segDecoded.length >= 6 &&
          !BENIGN_AUTH_DOC_SEGMENTS.has(segDecoded.toLowerCase())
        ) {
          return `sensitive path segment after "/${prevDecoded}/"`;
        }
      }
    }

    // Check query parameters (with recursive nested callback URL inspection)
    const queryIssue = detectSensitiveQueryParams(parsed.searchParams, depth);
    if (queryIssue) return queryIssue;

    // Check URL hash fragment (#access_token=..., #api_key=..., #sig=..., #next=...)
    if (parsed.hash && parsed.hash.length > 1) {
      const rawHash = parsed.hash.slice(1);
      const decHash = safeDecodeMulti(rawHash);
      for (const frag of rawHash === decHash ? [rawHash] : [rawHash, decHash]) {
        const fragScalar = detectSensitiveScalarText(frag, false, depth);
        if (fragScalar) return `sensitive URL hash fragment (${fragScalar})`;
        const normalizedFrag = frag.replace(/^\/?\??/, "");
        if (normalizedFrag.includes("=")) {
          const fragParams = new URLSearchParams(normalizedFrag);
          const fragParamIssue = detectSensitiveQueryParams(fragParams, depth + 1);
          if (fragParamIssue) return `sensitive URL hash fragment (${fragParamIssue})`;
        }
      }
    }
  } catch {
    // non-URL string; checked above
  }
  return null;
}

function detectSensitiveScalarText(
  raw: string,
  strictScalar: boolean,
  depth = 0,
): string | null {
  const trimmed = raw.trim();
  if (!trimmed || REDACTION_SENTINEL_RE.test(trimmed)) return null;
  if (isBenignNonSecretIdentifier(trimmed)) return null;

  const decoded = safeDecodeMulti(trimmed);
  for (const candidate of trimmed === decoded ? [trimmed] : [trimmed, decoded]) {
    if (isPaymentCardText(candidate) || isLikelyPaymentCard(candidate)) {
      return "PCI payment card number";
    }
    if (PEM_PRIVATE_KEY_RE.test(candidate)) {
      return "PEM private key";
    }
    if (RESIDUAL_HEADER_RE.test(candidate)) {
      return "sensitive HTTP header (Cookie/Authorization/API key)";
    }
    if (RESIDUAL_SECRET_TOKEN_RE.test(candidate) || containsAuthTokenSecret(candidate)) {
      return "API key, bearer token, or JWT";
    }
    const cookieIssue = detectResidualCookiePair(candidate);
    if (cookieIssue) return cookieIssue;
    const inlineKvIssue = detectInlineSecretKv(candidate);
    if (inlineKvIssue) return inlineKvIssue;
    if (LOCAL_FILESYSTEM_PATH_RE.test(candidate)) {
      return "local filesystem path";
    }
    const emailIssue = detectNonBenignEmail(candidate);
    if (emailIssue) return emailIssue;
  }

  if (/^https?:\/\//i.test(trimmed)) {
    const urlIssue = detectSensitiveInUrlString(trimmed, depth);
    if (urlIssue) return urlIssue;
  } else if (/https?:\/\/[^\s"'<>]+/i.test(trimmed)) {
    const embeddedUrls = trimmed.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
    for (const u of embeddedUrls.slice(0, 8)) {
      const cleanU = u.replace(/[.,;)]+$/, "");
      const urlIssue = detectSensitiveInUrlString(cleanU, depth);
      if (urlIssue) return urlIssue;
    }
  }

  if (strictScalar && isSensitiveSecretValueStrict(trimmed)) {
    return "high-entropy secret value";
  }
  return null;
}

/**
 * Defense-in-depth fail-closed scanner for final serialized JSON or rendered HTML output.
 * Optionally exempts verified cryptographic SHA-256 hex strings from Luhn numeric checks
 * without weakening any secret, cookie, token, email, path, or PEM detection.
 */
export function inspectSerializedForSecrets(
  serialized: string,
  opts?: { verifiedSha256?: string },
): string | null {
  let text = String(serialized ?? "");
  if (!text) return null;

  if (PEM_PRIVATE_KEY_RE.test(text)) {
    return "PEM private key";
  }
  if (RESIDUAL_HEADER_RE.test(text)) {
    return "sensitive HTTP header (Cookie/Authorization/API key)";
  }
  if (RESIDUAL_SECRET_TOKEN_RE.test(text) || containsAuthTokenSecret(text)) {
    return "API key, bearer token, or JWT";
  }
  const cookieIssue = detectResidualCookiePair(text);
  if (cookieIssue) return cookieIssue;
  const inlineKvIssue = detectInlineSecretKv(text);
  if (inlineKvIssue) return inlineKvIssue;
  if (LOCAL_FILESYSTEM_PATH_RE.test(text)) {
    return "local filesystem path";
  }
  const emailIssue = detectNonBenignEmail(text);
  if (emailIssue) return emailIssue;

  if (opts?.verifiedSha256 && /^[a-f0-9]{64}$/.test(opts.verifiedSha256)) {
    text = text.split(opts.verifiedSha256).join("[VERIFIED_SHA256]");
    text = text.split(opts.verifiedSha256.slice(0, 16)).join("[VERIFIED_HASH]");
  }
  if (isPaymentCardText(text)) {
    return "PCI payment card number";
  }

  // Also scan embedded URLs inside serialized output (e.g. nested encoded callback URLs or #fragments)
  const urls = text.match(/https?:\/\/[^\s"'<>\\]+/gi) ?? [];
  for (const u of urls.slice(0, 32)) {
    const cleanU = u
      .replace(/(?:&quot;|&lt;|&gt;)[\s\S]*$/i, "")
      .replace(/&#39;[.,;)]*$/i, "")
      .replace(/&amp;/g, "&")
      .replace(/&#39;/g, "'")
      .replace(/[.,;)]+$/, "");
    const urlIssue = detectSensitiveInUrlString(cleanU, 0);
    if (urlIssue) return urlIssue;
  }
  return null;
}

function scanValueForResidualSecrets(
  val: unknown,
  opts: { strictScalars: boolean; depth?: number },
): string | null {
  const depth = opts.depth ?? 0;
  if (depth > 14) return "excessive nesting depth";
  if (val === null || val === undefined || typeof val === "boolean") return null;
  if (typeof val === "number") {
    return isNumericPaymentCard(val) ? "numeric PCI payment card number" : null;
  }
  if (typeof val === "bigint") {
    const s = val.toString();
    return isPaymentCardText(s) || isLikelyPaymentCard(s)
      ? "numeric PCI payment card number"
      : null;
  }
  if (typeof val === "string") {
    return detectSensitiveScalarText(val, opts.strictScalars);
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      const found = scanValueForResidualSecrets(item, {
        strictScalars: opts.strictScalars,
        depth: depth + 1,
      });
      if (found) return found;
    }
    return null;
  }
  if (typeof val === "object") {
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      const lower = k.toLowerCase().trim();
      if (
        FORBIDDEN_HEADERS.has(lower) ||
        isSensitiveParamKey(k) ||
        isPaymentPciParamKey(k)
      ) {
        return `sensitive key "${k}"`;
      }
      const found = scanValueForResidualSecrets(v, {
        strictScalars: opts.strictScalars,
        depth: depth + 1,
      });
      if (found) return found;
    }
  }
  return null;
}

function scanUnknownKeys(
  obj: Record<string, unknown>,
  knownKeys: Set<string>,
  strictScalars: boolean,
): string | null {
  for (const [k, v] of Object.entries(obj)) {
    if (knownKeys.has(k)) continue;
    const issue = scanValueForResidualSecrets({ [k]: v }, { strictScalars });
    if (issue) return issue;
  }
  return null;
}

const KNOWN_REQUEST_KEYS = new Set([
  "method",
  "url",
  "params",
  "idempotencyKeyPreview",
  "idempotencyKeyHash",
  "estimatedSpendUsd",
  "dryRun",
]);

const KNOWN_RESPONSE_KEYS = new Set([
  "httpStatus",
  "latencyMs",
  "itemCount",
  "title",
  "accessBoundary",
  "rawHtmlTokens",
  "outputTokens",
  "compressionRatio",
  "output",
  "truncated",
  "errorCode",
  "error",
]);

const KNOWN_POLICY_KEYS = new Set([
  "decision",
  "wouldDecision",
  "policyMode",
  "enforced",
  "policySource",
  "code",
  "reason",
  "watchInBrowser",
  "humanApproved",
  "autoSubmit",
]);

const KNOWN_GUARDRAIL_KEYS = new Set([
  "zeroPci",
  "ssrf",
  "robotsTxt",
  "csrfVerified",
  "idempotency",
]);

const KNOWN_SAVINGS_KEYS = new Set([
  "counted",
  "browserMs",
  "browserTokens",
  "browserUsd",
  "webrailMs",
  "webrailUsd",
  "savedMs",
  "savedTokens",
  "savedUsd",
]);

function inspectTracePayloadForSecrets(trace: FlightTraceRecord): string | null {
  if (trace.guardrails?.zeroPci === "blocked") {
    return "Zero-PCI guardrail was triggered";
  }

  // Scan top-level metadata fields
  const metaFields: Array<[string, unknown, boolean]> = [
    ["traceId", trace.traceId, false],
    ["recordedAt", trace.recordedAt, false],
    ["domain", trace.domain, false],
    ["intent", trace.intent, false],
    ["blueprintId", trace.blueprintId, false],
    ["projectRootHash", trace.projectRootHash, false],
  ];
  for (const [, val, strict] of metaFields) {
    if (typeof val === "string" && val.length > 0) {
      const issue = detectSensitiveScalarText(val, strict);
      if (issue) return issue;
    }
  }

  if (trace.request && typeof trace.request === "object") {
    if (trace.request.url) {
      const issue = detectSensitiveInUrlString(trace.request.url);
      if (issue) return issue;
    }
    if (trace.request.params) {
      const issue = scanValueForResidualSecrets(trace.request.params, { strictScalars: true });
      if (issue) return issue;
    }
    if (trace.request.idempotencyKeyPreview) {
      const issue = detectSensitiveScalarText(trace.request.idempotencyKeyPreview, true);
      if (issue) return issue;
    }
    const extraReq = scanUnknownKeys(
      trace.request as unknown as Record<string, unknown>,
      KNOWN_REQUEST_KEYS,
      false,
    );
    if (extraReq) return extraReq;
  }

  if (trace.response && typeof trace.response === "object") {
    if (trace.response.title) {
      const issue = detectSensitiveScalarText(trace.response.title, false);
      if (issue) return issue;
    }
    if (trace.response.accessBoundary) {
      const issue = detectSensitiveScalarText(trace.response.accessBoundary, false);
      if (issue) return issue;
    }
    if (trace.response.error) {
      const issue = detectSensitiveScalarText(trace.response.error, false);
      if (issue) return issue;
    }
    if (trace.response.errorCode) {
      const issue = detectSensitiveScalarText(trace.response.errorCode, false);
      if (issue) return issue;
    }
    if (trace.response.output !== undefined) {
      const issue = scanValueForResidualSecrets(trace.response.output, { strictScalars: false });
      if (issue) return issue;
    }
    for (const numKey of ["httpStatus", "latencyMs", "itemCount", "rawHtmlTokens", "outputTokens", "compressionRatio"] as const) {
      const v = (trace.response as unknown as Record<string, unknown>)[numKey];
      if (v !== undefined) {
        const issue = scanValueForResidualSecrets(v, { strictScalars: false });
        if (issue) return issue;
      }
    }
    const extraRes = scanUnknownKeys(
      trace.response as unknown as Record<string, unknown>,
      KNOWN_RESPONSE_KEYS,
      false,
    );
    if (extraRes) return extraRes;
  }

  if (trace.policy && typeof trace.policy === "object") {
    if (trace.policy.reason) {
      const issue = detectSensitiveScalarText(trace.policy.reason, false);
      if (issue) return issue;
    }
    if (trace.policy.code) {
      const issue = detectSensitiveScalarText(trace.policy.code, false);
      if (issue) return issue;
    }
    const extraPol = scanUnknownKeys(
      trace.policy as unknown as Record<string, unknown>,
      KNOWN_POLICY_KEYS,
      false,
    );
    if (extraPol) return extraPol;
  }

  if (trace.guardrails && typeof trace.guardrails === "object") {
    const extraGuard = scanUnknownKeys(
      trace.guardrails as unknown as Record<string, unknown>,
      KNOWN_GUARDRAIL_KEYS,
      false,
    );
    if (extraGuard) return extraGuard;
  }

  // Scan RAW unhashed trace.savings BEFORE allowlisted projection!
  if (trace.savings !== undefined && trace.savings !== null) {
    if (typeof trace.savings === "object" && !Array.isArray(trace.savings)) {
      const savRec = trace.savings as unknown as Record<string, unknown>;
      for (const k of KNOWN_SAVINGS_KEYS) {
        if (savRec[k] !== undefined) {
          const valIssue = scanValueForResidualSecrets(savRec[k], { strictScalars: false });
          if (valIssue) return `raw savings payload (${valIssue})`;
        }
      }
      const extraSav = scanUnknownKeys(savRec, KNOWN_SAVINGS_KEYS, false);
      if (extraSav) return `raw savings payload (${extraSav})`;
    } else {
      const rawSavingsIssue = scanValueForResidualSecrets(trace.savings, { strictScalars: false });
      if (rawSavingsIssue) return `raw savings payload (${rawSavingsIssue})`;
    }
  }

  if (trace.promote) {
    const promoteIssue = scanValueForResidualSecrets(trace.promote, { strictScalars: false });
    if (promoteIssue) return promoteIssue;
  }

  // Scan any unexpected extra top-level properties on the trace object
  const knownTopKeys = new Set([
    "version",
    "traceId",
    "recordedAt",
    "frontDoor",
    "ok",
    "actionKind",
    "mode",
    "domain",
    "intent",
    "isInternal",
    "projectRootHash",
    "blueprintId",
    "blueprintVersion",
    "request",
    "response",
    "policy",
    "guardrails",
    "savings",
    "promote",
    "payloadHash",
    "payloadSha256",
  ]);
  const extraTop = scanUnknownKeys(
    trace as unknown as Record<string, unknown>,
    knownTopKeys,
    false,
  );
  if (extraTop) return extraTop;

  return null;
}

function restoreBenignAuthDocUrlPath(originalToken: string, scrubbedToken: string): string {
  if (!scrubbedToken.includes("{{") || !originalToken.includes("/")) return scrubbedToken;
  const splitUrlParts = (
    s: string,
  ): { prefix: string; path: string; suffix: string } | null => {
    const m = s.match(/^(https?:\/\/[^/?#]+)?([^?#]*)([?#][\s\S]*)?$/i);
    if (!m) return null;
    return { prefix: m[1] ?? "", path: m[2] ?? "", suffix: m[3] ?? "" };
  };
  const origParts = splitUrlParts(originalToken);
  const scrubParts = splitUrlParts(scrubbedToken);
  if (!origParts || !scrubParts) return scrubbedToken;
  const origSegs = origParts.path.split("/");
  const scrubSegs = scrubParts.path.split("/");
  if (origSegs.length !== scrubSegs.length) return scrubbedToken;
  let changed = false;
  for (let i = 1; i < scrubSegs.length; i++) {
    const curScrub = scrubSegs[i] ?? "";
    const curOrig = origSegs[i] ?? "";
    if (!PURE_TEMPLATE_PLACEHOLDER_RE.test(curScrub)) continue;
    if (!BENIGN_AUTH_DOC_SEGMENTS.has(curOrig.toLowerCase())) continue;
    if (!/^[a-zA-Z0-9-]+$/.test(curOrig)) continue;
    const prevOrig = (origSegs[i - 1] ?? "").toLowerCase();
    if (SENSITIVE_PATH_PREFIX_RE.test(prevOrig) || SENSITIVE_PATH_SEGMENT_RE.test(prevOrig)) {
      scrubSegs[i] = curOrig;
      changed = true;
    }
  }
  if (!changed) return scrubbedToken;
  return `${scrubParts.prefix}${scrubSegs.join("/")}${scrubParts.suffix}`;
}

function scrubStringPreservingBenignAuthDocs(raw: string): string {
  const scrubbed = scrubStringForVcr(raw);
  if (!scrubbed.includes("{{") || !raw.includes("/")) {
    return scrubbed;
  }
  if (!/[\s"'<>]/.test(raw)) {
    return restoreBenignAuthDocUrlPath(raw, scrubbed);
  }
  let out = scrubbed;
  const urlOrPathRe = /(?:https?:\/\/[^\s"'<>]+|\/[^\s"'<>]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = urlOrPathRe.exec(raw)) !== null) {
    const origTok = m[0];
    const scrubbedTok = scrubStringForVcr(origTok);
    const restoredTok = restoreBenignAuthDocUrlPath(origTok, scrubbedTok);
    if (restoredTok !== scrubbedTok) {
      out = out.split(scrubbedTok).join(restoredTok);
    }
  }
  return out;
}

function scrubValuePreservingBenignAuthDocs(val: unknown, objDepth = 0): unknown {
  if (objDepth > 10) return "[REDACTED]";
  if (typeof val === "number") {
    return isNumericPaymentCard(val) ? "[REDACTED_PCI]" : val;
  }
  if (typeof val === "string") return scrubStringPreservingBenignAuthDocs(val);
  if (Array.isArray(val)) {
    return val.map((entry) => scrubValuePreservingBenignAuthDocs(entry, objDepth + 1));
  }
  if (val && typeof val === "object") {
    const cleanObj: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (isSensitiveParamKey(k)) continue;
      cleanObj[k] = scrubValuePreservingBenignAuthDocs(v, objDepth + 1);
    }
    return cleanObj;
  }
  return val;
}

/**
 * Canonical sanitizer for public share URLs (reusable across Studio `/api/inspect`, CLI, and Replay):
 * strips `username`/`password`/`#hash`, drops sensitive top-level query keys, drops any query value
 * containing nested secret URLs/tokens/emails/local paths, and scrubs sensitive path segments
 * (`/token/<tok>`, `/reset-password/<tok>`, etc.) while preserving `BENIGN_AUTH_DOC_SEGMENTS`.
 */
export function sanitizePublicShareUrlCanonical(
  rawUrl: string,
  fallbackDomain?: string,
): string {
  const cleanFallbackDom = fallbackDomain
    ? normalizeDomain(cleanSingleLine(fallbackDomain, 180)) || cleanSingleLine(fallbackDomain, 180)
    : "";
  const fallback = cleanFallbackDom ? `https://${cleanFallbackDom}/` : "";
  const trimmed = String(rawUrl ?? "").trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return fallback;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return fallback;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return fallback;
  }

  parsed.username = "";
  parsed.password = "";
  parsed.hash = "";

  const rawSegs = (parsed.pathname || "/").split("/");
  const cleanSegs: string[] = [];
  let prevLower = "";
  for (const seg of rawSegs) {
    if (!seg) {
      cleanSegs.push("");
      continue;
    }
    const segDecoded = safeDecodeMulti(seg).trim();
    if (
      !segDecoded ||
      REDACTION_SENTINEL_RE.test(segDecoded) ||
      PURE_TEMPLATE_PLACEHOLDER_RE.test(segDecoded)
    ) {
      cleanSegs.push(seg);
      prevLower = segDecoded.toLowerCase();
      continue;
    }
    if (isPaymentCardText(segDecoded) || isLikelyPaymentCard(segDecoded)) {
      cleanSegs.push("[REDACTED_PCI]");
      prevLower = segDecoded.toLowerCase();
      continue;
    }
    if (detectSensitiveScalarText(segDecoded, false)) {
      cleanSegs.push("[REDACTED]");
      prevLower = segDecoded.toLowerCase();
      continue;
    }
    if (
      prevLower &&
      (SENSITIVE_PATH_PREFIX_RE.test(prevLower) || SENSITIVE_PATH_SEGMENT_RE.test(prevLower))
    ) {
      if (BENIGN_AUTH_DOC_SEGMENTS.has(segDecoded.toLowerCase())) {
        cleanSegs.push(seg);
      } else if (segDecoded.length >= 6 || isSensitiveSecretValueStrict(segDecoded)) {
        cleanSegs.push("[REDACTED]");
      } else {
        cleanSegs.push(seg);
      }
      prevLower = segDecoded.toLowerCase();
      continue;
    }
    cleanSegs.push(seg);
    prevLower = segDecoded.toLowerCase();
  }

  const cleanParams = new URLSearchParams();
  for (const [k, v] of parsed.searchParams.entries()) {
    const kDecoded = safeDecodeMulti(k).trim();
    if (
      isSensitiveUrlParamKey(k) ||
      isSensitiveUrlParamKey(kDecoded) ||
      detectSensitiveScalarText(kDecoded, false)
    ) {
      continue;
    }
    const vTrim = v.trim();
    if (vTrim) {
      if (detectSensitiveScalarText(vTrim, true)) {
        continue;
      }
      let nestedSensitive = false;
      const vDecoded = safeDecodeMulti(vTrim);
      for (const cand of vTrim === vDecoded ? [vTrim] : [vTrim, vDecoded]) {
        if (/^https?:\/\//i.test(cand)) {
          if (detectSensitiveInUrlString(cand, 1)) {
            nestedSensitive = true;
            break;
          }
        } else if (cand.startsWith("/") && (cand.includes("?") || cand.includes("#"))) {
          if (detectSensitiveInUrlString(`https://nested.invalid${cand}`, 1)) {
            nestedSensitive = true;
            break;
          }
        } else if (
          cand.includes("=") &&
          (cand.includes("&") || /[a-z0-9_-]+=[^=]/i.test(cand))
        ) {
          const nestedParams = new URLSearchParams(cand.replace(/^[?#]+/, ""));
          if (detectSensitiveQueryParams(nestedParams, 1)) {
            nestedSensitive = true;
            break;
          }
        } else if (cand.includes("/")) {
          if (detectSensitiveInUrlString(`https://nested.invalid/${cand.replace(/^\/+/, "")}`, 1)) {
            nestedSensitive = true;
            break;
          }
        }
      }
      if (nestedSensitive) {
        continue;
      }
    }
    cleanParams.append(k, v);
  }

  const joinedPath = cleanSegs.join("/");
  const finalPath = joinedPath.startsWith("/") ? joinedPath : `/${joinedPath}`;
  const cleanQuery = cleanParams.toString();
  return `${parsed.origin}${finalPath}${cleanQuery ? `?${cleanQuery}` : ""}`;
}

function buildSafeSavingsProjection(trace: FlightTraceRecord): {
  safeSavings: PublicReplaySavings;
  traceSavings: FlightTraceRecord["savings"];
  rawHtmlTokens: number;
  outputTokens: number;
  browserMs: number;
  directMs: number;
} {
  // NEVER trust unhashed trace.savings fields for metric computation: derive strictly from hashed fields.
  const counted =
    trace.ok === true &&
    (trace.mode === "direct" ||
      trace.mode === "browser" ||
      trace.mode === "healed" ||
      trace.mode === "replay");
  const isFallbackMode = trace.mode === "browser" || trace.mode === "healed";

  const responseRawTokens =
    typeof trace.response?.rawHtmlTokens === "number" &&
    Number.isFinite(trace.response.rawHtmlTokens) &&
    trace.response.rawHtmlTokens > 0
      ? Math.round(trace.response.rawHtmlTokens)
      : 0;
  const rawHtmlTokens =
    responseRawTokens > 0 ? responseRawTokens : SAVINGS_MODEL.defaultBrowserInputTokens;
  const outputTokens = Math.round(safeFiniteNonNeg(trace.response?.outputTokens, 0));
  const directMs = Math.round(safeFiniteNonNeg(trace.response?.latencyMs, 0));
  const browserMs = isFallbackMode
    ? SAVINGS_MODEL.fallbackBrowserStepMs
    : SAVINGS_MODEL.defaultBrowserStepMs;

  const est = estimateRunSavings({
    mode: trace.mode,
    ok: counted,
    vcrReplay: trace.mode === "replay",
    latencyMs: directMs,
    measuredBrowserMs: browserMs,
    measuredBrowserTokens: rawHtmlTokens,
    outputTokens,
  });

  const browserEstUsd = est.browserUsd;
  const directUsd = 0;
  const savedUsd = est.counted ? est.savedUsd : 0;
  const tokensSaved = est.counted ? est.savedTokens : 0;
  const timeSavedMs = est.counted ? est.savedMs : 0;

  // Strictly allowlisted projection (ONLY the 6 canonical keys; drops ALL unknown keys)
  const safeSavings: PublicReplaySavings = {
    counted: est.counted,
    browserEstUsd,
    directUsd,
    savedUsd,
    tokensSaved,
    timeSavedMs,
  };

  const traceSavings: FlightTraceRecord["savings"] = {
    counted: est.counted,
    browserMs,
    browserTokens: rawHtmlTokens,
    browserUsd: browserEstUsd,
    webrailMs: directMs,
    webrailUsd: directUsd,
    savedMs: timeSavedMs,
    savedTokens: tokensSaved,
    savedUsd,
  };

  return { safeSavings, traceSavings, rawHtmlTokens, outputTokens, browserMs, directMs };
}

function buildAllowlistedScrubbedTrace(trace: FlightTraceRecord): {
  record: FlightTraceRecord;
  dto: PublicReplayTraceDto;
  safeSavings: PublicReplaySavings;
  publicUrl: string;
  rawHtmlTokens: number;
  outputTokens: number;
  browserMs: number;
  directMs: number;
} {
  const { safeSavings, traceSavings, rawHtmlTokens, outputTokens, browserMs, directMs } =
    buildSafeSavingsProjection(trace);
  const rawMethod = String(trace.request?.method ?? "GET").trim().toUpperCase();
  const method: "GET" | "HEAD" = rawMethod === "HEAD" ? "HEAD" : "GET";

  const rawOutObj =
    trace.response?.output &&
    typeof trace.response.output === "object" &&
    !Array.isArray(trace.response.output)
      ? (trace.response.output as Record<string, unknown>)
      : {};
  const scrubbedOutputRaw = scrubValuePreservingBenignAuthDocs(rawOutObj, 0);
  const scrubbedOutput: Record<string, unknown> =
    scrubbedOutputRaw && typeof scrubbedOutputRaw === "object" && !Array.isArray(scrubbedOutputRaw)
      ? (scrubbedOutputRaw as Record<string, unknown>)
      : {};

  // Explicitly allowlist canonical grading parity metadata (finite non-negative counts & booleans)
  delete scrubbedOutput.discoveredActionsCount;
  if (
    typeof rawOutObj.discoveredActionsCount === "number" &&
    Number.isFinite(rawOutObj.discoveredActionsCount) &&
    rawOutObj.discoveredActionsCount >= 0
  ) {
    scrubbedOutput.discoveredActionsCount = Math.floor(rawOutObj.discoveredActionsCount);
  }
  delete scrubbedOutput.structuredSignalsCount;
  if (
    typeof rawOutObj.structuredSignalsCount === "number" &&
    Number.isFinite(rawOutObj.structuredSignalsCount) &&
    rawOutObj.structuredSignalsCount >= 0
  ) {
    scrubbedOutput.structuredSignalsCount = Math.floor(rawOutObj.structuredSignalsCount);
  }
  delete scrubbedOutput.hasWellKnownManifest;
  if (typeof rawOutObj.hasWellKnownManifest === "boolean") {
    scrubbedOutput.hasWellKnownManifest = rawOutObj.hasWellKnownManifest;
  }
  delete scrubbedOutput.needsBrowser;
  if (typeof rawOutObj.needsBrowser === "boolean") {
    scrubbedOutput.needsBrowser = rawOutObj.needsBrowser;
  }

  const scrubbedParams = trace.request?.params
    ? (scrubSensitiveParamsForVcr(trace.request.params) as Record<
        string,
        string | number | boolean
      >)
    : undefined;
  const cleanParams =
    scrubbedParams && Object.keys(scrubbedParams).length > 0 ? scrubbedParams : undefined;

  const scrubbedUrl = trace.request?.url
    ? scrubStringPreservingBenignAuthDocs(trace.request.url)
    : undefined;
  const publicUrl =
    scrubbedUrl && isSafeHttpUrl(scrubbedUrl)
      ? scrubbedUrl
      : `https://${normalizeDomain(trace.domain) || trace.domain}/`;

  const scrubbedTitle = trace.response?.title
    ? scrubStringPreservingBenignAuthDocs(trace.response.title)
    : undefined;
  const safeItemCount = Math.max(0, Math.round(safeFiniteNonNeg(trace.response?.itemCount, 0)));
  const safeHttpStatus =
    typeof trace.response?.httpStatus === "number" &&
    Number.isInteger(trace.response.httpStatus) &&
    trace.response.httpStatus >= 100 &&
    trace.response.httpStatus <= 599
      ? trace.response.httpStatus
      : undefined;
  const safeRawHtmlTokens =
    typeof trace.response?.rawHtmlTokens === "number" &&
    Number.isFinite(trace.response.rawHtmlTokens) &&
    trace.response.rawHtmlTokens >= 0
      ? Math.round(trace.response.rawHtmlTokens)
      : undefined;
  const safeOutputTokens =
    typeof trace.response?.outputTokens === "number" &&
    Number.isFinite(trace.response.outputTokens) &&
    trace.response.outputTokens >= 0
      ? Math.round(trace.response.outputTokens)
      : undefined;
  const safeCompressionRatio =
    typeof trace.response?.compressionRatio === "number" &&
    Number.isFinite(trace.response.compressionRatio) &&
    trace.response.compressionRatio > 0
      ? Number(trace.response.compressionRatio.toFixed(2))
      : undefined;
  const safeAccessBoundary =
    typeof trace.response?.accessBoundary === "string" && trace.response.accessBoundary.trim()
      ? cleanSingleLine(trace.response.accessBoundary, 48)
      : undefined;

  const robotsTxt =
    trace.guardrails?.robotsTxt === "allowed" ||
    trace.guardrails?.robotsTxt === "disallowed" ||
    trace.guardrails?.robotsTxt === "skipped"
      ? trace.guardrails.robotsTxt
      : undefined;

  const dto: PublicReplayTraceDto = {
    version: 1,
    traceId: trace.traceId,
    recordedAt: trace.recordedAt,
    frontDoor: trace.frontDoor,
    domain: trace.domain,
    intent: trace.intent,
    actionKind: "read",
    mode: trace.mode,
    ok: Boolean(trace.ok),
    request: {
      method,
      url: publicUrl,
      ...(cleanParams ? { params: cleanParams } : {}),
    },
    response: {
      ...(safeHttpStatus !== undefined ? { httpStatus: safeHttpStatus } : {}),
      latencyMs: directMs,
      itemCount: safeItemCount,
      ...(scrubbedTitle ? { title: scrubbedTitle } : {}),
      ...(safeAccessBoundary ? { accessBoundary: safeAccessBoundary } : {}),
      ...(safeRawHtmlTokens !== undefined ? { rawHtmlTokens: safeRawHtmlTokens } : {}),
      ...(safeOutputTokens !== undefined ? { outputTokens: safeOutputTokens } : {}),
      ...(safeCompressionRatio !== undefined ? { compressionRatio: safeCompressionRatio } : {}),
      output: scrubbedOutput,
      ...(trace.response?.truncated === true ? { truncated: true } : {}),
    },
    policy: {
      decision: "allow",
      enforced: Boolean(trace.policy?.enforced),
      policySource: trace.policy?.policySource ?? "default",
    },
    guardrails: {
      zeroPci: "pass",
      ssrf: "pass",
      ...(robotsTxt ? { robotsTxt } : {}),
    },
    savings: safeSavings,
    payloadHash: trace.payloadHash,
    payloadSha256: trace.payloadSha256,
  };

  const record: FlightTraceRecord = {
    version: 1,
    traceId: dto.traceId,
    recordedAt: dto.recordedAt,
    frontDoor: dto.frontDoor,
    ok: dto.ok,
    actionKind: "read",
    mode: dto.mode,
    domain: dto.domain,
    intent: dto.intent,
    authenticated: false,
    request: {
      method: dto.request.method,
      url: dto.request.url,
      ...(dto.request.params ? { params: dto.request.params } : {}),
    },
    response: {
      ...dto.response,
    },
    policy: {
      decision: "allow",
      enforced: dto.policy.enforced,
      policySource: dto.policy.policySource,
    },
    guardrails: {
      zeroPci: "pass",
      ssrf: "pass",
      ...(robotsTxt ? { robotsTxt } : {}),
    },
    savings: traceSavings,
    promote: undefined,
    payloadHash: dto.payloadHash,
    payloadSha256: dto.payloadSha256,
  };

  return { record, dto, safeSavings, publicUrl, rawHtmlTokens, outputTokens, browserMs, directMs };
}

/**
 * Enforces all 4 strict fail-closed privacy locks before a Flight Trace may be exported publicly:
 * - Lock 1: Strictly read-only, GET/HEAD, zero spend, zero idempotency/dry-run, policy allowed (`REPLAY_SHARE_WRITE_BLOCKED`)
 * - Lock 2: Strictly public non-internal target, no private/reserved/loopback IP or suffix, no login_wall/csrf/ssrf block (`REPLAY_SHARE_INTERNAL_BLOCKED`)
 * - Lock 3: Cryptographic SHA-256 verification (`REPLAY_SHARE_INTEGRITY_FAILED`)
 * - Lock 4: Zero secrets, cookies, Authorization headers, JWTs, API keys, PEM keys, PCI PANs, local paths, personal emails, nested callback secrets, or zero-PCI blocks across raw trace & projected export (`REPLAY_SHARE_SECRET_BLOCKED`)
 */
export function validatePublicReplayExport(
  trace: FlightTraceRecord,
): ReplayShareValidationResult {
  // Lock 1: Strictly read-only, zero side-effect markers, policy-allowed
  const reqMethod = trace?.request?.method
    ? String(trace.request.method).trim().toUpperCase()
    : "GET";
  const spendRaw = trace?.request?.estimatedSpendUsd;
  const hasSpendOrInvalidSpend =
    spendRaw !== undefined &&
    (typeof spendRaw !== "number" || !Number.isFinite(spendRaw) || spendRaw !== 0);
  const hasIdempotencyMarker = Boolean(
    trace?.request?.idempotencyKeyHash ||
      trace?.request?.idempotencyKeyPreview ||
      (trace?.guardrails?.idempotency && trace.guardrails.idempotency !== "na"),
  );
  if (
    !trace ||
    trace.actionKind !== "read" ||
    (reqMethod !== "GET" && reqMethod !== "HEAD") ||
    hasSpendOrInvalidSpend ||
    hasIdempotencyMarker ||
    trace.request?.dryRun === true ||
    trace.policy?.decision !== "allow" ||
    trace.mode === "blocked" ||
    trace.mode === "dry_run"
  ) {
    return {
      ok: false,
      errorCode: "REPLAY_SHARE_WRITE_BLOCKED",
      reason:
        "Write, mutating, dry-run, idempotent, spend-bearing, or policy-denied traces are strictly blocked from public replay export.",
    };
  }

  // Lock 2: Strictly public non-internal / non-local / non-authenticated target
  if (
    trace.isInternal === true ||
    trace.frontDoor === "studio_ap402" ||
    trace.response?.accessBoundary === "login_wall" ||
    trace.guardrails?.csrfVerified === true ||
    trace.guardrails?.ssrf === "blocked" ||
    isPrivateOrInternalReplayTarget(trace.domain, trace.request?.url)
  ) {
    return {
      ok: false,
      errorCode: "REPLAY_SHARE_INTERNAL_BLOCKED",
      reason:
        "Internal, loopback, private-IP, login-walled, CSRF-authenticated, or non-http(s) traces cannot be exported for public sharing.",
    };
  }

  // The exported page states that no cookies or tokens were used, so the recording has to say so.
  if (trace.authenticated !== false) {
    return {
      ok: false,
      errorCode: "REPLAY_SHARE_AUTHENTICATED_BLOCKED",
      reason:
        trace.authenticated === true
          ? "This run used a saved login, cookie, or vault secret, so its result may be private and cannot be shared."
          : "This recording does not state that it ran without a login. Run the action again and share the new trace.",
    };
  }

  // Lock 3: Cryptographic SHA-256 integrity
  if (!verifyFlightTraceIntegrity(trace)) {
    return {
      ok: false,
      errorCode: "REPLAY_SHARE_INTEGRITY_FAILED",
      reason:
        "SHA-256 payload integrity verification failed. Tampered or unverified traces cannot be exported.",
    };
  }

  // Lock 4: Fail closed on any residual secret, PII, local path, PCI PAN, or nested URL credential
  const preScrubIssue = inspectTracePayloadForSecrets(trace);
  if (preScrubIssue) {
    return {
      ok: false,
      errorCode: "REPLAY_SHARE_SECRET_BLOCKED",
      reason: `Sensitive data detected (${preScrubIssue}). Public replay export failed closed to guarantee 0 cookies and 0 secrets.`,
    };
  }

  const { record: rescrubbed, dto, safeSavings } = buildAllowlistedScrubbedTrace(trace);
  const postScrubIssue = inspectTracePayloadForSecrets(rescrubbed);
  if (postScrubIssue) {
    return {
      ok: false,
      errorCode: "REPLAY_SHARE_SECRET_BLOCKED",
      reason: `Residual sensitive pattern detected after re-scrubbing (${postScrubIssue}). Export blocked.`,
    };
  }

  const serializedDto = JSON.stringify(dto);
  const finalIssue = inspectSerializedForSecrets(serializedDto, {
    verifiedSha256: dto.payloadSha256,
  });
  if (finalIssue) {
    return {
      ok: false,
      errorCode: "REPLAY_SHARE_SECRET_BLOCKED",
      reason: `Residual sensitive pattern detected in export projection (${finalIssue}). Export blocked.`,
    };
  }

  return {
    ok: true,
    trace: rescrubbed,
    safeSavings,
    checks: {
      readOnly: true,
      publicDomain: true,
      integrityVerified: true,
      zeroSecretsVerified: true,
    },
  };
}

function extractPublicReplayHighlights(
  output: Record<string, unknown>,
  fallbackTitle?: string,
): PublicReplayHighlight[] {
  const rows: PublicReplayHighlight[] = [];
  const items = Array.isArray(output.items) ? output.items : [];
  for (const item of items.slice(0, 12)) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      const txt = cleanSingleLine(item, 120);
      if (txt) rows.push({ title: txt, detail: "", aside: "" });
      continue;
    }
    const rec = item as Record<string, unknown>;
    const title = cleanSingleLine(
      rec.title ?? rec.name ?? rec.heading ?? rec.repo ?? rec.id ?? "",
      120,
    );
    if (!title) continue;
    const detail = cleanSingleLine(
      rec.summary ?? rec.description ?? rec.company ?? rec.location ?? "",
      140,
    );
    const aside =
      rec.price !== undefined && rec.price !== null && String(rec.price).trim() !== ""
        ? cleanSingleLine(
            `${rec.currency ? `${String(rec.currency)} ` : ""}${String(rec.price)}`,
            40,
          )
        : typeof rec.stars === "number" && Number.isFinite(rec.stars)
          ? `${Math.round(rec.stars).toLocaleString("en-US")} stars`
          : "";
    const urlCandidate =
      typeof rec.url === "string"
        ? rec.url
        : typeof rec.href === "string"
          ? rec.href
          : "";
    rows.push({
      title,
      detail,
      aside,
      ...(isSafeHttpUrl(urlCandidate) ? { url: urlCandidate } : {}),
    });
  }
  if (rows.length === 0 && Array.isArray(output.headings)) {
    for (const h of output.headings.slice(0, 8)) {
      const text =
        typeof h === "string"
          ? cleanSingleLine(h, 100)
          : h && typeof h === "object" && typeof (h as { text?: unknown }).text === "string"
            ? cleanSingleLine((h as { text: string }).text, 100)
            : "";
      if (text) rows.push({ title: text, detail: "Section heading", aside: "" });
    }
  }
  if (rows.length === 0 && fallbackTitle) {
    rows.push({
      title: cleanSingleLine(fallbackTitle, 120),
      detail: "Verified direct HTTP read",
      aside: "",
    });
  }
  return rows;
}

function renderExtractedHighlightsHtml(output: Record<string, unknown>): string {
  const rawItems = Array.isArray(output.items) ? output.items : [];
  const rawHeadings = Array.isArray(output.headings) ? output.headings : [];
  const description =
    typeof output.description === "string" ? cleanSingleLine(output.description, 280) : "";

  const parts: string[] = [];

  if (description) {
    parts.push(`<p class="lead-desc">${escapeHtml(description)}</p>`);
  }

  if (rawItems.length > 0) {
    const rows: string[] = [];
    for (let i = 0; i < Math.min(rawItems.length, 15); i++) {
      const item = rawItems[i];
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        rows.push(
          `<tr><td class="col-idx mono">${i + 1}</td><td class="col-title">${escapeHtml(cleanSingleLine(item, 140))}</td><td class="col-meta">-</td></tr>`,
        );
        continue;
      }
      const rec = item as Record<string, unknown>;
      const titleCandidate =
        rec.title ?? rec.name ?? rec.heading ?? rec.repo ?? rec.id ?? `Item ${i + 1}`;
      const titleStr = cleanSingleLine(titleCandidate, 120);
      const urlVal =
        typeof rec.url === "string" ? rec.url : typeof rec.href === "string" ? rec.href : "";

      const metaBits: string[] = [];
      if (rec.price !== undefined && rec.price !== null && String(rec.price).trim()) {
        const cur = typeof rec.currency === "string" ? `${rec.currency} ` : "";
        metaBits.push(`${cur}${cleanSingleLine(rec.price, 32)}`);
      }
      if (typeof rec.summary === "string" && rec.summary.trim()) {
        metaBits.push(cleanSingleLine(rec.summary, 110));
      } else if (typeof rec.description === "string" && rec.description.trim()) {
        metaBits.push(cleanSingleLine(rec.description, 110));
      } else if (typeof rec.date === "string" && rec.date.trim()) {
        metaBits.push(cleanSingleLine(rec.date, 40));
      } else {
        for (const [k, v] of Object.entries(rec)) {
          if (
            k === "title" ||
            k === "name" ||
            k === "heading" ||
            k === "url" ||
            k === "href" ||
            k === "imageUrl" ||
            v === null ||
            v === undefined ||
            typeof v === "object"
          ) {
            continue;
          }
          metaBits.push(`${cleanSingleLine(k, 24)}: ${cleanSingleLine(v, 54)}`);
          if (metaBits.length >= 2) break;
        }
      }

      const titleHtml = isSafeHttpUrl(urlVal)
        ? `<a class="item-link" href="${escapeHtml(urlVal)}" target="_blank" rel="noopener noreferrer">${escapeHtml(titleStr)}</a>`
        : escapeHtml(titleStr);
      const metaHtml =
        metaBits.length > 0 ? escapeHtml(metaBits.join(" · ")) : '<span class="muted">-</span>';
      rows.push(
        `<tr><td class="col-idx mono">${i + 1}</td><td class="col-title">${titleHtml}</td><td class="col-meta">${metaHtml}</td></tr>`,
      );
    }

    parts.push(`
      <div class="table-wrap">
        <table class="items-table">
          <thead>
            <tr>
              <th class="col-idx">#</th>
              <th>Extracted item</th>
              <th>Structured details</th>
            </tr>
          </thead>
          <tbody>
            ${rows.join("\n")}
          </tbody>
        </table>
      </div>
    `);
  }

  if (rawHeadings.length > 0) {
    const chips = rawHeadings
      .slice(0, 12)
      .map((h) => {
        const txt =
          typeof h === "string"
            ? cleanSingleLine(h, 64)
            : h && typeof h === "object" && typeof (h as { text?: unknown }).text === "string"
              ? cleanSingleLine((h as { text: string }).text, 64)
              : "";
        return txt ? `<span class="chip">${escapeHtml(txt)}</span>` : "";
      })
      .filter(Boolean);
    if (chips.length > 0) {
      parts.push(
        `<div class="chips-block"><div class="sub-label">Page sections</div><div class="chips">${chips.join("")}</div></div>`,
      );
    }
  }

  if (parts.length === 0) {
    const scalarEntries = Object.entries(output)
      .filter(([, v]) => v !== null && v !== undefined && typeof v !== "object")
      .slice(0, 8);
    if (scalarEntries.length > 0) {
      const cells = scalarEntries
        .map(
          ([k, v]) =>
            `<div class="kv-cell"><div class="kv-k">${escapeHtml(cleanSingleLine(k, 36))}</div><div class="kv-v mono">${escapeHtml(cleanSingleLine(v, 100))}</div></div>`,
        )
        .join("");
      parts.push(`<div class="kv-grid">${cells}</div>`);
    } else {
      parts.push(`<p class="muted">No structured items were captured in this trace.</p>`);
    }
  }

  return parts.join("\n");
}

function buildPublicReplayHtmlDocument(params: {
  dto: PublicReplayTraceDto;
  report: AgentReadinessReport;
  publicUrl: string;
  cliCommand: string;
  browserMs: number;
  rawHtmlTokens: number;
  outputTokens: number;
  rawJsonString: string;
}): string {
  const { dto, report, publicUrl, cliCommand, browserMs, rawHtmlTokens, outputTokens, rawJsonString } =
    params;

  const palette = gradePalette(report.grade);
  const directMs = Math.max(0, Math.round(safeFiniteNonNeg(dto.response.latencyMs, 0)));
  const safeItemCount = Math.max(0, Math.round(safeFiniteNonNeg(dto.response.itemCount, 0)));
  const safeBrowserRamMb = Math.round(safeFiniteNonNeg(report.browserRamMb, DEFAULT_BROWSER_RAM_MB));
  const safeBrowserSec = (safeFiniteNonNeg(browserMs, SAVINGS_MODEL.defaultBrowserStepMs) / 1000).toFixed(1);
  const safeScore = Math.max(0, Math.min(100, Math.round(safeFiniteNonNeg(report.score, 0))));
  const safeBrowserEstUsd = safeFiniteNonNeg(dto.savings.browserEstUsd, report.browserEstUsd);
  const safeSavedUsd = Math.min(safeBrowserEstUsd, safeFiniteNonNeg(dto.savings.savedUsd, 0));

  const speedLabel = formatHonestSpeedLabel(browserMs, directMs);
  const formatPctLabel = (rawPct: number): string => {
    if (!Number.isFinite(rawPct) || rawPct <= 0) return "0%";
    if (rawPct < 1) return "<1%";
    return `${Math.min(100, Math.round(rawPct))}%`;
  };
  const rawTokenPct =
    rawHtmlTokens > 0 && outputTokens > 0 ? (outputTokens / rawHtmlTokens) * 100 : 0;
  const tokenBarWidthPct =
    rawTokenPct > 0 ? Math.max(3, Math.min(100, Math.round(rawTokenPct))) : 0;
  const tokenPctLabel = escapeHtml(formatPctLabel(rawTokenPct));

  const rawTimePct =
    browserMs > 0 && directMs > 0 ? (directMs / browserMs) * 100 : 0;
  const timeBarWidthPct =
    rawTimePct > 0 ? Math.max(3, Math.min(100, Math.round(rawTimePct))) : 0;
  const timePctLabel = escapeHtml(formatPctLabel(rawTimePct));
  const ratioText =
    report.compressionRatio >= 1.5
      ? `${formatRatioDisplay(report.compressionRatio)} fewer tokens`
      : "Direct HTTP";

  const extractedHtml = renderExtractedHighlightsHtml(dto.response.output);

  const safeDomain = escapeHtml(dto.domain);
  const safeTitle = escapeHtml(
    cleanSingleLine(dto.response.title || `${dto.domain} (${dto.intent})`, 140),
  );
  const safeUrlDisplay = escapeHtml(cleanSingleLine(publicUrl, 160));
  const safeRunCmd = escapeHtml(cliCommand);
  const safeTraceId = escapeHtml(dto.traceId);
  const safeRecordedAt = escapeHtml(dto.recordedAt);
  const safeShaShort = escapeHtml(dto.payloadHash);
  const safeShaFull = escapeHtml(dto.payloadSha256);
  const safeStatus =
    dto.response.httpStatus !== undefined
      ? `HTTP ${Math.round(dto.response.httpStatus)}`
      : dto.ok
        ? "OK"
        : "Blocked";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="${STRICT_REPLAY_CSP}">
  <title>Webrail Replay Report: ${safeDomain} (Grade ${escapeHtml(report.grade)})</title>
  <style>
    :root {
      --bg: #ffffff;
      --tray: #fafafa;
      --line: #ececee;
      --line-2: #dfdfe4;
      --ink: #131316;
      --ink-2: #2f3037;
      --muted: #5e5f6e;
      --faint: #9394a1;
      --accent: #6c47ff;
      --accent-soft: #f4f1ff;
      --ok: #15803d;
      --ok-soft: #ecfdf3;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    html, body {
      max-width: 100%;
      overflow-x: hidden;
    }
    body {
      margin: 0;
      background: var(--tray);
      color: var(--ink);
      font: 400 14px/1.55 var(--sans);
      -webkit-font-smoothing: antialiased;
      padding: 24px 16px 48px;
    }
    .shell {
      max-width: 980px;
      width: 100%;
      margin: 0 auto;
      background: var(--bg);
      border: 1px solid var(--line);
      border-radius: 20px;
      overflow: hidden;
      box-shadow: 0 1px 2px rgba(19, 19, 22, 0.05), 0 8px 24px rgba(19, 19, 22, 0.04);
    }
    .accent-bar { height: 4px; background: linear-gradient(90deg, #6c47ff, #8667ff); }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 16px 24px;
      border-bottom: 1px solid var(--line);
      background: #ffffff;
    }
    .brand {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      font-weight: 700;
      font-size: 16px;
      min-width: 0;
    }
    .pill-tag {
      font: 600 11px/1 var(--mono);
      padding: 5px 10px;
      border-radius: 999px;
      background: var(--accent-soft);
      color: var(--accent);
      border: 1px solid #e4dcff;
      letter-spacing: 0.4px;
    }
    .run-cmd {
      font: 600 12px/1.45 var(--mono);
      background: #131316;
      color: #ffffff;
      padding: 8px 12px;
      border-radius: 10px;
      min-width: 0;
      max-width: 100%;
      white-space: normal;
      overflow-wrap: anywhere;
      word-break: break-word;
      line-height: 1.45;
    }
    .run-cmd .dim { color: #9394a1; font-weight: 500; white-space: nowrap; }
    .trust-strip {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 4px 10px;
      padding: 10px 24px;
      background: var(--ok-soft);
      border-bottom: 1px solid #d1fadf;
      color: var(--ok);
      font: 600 12px/1.45 var(--mono);
    }
    .trust-item { white-space: nowrap; }
    .hero {
      padding: 24px;
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      justify-content: space-between;
      gap: 18px;
      border-bottom: 1px solid var(--line);
    }
    .hero-main { flex: 1 1 240px; min-width: 0; }
    .domain-kicker {
      font: 600 12px/1.2 var(--mono);
      color: var(--accent);
      margin-bottom: 6px;
      overflow-wrap: anywhere;
    }
    h1 {
      margin: 0 0 6px;
      font-size: 24px;
      line-height: 1.22;
      letter-spacing: -0.5px;
      overflow-wrap: anywhere;
    }
    .url-line {
      font: 400 12.5px/1.4 var(--mono);
      color: var(--muted);
      overflow-wrap: anywhere;
      word-break: break-word;
      margin-bottom: 8px;
    }
    .headline { margin: 0; color: var(--ink-2); font-size: 14px; }
    .grade-card {
      flex: 0 0 auto;
      min-width: 116px;
      padding: 12px 16px;
      border-radius: 14px;
      text-align: center;
      border: 1.5px solid ${palette.border};
      background: ${palette.bg};
      color: ${palette.ink};
    }
    .grade-label { font: 700 10.5px/1 var(--mono); letter-spacing: 1px; text-transform: uppercase; }
    .grade-letter { font-size: 42px; font-weight: 800; line-height: 1.05; letter-spacing: -1px; margin: 4px 0 2px; }
    .grade-score { font: 600 12px/1 var(--mono); }
    .section { padding: 22px 24px; border-bottom: 1px solid var(--line); min-width: 0; }
    .section-title {
      font: 700 12px/1.3 var(--mono);
      text-transform: uppercase;
      letter-spacing: 0.7px;
      color: var(--muted);
      margin: 0 0 14px;
    }
    .tray {
      background: var(--tray);
      border: 1px solid var(--line);
      border-radius: 16px;
      padding: 14px;
      min-width: 0;
    }
    .compare-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 14px;
    }
    .card {
      background: #ffffff;
      border: 1px solid var(--line-2);
      border-radius: 14px;
      padding: 16px 18px;
      min-width: 0;
    }
    .card.highlight { border: 1.5px solid var(--accent); }
    .card-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 12px;
      padding-bottom: 10px;
      border-bottom: 1px solid var(--line);
      font-weight: 700;
      font-size: 15px;
    }
    .badge {
      font: 600 11px/1 var(--mono);
      padding: 4px 9px;
      border-radius: 999px;
      background: #f2f2f4;
      color: var(--muted);
    }
    .badge.accent { background: var(--accent-soft); color: var(--accent); }
    .metric-row {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
      padding: 6px 0;
      font-size: 13.5px;
    }
    .metric-row .k { color: var(--muted); }
    .metric-row .v { font: 600 14px/1.2 var(--mono); color: var(--ink); text-align: right; }
    .metric-row .v.ok { color: var(--ok); }
    .metric-row .v.accent { color: var(--accent); }
    .bars { margin-top: 12px; display: grid; gap: 10px; }
    .bar-item label {
      display: flex; justify-content: space-between; font: 500 11.5px/1.3 var(--mono); color: var(--muted); margin-bottom: 4px;
    }
    .bar-track { height: 8px; border-radius: 999px; background: #ececee; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; background: #9394a1; }
    .bar-fill.accent { background: var(--accent); }
    .bar-fill.ok { background: var(--ok); }
    .win-strip {
      margin-top: 14px;
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
    }
    .win-pill {
      background: #ffffff;
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 10px 12px;
      min-width: 0;
    }
    .win-pill .wk { font-size: 11.5px; color: var(--muted); }
    .win-pill .wv { font: 700 15px/1.3 var(--mono); color: var(--ink); margin-top: 2px; overflow-wrap: anywhere; }
    .win-pill .wv.accent { color: var(--accent); }
    .win-pill .wv.ok { color: var(--ok); }
    .lead-desc { margin: 0 0 14px; color: var(--ink-2); overflow-wrap: anywhere; }
    .table-wrap { max-width: 100%; overflow-x: auto; border: 1px solid var(--line); border-radius: 12px; }
    .items-table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
    .items-table th {
      text-align: left; padding: 10px 12px; background: var(--tray);
      border-bottom: 1px solid var(--line); font: 600 11.5px/1.2 var(--mono); color: var(--muted);
    }
    .items-table td {
      padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: top;
      overflow-wrap: anywhere;
    }
    .items-table tr:last-child td { border-bottom: none; }
    .col-idx { width: 38px; color: var(--faint); }
    .col-title { font-weight: 600; color: var(--ink); }
    .col-meta { color: var(--muted); }
    .item-link { color: var(--accent); text-decoration: none; }
    .item-link:hover { text-decoration: underline; }
    .chips-block { margin-top: 16px; }
    .sub-label { font: 600 11.5px/1 var(--mono); color: var(--muted); margin-bottom: 8px; }
    .chips { display: flex; flex-wrap: wrap; gap: 8px; }
    .chip {
      font-size: 12.5px; padding: 4px 10px; border-radius: 999px;
      background: var(--tray); border: 1px solid var(--line-2); color: var(--ink-2);
      overflow-wrap: anywhere;
    }
    .kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
    .kv-cell { background: var(--tray); border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; min-width: 0; }
    .kv-k { font-size: 11.5px; color: var(--muted); margin-bottom: 3px; }
    .kv-v { font-size: 13px; font-weight: 600; color: var(--ink); overflow-wrap: anywhere; }
    .proof-grid { display: flex; flex-wrap: wrap; gap: 8px; }
    .proof-tag {
      font: 500 12px/1.25 var(--mono);
      padding: 6px 10px;
      border-radius: 8px;
      background: var(--tray);
      border: 1px solid var(--line);
      color: var(--ink-2);
      max-width: 100%;
      overflow-wrap: anywhere;
    }
    .mono { font-family: var(--mono); }
    .muted { color: var(--muted); }
    .raw-details {
      margin: 0;
      padding: 18px 24px;
      background: #ffffff;
      min-width: 0;
    }
    .raw-details summary {
      cursor: pointer;
      font: 600 12.5px/1.45 var(--mono);
      color: var(--muted);
      list-style-position: inside;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .sha-meta {
      margin: 12px 0 0;
      padding: 10px 12px;
      border-radius: 10px;
      background: var(--tray);
      border: 1px solid var(--line);
      font: 500 11.5px/1.45 var(--mono);
      color: var(--ink-2);
      overflow-wrap: anywhere;
      word-break: break-all;
    }
    .raw-details pre {
      margin: 12px 0 0;
      padding: 14px;
      border-radius: 12px;
      background: #131316;
      color: #f0efe9;
      font: 400 12px/1.5 var(--mono);
      max-width: 100%;
      overflow-x: auto;
      max-height: 420px;
    }
    .footer {
      padding: 16px 24px;
      background: var(--tray);
      border-top: 1px solid var(--line);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 10px;
      font: 500 12px/1.4 var(--mono);
      color: var(--muted);
      overflow-wrap: anywhere;
    }
    @media (max-width: 680px) {
      body { padding: 12px 10px 32px; }
      .topbar, .trust-strip, .hero, .section, .raw-details, .footer { padding-left: 16px; padding-right: 16px; }
      .compare-grid { grid-template-columns: minmax(0, 1fr); }
      .win-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .run-cmd { width: 100%; }
      .grade-card {
        width: 100%;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        text-align: left;
        padding: 12px 16px;
      }
      .grade-letter { font-size: 32px; margin: 0; }
      h1 { font-size: 21px; }
    }
  </style>
</head>
<body>
  <main class="shell">
    <div class="accent-bar"></div>

    <header class="topbar">
      <div class="brand">
        ${renderWebrailMarkInlineHtml(28)}
        <span>webrail</span>
        <span class="pill-tag">VERIFIED REPLAY</span>
      </div>
      <div class="run-cmd"><span class="dim">Run in 1 line: </span>${safeRunCmd}</div>
    </header>

    <div class="trust-strip" role="status" aria-label="0 network · 0 side effects · ${PRIVACY_BADGE_TEXT}">
      <span class="trust-item">0 network</span>
      <span class="trust-item">0 side effects</span>
      <span class="trust-item">Public read-only</span>
      <span class="trust-item">0 cookies</span>
      <span class="trust-item">0 auth tokens</span>
      <span class="trust-item">0 secrets</span>
      <span class="trust-item">SHA-256 verified</span>
    </div>

    <section class="hero">
      <div class="hero-main">
        <div class="domain-kicker">${safeDomain} · ${escapeHtml(safeStatus)}</div>
        <h1>${safeTitle}</h1>
        <div class="url-line">${safeUrlDisplay}</div>
        <p class="headline">${escapeHtml(report.headline)}</p>
      </div>
      <div class="grade-card" aria-label="Agent-Readiness Grade ${escapeHtml(report.grade)}">
        <div class="grade-label">Agent Grade</div>
        <div class="grade-letter">${escapeHtml(report.grade)}</div>
        <div class="grade-score">${safeScore}/100</div>
      </div>
    </section>

    <section class="section">
      <h2 class="section-title">Before vs After: Standard Browser vs Webrail</h2>
      <div class="tray">
        <div class="compare-grid">
          <div class="card">
            <div class="card-head">
              <span>Standard browser</span>
              <span class="badge">HEADLESS DOM</span>
            </div>
            <div class="metric-row"><span class="k">Raw context</span><span class="v">~${escapeHtml(formatCompactTokens(rawHtmlTokens))} tokens</span></div>
            <div class="metric-row"><span class="k">Browser memory</span><span class="v">~${safeBrowserRamMb} MB RAM</span></div>
            <div class="metric-row"><span class="k">Baseline latency</span><span class="v">~${safeBrowserSec}s</span></div>
            <div class="metric-row"><span class="k">Est. LLM step cost</span><span class="v">~${escapeHtml(formatUsd(safeBrowserEstUsd))}</span></div>
            <div class="bars">
              <div class="bar-item">
                <label><span>Payload size</span><span>100%</span></label>
                <div class="bar-track"><div class="bar-fill" style="width: 100%"></div></div>
              </div>
              <div class="bar-item">
                <label><span>Step latency</span><span>100%</span></label>
                <div class="bar-track"><div class="bar-fill" style="width: 100%"></div></div>
              </div>
            </div>
          </div>

          <div class="card highlight">
            <div class="card-head">
              <span>webrail</span>
              <span class="badge accent">DIRECT HTTP</span>
            </div>
            <div class="metric-row"><span class="k">Compressed output</span><span class="v accent">${escapeHtml(formatCompactTokens(outputTokens))} tokens</span></div>
            <div class="metric-row"><span class="k">Browser memory</span><span class="v ok">0 MB RAM</span></div>
            <div class="metric-row"><span class="k">Measured latency</span><span class="v accent">${directMs}ms</span></div>
            <div class="metric-row"><span class="k">Direct HTTP cost</span><span class="v ok">$0.00</span></div>
            <div class="bars">
              <div class="bar-item">
                <label><span>Payload size</span><span>${tokenPctLabel}</span></label>
                <div class="bar-track"><div class="bar-fill accent" style="width: ${tokenBarWidthPct}%"></div></div>
              </div>
              <div class="bar-item">
                <label><span>Step latency</span><span>${timePctLabel}</span></label>
                <div class="bar-track"><div class="bar-fill ok" style="width: ${timeBarWidthPct}%"></div></div>
              </div>
            </div>
          </div>
        </div>

        <div class="win-strip">
          <div class="win-pill"><div class="wk">Compression</div><div class="wv accent">${escapeHtml(ratioText)}</div></div>
          <div class="win-pill"><div class="wk">Direct speed</div><div class="wv ok">${escapeHtml(speedLabel)}</div></div>
          <div class="win-pill"><div class="wk">RAM avoided</div><div class="wv">${safeBrowserRamMb} MB</div></div>
          <div class="win-pill"><div class="wk">Est. saved / call</div><div class="wv ok">~${escapeHtml(formatUsd(safeSavedUsd))}</div></div>
        </div>
      </div>
    </section>

    <section class="section">
      <h2 class="section-title">Extracted Structured Highlights (${safeItemCount} ${plural(safeItemCount, "item")})</h2>
      ${extractedHtml}
    </section>

    <section class="section">
      <h2 class="section-title">Cryptographic &amp; Policy Verification</h2>
      <div class="proof-grid">
        <span class="proof-tag">Trace: ${safeTraceId}</span>
        <span class="proof-tag">SHA-256: ${safeShaShort}</span>
        <span class="proof-tag">Recorded: ${safeRecordedAt}</span>
        <span class="proof-tag">SSRF: ${escapeHtml(dto.guardrails.ssrf)}</span>
        <span class="proof-tag">Zero-PCI: ${escapeHtml(dto.guardrails.zeroPci)}</span>
        <span class="proof-tag">Policy: ${escapeHtml(dto.policy.decision)}</span>
        ${dto.guardrails.robotsTxt ? `<span class="proof-tag">robots.txt: ${escapeHtml(dto.guardrails.robotsTxt)}</span>` : ""}
      </div>
    </section>

    <details class="raw-details">
      <summary>Inspect raw JSON payload (SHA-256: ${safeShaShort}...)</summary>
      <div class="sha-meta">Original trace SHA-256 (verified pre-scrub): ${safeShaFull}</div>
      <pre><code>${escapeHtml(rawJsonString)}</code></pre>
    </details>

    <footer class="footer">
      <span>${escapeHtml(report.siteOwnerCta)}</span>
      <span>npx -y webrail · webrail.dev</span>
    </footer>
  </main>
</body>
</html>
`;
}

/**
 * Single canonical privacy-verified public replay exporter used by CLI, SDK, and Studio.
 * Enforces all privacy checks, projects a strict allowlisted DTO (`scrubbedTrace` with clamped
 * `safeSavings`), renders strict-CSP zero-script mobile-safe HTML, and re-scans BOTH the final
 * serialized JSON and rendered HTML fail-closed before returning.
 */
export function exportVerifiedPublicReplay(
  trace: FlightTraceRecord,
): PublicReplayExportResult {
  const validation = validatePublicReplayExport(trace);
  if (!validation.ok) {
    return {
      ok: false,
      code: validation.errorCode,
      errorCode: validation.errorCode,
      message: validation.reason,
      statusCode: validation.errorCode === "REPLAY_SHARE_INTEGRITY_FAILED" ? 400 : 403,
    };
  }

  const { dto, safeSavings, publicUrl, rawHtmlTokens, outputTokens, browserMs, directMs } =
    buildAllowlistedScrubbedTrace(validation.trace);
  const cliCommand = `npx -y webrail read ${shellQuoteSafe(publicUrl)}`;
  const shareUrl = `https://webrail.dev/?check=${encodeURIComponent(dto.domain)}#agent-tax`;

  const outputObj = dto.response.output;
  const formsCount =
    typeof outputObj.formsCount === "number" && Number.isFinite(outputObj.formsCount)
      ? Math.max(0, Math.floor(outputObj.formsCount))
      : 0;
  const tablesCount =
    typeof outputObj.tablesCount === "number" && Number.isFinite(outputObj.tablesCount)
      ? Math.max(0, Math.floor(outputObj.tablesCount))
      : 0;
  const rawDiscoveredActions =
    typeof outputObj.discoveredActionsCount === "number" &&
    Number.isFinite(outputObj.discoveredActionsCount) &&
    outputObj.discoveredActionsCount >= 0
      ? Math.floor(outputObj.discoveredActionsCount)
      : 0;
  const rawStructuredSignals =
    typeof outputObj.structuredSignalsCount === "number" &&
    Number.isFinite(outputObj.structuredSignalsCount) &&
    outputObj.structuredSignalsCount >= 0
      ? Math.floor(outputObj.structuredSignalsCount)
      : undefined;
  const discoveredActionsCount = Math.max(formsCount, rawDiscoveredActions);
  const structuredSignalsCount =
    rawStructuredSignals !== undefined ? rawStructuredSignals : tablesCount;
  const hasWellKnownManifest = outputObj.hasWellKnownManifest === true;
  const needsBrowser =
    typeof outputObj.needsBrowser === "boolean" ? outputObj.needsBrowser : undefined;

  const report = computeAgentReadinessGrade({
    domain: dto.domain,
    url: publicUrl,
    title: dto.response.title,
    httpStatus: dto.response.httpStatus,
    accessBoundary: dto.response.accessBoundary ?? (dto.ok ? "public_ok" : "http_error"),
    ...(needsBrowser !== undefined ? { needsBrowser } : {}),
    rawHtmlTokens,
    outputTokens,
    compressionRatio: dto.response.compressionRatio,
    directLatencyMs: directMs,
    browserLatencyMs: browserMs,
    browserRamMb: DEFAULT_BROWSER_RAM_MB,
    discoveredActionsCount,
    structuredSignalsCount,
    extractedItemsCount: dto.response.itemCount,
    hasStructuredData: structuredSignalsCount > 0 || dto.response.itemCount > 0,
    hasWellKnownManifest,
  });

  const grade: PublicReplayGradeSummary = {
    grade: report.grade,
    score: report.score,
    tone: gradeTone(report.grade),
    headline: report.headline,
    agentTaxLabel: report.agentTaxLabel,
    siteOwnerCta: report.siteOwnerCta,
  };

  const highlights = extractPublicReplayHighlights(outputObj, dto.response.title);
  const rawJsonString = JSON.stringify(dto, null, 2);

  // Fail-closed scan on final serialized JSON DTO
  const jsonLeak = inspectSerializedForSecrets(rawJsonString, {
    verifiedSha256: dto.payloadSha256,
  });
  if (jsonLeak) {
    return {
      ok: false,
      code: "REPLAY_SHARE_SECRET_BLOCKED",
      errorCode: "REPLAY_SHARE_SECRET_BLOCKED",
      message: `Sensitive pattern detected in serialized replay JSON (${jsonLeak}). Export blocked.`,
      statusCode: 403,
    };
  }

  const html = buildPublicReplayHtmlDocument({
    dto,
    report,
    publicUrl,
    cliCommand,
    browserMs,
    rawHtmlTokens,
    outputTokens,
    rawJsonString,
  });

  // Fail-closed scan on final rendered HTML output
  const htmlLeak = inspectSerializedForSecrets(html, {
    verifiedSha256: dto.payloadSha256,
  });
  if (htmlLeak) {
    return {
      ok: false,
      code: "REPLAY_SHARE_SECRET_BLOCKED",
      errorCode: "REPLAY_SHARE_SECRET_BLOCKED",
      message: `Sensitive pattern detected in rendered replay HTML (${htmlLeak}). Export blocked.`,
      statusCode: 403,
    };
  }

  return {
    ok: true,
    traceId: dto.traceId,
    filename: `webrail-replay-${dto.traceId}.html`,
    grade,
    report,
    highlights,
    html,
    scrubbedTrace: dto,
    publicUrl,
    shareUrl,
    cliCommand,
    summary: {
      domain: dto.domain,
      intent: dto.intent,
      ...(dto.response.title ? { title: dto.response.title } : {}),
      directLatencyMs: directMs,
      browserLatencyMs: browserMs,
      rawHtmlTokens,
      outputTokens,
      compressionRatio: report.compressionRatio,
      browserRamMb: report.browserRamMb,
      savings: safeSavings,
      itemCount: dto.response.itemCount,
    },
    privacyProof: {
      publicReadOnly: true,
      cookiesCount: 0,
      tokensCount: 0,
      authTokensCount: 0,
      secretsCount: 0,
      paymentDataCount: 0,
      integrityVerified: true,
      localOnly: true,
      payloadSha256: dto.payloadSha256,
      badge: PRIVACY_BADGE_TEXT,
      checks: [
        PRIVACY_BADGE_TEXT,
        "Public read-only trace (no writes, no private portals)",
        "0 cookies · 0 auth tokens · 0 secrets · 0 payment data",
        "SHA-256 verified · 100% local export (0 bytes uploaded)",
      ],
    },
  };
}

/**
 * Generates a standalone, zero-external-dependency Before-vs-After HTML Replay Report.
 * Delegates strictly to `exportVerifiedPublicReplay` (throws prefixed errorCode on any lock failure).
 */
export function renderPublicReplayHtml(trace: FlightTraceRecord): string {
  const exported = exportVerifiedPublicReplay(trace);
  if (!exported.ok) {
    throw new Error(`${exported.code}: ${exported.message}`);
  }
  return exported.html;
}
