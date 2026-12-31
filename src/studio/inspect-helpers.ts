import crypto from "node:crypto";
import { WEBRAIL, WEBRAIL_Y } from "../config/own-command.js";
import type { ActionBotReport } from "../compiler/action-bot.js";
import {
  assertSafePublicUrl,
  assertSafePublicUrlSync,
  hasRawUrlUserinfo,
} from "../engine/net-guard.js";
import type { AccessBoundaryKind, PageState } from "../engine/page-state.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import { isPrivateOrInternalReplayTarget, shellQuoteSafe } from "../share/report-card.js";

export interface StudioRecoveryInfo {
  kind:
    | AccessBoundaryKind
    | "ssrf_blocked"
    | "policy_blocked"
    | "network_error"
    | "body_too_large"
    | "invalid_url";
  title: string;
  message: string;
  hint: string;
  canEscalateBrowser: boolean;
}

export interface StudioActionBotSummary {
  ok: boolean;
  platform: string | null;
  platforms: ActionBotReport["platforms"];
  formsCount: number;
  scriptsDiscovered: number;
  scriptsScanned: number;
  endpointsDiscovered: number;
  jsEndpoints: ActionBotReport["jsEndpoints"];
  feedsAndSpecs: ActionBotReport["feedsAndSpecs"];
  jsonLdActions: ActionBotReport["jsonLdActions"];
  candidates: ActionBotReport["candidateBlueprints"];
  rejectedCandidates: ActionBotReport["rejectedCandidates"];
  robotsAllowed: boolean;
  blockedByRobots: boolean;
  robotsReason?: string;
  error?: string;
}

export class StudioInspectValidationError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly recovery: StudioRecoveryInfo;

  constructor(status: number, errorCode: string, message: string, recovery: StudioRecoveryInfo) {
    super(message);
    this.status = status;
    this.errorCode = errorCode;
    this.recovery = recovery;
  }
}

const DISALLOWED_SCHEMES_RE = /^(?:javascript|data|file|vbscript|ftp|about|blob|chrome|edge|ws|wss):/i;
const HAS_SCHEME_RE = /^[a-z][a-z0-9+.-]*:/i;
const HOST_WITH_PORT_RE = /^[a-z0-9.-]+:\d+(?:\/|$)/i;

/**
 * Normalizes and validates a target URL for Studio inspection.
 * Always enforces `allowLocalhost: false` so Studio can NEVER be abused as a localhost/LAN/metadata SSRF proxy.
 */
export async function validateStudioInspectUrl(
  rawInput: unknown,
  opts?: { skipDnsLookup?: boolean },
): Promise<string> {
  if (typeof rawInput !== "string") {
    throw new StudioInspectValidationError(400, "INVALID_URL", "URL must be a non-empty string.", {
      kind: "invalid_url",
      title: "Invalid URL",
      message: "Enter a valid public https:// URL to inspect.",
      hint: "Example: https://en.wikipedia.org/wiki/HTTP",
      canEscalateBrowser: false,
    });
  }

  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048 || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new StudioInspectValidationError(400, "INVALID_URL", "URL is empty, too long, or contains invalid characters.", {
      kind: "invalid_url",
      title: "Invalid URL",
      message: "Enter a clean single-line public https:// URL.",
      hint: "Example: https://en.wikipedia.org/wiki/HTTP",
      canEscalateBrowser: false,
    });
  }

  if (DISALLOWED_SCHEMES_RE.test(trimmed)) {
    throw new StudioInspectValidationError(
      400,
      "SSRF_BLOCKED",
      "Private/loopback addresses and non-HTTP protocols are blocked by Webrail SSRF protection",
      {
        kind: "ssrf_blocked",
        title: "Blocked unsafe URL protocol",
        message: "Only public http:// and https:// URLs can be inspected.",
        hint: "Use a public https:// webpage URL.",
        canEscalateBrowser: false,
      },
    );
  }

  const candidate =
    trimmed.includes("://") || (HAS_SCHEME_RE.test(trimmed) && !HOST_WITH_PORT_RE.test(trimmed))
      ? trimmed
      : `https://${trimmed}`;

  if (hasRawUrlUserinfo(candidate)) {
    throw new StudioInspectValidationError(
      400,
      "SSRF_BLOCKED",
      "URLs containing embedded credentials are blocked by Webrail SSRF protection",
      {
        kind: "ssrf_blocked",
        title: "Blocked embedded URL credentials",
        message: "Remove username/password credentials or `@` userinfo from the URL before inspecting.",
        hint: `Store private portal credentials locally via \`${WEBRAIL} vault set\` or \`${WEBRAIL} login\`.`,
        canEscalateBrowser: false,
      },
    );
  }

  let parsed: URL;
  try {
    parsed = assertSafePublicUrlSync(candidate, { allowLocalhost: false });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const isSsrf = /blocked|private|loopback|metadata|reserved|unsafe url protocol/i.test(msg);
    throw new StudioInspectValidationError(
      400,
      isSsrf ? "SSRF_BLOCKED" : "INVALID_URL",
      isSsrf
        ? "Private/loopback addresses are blocked by Webrail SSRF protection"
        : `Invalid URL: ${msg}`,
      {
        kind: isSsrf ? "ssrf_blocked" : "invalid_url",
        title: isSsrf ? "Blocked by SSRF Protection" : "Invalid URL",
        message: isSsrf
          ? "Private, loopback, link-local, and cloud metadata addresses are blocked by Webrail SSRF protection."
          : "Could not parse the entered URL.",
        hint: "Try a public site such as https://en.wikipedia.org/wiki/HTTP.",
        canEscalateBrowser: false,
      },
    );
  }

  if (parsed.username || parsed.password) {
    throw new StudioInspectValidationError(
      400,
      "SSRF_BLOCKED",
      "URLs containing embedded credentials are blocked by Webrail SSRF protection",
      {
        kind: "ssrf_blocked",
        title: "Blocked embedded URL credentials",
        message: "Remove username/password credentials from the URL before inspecting.",
        hint: `Store private portal credentials locally via \`${WEBRAIL} vault set\` or \`${WEBRAIL} login\`.`,
        canEscalateBrowser: false,
      },
    );
  }

  if (!opts?.skipDnsLookup) {
    try {
      await assertSafePublicUrl(parsed.href, { allowLocalhost: false });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/blocked|private|loopback|metadata|reserved/i.test(msg)) {
        throw new StudioInspectValidationError(
          400,
          "SSRF_BLOCKED",
          "Private/loopback addresses are blocked by Webrail SSRF protection",
          {
            kind: "ssrf_blocked",
            title: "Blocked by SSRF Protection",
            message: "Target hostname resolves to a private, loopback, link-local, or reserved IP address.",
            hint: "Only publicly routable hosts can be inspected from Webrail Studio.",
            canEscalateBrowser: false,
          },
        );
      }
      throw new StudioInspectValidationError(200, "DNS_LOOKUP_FAILED", msg, {
        kind: "network_error",
        title: "Could not resolve domain",
        message: `DNS lookup failed for ${parsed.hostname}.`,
        hint: "Check the domain spelling or pick one of the verified quick-try presets.",
        canEscalateBrowser: false,
      });
    }
  }

  return parsed.href;
}

export function shellQuoteUrl(url: string): string {
  return shellQuoteSafe(url);
}

export function buildCliCommands(url: string): {
  read: string;
  scan: string;
  playwrightMcp: string;
} {
  const arg = shellQuoteUrl(url);
  return {
    read: `${WEBRAIL_Y} read ${arg}`,
    scan: `${WEBRAIL_Y} scan ${arg}`,
    playwrightMcp: `claude mcp add webrail -- ${WEBRAIL_Y} playwright-mcp`,
  };
}

export function buildInspectRecovery(pageState: PageState): StudioRecoveryInfo | null {
  if (pageState.accessBoundary === "public_ok" && !pageState.needsBrowser) {
    return null;
  }

  if (pageState.accessBoundary === "spa_shell" || pageState.needsBrowser) {
    return {
      kind: "spa_shell",
      title: "Client-side JavaScript shell detected",
      message:
        pageState.needsBrowserReason ||
        "This page renders its primary content via client-side JavaScript after initial HTML loads.",
      hint: "Click Open in Local Browser to inspect this JavaScript-rendered page locally.",
      canEscalateBrowser: true,
    };
  }

  if (pageState.accessBoundary === "robots_disallowed") {
    const rawReason = String(pageState.blocked?.reason ?? "").trim();
    const hasDistinctDetail = rawReason.length > 0 && rawReason.toLowerCase() !== "disallowed by robots.txt";
    return {
      kind: "robots_disallowed",
      title: "Disallowed by robots.txt",
      message: hasDistinctDetail
        ? rawReason
        : "This path disallows automated access via robots.txt. Webrail respects RFC 9309 rules and stops without scraping content.",
      hint: "Try another public path or inspect a documentation, catalog, or article URL that allows automated reading.",
      canEscalateBrowser: false,
    };
  }

  if (pageState.accessBoundary === "login_wall") {
    return {
      kind: "login_wall",
      title: "Authentication required (login wall)",
      message:
        pageState.blocked?.reason ||
        "This page requires a signed-in user session.",
      hint: `Run \`${WEBRAIL} login <url>\` once locally (cookies stay in your local 0700 profile) to compile a private blueprint.`,
      canEscalateBrowser: false,
    };
  }

  if (pageState.accessBoundary === "bot_or_waf_block") {
    return {
      kind: "bot_or_waf_block",
      title: "Bot or WAF challenge detected",
      message:
        pageState.blocked?.reason ||
        "This site returned an anti-bot or WAF challenge. Webrail never solves CAPTCHAs.",
      hint: "Complete verification manually in your own browser or use an official API endpoint.",
      canEscalateBrowser: false,
    };
  }

  if (pageState.accessBoundary === "rate_limited") {
    return {
      kind: "rate_limited",
      title: "Upstream rate limit (HTTP 429)",
      message: "The target server returned HTTP 429 Too Many Requests.",
      hint: "Wait briefly before retrying.",
      canEscalateBrowser: false,
    };
  }

  return {
    kind: "http_error",
    title: `Upstream HTTP ${pageState.status}`,
    message: `The target server returned HTTP status ${pageState.status}.`,
    hint: "Check that the URL is publicly accessible or try one of the quick-try presets.",
    canEscalateBrowser: false,
  };
}

export function summarizeActionBotReport(report: ActionBotReport): StudioActionBotSummary {
  const primaryPlatform = report.platforms.length > 0 ? report.platforms[0]!.name : null;
  return {
    ok: report.ok,
    platform: primaryPlatform,
    platforms: report.platforms,
    formsCount: report.forms.length,
    scriptsDiscovered: report.telemetry?.scriptsDiscovered ?? 0,
    scriptsScanned: report.telemetry?.scriptsFetched ?? 0,
    endpointsDiscovered: report.jsEndpoints.length,
    jsEndpoints: report.jsEndpoints,
    feedsAndSpecs: report.feedsAndSpecs,
    jsonLdActions: report.jsonLdActions,
    candidates: report.candidateBlueprints,
    rejectedCandidates: report.rejectedCandidates,
    robotsAllowed: !report.blockedByRobots,
    blockedByRobots: Boolean(report.blockedByRobots),
    ...(report.robotsReason ? { robotsReason: report.robotsReason } : {}),
    ...(report.error ? { error: report.error } : {}),
  };
}

export interface Ap402SubmissionRecord {
  receiptId: string;
  vendor: string;
  invoiceNumber: string;
  amountUsd: number;
  costCenter: string;
  idempotencyKey: string;
  mode: string;
  latencyMs: number;
  displayLatencyMs?: number;
  /** True when latencyMs is a real browser run or a real HTTP round trip, not the in-process handler time. */
  measured?: boolean;
  csrfVerified: boolean;
  timestamp: string;
  traceId?: string;
  pausedByPolicy?: boolean;
}

interface Ap402IdempotencyEntry {
  record: Ap402SubmissionRecord;
  fingerprint: string;
}

export class Ap402SandboxStore {
  private static readonly MAX_RECORDS = 25;
  private static readonly MAX_IDEMPOTENCY_KEYS = 500;
  private csrfToken = crypto.randomBytes(16).toString("hex");
  private readonly byKey = new Map<string, Ap402IdempotencyEntry>();
  private readonly records: Ap402SubmissionRecord[] = [];
  private nextReceiptSeq = 1;

  snapshot(watchInBrowser: boolean) {
    return {
      ok: true,
      csrfTokenPreview: `${this.csrfToken.slice(0, 8)}...`,
      watchInBrowser,
      submissions: [...this.records],
    };
  }

  reset(watchInBrowser: boolean) {
    this.byKey.clear();
    this.records.length = 0;
    this.nextReceiptSeq = 1;
    this.csrfToken = crypto.randomBytes(16).toString("hex");
    return this.snapshot(watchInBrowser);
  }

  /** Current form token, embedded in the sandbox portal page like any server-rendered CSRF field. */
  currentCsrfToken(): string {
    return this.csrfToken;
  }

  verifyCsrf(token: unknown): boolean {
    if (typeof token !== "string" || token.length !== this.csrfToken.length) return false;
    return crypto.timingSafeEqual(Buffer.from(token), Buffer.from(this.csrfToken));
  }

  /**
   * Runs Zero-PCI and required field validation before policy or write execution.
   * Returns a 400 response when invalid/blocked, or null when fields are clean.
   */
  validateFields(
    body: Record<string, unknown>,
  ): { status: number; payload: Record<string, unknown> } | null {
    const vendor = String(body.vendor ?? "").trim().slice(0, 120);
    const invoiceNumber = String(body.invoiceNumber ?? "").trim().slice(0, 64);
    const amountUsd = Number(body.amountUsd ?? 0);
    const costCenter = String(body.costCenter ?? "").trim().slice(0, 64);
    const idempotencyKey = String(body.idempotencyKey ?? "").trim().slice(0, 120);
    const notes = String(body.notes ?? "").trim().slice(0, 400);
    const rawAmountStr =
      body.amountUsd !== undefined && body.amountUsd !== null ? String(body.amountUsd).trim() : "";

    for (const val of [vendor, invoiceNumber, rawAmountStr, costCenter, idempotencyKey, notes]) {
      if (val && isLikelyPaymentCard(val)) {
        return {
          status: 400,
          payload: {
            ok: false,
            errorCode: "ZERO_PCI_BLOCKED",
            error: "Payment card number detected and blocked by Webrail Zero-PCI policy.",
          },
        };
      }
    }

    if (!vendor || !invoiceNumber || !Number.isFinite(amountUsd) || amountUsd <= 0 || amountUsd > 100_000_000) {
      return {
        status: 400,
        payload: {
          ok: false,
          errorCode: "INVALID_PARAMS",
          error: "Vendor Name, Invoice Number, and a positive Amount (USD up to 100,000,000) are required.",
        },
      };
    }

    return null;
  }

  /**
   * Runs every check that must happen before anything is sent anywhere (Zero-PCI,
   * field validation, dry run, watch pause). Returns the early response, or null
   * when the submission may go ahead.
   */
  precheck(
    body: Record<string, unknown>,
    watchInBrowser: boolean,
  ): { status: number; payload: Record<string, unknown> } | null {
    return this.evaluate(body, watchInBrowser, true);
  }

  /** Stores the time a real browser or a real HTTP round trip took for a committed receipt. */
  setMeasuredLatency(receiptId: string, latencyMs: number, mode?: string): void {
    const rec = this.records.find((r) => r.receiptId === receiptId);
    if (!rec) return;
    const ms = Math.max(0.1, Number(latencyMs.toFixed(1)));
    rec.latencyMs = ms;
    rec.displayLatencyMs = ms;
    rec.measured = true;
    if (mode) rec.mode = mode;
  }

  /** Attaches the captured Flight Recorder trace ID to a committed receipt record. */
  setTraceId(receiptId: string, traceId: string): void {
    const rec = this.records.find((r) => r.receiptId === receiptId);
    if (!rec) return;
    rec.traceId = traceId;
  }

  listSubmissions(): Ap402SubmissionRecord[] {
    return [...this.records];
  }

  submit(
    body: Record<string, unknown>,
    watchInBrowser: boolean,
  ): { status: number; payload: Record<string, unknown> } {
    return this.evaluate(body, watchInBrowser, false) as {
      status: number;
      payload: Record<string, unknown>;
    };
  }

  private evaluate(
    body: Record<string, unknown>,
    watchInBrowser: boolean,
    precheckOnly: boolean,
  ): { status: number; payload: Record<string, unknown> } | null {
    const t0 = performance.now();
    const vendor = String(body.vendor ?? "").trim().slice(0, 120);
    const invoiceNumber = String(body.invoiceNumber ?? "").trim().slice(0, 64);
    const amountUsd = Number(body.amountUsd ?? 0);
    const costCenter = String(body.costCenter ?? "").trim().slice(0, 64);
    const idempotencyKey = String(body.idempotencyKey ?? "").trim().slice(0, 120);
    const notes = String(body.notes ?? "").trim().slice(0, 400);
    const dryRun = body.dryRun === true;
    const autoSubmit = body.autoSubmit === true;
    const runMode = body.runMode === "compile_run1" ? "compile_run1" : "direct_run2";

    const rawAmountStr =
      body.amountUsd !== undefined && body.amountUsd !== null ? String(body.amountUsd).trim() : "";

    // Enforce Zero-PCI across EVERY submitted field (including numeric amountUsd before range checks)
    for (const val of [vendor, invoiceNumber, rawAmountStr, costCenter, idempotencyKey, notes]) {
      if (val && isLikelyPaymentCard(val)) {
        return {
          status: 400,
          payload: {
            ok: false,
            errorCode: "ZERO_PCI_BLOCKED",
            error: "Payment card number detected and blocked by Webrail Zero-PCI policy.",
          },
        };
      }
    }

    if (!vendor || !invoiceNumber || !Number.isFinite(amountUsd) || amountUsd <= 0 || amountUsd > 100_000_000) {
      return {
        status: 400,
        payload: {
          ok: false,
          errorCode: "INVALID_PARAMS",
          error: "Vendor Name, Invoice Number, and a positive Amount (USD up to 100,000,000) are required.",
        },
      };
    }

    const elapsedMs = Math.max(1, Math.round(performance.now() - t0));
    const effectiveKey = idempotencyKey || `${invoiceNumber}_${amountUsd}`;
    const normalizedCostCenter = costCenter || "GENERAL";
    const payloadFingerprint = crypto
      .createHash("sha256")
      .update(
        JSON.stringify({
          vendor,
          invoiceNumber,
          amountUsd: Number(amountUsd.toFixed(4)),
          costCenter: normalizedCostCenter,
          notes,
        }),
      )
      .digest("hex");

    if (dryRun) {
      return {
        status: 200,
        payload: {
          ok: true,
          dryRun: true,
          pausedBeforeSubmit: false,
          deduplicated: false,
          csrfVerified: true,
          receiptId: "DRY-RUN-PREVIEW",
          latencyMs: elapsedMs,
          watchInBrowser,
          submissions: [...this.records],
        },
      };
    }

    if (watchInBrowser && !autoSubmit) {
      return {
        status: 200,
        payload: {
          ok: true,
          dryRun: false,
          pausedBeforeSubmit: true,
          deduplicated: false,
          csrfVerified: true,
          receiptId: "PAUSED-FOR-HUMAN-REVIEW",
          latencyMs: elapsedMs,
          watchInBrowser,
          submissions: [...this.records],
        },
      };
    }

    if (precheckOnly) return null;

    const existing = this.byKey.get(effectiveKey);
    if (existing) {
      if (existing.fingerprint !== payloadFingerprint) {
        return {
          status: 409,
          payload: {
            ok: false,
            errorCode: "IDEMPOTENCY_KEY_CONFLICT",
            error: `Idempotency key "${effectiveKey}" was already committed for a different invoice payload (original receipt ${existing.record.receiptId}). Provide a new idempotency key for changed details.`,
            originalReceiptId: existing.record.receiptId,
            submissions: [...this.records],
          },
        };
      }
      return {
        status: 200,
        payload: {
          ok: true,
          dryRun: false,
          pausedBeforeSubmit: false,
          deduplicated: true,
          csrfVerified: true,
          receiptId: existing.record.receiptId,
          latencyMs: elapsedMs,
          watchInBrowser,
          submissions: [...this.records],
        },
      };
    }

    const receiptSeq = this.nextReceiptSeq++;
    const record: Ap402SubmissionRecord = {
      receiptId: `AP402-${String(receiptSeq).padStart(4, "0")}`,
      vendor,
      invoiceNumber,
      amountUsd,
      costCenter: normalizedCostCenter,
      idempotencyKey: effectiveKey,
      mode: runMode === "compile_run1" ? "compiled_run1" : "direct_http",
      latencyMs: elapsedMs,
      displayLatencyMs: elapsedMs,
      measured: false,
      csrfVerified: true,
      timestamp: new Date().toISOString(),
    };
    if (this.byKey.size >= Ap402SandboxStore.MAX_IDEMPOTENCY_KEYS) {
      const oldestKey = this.byKey.keys().next().value;
      if (oldestKey !== undefined) this.byKey.delete(oldestKey);
    }
    this.byKey.set(effectiveKey, { record, fingerprint: payloadFingerprint });
    this.records.unshift(record);
    if (this.records.length > Ap402SandboxStore.MAX_RECORDS) this.records.pop();
    // Rotate CSRF token on every successful POST
    this.csrfToken = crypto.randomBytes(16).toString("hex");

    return {
      status: 200,
      payload: {
        ok: true,
        dryRun: false,
        pausedBeforeSubmit: false,
        deduplicated: false,
        csrfVerified: true,
        receiptId: record.receiptId,
        latencyMs: elapsedMs,
        watchInBrowser,
        submissions: [...this.records],
      },
    };
  }
}

/* ------------------------------------------------------------------ */
/* Form AP-402 sandbox portal page (served locally by Studio)          */
/* ------------------------------------------------------------------ */

export const AP402_PORTAL_PATH = "/demo/ap402";

export const AP402_PORTAL_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

export const AP402_FORM_FIELDS = [
  "vendor",
  "invoiceNumber",
  "amountUsd",
  "costCenter",
  "idempotencyKey",
  "notes",
] as const;

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Accepts only short hex run tokens so nothing else can ride along in the form. */
export function normalizeAp402RunToken(raw: unknown): string {
  const t = typeof raw === "string" ? raw.trim() : "";
  return /^[a-f0-9]{8,64}$/.test(t) ? t : "";
}

const AP402_PORTAL_STYLE = [
  "body{margin:0;background:#e9ecef;color:#1c2733;font:13px/1.45 Tahoma,Verdana,Arial,sans-serif}",
  ".bar{background:#27425f;color:#fff;padding:9px 18px;font-size:13px;letter-spacing:.2px}",
  ".bar b{font-size:14px}",
  ".crumb{background:#d5dbe1;border-bottom:1px solid #b8c0c9;padding:5px 18px;font-size:11px;color:#44505d}",
  ".wrap{max-width:760px;margin:16px auto;background:#fff;border:1px solid #b8c0c9}",
  "h1{margin:0;padding:9px 14px;font-size:14px;background:#f1f3f5;border-bottom:1px solid #b8c0c9}",
  "table{width:100%;border-collapse:collapse}",
  "td{padding:7px 14px;border-bottom:1px solid #e3e7eb;vertical-align:middle}",
  "td.l{width:190px;background:#f7f8f9;color:#44505d;font-weight:bold}",
  "input[type=text]{width:96%;padding:4px 6px;border:1px solid #9aa5b1;font:13px Tahoma,Verdana,Arial,sans-serif}",
  ".foot{padding:10px 14px;background:#f1f3f5;text-align:right}",
  "button{padding:5px 16px;border:1px solid #1d3349;background:#27425f;color:#fff;font:bold 12px Tahoma,Verdana,Arial,sans-serif}",
  ".ok{padding:14px;color:#14532d}.err{padding:14px;color:#8a1c1c}",
  ".rid{font:bold 15px 'Courier New',monospace}",
].join("");

export function renderAp402PortalForm(opts: { csrfToken: string; runToken: string }): string {
  const row = (label: string, name: string) =>
    `<tr><td class="l"><label for="f_${name}">${escapeHtml(label)}</label></td>` +
    `<td><input type="text" id="f_${name}" name="${name}" value="" autocomplete="off"></td></tr>`;
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
    `<title>Supplier Portal - Invoice Entry AP-402</title><style>${AP402_PORTAL_STYLE}</style></head><body>` +
    `<div class="bar"><b>Supplier Portal</b> &nbsp;|&nbsp; Accounts Payable</div>` +
    `<div class="crumb">Home &gt; Invoices &gt; New invoice entry (Form AP-402)</div>` +
    `<div class="wrap"><h1>Form AP-402 : Invoice entry</h1>` +
    `<form id="ap402Form" method="post" action="${AP402_PORTAL_PATH}">` +
    `<input type="hidden" name="csrf" value="${escapeHtml(opts.csrfToken)}">` +
    `<input type="hidden" name="run" value="${escapeHtml(opts.runToken)}">` +
    `<table>` +
    row("Vendor name *", "vendor") +
    row("Invoice number *", "invoiceNumber") +
    row("Amount (USD) *", "amountUsd") +
    row("Cost center", "costCenter") +
    row("Idempotency key", "idempotencyKey") +
    row("Approval notes", "notes") +
    `</table><div class="foot"><button type="submit" id="ap402Submit">Submit invoice</button></div>` +
    `</form></div></body></html>`
  );
}

export function renderAp402PortalOutcome(out: {
  status: number;
  payload: Record<string, unknown>;
}): string {
  const p = out.payload;
  const ok = p.ok === true;
  const body = ok
    ? `<div class="ok" id="ap402Outcome" data-ok="1">Invoice accepted${p.deduplicated === true ? " (already on file)" : ""}. ` +
      `Receipt <span class="rid" id="ap402ReceiptId">${escapeHtml(p.receiptId)}</span></div>`
    : `<div class="err" id="ap402Outcome" data-ok="0">Invoice rejected: ` +
      `<span id="ap402ErrorCode">${escapeHtml(p.errorCode ?? "ERROR")}</span>. ${escapeHtml(p.error ?? "")}</div>`;
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
    `<title>Supplier Portal - Invoice Entry AP-402</title><style>${AP402_PORTAL_STYLE}</style></head><body>` +
    `<div class="bar"><b>Supplier Portal</b> &nbsp;|&nbsp; Accounts Payable</div>` +
    `<div class="crumb">Home &gt; Invoices &gt; Form AP-402 &gt; Result</div>` +
    `<div class="wrap"><h1>Form AP-402 : Result</h1>${body}</div></body></html>`
  );
}

export function parseUrlEncodedForm(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  const params = new URLSearchParams(raw);
  for (const [k, v] of params) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (!(k in out)) out[k] = v;
  }
  return out;
}

/** Reads the hidden form token out of the portal page, the way a compiled replay does its pre-flight. */
export function extractAp402CsrfFromHtml(html: string): string {
  const m = /name="csrf" value="([a-f0-9]{8,128})"/.exec(html);
  return m ? m[1]! : "";
}

/** Hosts that only exist on a developer machine or in tests; hidden from run history shown to people. */
export function isLocalOrTestHost(hostOrId: unknown): boolean {
  let host = String(hostOrId ?? "").trim().toLowerCase();
  if (!host) return false;
  host = host.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  host = host.split("/")[0]!.split("?")[0]!.split("#")[0]!;
  if (host.startsWith("[")) {
    host = host.slice(1).split("]")[0]!;
  } else {
    const firstColon = host.indexOf(":");
    const lastColon = host.lastIndexOf(":");
    if (firstColon > 0 && firstColon === lastColon) {
      host = host.replace(/:\d+$/, "");
    }
  }
  host = host.replace(/\.+$/, "");
  if (!host) return false;
  return isPrivateOrInternalReplayTarget(host);
}
