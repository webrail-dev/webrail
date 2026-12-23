import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { withExclusiveFileLock } from "../config/user-config.js";
import {
  assertNotSymlink,
  assertPathWithinRoot,
  evaluatePolicy,
  loadPolicy,
  type PolicyEvaluationResult,
} from "../policy/policy-engine.js";
import { normalizeDomain } from "../registry/store.js";
import {
  FORBIDDEN_HEADERS,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSensitiveParamKey,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  scrubBlueprintPaymentPci,
  type Blueprint,
} from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import { redactUrlForLog, sanitizeHandoffUrl } from "./handoff-store.js";
import { safeSlicePrefix } from "./public-fetch.js";
import {
  isBenignNonSecretIdentifier,
  isNumericPaymentCard,
  isSensitiveSecretValueStrict,
  scrubSensitiveParamsForVcr,
  scrubStringForVcr,
} from "./vcr.js";

export const SAFE_TRACE_ID_RE = /^wr_tr_[a-f0-9]{16}$/;
const SAFE_SHA256_HEX_RE = /^[a-f0-9]{64}$/;
export const MAX_FLIGHT_TRACES = 200;
export const MAX_FLIGHT_TRACE_BYTES = 32_768;

const INLINE_HEADER_SECRET_RE =
  /\b(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)\s*[:=]\s*[^\r\n;]+/gi;

const INLINE_KEY_PREFIX_RE =
  /(?:^|[^a-zA-Z0-9])(?:sk_(?:live|test)_[a-zA-Z0-9_-]{6,}|sk-(?:ant|proj)-[a-zA-Z0-9_-]{8,}|gh[pousr]_[a-zA-Z0-9_-]{10,}|wr_(?:live|test)_[a-zA-Z0-9_-]{6,}|wrs_[a-zA-Z0-9_-]{8,}|AKIA[0-9A-Z]{16})/i;

export type FrontDoorKind =
  | "cli_read"
  | "cli_scan"
  | "cli_run"
  | "cli_compile"
  | "mcp_run"
  | "mcp_page_state"
  | "mcp_scan_site"
  | "mcp_learn"
  | "mcp_act"
  | "playwright_mcp"
  | "studio_inspect"
  | "studio_ap402"
  | "studio_run"
  | "sidecar"
  | "sdk";

export interface FlightTracePromoteMetadata {
  eligible: boolean;
  reason: string;
  suggestedSlug: string;
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  alreadyPinned: boolean;
  command: string;
  blueprint?: Blueprint;
}

export interface FlightTraceRecord {
  version: 1;
  traceId: string;
  recordedAt: string;
  frontDoor: FrontDoorKind;
  ok: boolean;
  actionKind: "read" | "write";
  mode: "direct" | "browser" | "healed" | "cache" | "replay" | "dry_run" | "blocked" | "failed";
  domain: string;
  intent: string;
  isInternal?: boolean;
  /**
   * Whether cookies, a saved login, a vault secret or a private browser were involved. Only an
   * explicit `false` counts as anonymous; a missing value means the caller did not say.
   */
  authenticated?: boolean;
  /** 8-hex SHA-256 fingerprint of the originating project directory. */
  projectRootHash?: string;
  blueprintId?: string;
  blueprintVersion?: number;
  request: {
    method: string;
    url?: string;
    params?: Record<string, string | number | boolean>;
    idempotencyKeyPreview?: string;
    idempotencyKeyHash?: string;
    estimatedSpendUsd?: number;
    dryRun?: boolean;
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
    errorCode?: string;
    error?: string;
  };
  policy: {
    decision: "allow" | "deny" | "require_watch";
    wouldDecision?: "allow" | "deny" | "require_watch";
    policyMode?: "enforce" | "audit";
    enforced: boolean;
    policySource: "env" | "project" | "default";
    code?: string;
    reason?: string;
    /** Recorded watch/approval context so replay evaluates identical policy inputs. */
    watchInBrowser?: boolean;
    humanApproved?: boolean;
    autoSubmit?: boolean;
  };
  guardrails: {
    zeroPci: "pass" | "blocked";
    ssrf: "pass" | "blocked";
    robotsTxt?: "allowed" | "disallowed" | "skipped";
    csrfVerified?: boolean;
    idempotency?: "new" | "deduplicated" | "conflict" | "dry_run" | "na";
  };
  savings: {
    counted: boolean;
    browserMs: number;
    browserTokens: number;
    browserUsd: number;
    webrailMs: number;
    webrailUsd: number;
    savedMs: number;
    savedTokens: number;
    savedUsd: number;
  };
  promote?: FlightTracePromoteMetadata;
  payloadHash: string;
  payloadSha256: string;
}

export interface FlightTraceSummary {
  traceId: string;
  recordedAt: string;
  frontDoor: FrontDoorKind;
  ok: boolean;
  actionKind: "read" | "write";
  mode: FlightTraceRecord["mode"];
  domain: string;
  intent: string;
  isInternal?: boolean;
  projectRootHash?: string;
  latencyMs: number;
  itemCount: number;
  policyDecision: "allow" | "deny" | "require_watch";
  policyCode?: string;
  savedMs: number;
  savedTokens: number;
  savedUsd: number;
  promoteEligible?: boolean;
  suggestedSlug?: string;
  errorCode?: string;
}

export interface FlightTraceStoreOptions {
  cwd?: string;
  tracesDir?: string;
  /** Alias for `tracesDir`. */
  dir?: string;
  persist?: boolean;
}

export interface ListFlightTracesOptions extends FlightTraceStoreOptions {
  limit?: number;
  q?: string;
  frontDoor?: FrontDoorKind | string;
  actionKind?: "read" | "write";
  ok?: boolean;
  domain?: string;
  /** Filters synthetic loopback/test domains (`127.0.0.1`, `localhost`, `::1`, `.test`, `.invalid`). */
  excludeInternal?: boolean;
  /** Filters `.local` hosts in addition to loopback/test domains. */
  hideLocal?: boolean;
  /** Strictly read-only scan: never repairs or writes `index.json` on disk (used by deterministic replay). */
  readOnly?: boolean;
}

export interface FlightReplayResult {
  ok: true;
  replayed: true;
  traceId: string;
  replayLatencyMs: number;
  networkCallsMade: 0;
  browserLaunched: false;
  sideEffectsExecuted: 0;
  integrityVerified: boolean;
  /** Alias for `integrityVerified`. */
  integrityOk: boolean;
  policyDrift: boolean;
  currentPolicyEvaluation: PolicyEvaluationResult;
  /** Alias for `currentPolicyEvaluation`. */
  policyCurrent: PolicyEvaluationResult;
  trace: FlightTraceRecord;
  diffPayload: {
    payloadHash: string;
    payloadSha256: string;
    domain: string;
    intent: string;
    actionKind: "read" | "write";
    ok: boolean;
    itemCount: number;
    output: Record<string, unknown>;
  };
  promoteCommand?: string;
}

export interface RecordFlightTraceInput {
  traceId?: string;
  recordedAt?: string;
  frontDoor: FrontDoorKind;
  ok: boolean;
  actionKind: "read" | "write";
  mode: FlightTraceRecord["mode"];
  domain: string;
  intent: string;
  authenticated?: boolean;
  projectRootHash?: string;
  blueprintId?: string;
  blueprintVersion?: number;
  request?: {
    method?: string;
    url?: string;
    params?: Record<string, unknown>;
    /** Ignored and stripped before persistence (headers are never stored). */
    headers?: Record<string, string>;
    idempotencyKey?: string;
    estimatedSpendUsd?: number;
    dryRun?: boolean;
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
    output?: Record<string, unknown>;
    truncated?: boolean;
    errorCode?: string;
    error?: string;
  };
  policy?: {
    decision?: "allow" | "deny" | "require_watch";
    wouldDecision?: "allow" | "deny" | "require_watch";
    policyMode?: "enforce" | "audit";
    enforced?: boolean;
    policySource?: "env" | "project" | "default";
    code?: string;
    reason?: string;
    watchInBrowser?: boolean;
    humanApproved?: boolean;
    autoSubmit?: boolean;
  };
  guardrails?: Partial<FlightTraceRecord["guardrails"]>;
  savings?: Partial<FlightTraceRecord["savings"]>;
  promote?: FlightTracePromoteMetadata;
}

// Bounded in-memory ring buffer used when Vitest runs outside os.tmpdir() or when persist === false.
const inMemoryTraceMap = new Map<string, FlightTraceRecord>();
const inMemoryTraceOrder: string[] = [];

export function clearInMemoryFlightTraces(): void {
  inMemoryTraceMap.clear();
  inMemoryTraceOrder.length = 0;
}

export function generateTraceId(): string {
  return `wr_tr_${crypto.randomBytes(8).toString("hex")}`;
}

export function computeProjectRootHash(cwd?: string): string {
  return crypto
    .createHash("sha256")
    .update(path.resolve(cwd ?? process.cwd()))
    .digest("hex")
    .slice(0, 8);
}

export function assertValidTraceId(traceId: string): string {
  const clean = String(traceId ?? "").trim();
  if (!SAFE_TRACE_ID_RE.test(clean)) {
    throw new Error(
      `INVALID_TRACE_ID: Trace ID "${safeSlicePrefix(clean, 64)}" must match wr_tr_<16 lowercase hex chars>.`,
    );
  }
  return clean;
}

/**
 * Identifies synthetic loopback/test domains (`127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, `.test`, `.invalid`).
 * Preserves `.local` domains like `ap402.local` unless `includeDotLocal` is true.
 */
export function isInternalDomain(hostOrUrl: string, includeDotLocal = false): boolean {
  let host = String(hostOrUrl ?? "").trim().toLowerCase();
  if (!host) return false;
  host = host.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  host = host.split("/")[0]!.split("?")[0]!.split("#")[0]!;
  if (host.startsWith("[")) {
    host = host.slice(1).split("]")[0]!;
  } else {
    host = host.replace(/:\d+$/, "");
  }
  host = host.replace(/\.+$/, "");
  if (!host) return false;
  if (host === "localhost" || host === "::1" || host === "0.0.0.0") return true;
  if (/^127(?:\.\d{1,3}){3}$/.test(host)) return true;
  if (/(?:^|\.)(?:localhost|test|invalid)$/.test(host)) return true;
  if (includeDotLocal && /(?:^|\.)local$/.test(host)) return true;
  return false;
}

function isInsideTmpDir(targetDir: string): boolean {
  const resolvedTarget = path.resolve(targetDir);
  const candidates = new Set<string>([path.resolve(os.tmpdir())]);
  try {
    candidates.add(fs.realpathSync(os.tmpdir()));
  } catch {
    // ignore
  }
  let realTarget = resolvedTarget;
  try {
    realTarget = fs.realpathSync(resolvedTarget);
  } catch {
    // Directory may not exist yet; try resolving parent
    try {
      realTarget = path.join(fs.realpathSync(path.dirname(resolvedTarget)), path.basename(resolvedTarget));
    } catch {
      realTarget = resolvedTarget;
    }
  }
  for (const tmpRoot of candidates) {
    const prefix = tmpRoot.endsWith(path.sep) ? tmpRoot : `${tmpRoot}${path.sep}`;
    if (
      resolvedTarget === tmpRoot ||
      resolvedTarget.startsWith(prefix) ||
      realTarget === tmpRoot ||
      realTarget.startsWith(prefix)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Resolves the Flight Traces directory:
 * 1. Explicit `overrideDir`
 * 2. `WEBRAIL_TRACES_DIR`
 * 3. Under `VITEST=true`, only persists to disk if `cwd` is inside `os.tmpdir()` (else returns `null` for in-memory ring)
 * 4. Project `.webrail/traces` when inside a project (`webrail.lock`, `webrail.policy.json`, `.webrail`, or `package.json`)
 * 5. `~/.webrail/traces` outside any project
 */
export function resolveTracesDir(
  cwd = process.cwd(),
  overrideDir?: string,
): string | null {
  if (overrideDir?.trim()) {
    return path.resolve(overrideDir.trim());
  }
  const envDir = process.env.WEBRAIL_TRACES_DIR?.trim();
  if (envDir) {
    return path.resolve(envDir);
  }
  const resolvedCwd = path.resolve(cwd);
  if (process.env.VITEST === "true") {
    if (isInsideTmpDir(resolvedCwd)) {
      return path.join(resolvedCwd, ".webrail", "traces");
    }
    return null;
  }
  const projectMarkers = ["webrail.lock", "webrail.policy.json", ".webrail", "package.json"];
  for (const marker of projectMarkers) {
    if (fs.existsSync(path.join(resolvedCwd, marker))) {
      return path.join(resolvedCwd, ".webrail", "traces");
    }
  }
  return path.join(os.homedir(), ".webrail", "traces");
}

function ensurePrivateDir(dir: string, rootDir?: string): void {
  const resolvedDir = path.resolve(dir);
  if (rootDir) {
    assertPathWithinRoot(resolvedDir, rootDir);
  } else {
    assertNotSymlink(resolvedDir);
  }
  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });
  assertNotSymlink(resolvedDir);
  try {
    fs.chmodSync(resolvedDir, 0o700);
  } catch {
    // ignore on non-POSIX filesystems
  }
}

function writeAtomicPrivateJson(filePath: string, data: unknown, rootDir?: string): void {
  const resolvedFile = path.resolve(filePath);
  if (rootDir) {
    assertPathWithinRoot(resolvedFile, rootDir);
  } else {
    assertNotSymlink(resolvedFile);
  }
  ensurePrivateDir(path.dirname(resolvedFile), rootDir);
  const tmp = `${resolvedFile}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  const serialized = JSON.stringify(data, null, 2) + "\n";
  fs.writeFileSync(tmp, serialized, { encoding: "utf-8", mode: 0o600 });
  try {
    fs.chmodSync(tmp, 0o600);
  } catch {
    // ignore on non-POSIX filesystems
  }
  assertNotSymlink(resolvedFile);
  fs.renameSync(tmp, resolvedFile);
}

function resolveTraceContainmentRoot(dir: string, opts?: FlightTraceStoreOptions): string | undefined {
  if (opts?.tracesDir?.trim() || opts?.dir?.trim() || process.env.WEBRAIL_TRACES_DIR?.trim()) {
    return undefined;
  }
  const resolvedDir = path.resolve(dir);
  const resolvedCwd = path.resolve(opts?.cwd ?? process.cwd());
  const projectTraces = path.join(resolvedCwd, ".webrail", "traces");
  if (resolvedDir === projectTraces) {
    return resolvedCwd;
  }
  return undefined;
}

function resolveFallbackTracesDir(
  primaryDir: string | null,
  opts?: FlightTraceStoreOptions,
): string | null {
  if (!primaryDir) return null;
  if (opts?.tracesDir?.trim() || opts?.dir?.trim() || process.env.WEBRAIL_TRACES_DIR?.trim()) {
    return null;
  }
  const homeDir = path.join(os.homedir(), ".webrail", "traces");
  if (path.resolve(homeDir) === path.resolve(primaryDir)) {
    return null;
  }
  // Under Vitest, only allow fallback to ~/.webrail/traces if HOME is isolated inside os.tmpdir()
  if (process.env.VITEST === "true" && !isInsideTmpDir(homeDir)) {
    return null;
  }
  return homeDir;
}

function scrubTraceString(raw: string, maxLen = 600): string {
  if (!raw) return "";
  if (isPaymentCardText(raw) || isLikelyPaymentCard(raw)) {
    return "[REDACTED_PCI]";
  }
  if (isBenignNonSecretIdentifier(raw)) {
    return raw;
  }
  let clean = raw.replace(INLINE_HEADER_SECRET_RE, "[REDACTED_HEADER]");
  if (INLINE_KEY_PREFIX_RE.test(clean)) {
    clean = clean.replace(new RegExp(INLINE_KEY_PREFIX_RE.source, "gi"), "[REDACTED]");
  }
  clean = scrubStringForVcr(clean);
  if (isPaymentCardText(clean) || isLikelyPaymentCard(clean)) {
    return "[REDACTED_PCI]";
  }
  if (clean.length > maxLen) {
    return `${safeSlicePrefix(clean, Math.max(16, maxLen - 14))}...[truncated]`;
  }
  return clean;
}

function safeDecodeForPanCheck(raw: string): string {
  let cur = raw;
  for (let i = 0; i < 3 && cur.includes("%"); i++) {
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

function scrubTraceUrl(rawUrl?: string): string | undefined {
  if (!rawUrl || !rawUrl.trim()) return undefined;
  const decodedRaw = safeDecodeForPanCheck(rawUrl);
  if (
    isPaymentCardText(rawUrl) ||
    isLikelyPaymentCard(rawUrl) ||
    isPaymentCardText(decodedRaw) ||
    isLikelyPaymentCard(decodedRaw)
  ) {
    try {
      const parsed = new URL(rawUrl);
      return `${parsed.origin}/[REDACTED_PCI]`;
    } catch {
      return "[REDACTED_PCI]";
    }
  }
  try {
    const handoffClean = sanitizeHandoffUrl(rawUrl);
    const logClean = redactUrlForLog(handoffClean);
    if (logClean === "[INVALID_URL]") {
      return scrubTraceString(handoffClean, 400);
    }
    // Pipe through scrubStringForVcr so percent-encoded nested callback secrets & query emails never leak
    const vcrClean = scrubStringForVcr(logClean);
    const decodedClean = safeDecodeForPanCheck(vcrClean);
    if (
      isPaymentCardText(vcrClean) ||
      isLikelyPaymentCard(vcrClean) ||
      isPaymentCardText(decodedClean) ||
      isLikelyPaymentCard(decodedClean)
    ) {
      const parsed = new URL(logClean);
      return `${parsed.origin}/[REDACTED_PCI]`;
    }
    return safeSlicePrefix(vcrClean, 512);
  } catch {
    const scrubbed = scrubTraceString(rawUrl, 400);
    return scrubbed || undefined;
  }
}

function scrubTraceValue(
  val: unknown,
  opts: { maxStrLen: number; maxArrayLen: number; maxDepth?: number },
  depth = 0,
): unknown {
  const maxDepth = opts.maxDepth ?? 8;
  if (val === null || val === undefined) return val;
  if (typeof val === "boolean") return val;
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return null;
    if (isNumericPaymentCard(val)) return "[REDACTED_PCI]";
    return val;
  }
  if (typeof val === "string") {
    return scrubTraceString(val, opts.maxStrLen);
  }
  if (depth >= maxDepth) {
    return "[TRUNCATED]";
  }
  if (Array.isArray(val)) {
    return val
      .slice(0, opts.maxArrayLen)
      .map((entry) => scrubTraceValue(entry, opts, depth + 1));
  }
  if (typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      const lower = k.toLowerCase().trim();
      if (
        lower === "__proto__" ||
        lower === "constructor" ||
        lower === "prototype" ||
        FORBIDDEN_HEADERS.has(lower) ||
        isSensitiveParamKey(k) ||
        isPaymentPciParamKey(k)
      ) {
        continue;
      }
      if (v === undefined) continue;
      if (lower === "items" && Array.isArray(v)) {
        out[k] = v
          .slice(0, Math.min(opts.maxArrayLen, 20))
          .map((entry) => scrubTraceValue(entry, opts, depth + 1));
      } else {
        out[k] = scrubTraceValue(v, opts, depth + 1);
      }
    }
    return out;
  }
  return scrubTraceString(String(val), opts.maxStrLen);
}

function scrubTraceParams(
  rawParams?: Record<string, unknown>,
): Record<string, string | number | boolean> | undefined {
  if (!rawParams || typeof rawParams !== "object") return undefined;
  const scalarParams: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(rawParams)) {
    const lower = k.toLowerCase().trim();
    if (
      FORBIDDEN_HEADERS.has(lower) ||
      isSensitiveParamKey(k) ||
      isPaymentPciParamKey(k)
    ) {
      continue;
    }
    if (typeof v === "string") {
      if (
        isPaymentCardText(v) ||
        isLikelyPaymentCard(v) ||
        INLINE_KEY_PREFIX_RE.test(v) ||
        isSensitiveSecretValueStrict(v)
      ) {
        continue;
      }
      scalarParams[k] = v;
    } else if (typeof v === "number" && Number.isFinite(v)) {
      if (isNumericPaymentCard(v)) {
        continue;
      }
      scalarParams[k] = v;
    } else if (typeof v === "boolean") {
      scalarParams[k] = v;
    }
  }
  const vcrClean = scrubSensitiveParamsForVcr(scalarParams);
  const finalParams: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(vcrClean)) {
    if (typeof v === "string") {
      finalParams[k] = scrubTraceString(v, 200);
    } else if (typeof v === "number") {
      if (!isNumericPaymentCard(v)) {
        finalParams[k] = v;
      }
    } else if (typeof v === "boolean") {
      finalParams[k] = v;
    }
  }
  return Object.keys(finalParams).length > 0 ? finalParams : undefined;
}

function scrubIdempotencyKey(rawKey?: string): {
  idempotencyKeyPreview?: string;
  idempotencyKeyHash?: string;
} {
  const trimmed = rawKey?.trim();
  if (!trimmed) return {};
  const idempotencyKeyHash = crypto
    .createHash("sha256")
    .update(trimmed)
    .digest("hex")
    .slice(0, 12);
  const isSafePreview =
    trimmed.length <= 40 &&
    /^[a-zA-Z0-9._:/-]+$/.test(trimmed) &&
    !isPaymentCardText(trimmed) &&
    !isLikelyPaymentCard(trimmed) &&
    !INLINE_KEY_PREFIX_RE.test(trimmed) &&
    !isSensitiveSecretValueStrict(trimmed);
  return {
    idempotencyKeyHash,
    ...(isSafePreview ? { idempotencyKeyPreview: trimmed } : {}),
  };
}

function scrubEmbeddedBlueprint(bp?: Blueprint): Blueprint | undefined {
  if (!bp) return undefined;
  try {
    const credScrubbed = scrubBlueprintCredentials(bp).blueprint;
    const pciScrubbed = scrubBlueprintPaymentPci(credScrubbed);
    return sanitizeBlueprint(pciScrubbed);
  } catch {
    return undefined;
  }
}

function canonicalizeForHash(node: unknown): unknown {
  if (node === null || node === undefined) return null;
  if (Array.isArray(node)) {
    return node.map((item) => canonicalizeForHash(item));
  }
  if (typeof node === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(node as Record<string, unknown>).sort()) {
      const val = (node as Record<string, unknown>)[k];
      if (val !== undefined) {
        out[k] = canonicalizeForHash(val);
      }
    }
    return out;
  }
  return node;
}

/**
 * Computes canonical SHA-256 over ALL immutable trace fields (excluding ONLY `savings`,
 * `payloadHash`, and `payloadSha256`) so post-race savings revisions preserve integrity while
 * ANY tampering of domain, actionKind, ok, mode, response, policy, guardrails, or promote.blueprint
 * is detected immediately.
 */
export function computeFlightTraceSha256(
  trace: Omit<FlightTraceRecord, "savings" | "payloadHash" | "payloadSha256">,
): string {
  const canonicalPayload = canonicalizeForHash({
    version: trace.version,
    traceId: trace.traceId,
    recordedAt: trace.recordedAt,
    frontDoor: trace.frontDoor,
    ok: trace.ok,
    actionKind: trace.actionKind,
    mode: trace.mode,
    domain: trace.domain,
    intent: trace.intent,
    ...(trace.isInternal !== undefined ? { isInternal: trace.isInternal } : {}),
    ...(trace.authenticated !== undefined ? { authenticated: trace.authenticated } : {}),
    ...(trace.projectRootHash !== undefined ? { projectRootHash: trace.projectRootHash } : {}),
    ...(trace.blueprintId !== undefined ? { blueprintId: trace.blueprintId } : {}),
    ...(trace.blueprintVersion !== undefined ? { blueprintVersion: trace.blueprintVersion } : {}),
    request: trace.request,
    response: trace.response,
    policy: trace.policy,
    guardrails: trace.guardrails,
    ...(trace.promote !== undefined ? { promote: trace.promote } : {}),
  });
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(canonicalPayload))
    .digest("hex");
}

export function computeFlightTraceHash(
  trace: Omit<FlightTraceRecord, "savings" | "payloadHash" | "payloadSha256">,
): string {
  return computeFlightTraceSha256(trace).slice(0, 16);
}

/**
 * Verifies a Flight Trace's cryptographic integrity strictly fail-closed:
 * requires a valid 64-hex `payloadSha256` matching `computeFlightTraceSha256(trace)`
 * and matching 16-hex `payloadHash`.
 */
export function verifyFlightTraceIntegrity(trace: FlightTraceRecord): boolean {
  if (!trace || trace.version !== 1) return false;
  if (typeof trace.payloadSha256 !== "string" || !SAFE_SHA256_HEX_RE.test(trace.payloadSha256)) {
    return false;
  }
  const computedSha256 = computeFlightTraceSha256(trace);
  const shaOk = computedSha256 === trace.payloadSha256;
  const shortOk =
    typeof trace.payloadHash === "string" && computedSha256.slice(0, 16) === trace.payloadHash;
  return shaOk && shortOk;
}

function serializedTraceByteLength(record: FlightTraceRecord): number {
  return Buffer.byteLength(JSON.stringify(record, null, 2) + "\n", "utf-8");
}

function rescrubFlightTraceRecord(record: FlightTraceRecord): FlightTraceRecord {
  const cleanUrl = scrubTraceUrl(record.request?.url);
  const cleanParams = scrubTraceParams(record.request?.params as Record<string, unknown> | undefined);
  const rawPreview = record.request?.idempotencyKeyPreview;
  const safePreview =
    rawPreview &&
    rawPreview.length <= 40 &&
    /^[a-zA-Z0-9._:/-]+$/.test(rawPreview) &&
    !isPaymentCardText(rawPreview) &&
    !isLikelyPaymentCard(rawPreview) &&
    !INLINE_KEY_PREFIX_RE.test(rawPreview) &&
    !isSensitiveSecretValueStrict(rawPreview)
      ? rawPreview
      : undefined;

  const rawOutput =
    record.response?.output && typeof record.response.output === "object"
      ? record.response.output
      : {};
  const scrubbedOutput = scrubTraceValue(
    rawOutput,
    { maxStrLen: 600, maxArrayLen: 30 },
  ) as Record<string, unknown>;

  const cleanPromote: FlightTracePromoteMetadata | undefined = record.promote
    ? {
        ...record.promote,
        domain: normalizeDomain(record.promote.domain || record.domain),
        reason: scrubTraceString(record.promote.reason, 200),
        command: scrubTraceString(record.promote.command, 160),
        ...(record.promote.blueprint ? { blueprint: scrubEmbeddedBlueprint(record.promote.blueprint) } : {}),
      }
    : undefined;

  const req: FlightTraceRecord["request"] = {
    method: safeSlicePrefix(
      String(record.request?.method || (record.actionKind === "write" ? "POST" : "GET")),
      16,
    ).toUpperCase(),
    ...(cleanUrl ? { url: cleanUrl } : {}),
    ...(cleanParams ? { params: cleanParams } : {}),
    ...(safePreview ? { idempotencyKeyPreview: safePreview } : {}),
    ...(record.request?.idempotencyKeyHash ? { idempotencyKeyHash: record.request.idempotencyKeyHash } : {}),
    ...(typeof record.request?.estimatedSpendUsd === "number" &&
    Number.isFinite(record.request.estimatedSpendUsd)
      ? { estimatedSpendUsd: record.request.estimatedSpendUsd }
      : {}),
    ...(record.request?.dryRun !== undefined ? { dryRun: record.request.dryRun } : {}),
  };

  return {
    ...record,
    request: req,
    response: {
      ...record.response,
      ...(record.response.title ? { title: scrubTraceString(record.response.title, 200) } : {}),
      ...(record.response.error ? { error: scrubTraceString(record.response.error, 400) } : {}),
      output: scrubbedOutput,
    },
    policy: {
      ...record.policy,
      ...(record.policy.reason ? { reason: scrubTraceString(record.policy.reason, 300) } : {}),
    },
    ...(cleanPromote ? { promote: cleanPromote } : {}),
  };
}

function boundAndHashTrace(record: FlightTraceRecord): FlightTraceRecord {
  const applyHash = (r: FlightTraceRecord): FlightTraceRecord => {
    const sha = computeFlightTraceSha256(r);
    return {
      ...r,
      payloadHash: sha.slice(0, 16),
      payloadSha256: sha,
    };
  };

  let candidate = applyHash(record);
  if (serializedTraceByteLength(candidate) <= MAX_FLIGHT_TRACE_BYTES) {
    return candidate;
  }

  // Pass 2: trim output items to 5, drop bulky text previews, shorten strings to 200 chars
  const trimmedOutput: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(candidate.response.output)) {
    if (k === "mainText" || k === "rawPreview" || k === "rawHtml" || k === "html") {
      continue;
    }
    if (k === "items" && Array.isArray(v)) {
      trimmedOutput[k] = v
        .slice(0, 5)
        .map((item) => scrubTraceValue(item, { maxStrLen: 200, maxArrayLen: 8 }));
    } else {
      trimmedOutput[k] = scrubTraceValue(v, { maxStrLen: 200, maxArrayLen: 8 });
    }
  }
  candidate = applyHash({
    ...candidate,
    response: {
      ...candidate.response,
      output: trimmedOutput,
      truncated: true,
    },
  });
  if (serializedTraceByteLength(candidate) <= MAX_FLIGHT_TRACE_BYTES) {
    return candidate;
  }

  // Pass 3: drop embedded promote.blueprint first to retain structured items
  if (candidate.promote?.blueprint) {
    const { blueprint: _drop, ...restPromote } = candidate.promote;
    candidate = applyHash({
      ...candidate,
      promote: restPromote,
      response: {
        ...candidate.response,
        truncated: true,
      },
    });
    if (serializedTraceByteLength(candidate) <= MAX_FLIGHT_TRACE_BYTES) {
      return candidate;
    }
  }

  // Pass 4: guarantee strict <= 32 KB ceiling with deterministic summary marker
  const { params: _dropParams, ...reqWithoutParams } = candidate.request;
  candidate = applyHash({
    ...candidate,
    request: reqWithoutParams,
    response: {
      ...candidate.response,
      ...(candidate.response.title ? { title: safeSlicePrefix(candidate.response.title, 120) } : {}),
      ...(candidate.response.error ? { error: safeSlicePrefix(candidate.response.error, 200) } : {}),
      output: {
        truncated: true,
        itemCount: candidate.response.itemCount,
        note: "Output truncated to enforce 32 KB flight trace ceiling.",
      },
      truncated: true,
    },
  });
  if (serializedTraceByteLength(candidate) <= MAX_FLIGHT_TRACE_BYTES) {
    return candidate;
  }

  // Pass 5: hard floor trim for pathological long metadata strings
  candidate = applyHash({
    ...candidate,
    domain: safeSlicePrefix(candidate.domain, 253),
    intent: safeSlicePrefix(candidate.intent, 80),
    ...(candidate.blueprintId ? { blueprintId: safeSlicePrefix(candidate.blueprintId, 160) } : {}),
    request: {
      method: safeSlicePrefix(candidate.request.method || "GET", 16).toUpperCase(),
      ...(candidate.request.url ? { url: safeSlicePrefix(candidate.request.url, 256) } : {}),
      ...(candidate.request.idempotencyKeyHash
        ? { idempotencyKeyHash: safeSlicePrefix(candidate.request.idempotencyKeyHash, 64) }
        : {}),
      ...(candidate.request.estimatedSpendUsd !== undefined
        ? { estimatedSpendUsd: candidate.request.estimatedSpendUsd }
        : {}),
      ...(candidate.request.dryRun !== undefined ? { dryRun: candidate.request.dryRun } : {}),
    },
    policy: {
      decision: candidate.policy.decision,
      ...(candidate.policy.wouldDecision ? { wouldDecision: candidate.policy.wouldDecision } : {}),
      ...(candidate.policy.policyMode ? { policyMode: candidate.policy.policyMode } : {}),
      enforced: candidate.policy.enforced,
      policySource: candidate.policy.policySource,
      ...(candidate.policy.code ? { code: safeSlicePrefix(candidate.policy.code, 80) } : {}),
      ...(candidate.policy.watchInBrowser !== undefined
        ? { watchInBrowser: candidate.policy.watchInBrowser }
        : {}),
      ...(candidate.policy.humanApproved !== undefined
        ? { humanApproved: candidate.policy.humanApproved }
        : {}),
      ...(candidate.policy.autoSubmit !== undefined
        ? { autoSubmit: candidate.policy.autoSubmit }
        : {}),
    },
    promote: undefined,
  });
  if (serializedTraceByteLength(candidate) <= MAX_FLIGHT_TRACE_BYTES) {
    return candidate;
  }

  // Pass 6: Strict hard-trim loop guaranteeing serialized byte length <= 32_768 ALWAYS
  const minimalSteps: Array<(r: FlightTraceRecord) => FlightTraceRecord> = [
    (r) => ({
      ...r,
      request: {
        method: safeSlicePrefix(r.request.method || "GET", 16).toUpperCase(),
        ...(r.request.estimatedSpendUsd !== undefined
          ? { estimatedSpendUsd: r.request.estimatedSpendUsd }
          : {}),
        ...(r.request.dryRun !== undefined ? { dryRun: r.request.dryRun } : {}),
      },
      response: {
        ...(r.response.httpStatus !== undefined ? { httpStatus: r.response.httpStatus } : {}),
        latencyMs: r.response.latencyMs,
        itemCount: r.response.itemCount,
        output: { truncated: true, itemCount: r.response.itemCount },
        truncated: true,
        ...(r.response.errorCode ? { errorCode: safeSlicePrefix(r.response.errorCode, 40) } : {}),
      },
    }),
    (r) => ({
      ...r,
      domain: safeSlicePrefix(r.domain, 64),
      intent: safeSlicePrefix(r.intent, 32),
      blueprintId: undefined,
      response: {
        latencyMs: r.response.latencyMs,
        itemCount: r.response.itemCount,
        output: { truncated: true },
        truncated: true,
      },
      policy: {
        decision: r.policy.decision,
        ...(r.policy.wouldDecision ? { wouldDecision: r.policy.wouldDecision } : {}),
        ...(r.policy.policyMode ? { policyMode: r.policy.policyMode } : {}),
        enforced: r.policy.enforced,
        policySource: r.policy.policySource,
        ...(r.policy.watchInBrowser !== undefined ? { watchInBrowser: r.policy.watchInBrowser } : {}),
        ...(r.policy.humanApproved !== undefined ? { humanApproved: r.policy.humanApproved } : {}),
        ...(r.policy.autoSubmit !== undefined ? { autoSubmit: r.policy.autoSubmit } : {}),
      },
    }),
  ];
  for (const shrink of minimalSteps) {
    candidate = applyHash(shrink(candidate));
    if (serializedTraceByteLength(candidate) <= MAX_FLIGHT_TRACE_BYTES) {
      return candidate;
    }
  }
  return candidate;
}

/**
 * Deeply scrubs and bounds an input into a persistence-safe `FlightTraceRecord`.
 */
export function buildScrubbedFlightTrace(input: RecordFlightTraceInput): FlightTraceRecord {
  const traceId = input.traceId ? assertValidTraceId(input.traceId) : generateTraceId();
  const recordedAt = input.recordedAt ?? new Date().toISOString();
  const cleanDomain = normalizeDomain(input.domain || "unknown");
  const cleanUrl = scrubTraceUrl(input.request?.url);
  const cleanParams = scrubTraceParams(input.request?.params);
  const idem = scrubIdempotencyKey(input.request?.idempotencyKey);

  const rawOutput =
    input.response.output && typeof input.response.output === "object"
      ? input.response.output
      : {};
  const scrubbedOutput = scrubTraceValue(
    rawOutput,
    { maxStrLen: 600, maxArrayLen: 30 },
  ) as Record<string, unknown>;

  const cleanPromote: FlightTracePromoteMetadata | undefined = input.promote
    ? {
        ...input.promote,
        domain: normalizeDomain(input.promote.domain || cleanDomain),
        reason: scrubTraceString(input.promote.reason, 200),
        command: scrubTraceString(input.promote.command, 160),
        blueprint: scrubEmbeddedBlueprint(input.promote.blueprint),
      }
    : undefined;

  const baseRecord: FlightTraceRecord = {
    version: 1,
    traceId,
    recordedAt,
    frontDoor: input.frontDoor,
    ok: input.ok,
    actionKind: input.actionKind,
    mode: input.mode,
    domain: cleanDomain,
    intent: safeSlicePrefix(input.intent || "unknown", 80),
    ...(isInternalDomain(cleanDomain) ? { isInternal: true } : {}),
    ...(input.authenticated !== undefined ? { authenticated: input.authenticated } : {}),
    ...(input.projectRootHash && /^[a-f0-9]{8}$/.test(input.projectRootHash)
      ? { projectRootHash: input.projectRootHash }
      : {}),
    ...(input.blueprintId ? { blueprintId: safeSlicePrefix(input.blueprintId, 160) } : {}),
    ...(input.blueprintVersion !== undefined ? { blueprintVersion: input.blueprintVersion } : {}),
    request: {
      method: safeSlicePrefix(
        input.request?.method ?? (input.actionKind === "write" ? "POST" : "GET"),
        16,
      ).toUpperCase(),
      ...(cleanUrl ? { url: cleanUrl } : {}),
      ...(cleanParams ? { params: cleanParams } : {}),
      ...idem,
      ...(typeof input.request?.estimatedSpendUsd === "number" &&
      Number.isFinite(input.request.estimatedSpendUsd)
        ? { estimatedSpendUsd: Number(input.request.estimatedSpendUsd.toFixed(4)) }
        : {}),
      ...(input.request?.dryRun !== undefined ? { dryRun: input.request.dryRun } : {}),
    },
    response: {
      ...(input.response.httpStatus !== undefined ? { httpStatus: input.response.httpStatus } : {}),
      latencyMs: Math.max(0, Math.round(Number(input.response.latencyMs) || 0)),
      itemCount: Math.max(0, Math.floor(Number(input.response.itemCount) || 0)),
      ...(input.response.title ? { title: scrubTraceString(input.response.title, 200) } : {}),
      ...(input.response.accessBoundary
        ? { accessBoundary: safeSlicePrefix(input.response.accessBoundary, 64) }
        : {}),
      ...(input.response.rawHtmlTokens !== undefined
        ? { rawHtmlTokens: Math.max(0, Math.round(input.response.rawHtmlTokens)) }
        : {}),
      ...(input.response.outputTokens !== undefined
        ? { outputTokens: Math.max(0, Math.round(input.response.outputTokens)) }
        : {}),
      ...(input.response.compressionRatio !== undefined
        ? { compressionRatio: Number(input.response.compressionRatio.toFixed(2)) }
        : {}),
      output: scrubbedOutput,
      ...(input.response.truncated ? { truncated: true } : {}),
      ...(input.response.errorCode
        ? { errorCode: safeSlicePrefix(input.response.errorCode, 80) }
        : {}),
      ...(input.response.error ? { error: scrubTraceString(input.response.error, 400) } : {}),
    },
    policy: {
      decision: input.policy?.decision ?? "allow",
      ...(input.policy?.wouldDecision ? { wouldDecision: input.policy.wouldDecision } : {}),
      ...(input.policy?.policyMode ? { policyMode: input.policy.policyMode } : {}),
      enforced: input.policy?.enforced ?? true,
      policySource: input.policy?.policySource ?? "default",
      ...(input.policy?.code ? { code: safeSlicePrefix(input.policy.code, 80) } : {}),
      ...(input.policy?.reason ? { reason: scrubTraceString(input.policy.reason, 300) } : {}),
      ...(input.policy?.watchInBrowser !== undefined
        ? { watchInBrowser: input.policy.watchInBrowser }
        : {}),
      ...(input.policy?.humanApproved !== undefined
        ? { humanApproved: input.policy.humanApproved }
        : {}),
      ...(input.policy?.autoSubmit !== undefined ? { autoSubmit: input.policy.autoSubmit } : {}),
    },
    guardrails: {
      zeroPci: input.guardrails?.zeroPci ?? "pass",
      ssrf: input.guardrails?.ssrf ?? "pass",
      ...(input.guardrails?.robotsTxt ? { robotsTxt: input.guardrails.robotsTxt } : {}),
      ...(input.guardrails?.csrfVerified !== undefined
        ? { csrfVerified: input.guardrails.csrfVerified }
        : {}),
      ...(input.guardrails?.idempotency ? { idempotency: input.guardrails.idempotency } : {}),
    },
    savings: {
      counted: input.savings?.counted ?? false,
      browserMs: Math.max(0, Math.round(input.savings?.browserMs ?? 0)),
      browserTokens: Math.max(0, Math.round(input.savings?.browserTokens ?? 0)),
      browserUsd: Number((input.savings?.browserUsd ?? 0).toFixed(4)),
      webrailMs: Math.max(0, Math.round(input.savings?.webrailMs ?? input.response.latencyMs ?? 0)),
      webrailUsd: Number((input.savings?.webrailUsd ?? 0).toFixed(4)),
      savedMs: Math.max(0, Math.round(input.savings?.savedMs ?? 0)),
      savedTokens: Math.max(0, Math.round(input.savings?.savedTokens ?? 0)),
      savedUsd: Number((input.savings?.savedUsd ?? 0).toFixed(4)),
    },
    ...(cleanPromote ? { promote: cleanPromote } : {}),
    payloadHash: "",
    payloadSha256: "",
  };

  return boundAndHashTrace(baseRecord);
}

export function toFlightTraceSummary(trace: FlightTraceRecord): FlightTraceSummary {
  return {
    traceId: trace.traceId,
    recordedAt: trace.recordedAt,
    frontDoor: trace.frontDoor,
    ok: trace.ok,
    actionKind: trace.actionKind,
    mode: trace.mode,
    domain: trace.domain,
    intent: trace.intent,
    ...(trace.isInternal ? { isInternal: true } : {}),
    ...(trace.projectRootHash ? { projectRootHash: trace.projectRootHash } : {}),
    latencyMs: trace.response.latencyMs,
    itemCount: trace.response.itemCount,
    policyDecision: trace.policy.decision,
    ...(trace.policy.code ? { policyCode: trace.policy.code } : {}),
    savedMs: trace.savings.savedMs,
    savedTokens: trace.savings.savedTokens,
    savedUsd: trace.savings.savedUsd,
    ...(trace.promote ? { promoteEligible: trace.promote.eligible, suggestedSlug: trace.promote.suggestedSlug } : {}),
    ...(trace.response.errorCode ? { errorCode: trace.response.errorCode } : {}),
  };
}

function storeInMemory(record: FlightTraceRecord): void {
  const existingIdx = inMemoryTraceOrder.indexOf(record.traceId);
  if (existingIdx >= 0) {
    inMemoryTraceOrder.splice(existingIdx, 1);
  }
  inMemoryTraceOrder.unshift(record.traceId);
  inMemoryTraceMap.set(record.traceId, record);
  while (inMemoryTraceOrder.length > MAX_FLIGHT_TRACES) {
    const evicted = inMemoryTraceOrder.pop();
    if (evicted) inMemoryTraceMap.delete(evicted);
  }
}

function rebuildDiskIndex(dir: string, rootDir?: string): FlightTraceSummary[] {
  if (!fs.existsSync(dir)) return [];
  // Never traverse or follow symlinks outside rootDir when rebuilding index
  try {
    if (rootDir) {
      assertPathWithinRoot(dir, rootDir);
    } else {
      assertNotSymlink(dir);
    }
  } catch {
    return [];
  }
  const entries: FlightTraceSummary[] = [];
  for (const file of fs.readdirSync(dir)) {
    if (!file.endsWith(".json") || file === "index.json") continue;
    const id = file.slice(0, -5);
    if (!SAFE_TRACE_ID_RE.test(id)) continue;
    try {
      const fp = path.join(dir, file);
      if (rootDir) {
        assertPathWithinRoot(fp, rootDir);
      } else {
        assertNotSymlink(fp);
      }
      const parsed = JSON.parse(fs.readFileSync(fp, "utf-8")) as FlightTraceRecord;
      if (parsed && parsed.version === 1 && parsed.traceId === id) {
        entries.push(toFlightTraceSummary(parsed));
      }
    } catch {
      // ignore corrupt or symlinked individual trace file
    }
  }
  entries.sort((a, b) => Date.parse(b.recordedAt) - Date.parse(a.recordedAt));
  return entries;
}

function readValidDiskIndex(indexPath: string, rootDir?: string): FlightTraceSummary[] | null {
  if (!fs.existsSync(indexPath)) return null;
  try {
    if (rootDir) {
      assertPathWithinRoot(indexPath, rootDir);
    } else {
      assertNotSymlink(indexPath);
    }
    const raw = JSON.parse(fs.readFileSync(indexPath, "utf-8")) as unknown;
    if (Array.isArray(raw)) {
      const valid = raw.filter(
        (item): item is FlightTraceSummary =>
          Boolean(item) &&
          typeof item === "object" &&
          typeof (item as FlightTraceSummary).traceId === "string" &&
          SAFE_TRACE_ID_RE.test((item as FlightTraceSummary).traceId),
      );
      if (valid.length === raw.length) {
        return valid;
      }
    }
  } catch {
    // fall through to self-healing rebuild
  }
  return null;
}

function loadOrRebuildDiskIndex(
  dir: string,
  readOnly = false,
  rootDir?: string,
  alreadyLocked = false,
): FlightTraceSummary[] {
  if (!fs.existsSync(dir)) return [];
  try {
    if (rootDir) {
      assertPathWithinRoot(dir, rootDir);
    } else {
      assertNotSymlink(dir);
    }
  } catch {
    return [];
  }
  const indexPath = path.join(dir, "index.json");
  const existing = readValidDiskIndex(indexPath, rootDir);
  if (existing) return existing;

  if (readOnly) {
    return rebuildDiskIndex(dir, rootDir).slice(0, MAX_FLIGHT_TRACES);
  }
  if (alreadyLocked) {
    const rebuilt = rebuildDiskIndex(dir, rootDir).slice(0, MAX_FLIGHT_TRACES);
    try {
      if (fs.existsSync(dir)) {
        writeAtomicPrivateJson(indexPath, rebuilt, rootDir);
      }
    } catch {
      // ignore index write failure during locked call
    }
    return rebuilt;
  }
  // Serialize missing/corrupt index rebuild inside withExclusiveFileLock so concurrent
  // saves/deletes are never overwritten by a stale scan!
  try {
    return withExclusiveFileLock(indexPath, () => {
      const rechecked = readValidDiskIndex(indexPath, rootDir);
      if (rechecked) return rechecked;
      const rebuilt = rebuildDiskIndex(dir, rootDir).slice(0, MAX_FLIGHT_TRACES);
      try {
        if (fs.existsSync(dir)) {
          writeAtomicPrivateJson(indexPath, rebuilt, rootDir);
        }
      } catch {
        // ignore index write failure during read
      }
      return rebuilt;
    });
  } catch {
    return rebuildDiskIndex(dir, rootDir).slice(0, MAX_FLIGHT_TRACES);
  }
}

function resolveStoreDir(opts?: FlightTraceStoreOptions): string | null {
  if (opts?.persist === false) return null;
  const override = opts?.tracesDir ?? opts?.dir;
  return resolveTracesDir(opts?.cwd, override);
}

function readTraceFileSafe(dir: string, cleanId: string, rootDir?: string): FlightTraceRecord | null {
  const fp = path.join(dir, `${cleanId}.json`);
  if (!fs.existsSync(fp)) {
    return null;
  }
  try {
    if (rootDir) {
      assertPathWithinRoot(fp, rootDir);
    } else {
      assertNotSymlink(fp);
    }
    const parsed = JSON.parse(fs.readFileSync(fp, "utf-8")) as FlightTraceRecord;
    if (!parsed || parsed.version !== 1 || parsed.traceId !== cleanId) {
      return null;
    }
    return parsed;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith("SYMLINK_ESCAPE_BLOCKED:")) {
      throw err;
    }
    return null;
  }
}

/** Traces hold page content and parameters, so a project folder must not commit them by accident. */
function keepTracesOutOfGit(dir: string): void {
  try {
    fs.writeFileSync(path.join(dir, ".gitignore"), "*\n", { encoding: "utf-8", flag: "wx" });
  } catch {
    // already there, or the folder is read-only
  }
}

/** Traces that versions before 1.4.4 wrote can hold a password in the saved action. Each folder is cleaned once. */
function takeOutOldPasswords(dir: string, rootDir?: string): void {
  const done = path.join(dir, ".cleaned");
  if (fs.existsSync(done)) return;
  for (const file of fs.readdirSync(dir)) {
    const id = file.slice(0, -5);
    if (!file.endsWith(".json") || !SAFE_TRACE_ID_RE.test(id)) continue;
    try {
      const old = readTraceFileSafe(dir, id, rootDir);
      // One that was changed by hand must not get a valid hash here.
      if (!old || !verifyFlightTraceIntegrity(old)) continue;
      const clean = rescrubFlightTraceRecord(old);
      const parts = (trace: FlightTraceRecord) => JSON.stringify([trace.request.url, trace.request.params, trace.promote?.blueprint]);
      if (parts(clean) !== parts(old)) writeAtomicPrivateJson(path.join(dir, file), boundAndHashTrace(clean), rootDir);
    } catch {
      // the other traces are still cleaned
    }
  }
  fs.writeFileSync(done, "", { encoding: "utf-8", mode: 0o600 });
}

/**
 * Persists an already-built `FlightTraceRecord` (always unconditionally re-scrubbing
 * and bounding to <= 32 KB serialized pretty-printed bytes to guarantee safety).
 */
export function saveFlightTrace(
  record: FlightTraceRecord,
  opts?: FlightTraceStoreOptions,
): { trace: FlightTraceRecord; persisted: boolean; filePath?: string } {
  assertValidTraceId(record.traceId);
  const rescrubbed = rescrubFlightTraceRecord(record);
  const bounded = boundAndHashTrace(rescrubbed);
  const dir = resolveStoreDir(opts);
  if (!dir) {
    storeInMemory(bounded);
    return { trace: bounded, persisted: false };
  }

  const rootDir = resolveTraceContainmentRoot(dir, opts);
  ensurePrivateDir(dir, rootDir);
  if (rootDir) keepTracesOutOfGit(dir);
  const fp = path.join(dir, `${bounded.traceId}.json`);
  const indexPath = path.join(dir, "index.json");
  withExclusiveFileLock(indexPath, () => {
    takeOutOldPasswords(dir, rootDir);
    writeAtomicPrivateJson(fp, bounded, rootDir);
    const existing = loadOrRebuildDiskIndex(dir, false, rootDir, true).filter(
      (item) => item.traceId !== bounded.traceId,
    );
    existing.unshift(toFlightTraceSummary(bounded));
    const evicted = existing.slice(MAX_FLIGHT_TRACES);
    const kept = existing.slice(0, MAX_FLIGHT_TRACES);
    for (const ev of evicted) {
      if (SAFE_TRACE_ID_RE.test(ev.traceId)) {
        try {
          const evPath = path.join(dir, `${ev.traceId}.json`);
          assertNotSymlink(evPath);
          fs.rmSync(evPath, { force: true });
        } catch {
          // ignore cleanup failure
        }
      }
    }
    writeAtomicPrivateJson(indexPath, kept, rootDir);
  });

  return { trace: bounded, persisted: true, filePath: fp };
}

/**
 * High-level helper: scrubs, bounds, hashes, and persists a Flight Trace in one call.
 */
export function recordFlightTrace(
  input: RecordFlightTraceInput,
  opts?: FlightTraceStoreOptions,
): { trace: FlightTraceRecord; persisted: boolean; filePath?: string } {
  const derivedRootHash =
    input.projectRootHash ??
    (opts?.cwd || (!opts?.tracesDir && !opts?.dir)
      ? computeProjectRootHash(opts?.cwd ?? process.cwd())
      : undefined);
  const scrubbed = buildScrubbedFlightTrace({
    ...input,
    ...(derivedRootHash ? { projectRootHash: derivedRootHash } : {}),
  });
  return saveFlightTrace(scrubbed, opts);
}

export function loadFlightTrace(
  traceId: string,
  opts?: FlightTraceStoreOptions,
): FlightTraceRecord | null {
  const cleanId = assertValidTraceId(traceId);
  const dir = resolveStoreDir(opts);
  if (!dir) {
    return inMemoryTraceMap.get(cleanId) ?? null;
  }
  const rootDir = resolveTraceContainmentRoot(dir, opts);
  const primary = readTraceFileSafe(dir, cleanId, rootDir);
  if (primary) return primary;

  // Fall back to ~/.webrail/traces when a directory newly gained project markers
  const fallbackDir = resolveFallbackTracesDir(dir, opts);
  if (fallbackDir) {
    return readTraceFileSafe(fallbackDir, cleanId);
  }
  return null;
}

export function listFlightTraces(opts?: ListFlightTracesOptions): FlightTraceSummary[] {
  const dir = resolveStoreDir(opts);
  const readOnly = opts?.readOnly === true;
  let all: FlightTraceSummary[];
  if (!dir) {
    all = inMemoryTraceOrder
      .map((id) => inMemoryTraceMap.get(id))
      .filter((t): t is FlightTraceRecord => Boolean(t))
      .map(toFlightTraceSummary);
  } else {
    const rootDir = resolveTraceContainmentRoot(dir, opts);
    const primaryList = fs.existsSync(dir)
      ? loadOrRebuildDiskIndex(dir, readOnly, rootDir, false)
      : [];
    const fallbackDir = resolveFallbackTracesDir(dir, opts);
    if (fallbackDir && fs.existsSync(fallbackDir)) {
      // Only merge fallback (~/.webrail/traces) entries belonging to the current project
      // (matching projectRootHash) or untagged legacy home traces, never another project's traces!
      const currentProjectHash = computeProjectRootHash(opts?.cwd ?? process.cwd());
      const seen = new Set(primaryList.map((t) => t.traceId));
      const fallbackList = loadOrRebuildDiskIndex(fallbackDir, true);
      const merged = [...primaryList];
      for (const item of fallbackList) {
        if (item.projectRootHash && item.projectRootHash !== currentProjectHash) {
          continue;
        }
        if (!seen.has(item.traceId)) {
          seen.add(item.traceId);
          merged.push(item);
        }
      }
      merged.sort((a, b) => Date.parse(b.recordedAt) - Date.parse(a.recordedAt));
      all = merged;
    } else {
      all = primaryList;
    }
  }

  let filtered = all;
  if (opts?.excludeInternal) {
    filtered = filtered.filter((t) => !isInternalDomain(t.domain, false));
  }
  if (opts?.hideLocal) {
    filtered = filtered.filter((t) => !isInternalDomain(t.domain, true));
  }
  if (opts?.frontDoor) {
    filtered = filtered.filter((t) => t.frontDoor === opts.frontDoor);
  }
  if (opts?.actionKind) {
    filtered = filtered.filter((t) => t.actionKind === opts.actionKind);
  }
  if (opts?.ok !== undefined) {
    filtered = filtered.filter((t) => t.ok === opts.ok);
  }
  if (opts?.domain) {
    const wantDom = normalizeDomain(opts.domain);
    filtered = filtered.filter((t) => normalizeDomain(t.domain) === wantDom);
  }
  if (opts?.q?.trim()) {
    const q = opts.q.trim().toLowerCase();
    filtered = filtered.filter(
      (t) =>
        t.traceId.toLowerCase().includes(q) ||
        t.domain.toLowerCase().includes(q) ||
        t.intent.toLowerCase().includes(q) ||
        t.frontDoor.toLowerCase().includes(q) ||
        (t.errorCode?.toLowerCase().includes(q) ?? false),
    );
  }
  const limit = Math.max(1, Math.min(opts?.limit ?? 50, MAX_FLIGHT_TRACES));
  return filtered.slice(0, limit);
}

export function getLatestFlightTrace(
  opts?: FlightTraceStoreOptions,
): FlightTraceRecord | null {
  const list = listFlightTraces({ ...opts, limit: 1 });
  if (list.length === 0) return null;
  return loadFlightTrace(list[0]!.traceId, opts);
}

export function deleteFlightTrace(
  traceId: string,
  opts?: FlightTraceStoreOptions,
): boolean {
  const cleanId = assertValidTraceId(traceId);
  const dir = resolveStoreDir(opts);
  if (!dir) {
    const existed = inMemoryTraceMap.delete(cleanId);
    const idx = inMemoryTraceOrder.indexOf(cleanId);
    if (idx >= 0) inMemoryTraceOrder.splice(idx, 1);
    return existed;
  }
  const deleteInDir = (targetDir: string, rootDir?: string): boolean => {
    if (!fs.existsSync(targetDir)) return false;
    const indexPath = path.join(targetDir, "index.json");
    return withExclusiveFileLock(indexPath, () => {
      const fp = path.join(targetDir, `${cleanId}.json`);
      if (rootDir) {
        assertPathWithinRoot(fp, rootDir);
      } else {
        assertNotSymlink(fp);
      }
      const existed = fs.existsSync(fp);
      if (existed) {
        fs.rmSync(fp, { force: true });
      }
      const next = loadOrRebuildDiskIndex(targetDir, false, rootDir, true).filter(
        (item) => item.traceId !== cleanId,
      );
      writeAtomicPrivateJson(indexPath, next, rootDir);
      return existed;
    });
  };
  // Delete from BOTH project.webrail/traces AND fallback ~/.webrail/traces so migrated traces never resurrect!
  const rootDir = resolveTraceContainmentRoot(dir, opts);
  const deletedPrimary = deleteInDir(dir, rootDir);
  const fallbackDir = resolveFallbackTracesDir(dir, opts);
  const deletedFallback = fallbackDir ? deleteInDir(fallbackDir) : false;
  return deletedPrimary || deletedFallback;
}

/**
 * Updates only the `savings` block of an existing Flight Trace (for example after a head-to-head
 * browser race finishes), keeping `payloadHash` / `payloadSha256` integrity untouched.
 * Serialized under the same index lock as `deleteFlightTrace` so deleted traces can never be resurrected.
 */
export function updateFlightTraceSavings(
  traceId: string,
  nextSavings: Partial<FlightTraceRecord["savings"]>,
  opts?: FlightTraceStoreOptions,
): boolean {
  const cleanId = assertValidTraceId(traceId);
  const dir = resolveStoreDir(opts);
  if (!dir) {
    const existing = inMemoryTraceMap.get(cleanId);
    if (!existing) return false;
    inMemoryTraceMap.set(cleanId, {
      ...existing,
      savings: {
        ...existing.savings,
        ...nextSavings,
      },
    });
    return true;
  }

  const updateInDir = (targetDir: string, rootDir?: string): boolean => {
    if (!fs.existsSync(targetDir)) return false;
    const indexPath = path.join(targetDir, "index.json");
    return withExclusiveFileLock(indexPath, () => {
      const fp = path.join(targetDir, `${cleanId}.json`);
      if (!fs.existsSync(fp)) return false;
      const existing = readTraceFileSafe(targetDir, cleanId, rootDir);
      if (!existing) return false;
      const mergedSavings: FlightTraceRecord["savings"] = {
        counted: nextSavings.counted ?? existing.savings.counted,
        browserMs: Math.max(0, Math.round(nextSavings.browserMs ?? existing.savings.browserMs)),
        browserTokens: Math.max(
          0,
          Math.round(nextSavings.browserTokens ?? existing.savings.browserTokens),
        ),
        browserUsd: Number((nextSavings.browserUsd ?? existing.savings.browserUsd).toFixed(4)),
        webrailMs: Math.max(0, Math.round(nextSavings.webrailMs ?? existing.savings.webrailMs)),
        webrailUsd: Number((nextSavings.webrailUsd ?? existing.savings.webrailUsd).toFixed(4)),
        savedMs: Math.max(0, Math.round(nextSavings.savedMs ?? existing.savings.savedMs)),
        savedTokens: Math.max(
          0,
          Math.round(nextSavings.savedTokens ?? existing.savings.savedTokens),
        ),
        savedUsd: Number((nextSavings.savedUsd ?? existing.savings.savedUsd).toFixed(4)),
      };
      const updated: FlightTraceRecord = {
        ...existing,
        savings: mergedSavings,
      };
      if (serializedTraceByteLength(updated) > MAX_FLIGHT_TRACE_BYTES) {
        return false;
      }
      writeAtomicPrivateJson(fp, updated, rootDir);
      const list = loadOrRebuildDiskIndex(targetDir, false, rootDir, true);
      const foundInIdx = list.some((item) => item.traceId === cleanId);
      const next = foundInIdx
        ? list.map((item) => (item.traceId === cleanId ? toFlightTraceSummary(updated) : item))
        : [toFlightTraceSummary(updated), ...list].slice(0, MAX_FLIGHT_TRACES);
      writeAtomicPrivateJson(indexPath, next, rootDir);
      return true;
    });
  };

  const rootDir = resolveTraceContainmentRoot(dir, opts);
  if (updateInDir(dir, rootDir)) return true;
  const fallbackDir = resolveFallbackTracesDir(dir, opts);
  if (fallbackDir) {
    return updateInDir(fallbackDir);
  }
  return false;
}

/**
 * Zero-network, zero-browser, zero-side-effect deterministic replay of a captured Flight Trace.
 * Performs strictly 0 disk writes, requires a valid 64-hex `payloadSha256`,
 * and compares equivalent audit/enforce policy fields to prevent false policy drift.
 */
export function replayFlightTrace(
  traceIdOrLast?: string,
  opts?: { cwd?: string; tracesDir?: string; dir?: string; policyPath?: string },
): FlightReplayResult {
  const start = performance.now();
  let resolvedId = traceIdOrLast?.trim() ?? "";
  if (!resolvedId || resolvedId === "--last" || resolvedId === "last") {
    const candidates = listFlightTraces({
      cwd: opts?.cwd,
      tracesDir: opts?.tracesDir ?? opts?.dir,
      limit: 25,
      readOnly: true,
    });
    if (candidates.length === 0) {
      throw new Error(
        "TRACE_NOT_FOUND: No flight traces recorded yet. Run `webrail read`, `webrail scan`, or `webrail run` first.",
      );
    }
    // Prefer traces belonging to the current project over untagged legacy home traces
    const currentHash = computeProjectRootHash(opts?.cwd ?? process.cwd());
    const owned = candidates.find((c) => c.projectRootHash === currentHash);
    resolvedId = (owned ?? candidates[0]!).traceId;
  }
  assertValidTraceId(resolvedId);

  const trace = loadFlightTrace(resolvedId, {
    cwd: opts?.cwd,
    tracesDir: opts?.tracesDir ?? opts?.dir,
  });
  if (!trace) {
    throw new Error(`TRACE_NOT_FOUND: Flight trace "${resolvedId}" was not found.`);
  }

  // Strictly require a valid 64-hex payloadSha256 on v1 traces (never downgrade to 64-bit payloadHash)
  const computedSha256 = computeFlightTraceSha256(trace);
  const integrityVerified = verifyFlightTraceIntegrity(trace);

  const loadedPolicy = loadPolicy({ cwd: opts?.cwd, policyPath: opts?.policyPath });
  const currentPolicyEvaluation = evaluatePolicy(loadedPolicy, {
    domain: trace.domain,
    actionKind: trace.actionKind,
    amountUsd: trace.request.estimatedSpendUsd,
    idempotencyKey: trace.request.idempotencyKeyHash,
    dryRun: trace.request.dryRun,
    watchInBrowser: trace.policy.watchInBrowser,
    humanApproved: trace.policy.humanApproved,
    autoSubmit: trace.policy.autoSubmit,
  });

  // Compare equivalent mode, effective decision, and rule decision so unchanged audit policies report policyDrift: false
  const recordedMode = trace.policy.policyMode ?? (trace.policy.enforced ? "enforce" : "audit");
  const currentMode = currentPolicyEvaluation.policyMode;
  const recordedEffective = trace.policy.decision;
  const currentEffective = currentPolicyEvaluation.decision;
  const recordedRuleDecision = trace.policy.wouldDecision ?? trace.policy.decision;
  const currentRuleDecision =
    currentPolicyEvaluation.wouldDecision ?? currentPolicyEvaluation.decision;
  const policyDrift =
    recordedMode !== currentMode ||
    recordedEffective !== currentEffective ||
    recordedRuleDecision !== currentRuleDecision;

  const replayLatencyMs = Math.max(0, Math.round(performance.now() - start));

  // Suppress promotion metadata and command whenever integrity verification fails!
  const returnedTrace: FlightTraceRecord =
    !integrityVerified && trace.promote
      ? {
          ...trace,
          promote: {
            ...trace.promote,
            eligible: false,
            reason: "Trace integrity check failed",
            command: "",
          },
        }
      : trace;

  return {
    ok: true,
    replayed: true,
    traceId: returnedTrace.traceId,
    replayLatencyMs,
    networkCallsMade: 0,
    browserLaunched: false,
    sideEffectsExecuted: 0,
    integrityVerified,
    integrityOk: integrityVerified,
    policyDrift,
    currentPolicyEvaluation,
    policyCurrent: currentPolicyEvaluation,
    trace: returnedTrace,
    diffPayload: {
      payloadHash: returnedTrace.payloadHash,
      payloadSha256: returnedTrace.payloadSha256 || computedSha256,
      domain: returnedTrace.domain,
      intent: returnedTrace.intent,
      actionKind: returnedTrace.actionKind,
      ok: returnedTrace.ok,
      itemCount: returnedTrace.response.itemCount,
      output: returnedTrace.response.output,
    },
    ...(integrityVerified && returnedTrace.promote?.eligible
      ? { promoteCommand: `webrail promote ${returnedTrace.traceId}` }
      : {}),
  };
}
