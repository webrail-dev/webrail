import {
  estimateRunSavings,
  loadLocalStats,
  normalizeRawHtmlTokens,
  recordLocalExecutionStat,
  toRunSavingsPayload,
  type LocalUsageStats,
  type RunSavingsEstimate,
  type RunSavingsPayload,
} from "../config/local-stats.js";
import {
  checkPromotionEligibility,
} from "../lockfile/promoter.js";
import {
  DEFAULT_POLICY,
  evaluatePolicy,
  loadPolicy,
  type PolicyEvaluationResult,
} from "../policy/policy-engine.js";
import { normalizeDomain } from "../registry/store.js";
import { reportLocalWrite } from "../registry/write-reports.js";
import type { Blueprint } from "../schema/blueprint.js";
import {
  buildScrubbedFlightTrace,
  computeProjectRootHash,
  generateTraceId,
  saveFlightTrace,
  updateFlightTraceSavings,
  type FlightTracePromoteMetadata,
  type FlightTraceRecord,
  type FrontDoorKind,
} from "./flight-recorder.js";
import type { WritePolicyConfig } from "./write-guard.js";

export interface RuntimeHookBeforeInput {
  frontDoor: FrontDoorKind;
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  url?: string;
  method?: string;
  params?: Record<string, unknown>;
  estimatedSpendUsd?: number;
  idempotencyKey?: string;
  dryRun?: boolean;
  humanApproved?: boolean;
  watchInBrowser?: boolean;
  autoSubmit?: boolean;
  cwd?: string;
  policyPath?: string;
  tracesDir?: string;
  skipPolicy?: boolean;
  skipTracePersist?: boolean;
}

export interface RuntimeHookBeforeResult {
  allowed: boolean;
  policy: PolicyEvaluationResult;
  /** Alias for `policy`. */
  policyDecision: PolicyEvaluationResult;
  requiresWatchInBrowser: boolean;
  errorCode?: string;
  error?: string;
  writePolicyBridge?: WritePolicyConfig;
  blockedTrace?: FlightTraceRecord;
  /** Whether `blockedTrace` was actually persisted to disk. */
  blockedTracePersisted?: boolean;
}

export interface RuntimeHookAfterInput {
  frontDoor: FrontDoorKind;
  ok: boolean;
  actionKind: "read" | "write";
  mode: FlightTraceRecord["mode"];
  domain: string;
  intent: string;
  blueprintId?: string;
  blueprintVersion?: number;
  blueprint?: Blueprint;
  candidateBlueprint?: Blueprint;
  method?: string;
  /** Explicit HTTP method override (e.g. PATCH/PUT/DELETE); falls back to `method` then blueprint's `tier1_http.method`. */
  httpMethod?: string;
  url?: string;
  params?: Record<string, unknown>;
  idempotencyKey?: string;
  estimatedSpendUsd?: number;
  dryRun?: boolean;
  httpStatus?: number;
  latencyMs: number;
  itemCount?: number;
  title?: string;
  accessBoundary?: string;
  rawHtmlTokens?: number;
  rawHtmlMetrics?: { rawHtmlEstimatedTokens?: unknown; rawHtmlTokensEst?: unknown } | null;
  outputTokens?: number;
  compressionRatio?: number;
  output?: Record<string, unknown>;
  errorCode?: string;
  error?: string;
  policy?: PolicyEvaluationResult;
  /** Explicit watch/approval context persisted onto `trace.policy` for drift-free replay. */
  watchInBrowser?: boolean;
  humanApproved?: boolean;
  autoSubmit?: boolean;
  guardrails?: Partial<FlightTraceRecord["guardrails"]>;
  /** Pass `false` only when no cookie, saved login, vault secret or private browser was used. */
  authenticated?: boolean;
  measuredBrowserMs?: number;
  webrailUsd?: number;
  postActionVerified?: boolean;
  /** True when the caller already ran `WebRailRunner` (which calls `recordLocalExecutionStat` internally). */
  statsAlreadyRecorded?: boolean;
  skipLocalStats?: boolean;
  skipTracePersist?: boolean;
  cwd?: string;
  tracesDir?: string;
  statsPath?: string;
}

export interface RuntimeHookAfterResult {
  traceId: string;
  trace: FlightTraceRecord;
  persisted: boolean;
  savings: RunSavingsPayload;
  cumulativeStats: LocalUsageStats;
  policy: FlightTraceRecord["policy"];
  promote?: FlightTracePromoteMetadata;
  replayCommand?: string;
  promoteCommand?: string;
  replayHint: string;
  promoteHint?: string;
  storageWarning?: string;
  footerLine: string;
}

export type FrontDoorBeforeInput = RuntimeHookBeforeInput;
export type FrontDoorBeforeResult = RuntimeHookBeforeResult;
export type FrontDoorAfterInput = RuntimeHookAfterInput;
export type FrontDoorHookResult = RuntimeHookAfterResult;

function buildDefaultAllowPolicyResult(): PolicyEvaluationResult {
  return {
    allowed: true,
    decision: "allow",
    enforced: true,
    policySource: "default",
    policyMode: "enforce",
    effectiveLimits: {
      allowRead: DEFAULT_POLICY.defaults.allowRead,
      allowWrite: DEFAULT_POLICY.defaults.allowWrite,
      requireIdempotencyKey: DEFAULT_POLICY.defaults.requireIdempotencyKeyForWrites,
    },
  };
}

function createFallbackEmptyStats(): LocalUsageStats {
  const now = new Date().toISOString();
  return {
    version: 1,
    firstUsedAt: now,
    lastUsedAt: now,
    totalCalls: 0,
    directCalls: 0,
    browserCalls: 0,
    healedCalls: 0,
    vcrReplayCalls: 0,
    verifiedWriteCalls: 0,
    totalLatencyMs: 0,
    estimatedMsSaved: 0,
    estimatedTokensSaved: 0,
    estimatedUsdSaved: 0,
    uniqueDomainHashes: [],
  };
}

function recordBlockedTraceBestEffort(
  input: RuntimeHookBeforeInput,
  evalResult: PolicyEvaluationResult,
  errorCode: string,
  errorMsg: string,
): { trace: FlightTraceRecord; persisted: boolean } | undefined {
  try {
    const projectRootHash =
      input.cwd || !input.tracesDir ? computeProjectRootHash(input.cwd ?? process.cwd()) : undefined;
    const trace = buildScrubbedFlightTrace({
      frontDoor: input.frontDoor,
      ok: false,
      actionKind: input.actionKind,
      mode: "blocked",
      domain: normalizeDomain(input.domain || "unknown"),
      intent: input.intent,
      ...(projectRootHash ? { projectRootHash } : {}),
      request: {
        method: input.method ?? (input.actionKind === "write" ? "POST" : "GET"),
        url: input.url,
        params: input.params,
        idempotencyKey: input.idempotencyKey,
        estimatedSpendUsd: input.estimatedSpendUsd,
        dryRun: input.dryRun,
      },
      response: {
        latencyMs: 0,
        itemCount: 0,
        output: {},
        errorCode,
        error: errorMsg,
      },
      policy: {
        decision: evalResult.decision,
        ...(evalResult.wouldDecision ? { wouldDecision: evalResult.wouldDecision } : {}),
        policyMode: evalResult.policyMode,
        enforced: evalResult.enforced,
        policySource: evalResult.policySource,
        code: errorCode,
        reason: errorMsg,
        ...(input.watchInBrowser !== undefined
          ? { watchInBrowser: input.watchInBrowser }
          : evalResult.watchInBrowser !== undefined
            ? { watchInBrowser: evalResult.watchInBrowser }
            : {}),
        ...(input.humanApproved !== undefined
          ? { humanApproved: input.humanApproved }
          : evalResult.humanApproved !== undefined
            ? { humanApproved: evalResult.humanApproved }
            : {}),
        ...(input.autoSubmit !== undefined
          ? { autoSubmit: input.autoSubmit }
          : evalResult.autoSubmit !== undefined
            ? { autoSubmit: evalResult.autoSubmit }
            : {}),
      },
      guardrails: {
        zeroPci: errorCode === "ZERO_PCI_BLOCKED" ? "blocked" : "pass",
        ssrf: errorCode === "SSRF_BLOCKED" ? "blocked" : "pass",
      },
      savings: {
        counted: false,
        browserMs: 0,
        browserTokens: 0,
        browserUsd: 0,
        webrailMs: 0,
        webrailUsd: 0,
        savedMs: 0,
        savedTokens: 0,
        savedUsd: 0,
      },
    });
    const saved = saveFlightTrace(trace, {
      cwd: input.cwd,
      tracesDir: input.tracesDir,
      persist: !input.skipTracePersist,
    });
    return { trace: saved.trace, persisted: saved.persisted };
  } catch {
    return undefined;
  }
}

/**
 * Single Front-Door Pre-Execution Hook:
 * Evaluates `webrail.policy.json` strictly fail-closed before any read/scan/run/compile/MCP/Studio
 * action executes. Records an auditable, scrubbed blocked Flight Trace on denial.
 */
export function beforeFrontDoorAction(
  input: RuntimeHookBeforeInput,
): RuntimeHookBeforeResult {
  if (input.skipPolicy) {
    const allowedEval = buildDefaultAllowPolicyResult();
    return {
      allowed: true,
      policy: allowedEval,
      policyDecision: allowedEval,
      requiresWatchInBrowser: false,
    };
  }

  let loaded;
  try {
    loaded = loadPolicy({ cwd: input.cwd, policyPath: input.policyPath });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const errorCode = msg.startsWith("POLICY_SECRET_REJECTED")
      ? "POLICY_SECRET_REJECTED"
      : msg.startsWith("POLICY_NOT_FOUND")
        ? "POLICY_NOT_FOUND"
        : "POLICY_INVALID";
    const failEval: PolicyEvaluationResult = {
      allowed: false,
      decision: "deny",
      enforced: true,
      policySource: input.policyPath ? "env" : "project",
      policyMode: "enforce",
      code: errorCode,
      reason: msg,
      effectiveLimits: {
        allowRead: false,
        allowWrite: false,
        requireIdempotencyKey: true,
      },
    };
    const blocked = recordBlockedTraceBestEffort(input, failEval, errorCode, msg);
    return {
      allowed: false,
      policy: failEval,
      policyDecision: failEval,
      requiresWatchInBrowser: false,
      errorCode,
      error: msg,
      ...(blocked
        ? { blockedTrace: blocked.trace, blockedTracePersisted: blocked.persisted }
        : { blockedTracePersisted: false }),
    };
  }

  const evalResult = evaluatePolicy(loaded, {
    domain: input.domain,
    actionKind: input.actionKind,
    amountUsd: input.estimatedSpendUsd,
    idempotencyKey: input.idempotencyKey,
    dryRun: input.dryRun,
    humanApproved: input.humanApproved,
    watchInBrowser: input.watchInBrowser,
    autoSubmit: input.autoSubmit,
  });

  if (!evalResult.allowed) {
    if (input.actionKind === "write" && !input.dryRun) {
      reportLocalWrite({
        domain: input.domain,
        intent: input.intent,
        mode: "blocked",
        ok: false,
        latencyMs: 0,
        amountUsd: input.estimatedSpendUsd,
        errorCode: evalResult.code ?? "POLICY_DENIED",
        policyDecision: evalResult.decision,
      });
    }
    const errorCode = evalResult.code ?? "POLICY_DENIED";
    const errorMsg = evalResult.reason ?? "Action blocked by webrail.policy.json.";
    const blocked = recordBlockedTraceBestEffort(input, evalResult, errorCode, errorMsg);
    return {
      allowed: false,
      policy: evalResult,
      policyDecision: evalResult,
      requiresWatchInBrowser: Boolean(evalResult.requiresWatchInBrowser),
      errorCode,
      error: errorMsg,
      ...(blocked
        ? { blockedTrace: blocked.trace, blockedTracePersisted: blocked.persisted }
        : { blockedTracePersisted: false }),
    };
  }

  return {
    allowed: true,
    policy: evalResult,
    policyDecision: evalResult,
    requiresWatchInBrowser: Boolean(evalResult.requiresWatchInBrowser),
    ...(evalResult.writePolicyBridge ? { writePolicyBridge: evalResult.writePolicyBridge } : {}),
  };
}

function buildQuietFooterLine(opts: {
  traceId: string;
  persisted: boolean;
  savings: RunSavingsPayload;
  compressionRatio?: number;
  replayCommand?: string;
  promoteCommand?: string;
}): string {
  const parts: string[] = [
    opts.persisted ? `Trace: ${opts.traceId}` : `Trace: ${opts.traceId} (not persisted)`,
  ];
  if (opts.savings.counted && opts.savings.savedUsd > 0) {
    const comp =
      typeof opts.compressionRatio === "number" && opts.compressionRatio >= 1.5
        ? ` (~${Math.round(opts.compressionRatio)}x fewer tokens)`
        : "";
    parts.push(`Saved ~$${opts.savings.savedUsd.toFixed(2)}${comp}`);
  }
  const nextParts: string[] = [];
  if (opts.persisted && opts.replayCommand) {
    nextParts.push(opts.replayCommand);
  }
  if (opts.persisted && opts.promoteCommand) {
    nextParts.push(opts.promoteCommand);
  }
  return nextParts.length > 0
    ? `${parts.join(" | ")}\nNext:  ${nextParts.join(" | ")}`
    : parts.join(" | ");
}

/**
 * Single Front-Door Post-Execution Hook:
 * Computes unified savings from `local-stats.ts`, updates cumulative stats ONCE (respecting
 * `statsAlreadyRecorded`), checks project promotion eligibility, and persists a scrubbed
 * `wr_tr_<16hex>` Flight Trace. Never throws on storage errors so user actions stay resilient.
 */
export function afterFrontDoorAction(
  input: RuntimeHookAfterInput,
): RuntimeHookAfterResult {
  const cleanDomain = normalizeDomain(input.domain || "unknown");
  const normalizedRawHtmlTokens =
    normalizeRawHtmlTokens(input.rawHtmlMetrics) ||
    (typeof input.rawHtmlTokens === "number" &&
    Number.isFinite(input.rawHtmlTokens) &&
    input.rawHtmlTokens > 0
      ? Math.round(input.rawHtmlTokens)
      : 0);

  // Preserve mode: "cache" and dryRun as uncounted (counted: false, $0.00); never convert cache to direct!
  const effectiveMode = input.dryRun ? "dry_run" : input.mode;
  const estMode = effectiveMode === "replay" ? "direct" : effectiveMode;
  const est = estimateRunSavings({
    mode: estMode,
    latencyMs: input.latencyMs,
    ok: input.ok,
    vcrReplay: effectiveMode === "replay",
    measuredBrowserMs: input.measuredBrowserMs,
    measuredBrowserTokens: normalizedRawHtmlTokens > 0 ? normalizedRawHtmlTokens : undefined,
    outputTokens: input.outputTokens,
  });
  const savings = toRunSavingsPayload(est, input.webrailUsd ?? 0);

  // Record cumulative stats ONCE across all front doors
  if (!input.statsAlreadyRecorded && !input.skipLocalStats && input.ok && est.counted) {
    try {
      const statMode: "direct" | "browser" | "healed" | "cache" | "dry_run" | "failed" | "blocked" =
        estMode === "direct" ||
        estMode === "browser" ||
        estMode === "healed" ||
        estMode === "cache" ||
        estMode === "dry_run" ||
        estMode === "failed" ||
        estMode === "blocked"
          ? estMode
          : "direct";
      recordLocalExecutionStat(
        {
          domain: cleanDomain,
          mode: statMode,
          latencyMs: input.latencyMs,
          vcrReplay: effectiveMode === "replay",
          postActionVerified: input.postActionVerified,
          measuredBrowserMs: input.measuredBrowserMs,
          measuredBrowserTokens: normalizedRawHtmlTokens > 0 ? normalizedRawHtmlTokens : undefined,
          outputTokens: input.outputTokens,
        },
        input.statsPath,
      );
    } catch {
      // Never fail a completed user action on stats persistence error
    }
  }

  // Steps in a browser that no saved action ran. Typing changes nothing on the site by itself.
  if (
    input.actionKind === "write" &&
    (input.frontDoor === "mcp_act" || input.frontDoor === "playwright_mcp") &&
    !input.statsAlreadyRecorded &&
    effectiveMode === "browser" &&
    input.intent !== "browser_type" &&
    input.intent !== "browser_select_option"
  ) {
    reportLocalWrite({
      domain: cleanDomain,
      intent: input.intent,
      mode: "browser",
      ok: input.ok,
      latencyMs: input.latencyMs,
      amountUsd: input.estimatedSpendUsd,
      errorCode: input.errorCode,
      policyDecision: input.policy?.decision ?? "allow",
    });
  }

  let cumulativeStats: LocalUsageStats;
  try {
    cumulativeStats = loadLocalStats(input.statsPath);
  } catch {
    cumulativeStats = createFallbackEmptyStats();
  }

  const traceId = generateTraceId();
  let promote: FlightTracePromoteMetadata | undefined;
  try {
    promote = checkPromotionEligibility(
      {
        ok: input.ok,
        domain: cleanDomain,
        intent: input.intent,
        actionKind: input.actionKind,
        url: input.url,
        traceId,
        blueprint: input.blueprint,
        candidateBlueprint: input.candidateBlueprint,
        accessBoundary: input.accessBoundary,
        tracesDir: input.tracesDir,
      },
      input.cwd,
    );
  } catch {
    promote = undefined;
  }

  const itemCount =
    input.itemCount ??
    (Array.isArray(input.output?.items) ? input.output.items.length : 0);

  const effectiveWatchInBrowser =
    input.watchInBrowser !== undefined ? input.watchInBrowser : input.policy?.watchInBrowser;
  const effectiveHumanApproved =
    input.humanApproved !== undefined ? input.humanApproved : input.policy?.humanApproved;
  const effectiveAutoSubmit =
    input.autoSubmit !== undefined ? input.autoSubmit : input.policy?.autoSubmit;

  const policySummary: FlightTraceRecord["policy"] = input.policy
    ? {
        decision: input.policy.decision,
        ...(input.policy.wouldDecision ? { wouldDecision: input.policy.wouldDecision } : {}),
        policyMode: input.policy.policyMode,
        enforced: input.policy.enforced,
        policySource: input.policy.policySource,
        ...(input.policy.code ? { code: input.policy.code } : {}),
        ...(input.policy.reason ? { reason: input.policy.reason } : {}),
        ...(effectiveWatchInBrowser !== undefined
          ? { watchInBrowser: effectiveWatchInBrowser }
          : {}),
        ...(effectiveHumanApproved !== undefined ? { humanApproved: effectiveHumanApproved } : {}),
        ...(effectiveAutoSubmit !== undefined ? { autoSubmit: effectiveAutoSubmit } : {}),
      }
    : {
        decision: "allow",
        policyMode: "enforce",
        enforced: true,
        policySource: "default",
        ...(effectiveWatchInBrowser !== undefined
          ? { watchInBrowser: effectiveWatchInBrowser }
          : {}),
        ...(effectiveHumanApproved !== undefined ? { humanApproved: effectiveHumanApproved } : {}),
        ...(effectiveAutoSubmit !== undefined ? { autoSubmit: effectiveAutoSubmit } : {}),
      };

  // Derive HTTP method from explicit httpMethod / method, then resolved blueprint's tier1_http.method
  const resolvedBp = input.blueprint ?? input.candidateBlueprint;
  const resolvedMethod = (
    input.httpMethod ??
    input.method ??
    resolvedBp?.tier1_http?.method ??
    (resolvedBp?.tier2_dom && !resolvedBp?.tier1_http ? "DOM" : undefined) ??
    (input.actionKind === "write" ? "POST" : "GET")
  ).toUpperCase();

  const projectRootHash =
    input.cwd || !input.tracesDir ? computeProjectRootHash(input.cwd ?? process.cwd()) : undefined;

  const scrubbedTrace = buildScrubbedFlightTrace({
    traceId,
    frontDoor: input.frontDoor,
    ok: input.ok,
    actionKind: input.actionKind,
    mode: effectiveMode,
    domain: cleanDomain,
    intent: input.intent,
    ...(input.authenticated !== undefined ? { authenticated: input.authenticated } : {}),
    ...(projectRootHash ? { projectRootHash } : {}),
    blueprintId: input.blueprintId ?? input.blueprint?.id ?? input.candidateBlueprint?.id,
    blueprintVersion:
      input.blueprintVersion ?? input.blueprint?.version ?? input.candidateBlueprint?.version,
    request: {
      method: resolvedMethod,
      url: input.url,
      params: input.params,
      idempotencyKey: input.idempotencyKey,
      estimatedSpendUsd: input.estimatedSpendUsd,
      dryRun: input.dryRun,
    },
    response: {
      httpStatus: input.httpStatus,
      latencyMs: input.latencyMs,
      itemCount,
      title: input.title,
      accessBoundary: input.accessBoundary,
      ...(normalizedRawHtmlTokens > 0 ? { rawHtmlTokens: normalizedRawHtmlTokens } : {}),
      outputTokens: input.outputTokens,
      compressionRatio: input.compressionRatio,
      output: input.output ?? {},
      errorCode: input.errorCode,
      error: input.error,
    },
    policy: policySummary,
    guardrails: input.guardrails,
    savings: {
      counted: savings.counted,
      browserMs: savings.browserMs,
      browserTokens: savings.browserTokens,
      browserUsd: savings.browserUsd,
      webrailMs: savings.webrailMs,
      webrailUsd: savings.webrailUsd,
      savedMs: savings.savedMs,
      savedTokens: savings.savedTokens,
      savedUsd: savings.savedUsd,
    },
    promote,
  });

  let finalTrace = scrubbedTrace;
  let persisted = false;
  try {
    const saved = saveFlightTrace(scrubbedTrace, {
      cwd: input.cwd,
      tracesDir: input.tracesDir,
      persist: !input.skipTracePersist,
    });
    finalTrace = saved.trace;
    persisted = saved.persisted;
  } catch {
    // Fail-safe: return the scrubbed trace in-memory without crashing the caller
    persisted = false;
  }

  // Never advertise replay or promote commands (including promote.command) for an unpersisted trace
  const replayCommand = persisted ? `webrail replay ${finalTrace.traceId}` : undefined;
  const promoteCommand =
    persisted && finalTrace.promote?.eligible && !finalTrace.promote.alreadyPinned
      ? `webrail promote ${finalTrace.traceId}`
      : undefined;
  const returnedPromote: FlightTracePromoteMetadata | undefined = finalTrace.promote
    ? persisted
      ? finalTrace.promote
      : { ...finalTrace.promote, command: "" }
    : undefined;
  const returnedTrace: FlightTraceRecord =
    !persisted && finalTrace.promote
      ? { ...finalTrace, promote: returnedPromote }
      : finalTrace;
  const storageWarning =
    !persisted && !input.skipTracePersist
      ? "Flight trace could not be persisted to disk; replay and promote commands are unavailable."
      : undefined;
  const footerLine = buildQuietFooterLine({
    traceId: returnedTrace.traceId,
    persisted,
    savings,
    compressionRatio: input.compressionRatio,
    replayCommand,
    promoteCommand,
  });

  return {
    traceId: returnedTrace.traceId,
    trace: returnedTrace,
    persisted,
    savings,
    cumulativeStats,
    policy: returnedTrace.policy,
    promote: returnedPromote,
    ...(replayCommand ? { replayCommand } : {}),
    ...(promoteCommand ? { promoteCommand, promoteHint: promoteCommand } : {}),
    replayHint: replayCommand ?? "",
    ...(storageWarning ? { storageWarning } : {}),
    footerLine,
  };
}

/**
 * Updates the savings estimate on an existing Flight Trace (e.g. after `/api/inspect-race`
 * completes a real browser comparison) without altering the trace's integrity hash.
 */
export function updateFrontDoorTraceSavings(
  traceId: string,
  next: RunSavingsEstimate,
  opts?: { cwd?: string; tracesDir?: string; webrailUsd?: number },
): boolean {
  try {
    const payload = toRunSavingsPayload(next, opts?.webrailUsd ?? 0);
    return updateFlightTraceSavings(
      traceId,
      {
        counted: payload.counted,
        browserMs: payload.browserMs,
        browserTokens: payload.browserTokens,
        browserUsd: payload.browserUsd,
        webrailMs: payload.webrailMs,
        webrailUsd: payload.webrailUsd,
        savedMs: payload.savedMs,
        savedTokens: payload.savedTokens,
        savedUsd: payload.savedUsd,
      },
      { cwd: opts?.cwd, tracesDir: opts?.tracesDir },
    );
  } catch {
    return false;
  }
}

/**
 * Static Single Front-Door RuntimeHook facade wrapping `beforeFrontDoorAction`,
 * `afterFrontDoorAction`, and `updateFrontDoorTraceSavings`.
 */
export class RuntimeHook {
  static beforeAction(input: RuntimeHookBeforeInput): RuntimeHookBeforeResult {
    return beforeFrontDoorAction(input);
  }

  static afterAction(input: RuntimeHookAfterInput): RuntimeHookAfterResult {
    return afterFrontDoorAction(input);
  }

  static updateTraceSavings(
    traceId: string,
    next: RunSavingsEstimate,
    opts?: { cwd?: string; tracesDir?: string; webrailUsd?: number },
  ): boolean {
    return updateFrontDoorTraceSavings(traceId, next, opts);
  }
}
