import type { ActionBotReport } from "../compiler/action-bot.js";
import { createPolicyUrlChecker, loadActivePolicy } from "../policy/policy-engine.js";
import { sanitizeBlueprint, type Blueprint } from "../schema/blueprint.js";
import { isLocalhostAllowedByEnv } from "./net-guard.js";
import { fetchPageState, type PageStateFetchResult } from "./page-state.js";
import { normalizeUserInputUrl } from "./public-fetch.js";
import type { TraceTarget } from "./recorded-run.js";
import { RuntimeHook } from "./runtime-hook.js";
import { assertNetworkAllowed } from "./safety-policy.js";

interface ReadScope {
  allowLocalhost?: boolean;
  offline?: boolean;
  /** Project folder whose webrail.policy.json applies (defaults to the current one). */
  cwd?: string;
  policyPath?: string;
}

export interface ReadPageOptions extends ReadScope {
  /** 500-20000 ms (default 8000). */
  timeoutMs?: number;
  maxItems?: number;
  maxMainTextChars?: number;
  includeRawApiData?: boolean;
}

export interface ScanSiteOptions extends ReadScope {
  /** 1500-15000 ms for the whole scan (default 5500). */
  timeoutMs?: number;
  /** Scripts to search for API endpoints, 0-8 (default 5). */
  maxScripts?: number;
  /** Try each candidate action once. */
  verifyCandidates?: boolean;
}

/** Same data as `webrail page-state --json`. `pageState` can be present on failure, for example on a 404. */
export type ReadPageResult =
  | ({ ok: true; traceId?: string } & PageStateFetchResult)
  | ({ ok: false; errorCode: string; error: string; traceId?: string } & Partial<PageStateFetchResult>);

/** Same data as `webrail scan --json`. */
export type ScanSiteResult = ActionBotReport & { traceId?: string };

function readErrorCode(msg: string): string {
  const named = msg.match(
    /\b(POLICY_[A-Z0-9_]+|OFFLINE_BLOCKED|SSRF_BLOCKED|INVALID_URL|HTTP_TIMEOUT)\b/,
  )?.[1];
  if (named) return named;
  if (/^BODY_TOO_LARGE:/i.test(msg)) return "DOWNLOAD_TOO_LARGE";
  return /timed?\s*out/i.test(msg) ? "HTTP_TIMEOUT" : "FETCH_FAILED";
}

function openRead(target: TraceTarget, intent: string, rawUrl: string, opts: ReadScope) {
  const allowLocalhost = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
  const url = normalizeUserInputUrl(rawUrl, { allowLocalhost });
  assertNetworkAllowed(`${intent} ${url}`, opts.offline);
  const cwd = opts.cwd ?? target.cwd ?? process.cwd();
  const common = {
    frontDoor: target.frontDoor,
    intent,
    actionKind: "read" as const,
    method: "GET",
    cwd,
    tracesDir: target.tracesDir,
    skipTracePersist: target.persist === false,
  };
  const before = RuntimeHook.beforeAction({
    ...common,
    domain: new URL(url).hostname,
    url,
    policyPath: opts.policyPath,
  });
  const policy = before.allowed ? loadActivePolicy({ cwd, policyPath: opts.policyPath }) : null;
  return { url, allowLocalhost, common, before, policyCheck: policy ? createPolicyUrlChecker(policy) : undefined };
}

/** Reads a public page over HTTP, within the project policy and robots.txt, and leaves a trace. */
export async function readPage(
  target: TraceTarget,
  rawUrl: string,
  opts: ReadPageOptions = {},
): Promise<ReadPageResult> {
  try {
    const { url, allowLocalhost, common, before, policyCheck } = openRead(target, "read_page", rawUrl, opts);
    if (!before.allowed) {
      return {
        ok: false,
        errorCode: before.errorCode ?? "POLICY_DENIED",
        error: before.error ?? "Blocked by webrail.policy.json.",
        ...(before.blockedTracePersisted ? { traceId: before.blockedTrace?.traceId } : {}),
      };
    }
    const res = await fetchPageState(url, {
      respectRobots: true,
      timeoutMs: opts.timeoutMs ?? 8000,
      allowLocalhost,
      offline: opts.offline,
      coalesce: !policyCheck,
      policyCheck,
      maxMainTextChars: opts.maxMainTextChars,
      includeRawApiData: opts.includeRawApiData,
      ...(opts.maxItems !== undefined ? { limits: { maxItems: opts.maxItems } } : {}),
    });
    const ps = res.pageState;
    const wasRead = ps.accessBoundary === "public_ok";
    // A page that needs scripts was still fetched; `pageState.needsBrowser` says what is missing.
    const failure =
      wasRead || ps.accessBoundary === "spa_shell"
        ? null
        : {
            errorCode: ps.accessBoundary.toUpperCase(),
            error: ps.blocked?.reason ?? ps.needsBrowserReason ?? `HTTP ${ps.status}`,
          };
    const hook = RuntimeHook.afterAction({
      ...common,
      authenticated: false,
      ok: wasRead,
      mode: wasRead ? "direct" : "failed",
      domain: new URL(ps.finalUrl || url).hostname,
      url: ps.finalUrl || url,
      httpStatus: ps.status,
      latencyMs: res.httpLatencyMs,
      itemCount: ps.items.length,
      title: ps.title || undefined,
      accessBoundary: ps.accessBoundary,
      rawHtmlMetrics: ps.metrics,
      outputTokens: ps.metrics.pageStateEstimatedTokens,
      compressionRatio: ps.metrics.compressionRatio,
      output: {
        title: ps.title,
        pageType: ps.pageType,
        items: ps.items.slice(0, 20),
        headings: ps.headings.slice(0, 12),
        formsCount: ps.forms.length,
        tablesCount: ps.tables.length,
      },
      ...failure,
      policy: before.policy,
      guardrails: { robotsTxt: ps.accessBoundary === "robots_disallowed" ? "disallowed" : "allowed" },
    });
    const traceId = hook.persisted ? { traceId: hook.traceId } : {};
    return failure ? { ok: false, ...failure, ...res, ...traceId } : { ok: true, ...res, ...traceId };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    return { ok: false, errorCode: readErrorCode(error), error };
  }
}

function failedScan(url: string, errorCode: string, error: string, traceId?: string): ScanSiteResult {
  return {
    ok: false,
    url,
    errorCode,
    error,
    platforms: [],
    forms: [],
    jsonLdActions: [],
    feedsAndSpecs: [],
    jsEndpoints: [],
    candidateBlueprints: [],
    rejectedCandidates: [],
    ...(traceId ? { traceId } : {}),
  };
}

/** Finds forms, feeds, and possible actions on a public page over HTTP, and leaves a trace. */
export async function scanSite(
  target: TraceTarget,
  rawUrl: string,
  opts: ScanSiteOptions = {},
): Promise<ScanSiteResult> {
  try {
    const { url, allowLocalhost, common, before, policyCheck } = openRead(target, "scan_site", rawUrl, opts);
    if (!before.allowed) {
      return failedScan(
        url,
        before.errorCode ?? "POLICY_DENIED",
        before.error ?? "Blocked by webrail.policy.json.",
        before.blockedTracePersisted ? before.blockedTrace?.traceId : undefined,
      );
    }
    const { buildExecutableBlueprintFromCandidate, runStaticActionBot } = await import("../compiler/action-bot.js");
    const report = await runStaticActionBot({
      url,
      maxScripts: opts.maxScripts,
      verifyCandidates: Boolean(opts.verifyCandidates),
      totalTimeoutMs: opts.timeoutMs,
      allowLocalhost,
      offline: opts.offline,
      policyCheck,
    });
    const top =
      report.candidateBlueprints.find((c) => c.lifecycle === "verified") ??
      report.candidateBlueprints.find((c) => c.lifecycle === "validated");
    let candidateBlueprint: Blueprint | undefined;
    try {
      candidateBlueprint =
        top && sanitizeBlueprint(top.executableBlueprint ?? buildExecutableBlueprintFromCandidate(top.blueprint));
    } catch {
      // A candidate that is not a valid action cannot be promoted from this trace.
    }
    const finalUrl = report.finalUrl ?? report.url;
    const errorCode =
      report.errorCode ??
      (report.ok
        ? undefined
        : report.blockedByRobots
          ? "ROBOTS_DISALLOWED"
          : (report.blocked?.kind.toUpperCase() ?? "SCAN_FAILED"));
    const error = report.error ?? report.blocked?.reason ?? report.robotsReason;
    const hook = RuntimeHook.afterAction({
      ...common,
      authenticated: false,
      ok: report.ok,
      mode: report.ok ? "direct" : "failed",
      domain: URL.canParse(finalUrl) ? new URL(finalUrl).hostname : new URL(url).hostname,
      url: finalUrl,
      candidateBlueprint,
      httpStatus: report.status,
      latencyMs: report.telemetry?.totalMs ?? 0,
      itemCount: report.candidateBlueprints.length,
      accessBoundary: report.ok
        ? "public_ok"
        : report.blockedByRobots
          ? "robots_disallowed"
          : report.blocked?.kind,
      output: {
        platforms: report.platforms,
        formsCount: report.forms.length,
        candidateBlueprintIds: report.candidateBlueprints.map((c) => c.blueprint.id),
      },
      errorCode,
      error,
      policy: before.policy,
      guardrails: { robotsTxt: report.blockedByRobots ? "disallowed" : "allowed" },
    });
    return {
      ...report,
      ...(report.ok ? {} : { errorCode, error }),
      ...(hook.persisted ? { traceId: hook.traceId } : {}),
    };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    return failedScan(rawUrl, readErrorCode(error), error);
  }
}
