import type { Page } from "playwright";
import { resolveProjectToolByDomainOrName } from "../lockfile/promoter.js";
import { extractSafeSpendUsd } from "../policy/policy-engine.js";
import { normalizeDomain, type BlueprintRegistry } from "../registry/store.js";
import type { Blueprint } from "../schema/blueprint.js";
import type { DownloadedFile } from "./binary-download.js";
import type { ParamsMap } from "./extractor.js";
import type { FlightTraceRecord, FrontDoorKind } from "./flight-recorder.js";
import type { RunOptions, RunResult, ShowBrowserRunOptions, WebRailRunner } from "./runner.js";
import { RuntimeHook } from "./runtime-hook.js";
import {
  isEffectiveWriteBlueprint,
  isWriteIntentName,
  normalizeBlueprintProvidedParams,
} from "./safety-policy.js";
import { resolveVcrMode } from "./vcr.js";

/** Where runs that build no response of their own leave their trace. */
export interface TraceTarget {
  frontDoor: FrontDoorKind;
  /** Project folder whose policy applies, unless the run names another. Defaults to the current one. */
  cwd?: string;
  tracesDir?: string;
  /** `false` checks the policy without writing traces. */
  persist?: boolean;
}

function traceMode(res: RunResult): FlightTraceRecord["mode"] {
  if (res.dryRun) return "dry_run";
  if (!res.ok) return "failed";
  if (res.fromCache || res.idempotentReplay) return "cache";
  return res.fromVcrReplay ? "replay" : res.mode;
}

/**
 * Checks the project policy, runs an action, and leaves a trace of it. `runner.run` counts the
 * savings itself, so the trace must not count them again.
 */
export async function recordRun(
  target: TraceTarget,
  registry: BlueprintRegistry,
  domain: string,
  intent: string,
  params: ParamsMap,
  opts: RunOptions & ShowBrowserRunOptions,
  run: () => Promise<RunResult>,
): Promise<RunResult> {
  const cwd = opts.cwd ?? target.cwd ?? process.cwd();
  const findAction = (): Blueprint | undefined =>
    (opts.tenantScope || opts.disableProjectOverlay
      ? undefined
      : resolveProjectToolByDomainOrName(domain, intent, cwd)?.blueprint) ??
    registry.get(domain, intent, { orgId: opts.tenantScope });

  const action = findAction();
  const sentParams = action
    ? normalizeBlueprintProvidedParams(action, params, {
        limit: opts.limit,
        limitIsDisplayOnly: opts.limitIsDisplayOnly,
      })
    : params;
  const isWrite = action ? isEffectiveWriteBlueprint(action, sentParams) : isWriteIntentName(intent);
  const common = {
    frontDoor: target.frontDoor,
    domain: action?.domain ?? domain,
    intent: action?.intent ?? intent,
    params: sentParams,
    estimatedSpendUsd:
      opts.estimatedSpendUsd ?? (isWrite ? extractSafeSpendUsd(sentParams, action?.inputs) : undefined),
    idempotencyKey: opts.idempotencyKey,
    dryRun: opts.dryRun,
    humanApproved: opts.humanApproved,
    watchInBrowser: opts.watchInBrowser ?? opts.showBrowser,
    autoSubmit: opts.autoSubmit,
    cwd,
    tracesDir: target.tracesDir,
    skipTracePersist: target.persist === false,
  };
  const before = RuntimeHook.beforeAction({
    ...common,
    actionKind: isWrite ? "write" : "read",
    method: action?.tier1_http?.method,
    policyPath: opts.policyPath,
    // A recorded fixture reaches no site, so the runner does not apply the policy to it either.
    skipPolicy: opts.skipPolicy || resolveVcrMode(opts.vcrMode) === "replay",
  });
  if (!before.allowed) {
    return {
      ok: false,
      blueprintId: action?.id ?? `${normalizeDomain(domain) || domain}/${intent}`,
      version: action?.version ?? 0,
      actionKind: isWrite ? "write" : "read",
      mode: opts.showBrowser ? "browser" : "direct",
      healed: false,
      latencyMs: 0,
      llmTokensUsed: 0,
      estimatedCostUsd: 0,
      items: [],
      errorCode: before.errorCode ?? "POLICY_DENIED",
      error: before.error ?? "Action blocked by webrail.policy.json.",
      remoteRequestSent: false,
      ...(before.blockedTracePersisted ? { traceId: before.blockedTrace?.traceId } : {}),
    };
  }

  const res = await run();
  const ranAction = action ?? findAction();
  const hook = RuntimeHook.afterAction({
    ...common,
    ok: res.ok,
    actionKind: res.actionKind,
    mode: traceMode(res),
    authenticated: res.authenticated,
    blueprintId: res.blueprintId,
    blueprintVersion: res.version,
    blueprint: ranAction,
    httpMethod: ranAction?.tier1_http?.method,
    latencyMs: res.latencyMs,
    webrailUsd: res.estimatedCostUsd,
    itemCount: res.items.length,
    output: {
      items: res.items.slice(0, 20),
      ...(res.checkoutHandoffUrl ? { checkoutHandoffUrl: res.checkoutHandoffUrl } : {}),
    },
    errorCode: res.errorCode,
    error: res.error,
    policy: before.policy,
    guardrails: {
      zeroPci: res.errorCode === "ZERO_PCI_BLOCKED" ? "blocked" : "pass",
      ssrf: res.errorCode === "SSRF_BLOCKED" ? "blocked" : "pass",
    },
    postActionVerified: res.postActionVerified,
    statsAlreadyRecorded: true,
  });
  return hook.persisted ? { ...res, traceId: hook.traceId } : res;
}

/** The same runner, except that every run it starts goes through `recordRun`. */
export function recordingRunner(
  runner: WebRailRunner,
  registry: BlueprintRegistry,
  target: TraceTarget,
): WebRailRunner {
  const run: WebRailRunner["run"] = (domain, intent, params = {}, opts = {}) =>
    recordRun(target, registry, domain, intent, params, opts, () => runner.run(domain, intent, params, opts));
  const runInTabBrowser: WebRailRunner["runInTabBrowser"] = (page: Page, domain, intent, params = {}, opts = {}) =>
    recordRun(target, registry, domain, intent, params, opts, () =>
      runner.runInTabBrowser(page, domain, intent, params, opts),
    );
  return new Proxy(runner, {
    get(base, key) {
      if (key === "run") return run;
      if (key === "runInTabBrowser") return runInTabBrowser;
      const value: unknown = Reflect.get(base, key);
      return typeof value === "function" ? value.bind(base) : value;
    },
  });
}

interface DownloadOutcome {
  ok: boolean;
  mode: "direct" | "browser";
  latencyMs: number;
  download?: DownloadedFile;
  errorCode?: string;
  error?: string;
  traceId?: string;
}

/** `recordRun` for file downloads, which have no saved action. */
export async function recordDownload<T extends DownloadOutcome>(
  target: TraceTarget,
  url: string,
  opts: { cwd?: string; policyPath?: string; skipPolicy?: boolean; authenticated?: boolean; mode: T["mode"] },
  run: () => Promise<T>,
): Promise<T | DownloadOutcome> {
  const hostOf = (raw: string) => (URL.canParse(raw) ? new URL(raw).hostname : raw);
  const common = {
    frontDoor: target.frontDoor,
    intent: "download_file",
    actionKind: "read" as const,
    method: "GET",
    cwd: opts.cwd ?? target.cwd ?? process.cwd(),
    tracesDir: target.tracesDir,
    skipTracePersist: target.persist === false,
  };
  const before = RuntimeHook.beforeAction({
    ...common,
    domain: hostOf(url),
    url,
    policyPath: opts.policyPath,
    skipPolicy: opts.skipPolicy,
  });
  if (!before.allowed) {
    return {
      ok: false,
      mode: opts.mode,
      latencyMs: 0,
      errorCode: before.errorCode ?? "POLICY_DENIED",
      error: before.error ?? "Download blocked by webrail.policy.json.",
      ...(before.blockedTracePersisted ? { traceId: before.blockedTrace?.traceId } : {}),
    };
  }
  const res = await run();
  const finalUrl = res.download?.url || url;
  const hook = RuntimeHook.afterAction({
    ...common,
    ok: res.ok,
    mode: res.ok ? res.mode : "failed",
    domain: hostOf(finalUrl),
    url: finalUrl,
    authenticated: opts.authenticated,
    latencyMs: res.latencyMs,
    itemCount: res.ok ? 1 : 0,
    output: res.download ? { download: res.download } : undefined,
    errorCode: res.errorCode,
    error: res.error,
    policy: before.policy,
  });
  return hook.persisted ? { ...res, traceId: hook.traceId } : res;
}
