import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { createCanonicalNamespaces, MAX_FANOUT_DOMAINS } from "../canonical/interfaces.js";
import type { FrontDoorKind } from "../engine/flight-recorder.js";
import { recordRun } from "../engine/recorded-run.js";
import type { RunOptions, RunResult, WebRailRunner } from "../engine/runner.js";
import { RuntimeHook, type RuntimeHookBeforeResult } from "../engine/runtime-hook.js";
import { isEffectiveWriteBlueprint } from "../engine/safety-policy.js";
import { evaluatePolicy, loadActivePolicy } from "../policy/policy-engine.js";
import { normalizeDomain, type BlueprintRegistry } from "../registry/store.js";
import type { Blueprint } from "../schema/blueprint.js";

export type FanoutTarget =
  | { ok: true; targetBp?: Blueprint; activeRunner: WebRailRunner }
  | { ok: false; blueprintId: string; errorCode: string; error: string };

export interface FanoutToolOptions {
  /** Asked for on the first call, so that starting a server does not read every saved action. */
  registry: () => BlueprintRegistry;
  runner: () => WebRailRunner;
  /** Finds the action and the runner for one site. */
  resolveTarget: (domain: string, intent: string) => Promise<FanoutTarget> | FanoutTarget;
  connectCatalog: () => Promise<void>;
  offline: () => boolean;
  /** Project policy and traces of a local server. Leave out on a shared server, which has neither. */
  local?: {
    frontDoor: FrontDoorKind;
    projectDir: string;
    tracesDir?: string;
    policyChecker: () => RunOptions["policyCheck"];
    denied: (
      before: RuntimeHookBeforeResult,
      extra: Record<string, unknown>,
    ) => { isError: boolean; content: Array<{ type: "text"; text: string }> };
  };
  /** Set to false when missing actions must not be fetched from the catalog. */
  pullFromCatalog?: boolean;
  allowPrivate?: boolean;
  tenantScope?: string;
  /** Plan limit on the number of sites in one call. */
  maxDomains?: number;
  writeBlockedCode?: string;
  /** Starts a read once there is room for it. For shared servers. */
  admitRead?: <T>(read: () => Promise<T>) => Promise<T>;
  /** Set when the server also has webrail_discover, to say that it is not needed first. */
  hasDiscoverTool?: boolean;
}

function failedRun(blueprintId: string, errorCode: string, error: string): RunResult {
  return {
    ok: false,
    blueprintId,
    version: 0,
    actionKind: "read",
    mode: "direct",
    healed: false,
    latencyMs: 0,
    llmTokensUsed: 0,
    estimatedCostUsd: 0,
    items: [],
    errorCode,
    error,
  };
}

/** The answer to a run that the shared server did not start. Any other error goes on. */
export function notStarted(blueprintId: string, err: unknown): RunResult {
  // By name: the gate belongs to the shared server and is not part of the npm package.
  const code = { ServerBusyError: "SERVER_BUSY", CallerGoneError: "CALLER_GONE" }[(err as Error | undefined)?.name ?? ""];
  if (code) return { ...failedRun(blueprintId, code, (err as Error).message), remoteRequestSent: false };
  throw err;
}

function createFanout(opts: FanoutToolOptions) {
  const { local } = opts;
  const registry = opts.registry();
  const baseRunner = opts.runner();
  const visibleRegistry = Object.create(registry) as BlueprintRegistry;
  visibleRegistry.list = (filter) => {
    const actions = registry
      .list(filter)
      .filter((bp) => (opts.allowPrivate !== false || bp.visibility !== "private") && !isEffectiveWriteBlueprint(bp));
    const policy = local ? loadActivePolicy({ cwd: local.projectDir }) : null;
    return policy
      ? actions.filter((bp) => evaluatePolicy(policy, { domain: bp.domain, actionKind: "read" }).allowed)
      : actions;
  };

  const runner = Object.create(baseRunner) as WebRailRunner;
  runner.ensureBlueprint = async (domain, intent) =>
    opts.pullFromCatalog === false ? null : baseRunner.ensureBlueprint(domain, intent);
  runner.run = async (domain, intent, params = {}, runOpts = {}) => {
    const target = await opts.resolveTarget(domain, intent);
    if (!target.ok) return failedRun(target.blueprintId, target.errorCode, target.error);
    const { targetBp, activeRunner } = target;
    if (targetBp && isEffectiveWriteBlueprint(targetBp, params)) {
      return {
        ...failedRun(
          targetBp.id,
          opts.writeBlockedCode ?? "FANOUT_WRITE_BLOCKED",
          "webrail_fanout is strictly read-only; write blueprints must execute via webrail_run with approval and idempotency checks.",
        ),
        version: targetBp.version,
        actionKind: targetBp.actionKind,
      };
    }
    const run = () => activeRunner.run(domain, intent, params, runOpts);
    if (opts.admitRead) return opts.admitRead(run).catch((err: unknown) => notStarted(`${domain}/${intent}`, err));
    if (!local) return run();
    const traces = { frontDoor: local.frontDoor, cwd: local.projectDir, tracesDir: local.tracesDir };
    return recordRun(traces, registry, domain, intent, params, runOpts, run);
  };

  /** Says no before any request when the policy forbids a named site, or every site. */
  const checkPolicy = (intent: string, query: string, category: string, domains: string[] | undefined) => {
    if (!local) return null;
    const check = (domain: string) =>
      RuntimeHook.beforeAction({
        frontDoor: local.frontDoor,
        domain,
        intent,
        actionKind: "read",
        params: { query },
        cwd: local.projectDir,
        tracesDir: local.tracesDir,
      });
    if (domains?.length) {
      for (const domain of domains) {
        const before = check(domain);
        if (!before.allowed) return local.denied(before, { category, domain });
      }
      return null;
    }
    let anyAllowed = true;
    try {
      if (loadActivePolicy({ cwd: local.projectDir })) anyAllowed = visibleRegistry.list({ intent }).length > 0;
    } catch {
      // Missing or invalid policy file: nothing is allowed, and the check below says why.
      anyAllowed = false;
    }
    if (anyAllowed) return null;
    const before = check(registry.list({ intent })[0]?.domain ?? "example.com");
    return before.allowed ? null : local.denied(before, { category });
  };
  return { ...createCanonicalNamespaces(visibleRegistry, runner), checkPolicy };
}

/** Adds `webrail_fanout`: one read on many stores or job boards at the same time. */
export function registerFanoutTool(server: McpServer, opts: FanoutToolOptions): void {
  const { local, maxDomains } = opts;
  let fanout: ReturnType<typeof createFanout> | undefined;

  server.tool(
    "webrail_fanout",
    `CALL THIS FIRST${opts.hasDiscoverTool ? " (skip webrail_discover)" : ""} for any multi-site shopping or job comparison. Queries multiple stores or company job boards (e.g. ridge.com, amazon.com, anthropic.com, vercel.com, linear.app) in parallel in ONE fast call and returns prices, inStock, handles, and jobIds ready for follow-up webrail_run calls (list_variants -> add_to_cart, or get_job_details).`,
    {
      category: z
        .enum(["commerce", "jobs"])
        .describe("Canonical multi-domain category to query in parallel"),
      query: z.string().max(300).describe("Search query, e.g. 'wallet' or 'engineer'"),
      domains: z
        .array(z.string().max(253))
        .max(MAX_FANOUT_DOMAINS)
        .optional()
        .describe(
          `Optional list of up to ${MAX_FANOUT_DOMAINS} domains to fan out across (defaults to fastest direct domains)`,
        ),
      maxPrice: z.number().optional().describe("Optional max price filter (commerce only)"),
      remoteOnly: z.boolean().optional().describe("Optional remote filter (jobs only)"),
      sortBy: z
        .enum(["relevance", "price_asc", "price_desc", "newest", "source_order"])
        .default("relevance")
        .describe("Result ordering (relevance uses BM25-lite IDF + diversity for jobs)"),
      limitPerSite: z.number().int().min(1).max(50).default(5),
      offset: z.number().int().min(0).default(0).describe("Pagination offset per board/result set"),
      budgetMs: z
        .number()
        .int()
        .min(300)
        .max(10000)
        .default(5000)
        .describe("Hard latency cutoff in ms (default 5000; resolves immediately once all sites respond)"),
    },
    {
      title: "Parallel multi-site search",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    async ({ category, query, domains, maxPrice, remoteOnly, sortBy, limitPerSite, offset, budgetMs }) => {
      await opts.connectCatalog();
      const targets = maxDomains ? domains?.slice(0, maxDomains) : domains;
      fanout ??= createFanout(opts);
      const denied = fanout.checkPolicy(
        category === "commerce" ? "search_products" : "list_jobs",
        query,
        category,
        targets,
      );
      if (denied) return denied;
      const policyCheck = local?.policyChecker();
      const runOptions: RunOptions = {
        allowBrowserFallback: false,
        autoHeal: false,
        tenantScope: opts.tenantScope,
        offline: opts.offline(),
        ...(local
          ? { cwd: local.projectDir }
          : { disableProjectOverlay: true, skipLocalStats: true, skipPolicy: true }),
        ...(policyCheck ? { policyCheck } : {}),
      };
      const res =
        category === "commerce"
          ? await fanout.commerce.search({
              query,
              domains: targets,
              maxPrice,
              sortBy: sortBy === "newest" ? "relevance" : sortBy,
              offset,
              limitPerStore: limitPerSite,
              ...(maxDomains ? { maxStores: Math.min(8, maxDomains) } : {}),
              budgetMs,
              runOptions,
            })
          : await fanout.jobs.search({
              query,
              domains: targets,
              remoteOnly,
              sortBy: sortBy === "price_asc" || sortBy === "price_desc" ? "relevance" : sortBy,
              offset,
              limitPerBoard: limitPerSite,
              ...(maxDomains ? { maxBoards: Math.min(10, maxDomains) } : {}),
              budgetMs,
              runOptions,
            });
      return { content: [{ type: "text", text: JSON.stringify(res) }] };
    },
  );
}
