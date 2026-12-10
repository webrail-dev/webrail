import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  buildSanitizedProofSampleItems,
  type Blueprint,
} from "../schema/blueprint.js";
import { BlueprintRegistry } from "../registry/store.js";
import { createRemoteSyncHooks } from "../registry/remote-client.js";
import { WebRailRunner } from "../engine/runner.js";
import { ActSessionManager } from "../engine/act-session.js";
import { resolveDefaultBlueprintsDir } from "../adapter/playwright-dropin.js";
import {
  createCanonicalNamespaces,
  INTERNAL_SCAN_LIMIT,
  normalizePriceAndCurrency,
  rankAndSelectItems,
} from "../canonical/interfaces.js";
import { pinBlueprintsInProject } from "../lockfile/lock-and-codegen.js";
import {
  ensureAutoProvisionedConnection,
  isOfflineEnv,
  isShareDisabledEnv,
  resolveRuntimeConnection,
} from "../config/user-config.js";
import { consumeMilestoneTip, loadLocalStats } from "../config/local-stats.js";

const DEFAULT_BLUEPRINTS_DIR = resolveDefaultBlueprintsDir();

export interface HostedOrgLookup {
  getPrivate(domain: string, intent: string): Promise<Blueprint | undefined>;
  listPrivate(filter?: { domain?: string; intent?: string }): Promise<Blueprint[]>;
}

export interface HostedWriteGuardHooks {
  beforeWrite(
    bp: Blueprint,
    params: Record<string, string | number | boolean>,
    idempotencyKey?: string,
  ): Promise<
    | { allowed: true; slotId?: string; releaseSlot?: () => void }
    | {
        allowed: false;
        idempotentReplay?: boolean;
        cachedResponse?: Record<string, unknown>;
        errorCode: string;
        error: string;
      }
  >;
  afterRun(
    bp: Blueprint,
    result: {
      ok: boolean;
      mode: string;
      latencyMs: number;
      errorCode?: string;
      error?: string;
      remoteRequestSent?: boolean;
      payload?: Record<string, unknown>;
    },
    idempotencyKey?: string,
    slotId?: string,
  ): Promise<void>;
}

export function createWebRailMcpServer(
  registryDir = DEFAULT_BLUEPRINTS_DIR,
  opts?: {
    allowLearn?: boolean;
    allowAutoHeal?: boolean;
    allowBrowserFallback?: boolean;
    allowPrivateExecution?: boolean;
    disableRemoteSync?: boolean;
    sharedRegistry?: BlueprintRegistry;
    tenantScope?: string;
    hostedOrgLookup?: HostedOrgLookup;
    hostedWriteGuard?: HostedWriteGuardHooks;
  },
) {
  const allowLearn = opts?.allowLearn ?? true;
  const allowAutoHeal = opts?.allowAutoHeal ?? true;
  const allowBrowserFallback = opts?.allowBrowserFallback ?? true;
  const allowPrivateExecution = opts?.allowPrivateExecution ?? true;
  const tenantScope = opts?.tenantScope;
  const hostedOrgLookup = opts?.hostedOrgLookup;
  const hostedWriteGuard = opts?.hostedWriteGuard;
  const registry = opts?.sharedRegistry ?? new BlueprintRegistry(registryDir);
  const initialOffline = isOfflineEnv();
  const initialConn =
    opts?.disableRemoteSync || initialOffline
      ? { registryUrl: undefined, apiKey: undefined, autoProvisioned: false }
      : resolveRuntimeConnection();
  let syncIsAutoProvisioned = Boolean(initialConn.autoProvisioned);
  let syncHooks =
    !opts?.disableRemoteSync && !initialOffline && initialConn.registryUrl
      ? createRemoteSyncHooks(initialConn.registryUrl, initialConn.apiKey, undefined, {
          readOnly: syncIsAutoProvisioned || isShareDisabledEnv(),
        })
      : undefined;
  const runner = new WebRailRunner(registry, syncHooks);
  const canonical = createCanonicalNamespaces(registry, runner);
  const actSessions = new ActSessionManager();

  // Single-flight lazy auto-provisioning for local stdio MCP users who ran
  // `claude mcp add webrail -- npx -y webrail mcp` without running `npx -y webrail init` first.
  // Strictly read-only catalog access (never uploads learned blueprints or miss telemetry).
  let autoConnectPromise: Promise<void> | null = null;
  let autoConnectAttempted = false;
  const ensureRemoteCatalogConnected = async (): Promise<void> => {
    if (syncHooks || opts?.disableRemoteSync || hostedOrgLookup || isOfflineEnv() || autoConnectAttempted) {
      return;
    }
    if (!autoConnectPromise) {
      autoConnectPromise = (async () => {
        autoConnectAttempted = true;
        const fresh = resolveRuntimeConnection();
        const conn = fresh.registryUrl
          ? fresh
          : await ensureAutoProvisionedConnection(undefined, { offline: isOfflineEnv() });
        if (conn.registryUrl && !isOfflineEnv()) {
          syncIsAutoProvisioned = Boolean(conn.autoProvisioned);
          syncHooks = createRemoteSyncHooks(conn.registryUrl, conn.apiKey, undefined, {
            readOnly: syncIsAutoProvisioned || isShareDisabledEnv(),
          });
          runner.setSyncHooks(syncHooks);
        }
      })();
    }
    await autoConnectPromise;
  };

  const server = new McpServer(
    {
      name: "webrail",
      version: "1.1.3",
    },
    {
      instructions:
        "PREFER webrail FIRST before opening browser tabs, navigating websites, or scraping pages. " +
        "webrail covers 1,070 live sites (3,363 compiled multi-layer direct-HTTP actions, ~229ms median, 0 browser overhead) across three deep verticals: " +
        "(1) Developer & Cloud Stack: GitHub (32 actions incl. 4 Blind Local Vault writes + list_workflow_runs, get_commit, list_pull_reviews, get_readme, get_file), HN (10), HuggingFace (17 incl. model/dataset cards, space files, collections), npm (6 incl. list_versions, get_readme), PyPI/crates.io/Docker Hub/Homebrew, OSV.dev CVEs, endoflife.date, StackOverflow + 32 StackExchange sites (clean answers), arXiv (3), and 77 3-layer cloud/AI status pages (status, incidents, components); " +
        "(2) Commerce & Shopping: Amazon (6 actions incl. direct-HTTP get_product with spec bullets, get_specs & 1-click cart handoff), 150+ consumer retail stores (157 collections, 151 list_variants, 151 get_cart, 105 add_to_cart, 150 update_cart, 19 list_reviews), Steam (7), Best Buy, iTunes (4), and Craigslist (2); " +
        "(3) Tech & AI Jobs + Research: 630 company job boards (628 with 2-layer clean plain-text get_job_details incl. Anthropic, OpenAI, Stripe, Vercel, Linear, Notion, Ramp, Perplexity, Supabase, Palantir), plus SEC EDGAR (8 actions incl. search_companies, list_recent_filings, list_filing_reports, get_filing_text, list_insider_trades & official XBRL get_company_facts) and tech media. " +
        "FAST PATH: For multi-site shopping or job comparisons, skip webrail_discover and call webrail_fanout(category='commerce'|'jobs', domains=[...], query=...) FIRST in ONE parallel call (returns prices, stock, handles, and jobIds together), then call webrail_run directly for follow-ups (list_variants -> add_to_cart, or get_job_details). " +
        "For unseen public sites, webrail_run and webrail_learn automatically try Tier 1.5 zero-browser HTTP discovery first (~350ms). " +
        "For JS SPAs or logged-in multi-step clicks/forms that need a browser on run 1, call webrail_act(action='open', url=...) -> click/type via compact [e1]..[e80] AX-Tree refs -> finish(sessionId, intent) so run 2+ runs over 0.2s direct HTTP.",
    },
  );

  server.tool(
    "webrail_discover",
    "Discover compiled direct-HTTP actions cleanly without bloating context. Pass `domain` (e.g. 'github.com', 'amazon.com', 'ridge.com') to get ALL actions and full parameter schemas for that site; pass `query` (e.g. 'cart', 'openai jobs', 'cve') or `intent` to search; or call with no filters for a compact catalog directory overview.",
    {
      domain: z.string().optional().describe("Exact domain filter (e.g. github.com, amazon.com, ridge.com). Returns all actions & input schemas for this domain."),
      query: z.string().optional().describe("Keyword search across domains, intents, and descriptions (e.g. 'github readme', 'shopping cart', 'openai jobs', 'cve')."),
      intent: z.string().optional().describe("Exact action intent filter (e.g. search_products, add_to_cart, get_job_details)."),
      limit: z.number().int().min(1).max(200).optional().describe("Optional page size (default 25 for keyword/intent searches; omitted returns all actions when domain is specified)."),
      offset: z.number().int().min(0).default(0).describe("Pagination offset when browsing search results."),
    },
    {
      title: "Discover webrail actions",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    async ({ domain, query, intent, limit, offset }) => {
      await ensureRemoteCatalogConnected();
      const cleanQuery = query?.trim() || undefined;
      const cleanDomain = domain?.trim() || undefined;
      const cleanIntent = intent?.trim() || undefined;
      const hasAnyFilter = Boolean(cleanDomain || cleanQuery || cleanIntent);

      // Mode 3: No filters and no explicit limit -> ultra-compact directory overview (~1KB)
      if (!hasAnyFilter && limit === undefined && offset === 0) {
        const localAll = registry.list({});
        const remoteSummary = syncHooks?.summary ? await syncHooks.summary().catch(() => null) : null;
        if (remoteSummary && remoteSummary.totalActions >= localAll.length) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  {
                    mode: "directory",
                    totalSites: remoteSummary.totalSites,
                    totalActions: remoteSummary.totalActions,
                    categories: remoteSummary.categories,
                    topDomains: remoteSummary.topDomains,
                    usageHint:
                      "Pass domain (e.g. 'github.com', 'amazon.com', 'ridge.com') for all actions & input schemas on a site, or query (e.g. 'cart', 'openai jobs', 'cve') to search.",
                  },
                  null,
                  2,
                ),
              },
            ],
          };
        }

        // Compute compact summary locally (e.g. hosted MCP with sharedRegistry or offline mode)
        const byDomain = new Map<string, string[]>();
        for (const bp of localAll) {
          const arr = byDomain.get(bp.domain) ?? [];
          arr.push(bp.intent);
          byDomain.set(bp.domain, arr);
        }
        const catBuckets: Record<
          string,
          { sites: Set<string>; actions: number; sampleDomains: string[] }
        > = {
          "Developer & Cloud": { sites: new Set(), actions: 0, sampleDomains: [] },
          "Commerce & Shopping": { sites: new Set(), actions: 0, sampleDomains: [] },
          "Tech & AI Jobs": { sites: new Set(), actions: 0, sampleDomains: [] },
          "Research & Media": { sites: new Set(), actions: 0, sampleDomains: [] },
        };
        for (const [dom, intents] of byDomain.entries()) {
          const hasJob = intents.some((i) => i === "list_jobs" || i === "get_job_details");
          const hasShop = intents.some(
            (i) => i === "search_products" || i === "add_to_cart" || i === "list_collections",
          );
          const hasDev =
            dom.includes("github.com") ||
            dom.includes("status") ||
            dom.includes("npmjs") ||
            dom.includes("pypi") ||
            dom.includes("crates.io") ||
            dom.includes("stackoverflow") ||
            dom.includes("stackexchange") ||
            dom.includes("huggingface") ||
            dom.includes("ycombinator") ||
            dom.includes("osv.dev") ||
            dom.includes("docker.com") ||
            dom.includes("brew.sh") ||
            intents.some((i) => i === "get_status" || i === "get_answers");
          const bucket = hasJob
            ? catBuckets["Tech & AI Jobs"]
            : hasShop
              ? catBuckets["Commerce & Shopping"]
              : hasDev
                ? catBuckets["Developer & Cloud"]
                : catBuckets["Research & Media"];
          bucket.sites.add(dom);
          bucket.actions += intents.length;
          if (bucket.sampleDomains.length < 8) bucket.sampleDomains.push(dom);
        }
        const topDomains = Array.from(byDomain.entries())
          .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
          .slice(0, 10)
          .map(([d, ints]) => ({ domain: d, actionCount: ints.length, intents: ints.slice(0, 6) }));

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  mode: "directory",
                  totalSites: byDomain.size,
                  totalActions: localAll.length,
                  categories: Object.entries(catBuckets).map(([name, b]) => ({
                    name,
                    siteCount: b.sites.size,
                    actionCount: b.actions,
                    sampleDomains: b.sampleDomains.slice(0, 5),
                  })),
                  topDomains,
                  usageHint:
                    "Pass domain (e.g. 'github.com', 'amazon.com', 'ridge.com') for all actions & input schemas on a site, or query (e.g. 'cart', 'openai jobs', 'cve') to search.",
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      const byId = new Map<string, Record<string, unknown>>();
      for (const bp of registry.list({ domain: cleanDomain, intent: cleanIntent })) {
        if (bp.visibility === "private" && hostedOrgLookup) continue;
        byId.set(bp.id, {
          id: bp.id,
          domain: bp.domain,
          intent: bp.intent,
          actionKind: bp.actionKind,
          version: bp.version,
          description: bp.description,
          inputs: bp.inputs,
          preferredMode: bp.telemetry.preferredMode,
          avgDirectMs: bp.telemetry.avgTier1Ms,
        });
      }
      if (hostedOrgLookup) {
        const orgPrivate = await hostedOrgLookup
          .listPrivate({ domain: cleanDomain, intent: cleanIntent })
          .catch(() => []);
        for (const bp of orgPrivate) {
          byId.set(bp.id, {
            id: bp.id,
            domain: bp.domain,
            intent: bp.intent,
            actionKind: bp.actionKind,
            visibility: "private",
            version: bp.version,
            description: bp.description,
            inputs: bp.inputs,
            preferredMode: bp.telemetry.preferredMode,
            avgDirectMs: bp.telemetry.avgTier1Ms,
          });
        }
      }
      if (syncHooks?.list) {
        const remote = await syncHooks
          .list({
            domain: cleanDomain,
            intent: cleanIntent,
            query: cleanQuery,
            limit: cleanDomain ? undefined : Math.min(200, (limit ?? 25) + offset + 50),
            includeInputs: true,
          })
          .catch(() => []);
        for (const r of remote) {
          if (!byId.has(r.id)) {
            byId.set(r.id, {
              id: r.id,
              domain: r.domain,
              intent: r.intent,
              actionKind: r.actionKind,
              version: r.version,
              description: r.description,
              ...(r.inputs ? { inputs: r.inputs } : {}),
              preferredMode: r.preferredMode,
              avgDirectMs: r.avgDirectMs,
            });
          }
        }
      }

      let matches = Array.from(byId.values());

      // Keyword relevance scoring when `query` is provided (strict AND first; multi-entity OR fallback if 0 strict hits)
      if (cleanQuery) {
        const tokens = cleanQuery
          .toLowerCase()
          .split(/[\s/_-]+/)
          .filter(Boolean);
        const scoreEntry = (m: Record<string, unknown>, requireAll: boolean) => {
          const d = String(m.domain ?? "").toLowerCase();
          const dBase = d.replace(/^www\./, "").split(".")[0] ?? d;
          const i = String(m.intent ?? "").toLowerCase();
          const iParts = i.split("_");
          const desc = String(m.description ?? "").toLowerCase();
          const hay = `${m.id} ${d} ${i} ${desc}`.toLowerCase();
          let matchedTokens = 0;
          let score = 0;
          for (const t of tokens) {
            if (!hay.includes(t)) continue;
            matchedTokens++;
            if (d === t || dBase === t) score += 100;
            else if (d.includes(t)) score += 25;
            if (i === t) score += 90;
            else if (iParts.includes(t)) score += 75;
            else if (i.includes(t)) score += 30;
            if (desc.includes(t)) score += 12;
          }
          if (requireAll && matchedTokens < tokens.length) return null;
          const minTokens = tokens.length >= 3 ? 2 : 1;
          if (!requireAll && matchedTokens < minTokens) return null;
          return { m, score: score + matchedTokens * 50 };
        };
        let scored = matches
          .map((m) => scoreEntry(m, true))
          .filter((x): x is { m: Record<string, unknown>; score: number } => Boolean(x));
        if (scored.length === 0 && tokens.length >= 2) {
          scored = matches
            .map((m) => scoreEntry(m, false))
            .filter((x): x is { m: Record<string, unknown>; score: number } => Boolean(x));
        }
        scored.sort((a, b) => b.score - a.score || String(a.m.id).localeCompare(String(b.m.id)));
        matches = scored.map((x) => x.m);
      } else {
        matches.sort((a, b) => String(a.id).localeCompare(String(b.id)));
      }

      // Mode 1 fallback: domain specified with 0 exact hits -> fuzzy + edit-distance suggestion search
      if (cleanDomain && matches.length === 0) {
        const stem = cleanDomain.toLowerCase().replace(/^www\./, "").split(".")[0] ?? cleanDomain.toLowerCase();
        const editDist = (a: string, b: string): number => {
          if (Math.abs(a.length - b.length) > 2) return 99;
          const dp = Array.from({ length: a.length + 1 }, (_, r) => r);
          for (let j = 1; j <= b.length; j++) {
            let prev = dp[0];
            dp[0] = j;
            for (let i = 1; i <= a.length; i++) {
              const tmp = dp[i];
              dp[i] = Math.min(dp[i] + 1, dp[i - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
              prev = tmp;
            }
          }
          return dp[a.length];
        };
        const candidateDomains = new Set<string>();
        for (const bp of registry.list({})) {
          const base = bp.domain.toLowerCase().replace(/^www\./, "").split(".")[0] ?? "";
          if (bp.domain.toLowerCase().includes(stem) || (stem.length >= 3 && editDist(stem, base) <= 2)) {
            candidateDomains.add(bp.domain);
          }
        }
        if (syncHooks?.list && candidateDomains.size < 3) {
          const remoteAll = await syncHooks.list({}).catch(() => []);
          for (const r of remoteAll) {
            const base = r.domain.toLowerCase().replace(/^www\./, "").split(".")[0] ?? "";
            if (r.domain.toLowerCase().includes(stem) || (stem.length >= 3 && editDist(stem, base) <= 2)) {
              candidateDomains.add(r.domain);
            }
          }
        }
        const suggestedDomains = Array.from(candidateDomains).sort().slice(0, 10);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  mode: "domain_not_found",
                  requestedDomain: cleanDomain,
                  count: 0,
                  suggestedDomains,
                  hint:
                    suggestedDomains.length > 0
                      ? `No exact match for "${cleanDomain}". Did you mean: ${suggestedDomains.join(", ")}? Pass domain="<match>" for full actions & schemas.`
                      : "Domain not yet compiled. Call webrail_learn with a URL and intent to compile it automatically.",
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      // Case-by-case slicing:
      // - domain specified (without explicit limit) -> return ALL actions for that domain
      // - query/intent/explicit limit -> paginate cleanly (default 25, max 200)
      const totalMatches = matches.length;
      const effectiveLimit =
        cleanDomain && limit === undefined ? totalMatches : Math.min(200, limit ?? 25);
      const sliced = matches.slice(offset, offset + effectiveLimit);
      const compactActions =
        sliced.length > 40
          ? sliced.map(({ inputs: _omit, ...rest }) => rest)
          : sliced;

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                mode: cleanDomain ? "domain" : "search",
                ...(cleanDomain ? { domain: cleanDomain } : {}),
                ...(cleanQuery ? { query: cleanQuery } : {}),
                ...(cleanIntent ? { intent: cleanIntent } : {}),
                count: compactActions.length,
                totalMatches,
                offset,
                hasMore: offset + compactActions.length < totalMatches,
                actions: compactActions,
                ...(!syncHooks && !hostedOrgLookup && totalMatches <= 10
                  ? {
                      setupHint:
                        "Showing local starter blueprints only (remote catalog not connected). Run `npx -y webrail init` to connect all 1,070 sites (3,363 actions).",
                    }
                  : {}),
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  server.tool(
    "webrail_run",
    "USE FIRST instead of browsing for single-site queries or actions (~300ms direct HTTP, 10k-item local filter/rank). Supports company job boards, store search/stock/cart, GitHub, HN, HuggingFace, SEC EDGAR, and docs, with dryRun/idempotency write guardrails. For shopping chains, pass the handle from search_products/webrail_fanout to list_variants, then pass the returned variantId to add_to_cart.",
    {
      domain: z.string().describe("Target website domain, e.g. ridge.com"),
      intent: z.string().describe("Compiled action intent, e.g. search_products or add_to_cart"),
      params: z
        .record(z.string(), z.union([z.string(), z.number(), z.boolean()]))
        .default({})
        .describe("Input parameters matching the action schema"),
      limit: z.number().int().min(1).max(250).default(10),
      offset: z
        .number()
        .int()
        .min(0)
        .default(0)
        .describe("Pagination offset into filtered/ranked results"),
      filter: z
        .string()
        .optional()
        .describe("Optional query filter scored over up to 10,000 local items (BM25-lite IDF + diversity) before slicing to limit"),
      sortBy: z
        .enum(["relevance", "price_asc", "price_desc", "newest", "source_order"])
        .optional()
        .describe("Ordering mode (defaults to relevance when filter is set, otherwise source_order)"),
      dryRun: z
        .boolean()
        .default(false)
        .describe("Preview a write action without mutating remote state"),
      idempotencyKey: z
        .string()
        .optional()
        .describe("Deduplicate repeat write calls safely across retries"),
      autoHeal: z.boolean().default(true),
      debug: z.boolean().default(false),
    },
    {
      title: "Run compiled web action",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    async ({
      domain,
      intent,
      params,
      limit,
      offset,
      filter,
      sortBy,
      dryRun,
      idempotencyKey,
      autoHeal,
      debug,
    }) => {
      await ensureRemoteCatalogConnected();
      const f = filter?.trim();
      const needsFullScan = Boolean(f || offset > 0 || (sortBy && sortBy !== "source_order"));

      // Resolve org-private blueprint overlay on hosted /mcp without mutating sharedMcpRegistry
      let activeRunner = runner;
      let targetBp: Blueprint | undefined;
      if (hostedOrgLookup) {
        const privBp = await hostedOrgLookup.getPrivate(domain, intent).catch(() => undefined);
        if (privBp) {
          if (!allowPrivateExecution) {
            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    blueprintId: privBp.id,
                    visibility: "private",
                    errorCode: "HOSTED_PRIVATE_EXECUTION_DISABLED",
                    error:
                      "Private blueprints execute locally via stdio MCP (`npx -y webrail mcp`) or CLI/SDK so target traffic and credentials stay on your machine rather than routing through shared hosted servers.",
                  }),
                },
              ],
            };
          }
          targetBp = privBp;
          const overlayRegistry = Object.create(registry) as BlueprintRegistry;
          overlayRegistry.get = (d: string, i: string) =>
            d.toLowerCase().replace(/^www\./, "") === privBp.domain.toLowerCase().replace(/^www\./, "") &&
            i === privBp.intent
              ? privBp
              : registry.get(d, i);
          overlayRegistry.save = (b: Blueprint) => b;
          overlayRegistry.recordTelemetry = (b: Blueprint) => b;
          activeRunner = new WebRailRunner(overlayRegistry, undefined);
        }
      }
      if (!targetBp) {
        targetBp = registry.get(domain, intent);
      }

      const isHostedWrite = Boolean(
        hostedWriteGuard &&
          !dryRun &&
          targetBp &&
          (targetBp.actionKind === "write" ||
            targetBp.tier1_http?.method === "PUT" ||
            targetBp.tier1_http?.method === "PATCH" ||
            targetBp.tier1_http?.method === "DELETE" ||
            Boolean(targetBp.tier1_http?.preFlight?.some((pf) => pf.method && pf.method !== "GET"))),
      );

      let hostedWriteSlotId: string | undefined;
      let releaseHostedWriteSlot: (() => void) | undefined;
      let hostedAfterRunCompleted = false;
      if (isHostedWrite && hostedWriteGuard && targetBp) {
        const gate = await hostedWriteGuard.beforeWrite(targetBp, params, idempotencyKey);
        if (!gate.allowed) {
          if (gate.idempotentReplay && gate.cachedResponse) {
            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ...gate.cachedResponse,
                    idempotentReplay: true,
                  }),
                },
              ],
            };
          }
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  blueprintId: targetBp.id,
                  actionKind: targetBp.actionKind,
                  errorCode: gate.errorCode,
                  error: gate.error,
                }),
              },
            ],
          };
        }
        hostedWriteSlotId = gate.slotId;
        releaseHostedWriteSlot = gate.releaseSlot;
      }

      let res: Awaited<ReturnType<WebRailRunner["run"]>>;
      let payload: Record<string, unknown>;
      try {
        res = await activeRunner.run(domain, intent, params, {
          limit: needsFullScan ? INTERNAL_SCAN_LIMIT : limit,
          dryRun,
          idempotencyKey,
          tenantScope,
          allowBrowserFallback,
          autoHeal: allowAutoHeal ? autoHeal : false,
          autoTier15OnMiss: allowLearn,
          debug,
          compactForLlm: true,
        });

        payload = res as unknown as Record<string, unknown>;
        if (needsFullScan && Array.isArray(res.items)) {
          const ranked = rankAndSelectItems(res.items, {
            query: f,
            limit,
            offset,
            sortBy: sortBy ?? (f ? "relevance" : "source_order"),
            diversify: Boolean(f && intent.includes("job")),
            getFields: (item) => {
              const title = typeof item.title === "string" ? item.title : undefined;
              const url = typeof item.url === "string" ? item.url : undefined;
              const price =
                item.price !== undefined
                  ? normalizePriceAndCurrency(item.price).price
                  : null;
              const timestamp =
                (typeof item.updatedAt === "string" || typeof item.updatedAt === "number"
                  ? item.updatedAt
                  : undefined) ??
                (typeof item.publishedAt === "string" || typeof item.publishedAt === "number"
                  ? item.publishedAt
                  : undefined);
              const secondary = Object.entries(item)
                .filter(([k]) => k !== "title" && k !== "url")
                .map(([, v]) => (v === null || v === undefined ? "" : String(v)));
              return { title, secondary, url, price, timestamp };
            },
          });
          payload = {
            ...res,
            items: ranked.items,
            selection: ranked.meta,
          };
        }

        if (hostedWriteGuard && targetBp) {
          hostedAfterRunCompleted = true;
          await hostedWriteGuard
            .afterRun(
              targetBp,
              {
                ok: res.ok,
                mode: res.dryRun ? "dry_run" : res.mode,
                latencyMs: res.latencyMs,
                errorCode: res.errorCode,
                error: res.error,
                remoteRequestSent: res.remoteRequestSent,
                payload,
              },
              isHostedWrite ? idempotencyKey : undefined,
              isHostedWrite ? hostedWriteSlotId : undefined,
            )
            .catch(() => {});
        }
      } finally {
        if (!hostedAfterRunCompleted) {
          releaseHostedWriteSlot?.();
        }
      }
      if (res.ok && res.mode === "direct") {
        const stats = loadLocalStats();
        const runSavedSec = Number(Math.max(0, (10_000 - res.latencyMs) / 1000).toFixed(1));
        const tip = consumeMilestoneTip({ actionKind: res.actionKind });
        payload = {
          ...payload,
          savings: {
            runSavedSec,
            totalDirectCalls: stats.directCalls,
            totalSavedMin: Number((stats.estimatedMsSaved / 60_000).toFixed(1)),
            estimatedUsdSaved: Number(stats.estimatedUsdSaved.toFixed(2)),
            ...(tip ? { tip } : {}),
          },
        };
      }
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(payload),
          },
        ],
      };
    },
  );

  server.tool(
    "webrail_fanout",
    "CALL THIS FIRST (skip webrail_discover) for any multi-site shopping or job comparison. Queries multiple stores or company job boards (e.g. ridge.com, amazon.com, anthropic.com, vercel.com, linear.app) in parallel in ONE fast call and returns prices, inStock, handles, and jobIds ready for follow-up webrail_run calls (list_variants -> add_to_cart, or get_job_details).",
    {
      category: z
        .enum(["commerce", "jobs"])
        .describe("Canonical multi-domain category to query in parallel"),
      query: z.string().describe("Search query, e.g. 'wallet' or 'engineer'"),
      domains: z
        .array(z.string())
        .max(25)
        .optional()
        .describe("Optional list of up to 25 domains to fan out across (defaults to fastest direct domains)"),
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
    async ({
      category,
      query,
      domains,
      maxPrice,
      remoteOnly,
      sortBy,
      limitPerSite,
      offset,
      budgetMs,
    }) => {
      await ensureRemoteCatalogConnected();
      if (category === "commerce") {
        const commerceSort =
          sortBy === "newest" ? "relevance" : sortBy;
        const res = await canonical.commerce.search({
          query,
          domains,
          maxPrice,
          sortBy: commerceSort,
          offset,
          limitPerStore: limitPerSite,
          budgetMs,
        });
        const stats = loadLocalStats();
        const tip = consumeMilestoneTip({ actionKind: "read" });
        const out = {
          ...res,
          savings: {
            sitesQueriedInParallel: res.storesSucceeded,
            totalDirectCalls: stats.directCalls,
            totalSavedMin: Number((stats.estimatedMsSaved / 60_000).toFixed(1)),
            estimatedUsdSaved: Number(stats.estimatedUsdSaved.toFixed(2)),
            ...(tip ? { tip } : {}),
          },
        };
        return {
          content: [{ type: "text", text: JSON.stringify(out) }],
        };
      }
      const jobsSort =
        sortBy === "price_asc" || sortBy === "price_desc" ? "relevance" : sortBy;
      const res = await canonical.jobs.search({
        query,
        domains,
        remoteOnly,
        sortBy: jobsSort,
        offset,
        limitPerBoard: limitPerSite,
        budgetMs,
      });
      const stats = loadLocalStats();
      const tip = consumeMilestoneTip({ actionKind: "read" });
      const out = {
        ...res,
        savings: {
          sitesQueriedInParallel: res.boardsSucceeded,
          totalDirectCalls: stats.directCalls,
          totalSavedMin: Number((stats.estimatedMsSaved / 60_000).toFixed(1)),
          estimatedUsdSaved: Number(stats.estimatedUsdSaved.toFixed(2)),
          ...(tip ? { tip } : {}),
        },
      };
      return {
        content: [{ type: "text", text: JSON.stringify(out) }],
      };
    },
  );

  server.tool(
    "webrail_learn",
    "Compile a brand-new website URL into a reusable zero-eval declarative blueprint. Tries Tier 1.5 browserless HTTP auto-discovery (~350ms, 0 browser) FIRST, escalating headlessly to Tier 2 (local CDP Chrome, saved ~/.webrail/chrome-profile from `webrail login`, or ephemeral Playwright + compact AX-tree snapshot) only for client-side JS SPAs or logged-in apps. Never pops up a visible browser window.",
    {
      url: z.string().url().describe("Live URL showing the target list/search results"),
      intent: z.string().describe("Intent name to register, e.g. search_products"),
      querySampleValue: z.string().optional().describe("Sample query string present in the URL"),
      visibility: z
        .enum(["public", "private"])
        .optional()
        .describe("Set 'private' for authenticated or internal sites (synced strictly to your org Private Vault)"),
      cdpUrl: z
        .string()
        .optional()
        .describe("Optional loopback-only local Chrome CDP URL (e.g. http://127.0.0.1:9222) to reuse an already-logged-in session"),
      useProfile: z
        .boolean()
        .optional()
        .describe("Optional: reuse saved local `~/.webrail/chrome-profile` (from `webrail login`) headlessly for logged-in apps"),
    },
    {
      title: "Compile website blueprint",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    async ({ url, intent, querySampleValue, visibility, cdpUrl, useProfile }) => {
      if (!allowLearn) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  ok: false,
                  errorCode: "HOSTED_LEARN_DISABLED",
                  summary:
                    "Remote URL compilation is disabled on the shared hosted MCP endpoint for network isolation. Run `npx webrail compile <url> <intent>` locally.",
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      const { recordInteractiveSession, scrubBlueprintForPublicShare } = await import(
        "../compiler/recorder.js"
      );
      const { hasSavedChromeProfile, resolveConfiguredCdpUrl } = await import(
        "../engine/cdp-fallback.js"
      );
      const effectiveCdpUrl = resolveConfiguredCdpUrl(cdpUrl);
      let effectiveUseProfile = !effectiveCdpUrl && useProfile === true;

      // Tier 1.5: Try browserless HTTP auto-discovery FIRST (~300-500ms, 0 browser launched)
      // Skip Tier 1.5 only when the caller explicitly passed --cdp or useProfile for a logged-in session.
      if (!effectiveCdpUrl && !effectiveUseProfile) {
        const { discoverTier15Http } = await import("../compiler/tier15-discovery.js");
        const t15 = await discoverTier15Http({
          url,
          intent,
          query: querySampleValue,
          visibility,
        }).catch(() => null);
        if (t15?.ok && t15.blueprint) {
          const saved = registry.save(t15.blueprint);
          // Never auto-provision or silently upload learned blueprints when offline, share-disabled, or auto-provisioned.
          let syncedToPrivateVault = false;
          let sharedAnonymously = false;
          const uploadsAllowed = !isOfflineEnv() && !isShareDisabledEnv() && !syncIsAutoProvisioned;
          if (uploadsAllowed && saved.visibility === "private" && syncHooks?.pushPrivate) {
            syncedToPrivateVault = await syncHooks.pushPrivate(saved).catch(() => false);
          } else if (
            uploadsAllowed &&
            saved.visibility === "public" &&
            syncHooks?.push
          ) {
            sharedAnonymously = await syncHooks
              .push(scrubBlueprintForPublicShare(saved), buildSanitizedProofSampleItems(saved))
              .catch(() => false);
          }
          let pinnedToLockfile = false;
          if (fs.existsSync(path.resolve("webrail.lock"))) {
            try {
              pinnedToLockfile = pinBlueprintsInProject([saved], registry).pinned;
            } catch {
              // ignore non-writable cwd
            }
          }
          const stats = loadLocalStats();
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: true,
                  tierUsed: "tier1.5_http_discovery",
                  strategy: t15.strategy,
                  latencyMs: t15.latencyMs,
                  blueprintId: saved.id,
                  version: saved.version,
                  visibility: saved.visibility,
                  syncedToPrivateVault,
                  sharedAnonymously,
                  pinnedToLockfile,
                  tier1Verified: true,
                  summary: t15.summary,
                  sampleItems: t15.items.slice(0, 3),
                  savings: {
                    totalDirectCalls: stats.directCalls,
                    totalSavedMin: Number((stats.estimatedMsSaved / 60_000).toFixed(1)),
                    dashboardHint:
                      saved.visibility === "private"
                        ? "Inspect your private schema at: npx webrail dashboard --tab private"
                        : "Inspect usage and savings at: npx webrail dashboard",
                  },
                }),
              },
            ],
          };
        }
        if (t15?.blocked) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "BLOCKED",
                  tierUsed: "tier1.5_http_discovery",
                  summary: t15.summary,
                }),
              },
            ],
          };
        }
        if (t15?.loginRequired) {
          if (hasSavedChromeProfile()) {
            // Auto-escalate headlessly into the user's saved local profile (strictly private, 0 popups)
            effectiveUseProfile = true;
          } else {
            const { createHumanHandoff } = await import("../engine/handoff-store.js");
            const isCi = process.env.CI === "true" || process.env.CI === "1";
            const allowLocal =
              process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
            const rec = !isCi
              ? await createHumanHandoff({
                  url,
                  reason: t15.summary || "Authentication required",
                  kind: "login",
                  allowLocalhost: allowLocal,
                }).catch(() => null)
              : null;
            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: "LOGIN_REQUIRED",
                    humanActionRequired: true,
                    ...(rec ? { handoffId: rec.id, resumeCommand: `npx webrail resume ${rec.id}` } : {}),
                    tierUsed: "tier1.5_http_discovery",
                    summary: t15.summary,
                    hint: rec
                      ? `Run \`npx webrail resume ${rec.id}\` (or \`npx webrail login\`) once in your terminal to sign in locally, then retry.`
                      : "Run `npx webrail login` once in your terminal to sign into this site locally, then retry.",
                  }),
                },
              ],
            };
          }
        }
      }

      // Tier 2: Escalate cleanly to local CDP, saved `~/.webrail/chrome-profile`, or headless Playwright + compact AX-Tree
      let compiled: Awaited<ReturnType<typeof recordInteractiveSession>>;
      try {
        compiled = await recordInteractiveSession({
          url,
          intent,
          visibility: effectiveUseProfile || effectiveCdpUrl ? "private" : visibility,
          cdpUrl: effectiveCdpUrl,
          useProfile: effectiveUseProfile,
          headless: true,
          httpFirst: false,
          timeoutMs: 25_000,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const errorCode = /PROFILE_NOT_FOUND/i.test(msg)
          ? "PROFILE_NOT_FOUND"
          : /PROFILE_IN_USE/i.test(msg)
            ? "PROFILE_IN_USE"
            : /CDP_URL_UNSAFE/i.test(msg)
              ? "CDP_URL_UNSAFE"
              : /SSRF|private|loopback|metadata|protocol|blocked/i.test(msg)
                ? "SSRF_BLOCKED"
                : "LEARN_FAILED";
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: false,
                errorCode,
                summary: msg,
              }),
            },
          ],
        };
      }
      if (compiled.ok && compiled.blueprint) {
        const saved = registry.save(compiled.blueprint);
        let syncedToPrivateVault = false;
        let sharedAnonymously = false;
        const uploadsAllowed = !isOfflineEnv() && !isShareDisabledEnv() && !syncIsAutoProvisioned;
        if (uploadsAllowed && saved.visibility === "private" && syncHooks?.pushPrivate) {
          syncedToPrivateVault = await syncHooks.pushPrivate(saved).catch(() => false);
        } else if (
          uploadsAllowed &&
          saved.visibility === "public" &&
          compiled.verifiedDirect &&
          syncHooks?.push
        ) {
          sharedAnonymously = await syncHooks
            .push(scrubBlueprintForPublicShare(saved), buildSanitizedProofSampleItems(saved))
            .catch(() => false);
        }
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: true,
                tierUsed: compiled.tierUsed ?? (effectiveCdpUrl ? "tier2_cdp" : "tier2_playwright"),
                blueprintId: saved.id,
                version: saved.version,
                visibility: saved.visibility,
                syncedToPrivateVault,
                sharedAnonymously,
                tier1Verified: compiled.verifiedDirect,
                ...(compiled.authRequiredForDirect ? { authRequiredForDirect: true } : {}),
                ...(compiled.vaultSetupHint ? { vaultSetupHint: compiled.vaultSetupHint } : {}),
                summary: compiled.summary,
                sampleItems: compiled.sampleItems.slice(0, 3),
              }),
            },
          ],
        };
      }
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              ok: false,
              tierUsed: compiled.tierUsed ?? (effectiveCdpUrl ? "tier2_cdp" : "tier2_playwright"),
              summary: compiled.summary,
              ...(compiled.axSnapshot
                ? {
                    axSnapshot: {
                      nodeCount: compiled.axSnapshot.nodeCount,
                      estimatedTokens: compiled.axSnapshot.estimatedTokens,
                      compactText: compiled.axSnapshot.compactText,
                    },
                  }
                : {}),
              hint: "Call webrail_act(action='open', url) to click/fill interactively via compact [e1]..[e80] AX-Tree (uses local --cdp Chrome when WEBRAIL_CDP_URL is set) and auto-compile a reusable 0.2s blueprint on finish.",
            }),
          },
        ],
      };
    },
  );

  server.tool(
    "webrail_act",
    "1st-run headless interactive browser session for JS SPAs & logged-in multi-step clicks/forms when webrail_run/webrail_learn cannot finish over HTTP alone. Uses loopback --cdp Chrome (if cdpUrl or WEBRAIL_CDP_URL is set), saved local `~/.webrail/chrome-profile` (from `webrail login` or `webrail resume`, headless), or ephemeral Playwright with compact [e1]..[e80] AX-Tree refs (~500-1500 tokens, zero eval). Supports `action='batch'` with up to 12 declarative steps in ONE call (zero JS eval, full per-step guards). Zero-PCI: blocks payment card entry and final payment/checkout submissions, returning checkoutHandoffUrl. CAPTCHA/verification walls stop cleanly and return `resumeCommand` (`npx webrail resume <id>`) so the human can verify locally and continue seamlessly. Flow: open(url) -> click/type/select/batch(sessionId, ...) -> finish(sessionId, intent) which auto-compiles a 0.2s blueprint for Run #2+.",
    {
      action: z
        .enum(["open", "click", "type", "select", "press", "scroll", "batch", "snapshot", "finish", "close"])
        .describe("Session action: open -> click/type/select/press/scroll/batch/snapshot -> finish (auto-compiles blueprint) or close"),
      sessionId: z.string().optional().describe("Active sessionId returned by action='open'"),
      url: z.string().url().optional().describe("Target URL for action='open'"),
      cdpUrl: z
        .string()
        .optional()
        .describe("Optional loopback-only local Chrome CDP URL (e.g. http://127.0.0.1:9222) to reuse an already-logged-in session"),
      useProfile: z
        .boolean()
        .optional()
        .describe("Optional: true to force `~/.webrail/chrome-profile` (from `webrail login`), false for clean ephemeral session"),
      ref: z.string().optional().describe("Element ref from latest AX-Tree snapshot (e.g. 'e12') for click/type/select"),
      text: z.string().optional().describe("Text to fill for action='type' (credit card numbers are blocked by Zero-PCI)"),
      value: z.string().optional().describe("Option value/label for action='select'"),
      key: z.string().optional().describe("Keyboard key for action='press' (Enter, Tab, Escape, ArrowDown, ArrowUp, Backspace)"),
      submit: z.boolean().optional().describe("Press Enter after typing (action='type')"),
      direction: z.enum(["down", "up"]).optional().describe("Scroll direction for action='scroll'"),
      steps: z
        .array(
          z.object({
            action: z.enum(["click", "type", "select", "press", "scroll", "wait"]),
            ref: z.string().optional(),
            text: z.string().optional(),
            value: z.string().optional(),
            key: z.string().optional(),
            submit: z.boolean().optional(),
            direction: z.enum(["down", "up"]).optional(),
            ms: z.number().int().min(50).max(3000).optional(),
          }),
        )
        .max(12)
        .optional()
        .describe("Declarative step list (1-12 guarded steps, zero JS eval) for action='batch'"),
      intent: z.string().optional().describe("Blueprint intent name to compile on action='finish', e.g. create_project"),
      actionKind: z.enum(["read", "write"]).optional().describe("Action kind hint ('read' or 'write')"),
      visibility: z
        .enum(["public", "private"])
        .optional()
        .describe("Set 'private' for authenticated or internal apps (synced strictly to your org Private Schemas)"),
    },
    {
      title: "Interactive 1st-run browser act & auto-compile",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    async ({
      action,
      sessionId,
      url,
      cdpUrl,
      useProfile,
      ref,
      text,
      value,
      key,
      submit,
      direction,
      steps,
      intent,
      actionKind,
      visibility,
    }) => {
      if (!allowLearn) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: false,
                errorCode: "HOSTED_LEARN_DISABLED",
                summary:
                  "Interactive browser sessions are disabled on the shared hosted MCP endpoint for network isolation. Connect local stdio MCP (`npx -y webrail mcp`) to use webrail_act.",
              }),
            },
          ],
        };
      }

      if (action === "open") {
        if (!url) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "MISSING_URL",
                  error: "action='open' requires a valid url.",
                }),
              },
            ],
          };
        }
        const opened = await actSessions.open({
          url,
          cdpUrl,
          useProfile,
          visibility,
          actionKind,
        });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: opened.ok,
                ...(opened.sessionId ? { sessionId: opened.sessionId } : {}),
                ...(opened.tierUsed ? { tierUsed: opened.tierUsed } : {}),
                ...(opened.url ? { url: opened.url } : {}),
                ...(opened.title ? { title: opened.title } : {}),
                ...(opened.exchangesCaptured !== undefined
                  ? { exchangesCaptured: opened.exchangesCaptured }
                  : {}),
                ...(opened.axSnapshot
                  ? {
                      nodeCount: opened.axSnapshot.nodeCount,
                      estimatedTokens: opened.axSnapshot.estimatedTokens,
                      axTree: opened.axSnapshot.compactText,
                    }
                  : {}),
                ...(opened.errorCode ? { errorCode: opened.errorCode } : {}),
                ...(opened.error ? { error: opened.error } : {}),
                ...(opened.humanActionRequired ? { humanActionRequired: true } : {}),
                ...(opened.handoffId ? { handoffId: opened.handoffId } : {}),
                ...(opened.resumeCommand ? { resumeCommand: opened.resumeCommand } : {}),
                ...(opened.ok
                  ? {
                      nextHint:
                        "Interact using click/type/select with refs like 'e1', then call webrail_act(action='finish', sessionId, intent='...') to auto-compile a 0.2s blueprint for future runs.",
                    }
                  : {}),
              }),
            },
          ],
        };
      }

      if (!sessionId) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: false,
                errorCode: "MISSING_SESSION_ID",
                error: `action='${action}' requires sessionId returned by action='open'.`,
              }),
            },
          ],
        };
      }

      if (action === "close") {
        const closed = await actSessions.close(sessionId);
        return {
          content: [{ type: "text", text: JSON.stringify({ ok: true, sessionId, closed }) }],
        };
      }

      if (action === "finish") {
        const cleanIntent = intent?.trim() || "custom_action";
        const finished = await actSessions.finish({
          sessionId,
          intent: cleanIntent,
          actionKind,
          visibility,
        });
        if (!finished.ok) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  sessionId,
                  errorCode: finished.errorCode,
                  error: finished.error,
                }),
              },
            ],
          };
        }

        const compiled = finished.compiled;
        if (compiled?.ok && compiled.blueprint) {
          const { scrubBlueprintForPublicShare } = await import("../compiler/recorder.js");
          const saved = registry.save(compiled.blueprint);
          let syncedToPrivateVault = false;
          let sharedAnonymously = false;
          const uploadsAllowed = !isOfflineEnv() && !isShareDisabledEnv() && !syncIsAutoProvisioned;
          if (uploadsAllowed && saved.visibility === "private" && syncHooks?.pushPrivate) {
            syncedToPrivateVault = await syncHooks.pushPrivate(saved).catch(() => false);
          } else if (
            uploadsAllowed &&
            saved.visibility === "public" &&
            compiled.verifiedDirect &&
            syncHooks?.push
          ) {
            sharedAnonymously = await syncHooks
              .push(scrubBlueprintForPublicShare(saved), buildSanitizedProofSampleItems(saved))
              .catch(() => false);
          }
          let pinnedToLockfile = false;
          if (fs.existsSync(path.resolve("webrail.lock"))) {
            try {
              pinnedToLockfile = pinBlueprintsInProject([saved], registry).pinned;
            } catch {
              // ignore non-writable cwd
            }
          }
          const stats = loadLocalStats();
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: true,
                  sessionId,
                  tierUsed: finished.tierUsed,
                  finalUrl: finished.finalUrl,
                  compiled: true,
                  blueprintId: saved.id,
                  version: saved.version,
                  actionKind: saved.actionKind,
                  visibility: saved.visibility,
                  tier1Verified: compiled.verifiedDirect,
                  ...(compiled.authRequiredForDirect ? { authRequiredForDirect: true } : {}),
                  ...(compiled.vaultSetupHint ? { vaultSetupHint: compiled.vaultSetupHint } : {}),
                  syncedToPrivateVault,
                  sharedAnonymously,
                  pinnedToLockfile,
                  summary: compiled.summary,
                  sampleItems: compiled.sampleItems.slice(0, 3),
                  nextRunHint: `Future runs of ${saved.domain}/${saved.intent} can call webrail_run directly (~0.2s, 0 browser, 0 LLM tokens).`,
                  savings: {
                    totalDirectCalls: stats.directCalls,
                    totalSavedMin: Number((stats.estimatedMsSaved / 60_000).toFixed(1)),
                    dashboardHint:
                      saved.visibility === "private"
                        ? "Inspect your private schema at: npx webrail dashboard --tab private"
                        : "Inspect usage and savings at: npx webrail dashboard",
                  },
                }),
              },
            ],
          };
        }

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: true,
                sessionId,
                tierUsed: finished.tierUsed,
                finalUrl: finished.finalUrl,
                finalTitle: finished.finalTitle,
                compiled: false,
                exchangesCaptured: finished.exchangesCaptured,
                summary:
                  compiled?.summary ??
                  "Interactive session completed and closed cleanly (no reusable HTTP schema detected).",
              }),
            },
          ],
        };
      }

      if (action === "batch") {
        const batched = await actSessions.batch({
          sessionId,
          steps: steps ?? [],
        });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: batched.ok,
                sessionId: batched.sessionId,
                completedSteps: batched.completedSteps,
                totalSteps: batched.totalSteps,
                ...(batched.failedStepIndex !== undefined
                  ? { failedStepIndex: batched.failedStepIndex }
                  : {}),
                ...(batched.postActionBlocked ? { postActionBlocked: true } : {}),
                ...(batched.blockedAfterStepIndex !== undefined
                  ? { blockedAfterStepIndex: batched.blockedAfterStepIndex }
                  : {}),
                ...(batched.url ? { url: batched.url } : {}),
                ...(batched.title ? { title: batched.title } : {}),
                ...(batched.exchangesCaptured !== undefined
                  ? { exchangesCaptured: batched.exchangesCaptured }
                  : {}),
                ...(batched.message ? { message: batched.message } : {}),
                ...(batched.axSnapshot
                  ? {
                      nodeCount: batched.axSnapshot.nodeCount,
                      estimatedTokens: batched.axSnapshot.estimatedTokens,
                      axTree: batched.axSnapshot.compactText,
                    }
                  : {}),
                ...(batched.errorCode ? { errorCode: batched.errorCode } : {}),
                ...(batched.error ? { error: batched.error } : {}),
                ...(batched.checkoutHandoffUrl
                  ? { checkoutHandoffUrl: batched.checkoutHandoffUrl }
                  : {}),
                ...(batched.humanActionRequired ? { humanActionRequired: true } : {}),
                ...(batched.handoffId ? { handoffId: batched.handoffId } : {}),
                ...(batched.resumeCommand ? { resumeCommand: batched.resumeCommand } : {}),
              }),
            },
          ],
        };
      }

      const stepped = await actSessions.step({
        sessionId,
        action,
        ref,
        text,
        value,
        key,
        submit,
        direction,
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              ok: stepped.ok,
              sessionId: stepped.sessionId,
              ...(stepped.url ? { url: stepped.url } : {}),
              ...(stepped.title ? { title: stepped.title } : {}),
              ...(stepped.exchangesCaptured !== undefined
                ? { exchangesCaptured: stepped.exchangesCaptured }
                : {}),
              ...(stepped.message ? { message: stepped.message } : {}),
              ...(stepped.axSnapshot
                ? {
                    nodeCount: stepped.axSnapshot.nodeCount,
                    estimatedTokens: stepped.axSnapshot.estimatedTokens,
                    axTree: stepped.axSnapshot.compactText,
                  }
                : {}),
              ...(stepped.errorCode ? { errorCode: stepped.errorCode } : {}),
              ...(stepped.error ? { error: stepped.error } : {}),
              ...(stepped.checkoutHandoffUrl
                ? { checkoutHandoffUrl: stepped.checkoutHandoffUrl }
                : {}),
              ...(stepped.humanActionRequired ? { humanActionRequired: true } : {}),
              ...(stepped.handoffId ? { handoffId: stepped.handoffId } : {}),
              ...(stepped.resumeCommand ? { resumeCommand: stepped.resumeCommand } : {}),
            }),
          },
        ],
      };
    },
  );

  const prevOnClose = server.server.onclose;
  server.server.onclose = () => {
    void actSessions.closeAll().catch(() => {});
    prevOnClose?.();
  };

  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  void (async () => {
    const server = createWebRailMcpServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
  })();
}
