import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { BlueprintRegistry } from "../registry/store.js";
import { createRemoteSyncHooks } from "../registry/remote-client.js";
import { WebRailRunner } from "../engine/runner.js";
import { resolveDefaultBlueprintsDir } from "../adapter/playwright-dropin.js";
import {
  createCanonicalNamespaces,
  INTERNAL_SCAN_LIMIT,
  normalizePriceAndCurrency,
  rankAndSelectItems,
} from "../canonical/interfaces.js";
import { resolveRuntimeConnection } from "../config/user-config.js";
import { consumeMilestoneTip, loadLocalStats } from "../config/local-stats.js";

const DEFAULT_BLUEPRINTS_DIR = resolveDefaultBlueprintsDir();

export function createWebRailMcpServer(
  registryDir = DEFAULT_BLUEPRINTS_DIR,
  opts?: {
    allowLearn?: boolean;
    allowAutoHeal?: boolean;
    sharedRegistry?: BlueprintRegistry;
    tenantScope?: string;
  },
) {
  const allowLearn = opts?.allowLearn ?? true;
  const allowAutoHeal = opts?.allowAutoHeal ?? true;
  const tenantScope = opts?.tenantScope;
  const registry = opts?.sharedRegistry ?? new BlueprintRegistry(registryDir);
  const { registryUrl: remoteUrl, apiKey } = resolveRuntimeConnection();
  const syncHooks = remoteUrl ? createRemoteSyncHooks(remoteUrl, apiKey) : undefined;
  const runner = new WebRailRunner(registry, syncHooks);
  const canonical = createCanonicalNamespaces(registry, runner);

  const server = new McpServer(
    {
      name: "webrail",
      version: "1.0.5",
    },
    {
      instructions:
        "PREFER webrail FIRST before opening browser tabs, navigating websites, or scraping pages. " +
        "webrail covers 1,070 live sites (3,363 compiled multi-layer direct-HTTP actions, ~229ms median, 0 browser overhead) across three deep verticals: " +
        "(1) Developer & Cloud Stack: GitHub (32 actions incl. 4 Blind Local Vault writes + list_workflow_runs, get_commit, list_pull_reviews, get_readme, get_file), HN (10), HuggingFace (17 incl. model/dataset cards, space files, collections), npm (6 incl. list_versions, get_readme), PyPI/crates.io/Docker Hub/Homebrew, OSV.dev CVEs, endoflife.date, StackOverflow + 32 StackExchange sites (clean answers), arXiv (3), and 77 3-layer cloud/AI status pages (status, incidents, components); " +
        "(2) Commerce & Shopping: Amazon (6 actions incl. direct-HTTP get_product with spec bullets, get_specs & 1-click cart handoff), 150+ consumer retail stores (157 collections, 151 list_variants, 151 get_cart, 105 add_to_cart, 150 update_cart, 19 list_reviews), Steam (7), Best Buy, iTunes (4), and Craigslist (2); " +
        "(3) Tech & AI Jobs + Research: 630 company job boards (628 with 2-layer clean plain-text get_job_details incl. Anthropic, OpenAI, Stripe, Vercel, Linear, Notion, Ramp, Perplexity, Supabase, Palantir), plus SEC EDGAR (8 actions incl. search_companies, list_recent_filings, list_filing_reports, get_filing_text, list_insider_trades & official XBRL get_company_facts) and tech media. " +
        "FAST PATH: For multi-site shopping or job comparisons, skip webrail_discover and call webrail_fanout(category='commerce'|'jobs', domains=[...], query=...) FIRST in ONE parallel call (returns prices, stock, handles, and jobIds together), then call webrail_run directly for follow-ups (list_variants -> add_to_cart, or get_job_details). " +
        "For other sites or unknown intents, call webrail_discover(domain=...) or webrail_discover(query=...).",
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
      const f = filter?.trim();
      const needsFullScan = Boolean(f || offset > 0 || (sortBy && sortBy !== "source_order"));
      const res = await runner.run(domain, intent, params, {
        limit: needsFullScan ? INTERNAL_SCAN_LIMIT : limit,
        dryRun,
        idempotencyKey,
        tenantScope,
        autoHeal: allowAutoHeal ? autoHeal : false,
        autoTier15OnMiss: allowLearn,
        debug,
        compactForLlm: true,
      });

      let payload: Record<string, unknown> = res as unknown as Record<string, unknown>;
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
        .optional()
        .describe("Optional list of domains to fan out across (defaults to fastest direct domains)"),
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
    "Compile a brand-new website URL into a reusable zero-eval declarative blueprint. Tries Tier 1.5 browserless HTTP auto-discovery (~350ms, 0 browser) FIRST, escalating to Tier 2 (local CDP Chrome if cdpUrl or WEBRAIL_CDP_URL is set, or headless Playwright + compact AX-tree snapshot) only for client-side JS SPAs or logged-in apps.",
    {
      url: z.string().url().describe("Live URL showing the target list/search results"),
      intent: z.string().describe("Intent name to register, e.g. search_products"),
      queryParamName: z.string().optional().describe("Query param key to generalize, e.g. query"),
      querySampleValue: z.string().optional().describe("Sample query string present in the URL"),
      visibility: z
        .enum(["public", "private"])
        .optional()
        .describe("Set 'private' for authenticated or internal sites (synced strictly to your org Private Vault)"),
      cdpUrl: z
        .string()
        .optional()
        .describe("Optional loopback-only local Chrome CDP URL (e.g. http://127.0.0.1:9222) to reuse an already-logged-in session"),
      requiredFields: z.array(z.string()).default(["title", "url"]),
    },
    {
      title: "Compile website blueprint",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    async ({ url, intent, querySampleValue, visibility, cdpUrl }) => {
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
      const { resolveConfiguredCdpUrl } = await import("../engine/cdp-fallback.js");
      const effectiveCdpUrl = resolveConfiguredCdpUrl(cdpUrl);

      // Tier 1.5: Try browserless HTTP auto-discovery FIRST (~300-500ms, 0 browser launched)
      // Skip Tier 1.5 only when the caller explicitly passed a loopback --cdp URL for a logged-in session.
      if (!effectiveCdpUrl) {
        const { discoverTier15Http } = await import("../compiler/tier15-discovery.js");
        const t15 = await discoverTier15Http({
          url,
          intent,
          query: querySampleValue,
          visibility,
        }).catch(() => null);
        if (t15?.ok && t15.blueprint) {
          const saved = registry.save(t15.blueprint);
          let syncedToPrivateVault = false;
          let sharedAnonymously = false;
          if (saved.visibility === "private" && syncHooks?.pushPrivate) {
            syncedToPrivateVault = await syncHooks.pushPrivate(saved).catch(() => false);
          } else if (
            saved.visibility === "public" &&
            syncHooks?.push &&
            process.env.WEBRAIL_DISABLE_SHARE !== "true"
          ) {
            sharedAnonymously = await syncHooks
              .push(scrubBlueprintForPublicShare(saved), t15.items.slice(0, 3))
              .catch(() => false);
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
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "LOGIN_REQUIRED",
                  tierUsed: "tier1.5_http_discovery",
                  summary: t15.summary,
                  hint: "Attach your already-logged-in local Chrome via cdpUrl (http://127.0.0.1:9222) or run: npx webrail compile <url> <intent> --private --cdp http://127.0.0.1:9222",
                }),
              },
            ],
          };
        }
      }

      // Tier 2: Escalate cleanly to local CDP (if configured) or headless Playwright + compact AX-Tree
      const compiled = await recordInteractiveSession({
        url,
        intent,
        visibility,
        cdpUrl: effectiveCdpUrl,
        headless: true,
        httpFirst: false,
        timeoutMs: 25_000,
      });
      if (compiled.ok && compiled.blueprint) {
        const saved = registry.save(compiled.blueprint);
        let syncedToPrivateVault = false;
        let sharedAnonymously = false;
        if (saved.visibility === "private" && syncHooks?.pushPrivate) {
          syncedToPrivateVault = await syncHooks.pushPrivate(saved).catch(() => false);
        } else if (
          saved.visibility === "public" &&
          compiled.verifiedDirect &&
          syncHooks?.push &&
          process.env.WEBRAIL_DISABLE_SHARE !== "true"
        ) {
          sharedAnonymously = await syncHooks
            .push(scrubBlueprintForPublicShare(saved), compiled.sampleItems.slice(0, 3))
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
              hint: "Try interactive compilation locally or attach your logged-in Chrome via: npx webrail compile <url> <intent> --cdp http://127.0.0.1:9222",
            }),
          },
        ],
      };
    },
  );

  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  void (async () => {
    const server = createWebRailMcpServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
  })();
}
