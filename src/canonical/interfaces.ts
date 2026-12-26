import { cancelCheckout, openCheckout, prepareCheckout, readCheckout, type CheckoutOptions, type CheckoutRequest } from "../engine/shop-checkout.js";
import type { BlueprintRegistry } from "../registry/store.js";
import type { WebRailRunner, RunOptions, RunResult } from "../engine/runner.js";
import { isOfflineMode } from "../engine/safety-policy.js";
import {
  parseLocalePriceNumber,
  type ExtractedItem,
  type ParamsMap,
} from "../engine/extractor.js";
import {
  INTERNAL_SCAN_LIMIT,
  rankAndSelectItems,
  type SelectionMeta,
  type SortMode,
} from "./ranking.js";

export { INTERNAL_SCAN_LIMIT, rankAndSelectItems, type SelectionMeta, type SortMode };

export interface FanoutTarget {
  domain: string;
  intent: string;
  params?: ParamsMap;
}

export interface FanoutOutcome {
  ok: boolean;
  totalLatencyMs: number;
  budgetMs: number;
  adaptiveQuorumTriggered: boolean;
  completedDomains: string[];
  droppedStragglers: string[];
  failedDomains: Array<{ domain: string; reason: string }>;
  results: Array<{ domain: string; intent: string; result: RunResult }>;
  items: Array<ExtractedItem & { _domain: string; _blueprintId: string }>;
}

export interface CanonicalProduct {
  domain: string;
  blueprintId: string;
  title: string;
  price: number | null;
  currency: string;
  inStock: boolean | null;
  vendor?: string;
  handle?: string;
  variantId?: string;
  url?: string;
  imageUrl?: string;
  latencyMs: number;
}

export interface CanonicalJob {
  domain: string;
  blueprintId: string;
  jobId?: string;
  title: string;
  location?: string;
  department?: string;
  workplaceType?: string;
  salary?: string;
  summary?: string;
  updatedAt?: string;
  url?: string;
  latencyMs: number;
}

/**
 * Semantic price & currency normalizer:
 * Converts "$1,299.00", "€49.99", "£25", or numeric values into canonical { price, currency }.
 */
export function normalizePriceAndCurrency(raw: unknown): {
  price: number | null;
  currency: string;
} {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return { price: raw, currency: "USD" };
  }
  if (typeof raw !== "string" || !raw.trim()) {
    return { price: null, currency: "USD" };
  }
  const s = raw.trim();
  let currency = "USD";
  if (s.includes("€") || /\bEUR\b/i.test(s)) currency = "EUR";
  else if (s.includes("£") || /\bGBP\b/i.test(s)) currency = "GBP";
  else if (s.includes("¥") || /\bJPY\b/i.test(s)) currency = "JPY";
  else if (s.includes("₩") || /\bKRW\b/i.test(s)) currency = "KRW";

  const price = parseLocalePriceNumber(s);
  return { price: price !== null && Number.isFinite(price) ? price : null, currency };
}

function extractShopifyHandle(url?: unknown): string | undefined {
  if (typeof url !== "string") return undefined;
  const m = url.match(/\/products\/([^/?#]+)/i);
  return m?.[1];
}

const RELEVANCE_STOPWORDS = new Set([
  "the",
  "and",
  "for",
  "with",
  "from",
  "under",
  "best",
  "cheap",
  "buy",
  "new",
]);

function queryTokens(query: string): string[] {
  return query
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((w) => (w.length >= 2 || /[\p{Script=Han}\p{Script=Hangul}]/u.test(w)) && !RELEVANCE_STOPWORDS.has(w));
}

/**
 * Detects non-product storefront fallback placeholders (e.g. Shopify's "Digital Gift Card"
 * or "Shipping Protection") unless the user explicitly searched for them.
 */
function isStorefrontPlaceholderJunk(query: string, title: string, url?: string): boolean {
  const qLow = query.toLowerCase();
  const cleanUrlPath = url ? url.split("?")[0].split("#")[0].toLowerCase() : "";
  const blob = `${title} ${cleanUrlPath}`.toLowerCase();
  if (
    /\b(?:e-?gift|gift\s*card|gift-card)\b/.test(blob) &&
    !/\b(?:gift|card)\b/.test(qLow)
  ) {
    return true;
  }
  if (
    /\b(?:shipping|package|order|route)\s+protection\b/.test(blob) &&
    !/\b(?:protection|insurance)\b/.test(qLow)
  ) {
    return true;
  }
  return false;
}

const COMMERCE_SYNONYM_GROUPS: ReadonlyArray<ReadonlyArray<string>> = [
  ["backpack", "daypack", "rucksack", "ruck", "pack", "panel loader", "half zip", "travel bag", "bookbag", "knapsack"],
  ["pan", "skillet", "wok", "saute", "frypan", "cookware"],
  ["wallet", "cardholder", "bifold", "billfold", "money clip"],
  ["sneaker", "shoe", "runner", "trainer", "boot", "loafer"],
  ["bottle", "tumbler", "flask", "mug", "quencher", "canteen"],
  ["jacket", "coat", "parka", "anorak", "windbreaker", "vest"],
  ["hoodie", "sweatshirt", "pullover", "fleece", "crewneck"],
  ["headphone", "earbud", "earphone", "headset"],
  ["coffee", "espresso", "roast", "blend", "bean", "decaf"],
  ["luggage", "suitcase", "carry-on", "carryon", "roller", "duffel"],
];

function expandCommerceTokenVariants(tok: string): string[] {
  const stem = tok.endsWith("s") && tok.length > 3 ? tok.slice(0, -1) : tok;
  const out = new Set<string>([tok, stem]);
  for (const group of COMMERCE_SYNONYM_GROUPS) {
    if (group.some((g) => g === tok || g === stem)) {
      for (const g of group) out.add(g);
    }
  }
  return Array.from(out);
}

export function isProductRelevantToQuery(
  query: string,
  title: string,
  vendor?: string,
  url?: string,
): boolean {
  const tokens = queryTokens(query);
  if (tokens.length === 0) return true;
  // Strip tracking query strings (e.g. Shopify's ?_psq=wallet) so unrelated products never false-match!
  const cleanUrlPath = url ? url.split("?")[0].split("#")[0] : "";
  const haystack = `${title} ${vendor ?? ""} ${cleanUrlPath}`.toLowerCase();
  let matched = 0;
  for (const tok of tokens) {
    const variants = expandCommerceTokenVariants(tok);
    if (variants.some((v) => haystack.includes(v))) {
      matched++;
    }
  }
  const required = tokens.length <= 2 ? 1 : Math.ceil(tokens.length * 0.5);
  return matched >= required;
}

function parseBool(v: unknown): boolean | null {
  if (typeof v === "boolean") return v;
  if (typeof v === "string") {
    const low = v.trim().toLowerCase();
    if (low === "true" || low.includes("in stock") || low === "available") return true;
    if (low === "false" || low.includes("out of stock") || low.includes("sold out")) return false;
  }
  return null;
}

/**
 * Single-call Multi-Domain Parallel Fan-Out with adaptive tail-latency cutoff ("Tail at Scale"):
 * - Computes an adaptive ceiling from target blueprints' historical latencies (never blindly chopping
 *   naturally slower categories at a fixed 1.5s wall).
 * - Once `quorumRatio` (default 80%) of targets settle, starts a short `quorumGraceMs` window
 *   (default 450ms) so fast stragglers finish while truly hanging 15s outliers are dropped cleanly.
 */
/** Authoritative upper bound on parallel fanout domains across canonical engine, MCP tool schema, and API callers. */
export const MAX_FANOUT_DOMAINS = 50;

export async function fanoutRun(
  runner: WebRailRunner,
  targets: FanoutTarget[],
  opts: RunOptions & {
    budgetMs?: number;
    quorumRatio?: number;
    quorumGraceMs?: number;
    expectedMedianMs?: number;
    /** When true, wait up to budgetMs for every explicitly requested domain instead of early tail cutoff. */
    requireAllTargets?: boolean;
  } = {},
): Promise<FanoutOutcome> {
  const start = performance.now();
  // Deduplicate by (domain, intent, canonical params) so calls to the same action with distinct params
  // are never silently dropped.
  const MAX_FANOUT_TARGETS = MAX_FANOUT_DOMAINS;
  const dedupedTargets: FanoutTarget[] = [];
  const seenTargets = new Set<string>();
  const canonicalizeParams = (p?: ParamsMap): string => {
    if (!p) return "";
    const entries = Object.entries(p)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b));
    return JSON.stringify(entries);
  };
  for (const t of targets) {
    const key = `${t.domain.toLowerCase().trim()}::${t.intent}::${canonicalizeParams(t.params)}`;
    if (seenTargets.has(key)) continue;
    seenTargets.add(key);
    dedupedTargets.push(t);
    if (dedupedTargets.length >= MAX_FANOUT_TARGETS) break;
  }
  const activeTargets = dedupedTargets;
  const adaptiveDefaultBudget = opts.expectedMedianMs
    ? Math.min(8000, Math.max(4000, Math.round(opts.expectedMedianMs * 2.5)))
    : 5000;
  const budgetMs = opts.budgetMs ?? adaptiveDefaultBudget;
  const deadline = start + budgetMs;
  const quorumRatio = Math.min(1, Math.max(0.5, opts.quorumRatio ?? 0.8));
  const quorumGraceMs = opts.quorumGraceMs ?? 1200;
  const quorumTargetCount = Math.max(1, Math.ceil(activeTargets.length * quorumRatio));

  const completedDomains: string[] = [];
  const droppedStragglers: string[] = [];
  const failedDomains: Array<{ domain: string; reason: string }> = [];
  const results: Array<{ domain: string; intent: string; result: RunResult }> = [];
  const items: Array<ExtractedItem & { _domain: string; _blueprintId: string }> = [];

  if (activeTargets.length === 0) {
    return {
      ok: false,
      totalLatencyMs: 0,
      budgetMs,
      adaptiveQuorumTriggered: false,
      completedDomains,
      droppedStragglers,
      failedDomains,
      results,
      items,
    };
  }

  // Pre-warm missing remote blueprints WITHIN the overall budgetMs deadline so total fanout wall-clock
  // never exceeds budgetMs (no artificial floor above remaining budget, and skipped when offline).
  const prewarmCapMs = isOfflineMode(opts.offline)
    ? 0
    : Math.min(Math.floor(budgetMs * 0.4), Math.max(0, Math.floor(deadline - performance.now())));
  if (prewarmCapMs > 0) {
    let prewarmTimer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        Promise.allSettled(
          activeTargets.map((t) => runner.ensureBlueprint(t.domain, t.intent)),
        ),
        new Promise<void>((r) => {
          prewarmTimer = setTimeout(r, prewarmCapMs);
          if (typeof prewarmTimer.unref === "function") prewarmTimer.unref();
        }),
      ]);
    } finally {
      if (prewarmTimer) clearTimeout(prewarmTimer);
    }
  }

  let settledCount = 0;
  let adaptiveQuorumTriggered = false;
  const settledMap = new Map<
    number,
    { target: FanoutTarget; result: RunResult }
  >();

  const remainingBudgetMs = Math.max(0, Math.floor(deadline - performance.now()));
  if (remainingBudgetMs > 0) {
    await new Promise<void>((resolveAll) => {
      let finished = false;
      let graceTimer: ReturnType<typeof setTimeout> | null = null;
      const done = () => {
        if (finished) return;
        finished = true;
        clearTimeout(hardTimer);
        if (graceTimer) clearTimeout(graceTimer);
        resolveAll();
      };

      const hardTimer = setTimeout(done, remainingBudgetMs);
      if (typeof hardTimer.unref === "function") hardTimer.unref();

      activeTargets.forEach((target, idx) => {
        const perCallTimeoutMs = Math.max(
          10,
          Math.min(opts.timeoutMs ?? remainingBudgetMs, remainingBudgetMs),
        );
        runner
          .run(target.domain, target.intent, target.params ?? {}, {
            ...opts,
            allowBrowserFallback: opts.allowBrowserFallback ?? false,
            autoHeal: opts.autoHeal ?? false,
            timeoutMs: perCallTimeoutMs,
          })
          .catch(
            (err): RunResult => ({
              ok: false,
              blueprintId: `${target.domain}/${target.intent}`,
              version: 0,
              actionKind: "read",
              mode: "direct",
              healed: false,
              latencyMs: Math.round(performance.now() - start),
              llmTokensUsed: 0,
              estimatedCostUsd: 0,
              items: [],
              error: err instanceof Error ? err.message : String(err),
            }),
          )
          .then((result) => {
            if (finished) return;
            settledMap.set(idx, { target, result });
            settledCount++;
            if (settledCount >= activeTargets.length) {
              done();
              return;
            }
            // Adaptive tail cutoff: only cut off hanging tail outliers when fanning out across >=4 wildcard sites;
            // when the caller explicitly requests specific domains, wait up to remaining budgetMs for all of them.
            if (
              !opts.requireAllTargets &&
              activeTargets.length >= 4 &&
              settledCount >= quorumTargetCount &&
              !graceTimer
            ) {
              const boundedGraceMs = Math.max(
                10,
                Math.min(quorumGraceMs, Math.floor(deadline - performance.now())),
              );
              graceTimer = setTimeout(() => {
                adaptiveQuorumTriggered = true;
                done();
              }, boundedGraceMs);
              if (typeof graceTimer.unref === "function") graceTimer.unref();
            }
          });
      });
    });
  }

  activeTargets.forEach((target, idx) => {
    const entry = settledMap.get(idx);
    if (!entry) {
      droppedStragglers.push(target.domain);
      return;
    }
    if (!entry.result.ok) {
      failedDomains.push({
        domain: target.domain,
        reason: entry.result.error ?? "failed",
      });
      return;
    }
    completedDomains.push(target.domain);
    results.push({
      domain: target.domain,
      intent: target.intent,
      result: entry.result,
    });
    for (const item of entry.result.items) {
      items.push({
        ...item,
        _domain: target.domain,
        _blueprintId: entry.result.blueprintId,
      });
    }
  });

  return {
    ok: completedDomains.length > 0,
    totalLatencyMs: Math.round(performance.now() - start),
    budgetMs,
    adaptiveQuorumTriggered,
    completedDomains,
    droppedStragglers,
    failedDomains,
    results,
    items,
  };
}

const DEFAULT_CLOUD_COMMERCE_DOMAINS = [
  "ridge.com",
  "fellowproducts.com",
  "allbirds.com",
  "peakdesign.com",
  "awaytravel.com",
];

const DEFAULT_CLOUD_JOB_DOMAINS = [
  "anthropic.com",
  "openai.com",
  "stripe.com",
  "linear.app",
  "vercel.com",
  "figma.com",
];

export function createCanonicalNamespaces(
  registry: BlueprintRegistry,
  runner: WebRailRunner,
) {
  return {
    fanout: (targets: FanoutTarget[], opts?: RunOptions & { budgetMs?: number }) =>
      fanoutRun(runner, targets, opts),

    commerce: {
      async search(params: {
        query: string;
        domains?: string[];
        maxPrice?: number;
        inStockOnly?: boolean;
        limitPerStore?: number;
        maxStores?: number;
        budgetMs?: number;
        sortBy?: "price_asc" | "price_desc" | "relevance" | "source_order";
        offset?: number;
        /** Filter out unrelated storefront fallback suggestions (default true). */
        strictRelevance?: boolean;
        runOptions?: RunOptions;
      }) {
        const limitPerStore = params.limitPerStore ?? 3;
        const maxStores = params.maxStores ?? 8;
        const localCommerceDomains = registry
          .list({ intent: "search_products" })
          .filter((bp) => bp.telemetry.preferredMode === "direct")
          .slice(0, maxStores)
          .map((bp) => bp.domain);
        const candidateDomains =
          params.domains && params.domains.length > 0
            ? params.domains
            : localCommerceDomains.length >= 2
              ? localCommerceDomains
              : DEFAULT_CLOUD_COMMERCE_DOMAINS.slice(0, maxStores);

        const histMs = candidateDomains
          .map((d) => registry.get(d, "search_products")?.telemetry.avgTier1Ms ?? 0)
          .filter((ms) => ms > 0)
          .sort((a, b) => a - b);
        const expectedMedianMs =
          histMs.length > 0 ? histMs[Math.floor(histMs.length / 2)] : undefined;

        const fan = await fanoutRun(
          runner,
          candidateDomains.map((domain) => ({
            domain,
            intent: "search_products",
            params: { query: params.query, limit: limitPerStore },
          })),
          {
            ...(params.runOptions ?? {}),
            limit: limitPerStore,
            budgetMs: params.budgetMs,
            expectedMedianMs,
            requireAllTargets: Boolean(params.domains && params.domains.length > 0),
          },
        );

        // Enforce strict relevance by default (`strictRelevance !== false`) consistently across both
        // broad fan-out and explicit-domain searches, matching the documented contract.
        const useStrictTokenFilter = params.strictRelevance !== false;

        const seen = new Set<string>();
        const candidates: CanonicalProduct[] = [];

        for (const r of fan.results) {
          for (const raw of r.result.items) {
            const title = String(raw.title ?? "").trim();
            if (!title) continue;
            const url = typeof raw.url === "string" ? raw.url : undefined;
            const dedupeKey = `${r.domain}::${url ?? title.toLowerCase()}`;
            if (seen.has(dedupeKey)) continue;
            seen.add(dedupeKey);

            const { price, currency } = normalizePriceAndCurrency(raw.price);
            const inStock = parseBool(raw.available ?? raw.availability ?? raw.inStock);
            const vendor = typeof raw.vendor === "string" ? raw.vendor : undefined;

            if (
              params.strictRelevance !== false &&
              isStorefrontPlaceholderJunk(params.query, title, url)
            ) {
              continue;
            }
            if (
              useStrictTokenFilter &&
              !isProductRelevantToQuery(params.query, title, vendor, url)
            ) {
              continue;
            }
            if (
              params.maxPrice !== undefined &&
              price !== null &&
              price > params.maxPrice
            ) {
              continue;
            }
            if (params.inStockOnly && inStock === false) {
              continue;
            }

            const imageUrl =
              typeof raw.imageUrl === "string"
                ? raw.imageUrl
                : typeof raw.image === "string"
                  ? raw.image
                  : undefined;

            candidates.push({
              domain: r.domain,
              blueprintId: r.result.blueprintId,
              title,
              price,
              currency,
              inStock,
              vendor,
              handle:
                typeof raw.handle === "string"
                  ? raw.handle
                  : extractShopifyHandle(url),
              variantId:
                raw.variantId !== undefined && raw.variantId !== null
                  ? String(raw.variantId)
                  : undefined,
              url,
              ...(imageUrl ? { imageUrl } : {}),
              latencyMs: r.result.latencyMs,
            });
          }
        }

        // When strictRelevance is not explicitly disabled, filter out irrelevant fuzzy cross-store noise
        // (e.g. a coffee store returning "Double Wall Carafe" on a "wallet" search) whenever at least one
        // store returned genuinely query-relevant items, or unconditionally on broad unfiltered fan-outs.
        const relevantCandidates =
          params.strictRelevance === false
            ? candidates
            : candidates.filter((p) =>
                isProductRelevantToQuery(params.query, p.title, p.vendor, p.url),
              );
        const finalCandidates =
          useStrictTokenFilter || relevantCandidates.length > 0
            ? relevantCandidates
            : candidates;

        const ranked = rankAndSelectItems(finalCandidates, {
          query: params.strictRelevance === false ? undefined : params.query,
          limit: Math.max(finalCandidates.length, 1),
          offset: params.offset ?? 0,
          sortBy: params.sortBy ?? "relevance",
          matchMode: "score_only",
          getFields: (p) => ({
            title: p.title,
            secondary: [p.vendor ?? "", p.domain],
            url: p.url,
            price: p.price,
            inStock: p.inStock,
          }),
        });
        const products = ranked.items;

        return {
          ok: products.length > 0,
          query: params.query,
          totalLatencyMs: fan.totalLatencyMs,
          storesQueried: candidateDomains.length,
          storesSucceeded: fan.completedDomains.length,
          droppedStragglers: fan.droppedStragglers,
          totalMatched: ranked.meta.totalMatched,
          rankingStrategy: ranked.meta.strategy,
          products,
        };
      },

      async getProduct(domain: string, handle: string, opts?: RunOptions) {
        const res = await runner.run(domain, "get_product", { handle }, opts);
        const raw = res.items[0];
        if (!res.ok || !raw) {
          return { ok: false as const, error: res.error, result: res };
        }
        // Store product pages give the price in cents.
        const { price, currency } = normalizePriceAndCurrency(
          raw.price ?? (typeof raw.priceCents === "number" ? raw.priceCents / 100 : undefined),
        );
        const product: CanonicalProduct = {
          domain,
          blueprintId: res.blueprintId,
          title: String(raw.title ?? ""),
          price,
          currency,
          inStock: parseBool(raw.available ?? raw.availability ?? raw.inStock),
          vendor: typeof raw.vendor === "string" ? raw.vendor : undefined,
          handle,
          variantId:
            raw.variantId !== undefined && raw.variantId !== null
              ? String(raw.variantId)
              : undefined,
          url: typeof raw.url === "string" ? raw.url : `https://${domain}/products/${handle}`,
          latencyMs: res.latencyMs,
        };
        return { ok: true as const, product, result: res };
      },

      async addToCart(
        domain: string,
        variantId: string,
        quantity = 1,
        opts?: RunOptions,
      ) {
        return runner.run(domain, "add_to_cart", { variantId, quantity }, opts);
      },

      async checkoutHandoff(
        domain: string,
        variantId: string,
        quantity = 1,
        opts?: RunOptions,
      ) {
        const res = await runner.run(
          domain,
          "add_to_cart",
          { variantId, quantity },
          opts,
        );
        return {
          ok: res.ok,
          domain,
          variantId,
          quantity,
          cartVerified: res.postActionVerified === true,
          checkoutUrl: res.checkoutHandoffUrl ?? `https://${domain}/cart`,
          dryRun: res.dryRun === true,
          latencyMs: res.latencyMs,
          item: res.items[0],
          error: res.error,
        };
      },

      /** What an order costs in the end, and the store's own page for the person to pay on. */
      checkout: {
        prepare: (request: CheckoutRequest, opts?: CheckoutOptions) => prepareCheckout(request, opts),
        open: (domain: string, checkoutId: string, opts?: CheckoutOptions & { seconds?: number }) => openCheckout(domain, checkoutId, { seconds: opts?.seconds }, opts),
        status: (domain: string, checkoutId: string, opts?: CheckoutOptions & { seconds?: number }) => readCheckout(domain, checkoutId, { seconds: opts?.seconds }, opts),
        cancel: (domain: string, checkoutId: string, opts?: CheckoutOptions) => cancelCheckout(domain, checkoutId, opts),
      },
    },

    jobs: {
      async search(params: {
        query?: string;
        domains?: string[];
        remoteOnly?: boolean;
        limitPerBoard?: number;
        offset?: number;
        sortBy?: "relevance" | "newest" | "source_order";
        maxBoards?: number;
        budgetMs?: number;
        runOptions?: RunOptions;
      }) {
        const limitPerBoard = params.limitPerBoard ?? 5;
        const offset = Math.max(0, params.offset ?? 0);
        const maxBoards = params.maxBoards ?? 10;
        const q = params.query?.trim();
        const fetchLimit = INTERNAL_SCAN_LIMIT;
        const upstreamSafeLimit = Math.min(100, Math.max(limitPerBoard * 4, 50));

        const buildTargetParams = (domain: string, intent: string): ParamsMap => {
          const bp = registry.get(domain, intent);
          const usesLimitInUpstream =
            JSON.stringify(bp?.tier1_http?.queryParams ?? {}).includes("{{limit}}") ||
            (bp?.tier1_http?.bodyTemplate ?? "").includes("{{limit}}");
          return {
            ...(q ? { query: q } : {}),
            ...(usesLimitInUpstream ? { limit: upstreamSafeLimit } : {}),
          };
        };

        const localJobBlueprints = registry
          .list({ intent: "list_jobs" })
          .filter((bp) => bp.telemetry.preferredMode === "direct")
          .slice(0, maxBoards);
        const targets: FanoutTarget[] =
          params.domains && params.domains.length > 0
            ? params.domains.map((domain) => {
                const norm = domain.toLowerCase().replace(/^www\./, "");
                const intent =
                  norm === "weworkremotely.com" ||
                  (!registry.get(domain, "list_jobs") && registry.get(domain, "search_jobs"))
                    ? "search_jobs"
                    : "list_jobs";
                return {
                  domain,
                  intent,
                  params: buildTargetParams(domain, intent),
                };
              })
            : localJobBlueprints.length >= 2
              ? localJobBlueprints.map((bp) => ({
                  domain: bp.domain,
                  intent: bp.intent,
                  params: buildTargetParams(bp.domain, bp.intent),
                }))
              : DEFAULT_CLOUD_JOB_DOMAINS.slice(0, maxBoards).map((domain) => ({
                  domain,
                  intent: "list_jobs",
                  params: buildTargetParams(domain, "list_jobs"),
                }));

        const fan = await fanoutRun(runner, targets, {
          ...(params.runOptions ?? {}),
          limit: fetchLimit,
          budgetMs: params.budgetMs ?? 5000,
          requireAllTargets: Boolean(params.domains && params.domains.length > 0),
        });

        const jobs: CanonicalJob[] = [];
        const boardStats: Array<{
          domain: string;
          totalScanned: number;
          totalMatched: number;
          returned: number;
          hasMore: boolean;
        }> = [];
        let totalScanned = 0;
        let totalMatched = 0;
        let rankingStrategy = params.sortBy ?? (q ? "bm25_lite_idf_diverse" : "source_order");

        for (const r of fan.results) {
          const seen = new Set<string>();
          const boardCandidates: CanonicalJob[] = [];

          for (const raw of r.result.items) {
            const title = String(raw.title ?? "").trim();
            if (!title) continue;
            const location = typeof raw.location === "string" ? raw.location : undefined;
            const department = typeof raw.department === "string" ? raw.department : undefined;
            const workplaceType =
              typeof raw.workplaceType === "string" ? raw.workplaceType : undefined;
            const salary = typeof raw.salary === "string" ? raw.salary : undefined;
            const summary = typeof raw.summary === "string" ? raw.summary : undefined;
            const updatedAt =
              typeof raw.updatedAt === "string"
                ? raw.updatedAt
                : typeof raw.publishedAt === "string"
                  ? raw.publishedAt
                  : undefined;
            const url = typeof raw.url === "string" ? raw.url : undefined;
            const rawJobId =
              typeof raw.jobId === "string" || typeof raw.jobId === "number"
                ? String(raw.jobId).trim()
                : typeof raw.id === "string" || typeof raw.id === "number"
                  ? String(raw.id).trim()
                  : undefined;
            const inferredJobId =
              rawJobId ||
              (url
                ? (url.match(/[?&]gh_jid=([^&#]+)/)?.[1] ??
                    url.match(/\/jobs\/([^/?#]+)/)?.[1] ??
                    url.match(/ashbyhq\.com\/[^/]+\/([a-f0-9-]{8,})/i)?.[1] ??
                    url.match(/jobs\.lever\.co\/[^/]+\/([a-f0-9-]{8,})/i)?.[1])
                : undefined);
            if (params.remoteOnly) {
              const blob = `${title} ${location ?? ""} ${department ?? ""} ${workplaceType ?? ""}`.toLowerCase();
              if (!blob.includes("remote")) continue;
            }
            const dedupeKey = url ?? `${title.toLowerCase()}|${(location ?? "").toLowerCase()}`;
            if (seen.has(dedupeKey)) continue;
            seen.add(dedupeKey);

            boardCandidates.push({
              domain: r.domain,
              blueprintId: r.result.blueprintId,
              ...(inferredJobId ? { jobId: inferredJobId } : {}),
              title,
              location,
              department,
              ...(workplaceType ? { workplaceType } : {}),
              ...(salary ? { salary } : {}),
              ...(summary ? { summary } : {}),
              ...(updatedAt ? { updatedAt } : {}),
              url,
              latencyMs: r.result.latencyMs,
            });
          }

          const ranked = rankAndSelectItems(boardCandidates, {
            query: q,
            limit: limitPerBoard,
            offset,
            sortBy: params.sortBy ?? (q ? "relevance" : "source_order"),
            diversify: true,
            getFields: (j) => ({
              title: j.title,
              secondary: [
                j.department ?? "",
                j.location ?? "",
                j.workplaceType ?? "",
                j.summary ?? "",
              ],
              url: j.url,
              timestamp: j.updatedAt,
            }),
          });

          rankingStrategy = ranked.meta.strategy;
          totalScanned += ranked.meta.totalScanned;
          totalMatched += ranked.meta.totalMatched;
          boardStats.push({
            domain: r.domain,
            totalScanned: ranked.meta.totalScanned,
            totalMatched: ranked.meta.totalMatched,
            returned: ranked.meta.returned,
            hasMore: ranked.meta.hasMore,
          });
          jobs.push(...ranked.items);
        }

        return {
          ok: jobs.length > 0,
          query: params.query ?? "",
          totalLatencyMs: fan.totalLatencyMs,
          boardsQueried: targets.length,
          boardsSucceeded: fan.completedDomains.length,
          droppedStragglers: fan.droppedStragglers,
          scanLimit: INTERNAL_SCAN_LIMIT,
          totalScanned,
          totalMatched,
          offset,
          hasMore: boardStats.some((b) => b.hasMore),
          rankingStrategy,
          boardStats,
          jobs,
        };
      },
    },
  };
}
