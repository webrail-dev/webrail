/**
 * LangGraph / LangChain.js tool node integration example.
 *
 * Exposes `webrail` direct-HTTPS actions as deterministic tools with:
 * - 10,000-item local filtering + relevance and diversity ranking
 * - Adaptive straggler cutoff (never hangs on 1 slow site)
 * - Deterministic offline VCR replay (`WEBRAIL_OFFLINE=1 WEBRAIL_MODE=replay`) for CI evals (0 network calls);
 *   requires local blueprints and pre-recorded VCR fixtures (run once online with `WEBRAIL_MODE=record` first,
 *   otherwise replay returns `VCR_FIXTURE_MISSING`).
 * - Direct SDK scripts read existing local config (`npx -y webrail init` or `WEBRAIL_API_KEY` + `WEBRAIL_REGISTRY_URL`),
 *   since automatic key provisioning is run by CLI/MCP commands.
 */
import { createWebRail } from "../src/index.js";

const rail = createWebRail();

export interface LangGraphWebTaskState {
  query: string;
  domains?: string[];
  domain?: string;
  intent?: string;
  category: "commerce" | "jobs" | "direct";
  results?: unknown;
  latencyMs?: number;
}

/** Drop directly into `new StateGraph(...).addNode("webrail_fetch", webrailFetchNode)` */
export async function webrailFetchNode(
  state: LangGraphWebTaskState,
): Promise<Partial<LangGraphWebTaskState>> {
  if (state.category === "direct" && state.domain) {
    // Direct HTTPS (~0.2s) with automatic first-run discovery on unseen public sites (0 browser on run 1)
    const out = await rail.run(
      state.domain,
      state.intent ?? "search_products",
      state.query ? { query: state.query } : {},
      { limit: 5 },
    );
    return { results: out.items, latencyMs: out.latencyMs };
  }

  if (state.category === "commerce") {
    const out = await rail.commerce.search({
      query: state.query,
      domains: state.domains,
      sortBy: "price_asc",
      limitPerStore: 5,
      budgetMs: 2500,
    });
    return { results: out.products, latencyMs: out.totalLatencyMs };
  }

  const out = await rail.jobs.search({
    query: state.query,
    domains: state.domains,
    limitPerBoard: 5,
    budgetMs: 2500,
  });
  return {
    results: {
      totalScanned: out.totalScanned,
      totalMatched: out.totalMatched,
      boardStats: out.boardStats,
      jobs: out.jobs,
    },
    latencyMs: out.totalLatencyMs,
  };
}

// For offline replay (`WEBRAIL_OFFLINE=1 WEBRAIL_MODE=replay`), ensure local blueprints exist
// and run once online with `WEBRAIL_MODE=record` first to record VCR fixtures.
if (import.meta.url === `file://${process.argv[1]}`) {
  const out = await webrailFetchNode({
    category: "jobs",
    query: "research engineer",
    domains: ["anthropic.com", "linear.app", "vercel.com"],
  });
  console.log(JSON.stringify(out, null, 2));
}
