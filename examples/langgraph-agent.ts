/**
 * LangGraph / LangChain.js tool node integration example.
 *
 * Exposes `webrail` direct-HTTP actions as deterministic tools with:
 * - 10,000-item local filtering + BM25-lite IDF/diversity ranking
 * - Adaptive Quorum straggler cutoff (never hangs on 1 slow site)
 * - Deterministic offline VCR replay (`WEBRAIL_MODE=replay`) for fast CI evals
 */
import {
  BlueprintRegistry,
  WebRailRunner,
  createCanonicalNamespaces,
  resolveDefaultBlueprintsDir,
} from "../src/index.js";

const registry = new BlueprintRegistry(resolveDefaultBlueprintsDir());
const runner = new WebRailRunner(registry);
const webrail = createCanonicalNamespaces(registry, runner);

export interface LangGraphWebTaskState {
  query: string;
  domains?: string[];
  category: "commerce" | "jobs";
  results?: unknown;
  latencyMs?: number;
}

/** Drop directly into `new StateGraph(...).addNode("webrail_fetch", webrailFetchNode)` */
export async function webrailFetchNode(
  state: LangGraphWebTaskState,
): Promise<Partial<LangGraphWebTaskState>> {
  if (state.category === "commerce") {
    const out = await webrail.commerce.search({
      query: state.query,
      domains: state.domains,
      sortBy: "price_asc",
      limitPerStore: 5,
      budgetMs: 2500,
    });
    return { results: out.products, latencyMs: out.totalLatencyMs };
  }

  const out = await webrail.jobs.search({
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

if (import.meta.url === `file://${process.argv[1]}`) {
  const out = await webrailFetchNode({
    category: "jobs",
    query: "research engineer",
    domains: ["anthropic.com", "linear.app", "vercel.com"],
  });
  console.log(JSON.stringify(out, null, 2));
}
