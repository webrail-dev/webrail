/**
 * OpenAI Agents SDK integration example (MCP & function-tool patterns).
 *
 * Pattern A (recommended, 3 lines): attach webrail as a native MCP server (stdio or Streamable HTTP).
 * Pattern B (direct SDK): wrap canonical commerce/jobs methods as function tools.
 */
import { createWebRail } from "webrail";

const rail = createWebRail();

/**
 * Pattern A: OpenAI Agents SDK with `MCPServerStdio` or `MCPServerStreamableHttp`:
 *
 * import { Agent, run, MCPServerStdio } from "@openai/agents";
 *
 * const mcpServer = new MCPServerStdio({
 *   name: "webrail",
 *   fullCommand: "npx -y webrail mcp",
 * });
 * await mcpServer.connect();
 *
 * const agent = new Agent({
 *   name: "Fast Web Researcher",
 *   instructions:
 *     "Use webrail_fanout / webrail_run first (automatic first-run direct HTTPS discovery on unseen public sites). " +
 *     "Only use webrail_act when an unseen SPA or logged-in page needs clicks/forms, then finish to compile a 0.2s HTTPS workflow.",
 *   mcpServers: [mcpServer],
 * });
 *
 * const result = await run(agent, "Compare wallet prices across ridge.com and check Linear engineering jobs.");
 * console.log(result.finalOutput);
 */

/** Pattern B: Direct zero-overhead TypeScript helper for OpenAI tool handlers (direct HTTPS with automatic discovery and local browser fallback). */
export async function handleWebrailToolCall(
  name: "run_action" | "commerce_search" | "jobs_search" | "checkout_handoff",
  args: Record<string, unknown>,
) {
  if (name === "run_action") {
    return rail.run(
      String(args.domain ?? ""),
      String(args.intent ?? "search_products"),
      typeof args.query === "string" ? { query: args.query } : {},
      { limit: Number(args.limit ?? 5) },
    );
  }
  if (name === "commerce_search") {
    return rail.commerce.search({
      query: String(args.query ?? ""),
      domains: Array.isArray(args.domains) ? args.domains.map(String) : undefined,
      sortBy: args.sortBy === "price_asc" ? "price_asc" : "relevance",
      limitPerStore: Number(args.limitPerStore ?? 5),
    });
  }
  if (name === "jobs_search") {
    return rail.jobs.search({
      query: typeof args.query === "string" ? args.query : undefined,
      domains: Array.isArray(args.domains) ? args.domains.map(String) : undefined,
      limitPerBoard: Number(args.limitPerBoard ?? 5),
    });
  }
  return rail.commerce.checkoutHandoff(
    String(args.domain ?? "ridge.com"),
    String(args.variantId ?? ""),
    Number(args.quantity ?? 1),
    { dryRun: args.dryRun !== false },
  );
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const out = await handleWebrailToolCall("commerce_search", { query: "wallet", domains: ["ridge.com"] });
  console.log(JSON.stringify(out, null, 2));
}
