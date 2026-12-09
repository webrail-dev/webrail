/**
 * OpenAI Agents SDK integration example (MCP & function-tool patterns).
 *
 * Pattern A (recommended, 3 lines): attach webrail as a native MCP server (stdio or Streamable HTTP).
 * Pattern B (direct SDK): wrap canonical commerce/jobs methods as function tools.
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
 *   instructions: "Always use webrail tools first for stores, job boards, GitHub, and tech news.",
 *   mcpServers: [mcpServer],
 * });
 *
 * const result = await run(agent, "Compare wallet prices across ridge.com and check Linear engineering jobs.");
 * console.log(result.finalOutput);
 */

/** Pattern B: Direct zero-overhead TypeScript helper for OpenAI tool handlers. */
export async function handleWebrailToolCall(
  name: "commerce_search" | "jobs_search" | "checkout_handoff",
  args: Record<string, unknown>,
) {
  if (name === "commerce_search") {
    return webrail.commerce.search({
      query: String(args.query ?? ""),
      domains: Array.isArray(args.domains) ? args.domains.map(String) : undefined,
      sortBy: args.sortBy === "price_asc" ? "price_asc" : "relevance",
      limitPerStore: Number(args.limitPerStore ?? 5),
    });
  }
  if (name === "jobs_search") {
    return webrail.jobs.search({
      query: typeof args.query === "string" ? args.query : undefined,
      domains: Array.isArray(args.domains) ? args.domains.map(String) : undefined,
      limitPerBoard: Number(args.limitPerBoard ?? 5),
    });
  }
  return webrail.commerce.checkoutHandoff(
    String(args.domain ?? "ridge.com"),
    String(args.variantId ?? ""),
    Number(args.quantity ?? 1),
    { dryRun: args.dryRun !== false },
  );
}
