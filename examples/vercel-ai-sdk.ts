/**
 * Vercel AI SDK integration example (copy-paste template).
 *
 * Install in your app:
 *   npm install ai @ai-sdk/anthropic zod webrail
 */
import { z } from "zod";
import { createWebRail } from "../src/index.js";

const rail = createWebRail();

/**
 * Drop these tool definitions directly into Vercel AI SDK `generateText({ tools })`
 * or `streamText({ tools })`.
 *
 * Full 3-tier execution out of the box:
 * - Tier 1 (catalog): ~0.2s direct HTTP
 * - Tier 1.5 (unseen public sites): auto-discovers JSON/Shopify/WordPress/Next.js/RSS/SSR on run 1 (0 browser)
 * - Tier 2 (unseen JS SPAs / interactive forms): `actOnPage` steps through compact [e1]..[e80] AX-Tree
 *   and auto-compiles a 0.2s blueprint on finish for all future runs!
 */
export const webrailVercelTools = {
  runWebAction: {
    description:
      "Run any site action over direct HTTP (~0.2s). On unseen public sites, automatically discovers structured HTTP endpoints on run 1 with 0 browser.",
    parameters: z.object({
      domain: z.string(),
      intent: z.string(),
      query: z.string().optional(),
      limit: z.number().int().min(1).max(25).default(5),
    }),
    execute: async (args: { domain: string; intent: string; query?: string; limit?: number }) =>
      rail.run(args.domain, args.intent, args.query ? { query: args.query } : {}, {
        limit: args.limit ?? 5,
      }),
  },

  actOnPage: {
    description:
      "1st-run interactive fallback for unseen JS SPAs or multi-step forms (open -> click/type via compact AX-Tree -> finish auto-compiles a 0.2s blueprint for run 2+).",
    parameters: z.object({
      action: z.enum(["open", "click", "type", "finish", "close"]),
      sessionId: z.string().optional(),
      url: z.string().url().optional(),
      ref: z.string().optional(),
      text: z.string().optional(),
      intent: z.string().optional(),
    }),
    execute: async (args: {
      action: "open" | "click" | "type" | "finish" | "close";
      sessionId?: string;
      url?: string;
      ref?: string;
      text?: string;
      intent?: string;
    }) => {
      if (args.action === "open" && args.url) return rail.act.open({ url: args.url });
      if (args.action === "finish" && args.sessionId) {
        const res = await rail.act.finish({ sessionId: args.sessionId, intent: args.intent ?? "custom_action" });
        if (res.compiled?.ok && res.compiled.blueprint) rail.registry.save(res.compiled.blueprint);
        return res;
      }
      if (args.action === "close" && args.sessionId) return { ok: await rail.act.close(args.sessionId) };
      if (args.sessionId && (args.action === "click" || args.action === "type")) {
        return rail.act.step({ sessionId: args.sessionId, action: args.action, ref: args.ref, text: args.text });
      }
      return { ok: false, error: "Invalid action arguments" };
    },
  },

  searchProducts: {
    description:
      "Search products across multiple stores in parallel (~300ms direct HTTP, 0 browser overhead).",
    parameters: z.object({
      query: z.string(),
      domains: z.array(z.string()).optional(),
      maxPrice: z.number().optional(),
      sortBy: z.enum(["relevance", "price_asc", "price_desc"]).default("price_asc"),
    }),
    execute: async (args: {
      query: string;
      domains?: string[];
      maxPrice?: number;
      sortBy?: "relevance" | "price_asc" | "price_desc";
    }) =>
      rail.commerce.search({
        query: args.query,
        domains: args.domains,
        maxPrice: args.maxPrice,
        sortBy: args.sortBy,
        limitPerStore: 5,
      }),
  },

  searchJobs: {
    description:
      "Search engineering and company job boards in parallel (~200ms direct HTTP, 10k-item local scan + BM25-lite diversity ranking).",
    parameters: z.object({
      query: z.string(),
      domains: z.array(z.string()).optional(),
      remoteOnly: z.boolean().optional(),
      limitPerBoard: z.number().int().min(1).max(25).default(5),
    }),
    execute: async (args: {
      query: string;
      domains?: string[];
      remoteOnly?: boolean;
      limitPerBoard?: number;
    }) =>
      rail.jobs.search({
        query: args.query,
        domains: args.domains,
        remoteOnly: args.remoteOnly,
        limitPerBoard: args.limitPerBoard,
      }),
  },
};

/*
// Usage with Vercel AI SDK:
import { generateText } from "ai";
import { anthropic } from "@ai-sdk/anthropic";

const { text } = await generateText({
  model: anthropic("claude-sonnet-4-5"),
  tools: webrailVercelTools,
  maxSteps: 4,
  prompt: "Find the cheapest in-stock wallet on ridge.com and check Anthropic research engineer openings.",
});
*/
