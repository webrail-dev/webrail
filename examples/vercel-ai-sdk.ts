/**
 * Vercel AI SDK integration example (copy-paste template).
 *
 * Install in your app:
 *   npm install ai @ai-sdk/anthropic zod webrail
 */
import { z } from "zod";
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
 * Drop these tool definitions directly into Vercel AI SDK `generateText({ tools })`
 * or `streamText({ tools })`.
 */
export const webrailVercelTools = {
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
      webrail.commerce.search({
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
      webrail.jobs.search({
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
