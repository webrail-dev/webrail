/**
 * Vercel AI SDK v5 integration example.
 * Install in your app: npm install ai@^5 @ai-sdk/anthropic@^2 zod@^4 webrail
 * Direct SDK scripts read existing local config (run `npx -y webrail init` once or set `WEBRAIL_API_KEY` + `WEBRAIL_REGISTRY_URL`).
 */
import { z } from "zod";
import { createWebRail } from "webrail";

const rail = createWebRail();

/**
 * Drop these tool definitions directly into Vercel AI SDK `generateText({ tools })`
 * or `streamText({ tools })`.
 *
 * Full execution flow out of the box:
 * - Direct HTTPS (verified sites): ~0.2s with 0 browser overhead
 * - Automatic first-run discovery (unseen public sites): discovers JSON/Shopify/WordPress/Next.js/RSS/SSR over HTTPS on run 1 (0 browser)
 * - Local browser fallback (unseen JS SPAs / interactive forms): `actOnPage` steps through interactive browser elements
 *   and compiles a reusable 0.2s HTTPS workflow on finish for all future runs
 */
export const webrailVercelTools = {
  runWebAction: {
    description:
      "Run any site action over direct HTTPS (~0.2s). On unseen public sites, automatic first-run discovery finds structured HTTPS endpoints on run 1 with 0 browser.",
    inputSchema: z.object({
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
      "First-run local browser fallback for unseen JS SPAs or multi-step forms (open -> click/type on interactive browser elements -> finish compiles a 0.2s HTTPS workflow for run 2+).",
    inputSchema: z.object({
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
      "Search products across multiple stores in parallel (~300ms direct HTTPS, 0 browser overhead).",
    inputSchema: z.object({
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
      "Search engineering and company job boards in parallel (~200ms direct HTTPS, 10k-item local scan + relevance/diversity ranking).",
    inputSchema: z.object({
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

/**
 * Structural Vercel AI SDK v5 `generateText` runner helper.
 * Generic over the caller's `LanguageModel` and `StopCondition` types so real
 * `generateText` and `stepCountIs` from `"ai"` (`npm install ai@^5 @ai-sdk/anthropic@^2 zod@^4 webrail`)
 * type-check with zero casts:
 *
 *   const { text } = await runWithVercelAiSdk({
 *     generateText,
 *     stepCountIs,
 *     model: anthropic("claude-sonnet-4-5"),
 *   });
 */
export async function runWithVercelAiSdk<TModel, TStop, TResult extends { text: string } = { text: string }>(deps: {
  generateText: (params: {
    model: TModel;
    tools: typeof webrailVercelTools;
    stopWhen: TStop;
    prompt: string;
  }) => Promise<TResult>;
  stepCountIs: (stepCount: number) => TStop;
  model: TModel;
  prompt?: string;
  maxSteps?: number;
}): Promise<TResult> {
  return deps.generateText({
    model: deps.model,
    tools: webrailVercelTools,
    stopWhen: deps.stepCountIs(deps.maxSteps ?? 4),
    prompt:
      deps.prompt ??
      "Find the cheapest in-stock wallet on ridge.com and check Anthropic research engineer openings.",
  });
}

/**
 * Self-contained dry-run verification that checks the AI SDK v5 `inputSchema`
 * and `stopWhen: stepCountIs(4)` wiring without requiring live provider keys.
 */
export async function verifyVercelAiSdkDryRun(): Promise<{
  ok: boolean;
  toolNames: string[];
  text: string;
}> {
  const toolNames: string[] = [];
  const stepCountIs = (steps: number) => ({ type: "step-count" as const, steps });
  const result = await runWithVercelAiSdk({
    model: { provider: "anthropic", modelId: "claude-sonnet-4-5" },
    stepCountIs,
    generateText: async ({ tools, stopWhen, prompt }) => {
      toolNames.push(...Object.keys(tools));
      const parsed = tools.searchProducts.inputSchema.parse({ query: "wallet" });
      return {
        text: `Verified ${toolNames.length} tools (stopWhen=${JSON.stringify(stopWhen)}, query=${parsed.query}, promptChars=${prompt.length})`,
      };
    },
  });
  return { ok: true, toolNames, text: result.text };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const out = await verifyVercelAiSdkDryRun();
  console.log(JSON.stringify(out, null, 2));
}
