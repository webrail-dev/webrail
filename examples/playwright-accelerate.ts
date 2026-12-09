/**
 * Playwright 1-line drop-in accelerator example.
 *
 * Run 1: executes normally in Playwright while compiling a declarative JSON blueprint.
 * Run 2+: executes via direct HTTP (~300ms, 0 LLM tokens) with automatic Playwright fallback.
 */
import { chromium } from "playwright";
import { accelerate } from "../src/index.js";

async function main() {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();

  // One-line drop-in wrapper over your existing Playwright page
  const fast = accelerate(page);

  // 1) Catalog site -> ~0.2s direct HTTP (0 browser)
  const search = await fast.search("ridge.com", "wallet", { limit: 3 });
  console.log({
    mode: search.mode,
    latencyMs: search.latencyMs,
    llmTokensUsed: search.llmTokensUsed,
    topItem: search.items[0],
  });

  // 2) Unseen public site -> Tier 1.5 auto-discovers over HTTP on Run #1 (0 browser!)
  const unseen = await fast.run("lobste.rs", "frontpage_stories", {}, { limit: 3 });
  console.log("Unseen site Run #1:", unseen.mode, unseen.latencyMs + "ms", unseen.items[0]?.title);

  // 3) Never-Break Passthrough + compact [e1]..[e80] AX-Tree snapshot for JS SPAs
  const safe = await fast.runOrFallback(
    "example.com",
    "custom_action",
    {},
    async (p) => {
      await p.goto("https://example.com", { waitUntil: "domcontentloaded" });
      const ax = await fast.snapshot();
      return { title: ax.title, estimatedTokens: ax.estimatedTokens, nodes: ax.nodeCount };
    },
  );
  console.log(
    "Fallback-protected result:",
    safe.source,
    safe.source === "webrail" ? safe.result.items : safe.value,
  );

  await browser.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
