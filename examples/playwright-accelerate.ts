/**
 * Playwright 1-line drop-in accelerator example.
 *
 * Prerequisites:
 *   npx playwright install chromium   # one-time browser binary install for Playwright fallback
 *
 * Run 1: executes normally in Playwright while compiling a declarative JSON workflow.
 * Run 2+: executes via direct HTTPS (~0.2s, 0 execution AI tokens) with automatic local browser fallback.
 * Note: `ridge.com/search_products` is bundled offline in `starter-blueprints/`. For other hosted
 *       catalog stores in a direct SDK script, run `npx -y webrail init` once (or set `WEBRAIL_API_KEY`
 *       and `WEBRAIL_REGISTRY_URL`), since direct SDK scripts read existing local config while
 *       automatic key provisioning is run by CLI/MCP commands.
 */
import { chromium } from "playwright";
import { accelerate } from "../src/index.js";

async function main() {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();

  // One-line drop-in wrapper over your existing Playwright page
  const fast = accelerate(page);

  // 1) Verified site -> ~0.2s direct HTTPS (0 browser)
  const search = await fast.search("ridge.com", "wallet", { limit: 3 });
  console.log({
    mode: search.mode,
    latencyMs: search.latencyMs,
    llmTokensUsed: search.llmTokensUsed,
    topItem: search.items[0],
  });

  // 2) Unseen (uncataloged) public site -> automatic first-run HTTPS discovery on Run #1 (0 browser)
  const unseen = await fast.run("example.org", "frontpage_stories", {}, { limit: 3 });
  console.log("Unseen site Run #1:", unseen.mode, unseen.latencyMs + "ms", unseen.items[0]?.title);

  // 3) Passthrough fallback + interactive browser elements snapshot for JS SPAs
  const safe = await fast.runOrFallback(
    "example.com",
    "custom_action",
    {},
    async (p) => {
      await p.goto("https://example.com", { waitUntil: "domcontentloaded" });
      const snapshot = await fast.snapshot();
      return { title: snapshot.title, estimatedTokens: snapshot.estimatedTokens, nodes: snapshot.nodeCount };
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
