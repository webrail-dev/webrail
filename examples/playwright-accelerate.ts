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

  // Uses compiled direct-HTTP blueprint when available; falls back seamlessly to Playwright otherwise
  const search = await fast.search("ridge.com", "wallet", { limit: 3 });
  console.log({
    mode: search.mode,
    latencyMs: search.latencyMs,
    llmTokensUsed: search.llmTokensUsed,
    topItem: search.items[0],
  });

  // Never-Break Passthrough: if webrail cannot handle a site, your own Playwright callback runs
  const safe = await fast.runOrFallback(
    "example.com",
    "custom_action",
    {},
    async (p) => {
      await p.goto("https://example.com", { waitUntil: "domcontentloaded" });
      return p.title();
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
