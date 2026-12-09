import { chromium } from "playwright";
import { accelerate } from "../src/index.js";

/**
 * 1-line Playwright drop-in example:
 * Wraps any existing Playwright Page and accelerates compiled sites to ~200-350ms (0 LLM tokens).
 * Run: npx tsx examples/playwright-dropin.ts
 */
async function main() {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();

  try {
    // 1-line drop-in wrapper
    const fast = accelerate(page);

    const res = await fast.search("allbirds.com", "wool", { limit: 3 });
    console.log(
      `[allbirds] ok=${res.ok} mode=${res.mode} latency=${res.latencyMs}ms llmTokens=${res.llmTokensUsed}`,
    );
    for (const item of res.items) {
      console.log(`  - ${item.title} ($${item.price}) -> ${item.url}`);
    }

    const trending = await fast.run("github.com", "trending_repositories", {
      limit: 3,
    });
    console.log(
      `\n[github trending HTML] ok=${trending.ok} mode=${trending.mode} latency=${trending.latencyMs}ms llmTokens=${trending.llmTokensUsed}`,
    );
    for (const repo of trending.items) {
      console.log(`  - ${repo.title} (${repo.language ?? "n/a"}) -> ${repo.url}`);
    }
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
