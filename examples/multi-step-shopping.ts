import { createWebRail } from "../src/index.js";

/**
 * Multi-step 3-action live shopping agent flow with 0 browser & 0 execution AI tokens:
 *   1) search_products (read; bundled offline in `starter-blueprints/` and in hosted catalog)
 *   2) get_product (read live variant + in-stock availability; requires hosted public catalog)
 *   3) add_to_cart (POST write + GET /cart.js post-action state verification; requires hosted public catalog)
 *
 * Prerequisites:
 *   Hosted public catalog access via existing local config: run `npx -y webrail init` once
 *   (or set `WEBRAIL_API_KEY` and `WEBRAIL_REGISTRY_URL`). Direct SDK scripts read existing
 *   local config rather than triggering auto-provisioning (which is run by CLI/MCP commands).
 *
 * Run: npx tsx examples/multi-step-shopping.ts
 */
async function main() {
  const wr = createWebRail();
  const t0 = performance.now();

  const search = await wr.run("ridge.com", "search_products", {
    query: "wallet",
    limit: 3,
  });
  if (!search.ok || !search.items[0]?.url) {
    throw new Error("Search step failed");
  }
  const handle = String(search.items[0].url).match(/\/products\/([^/?#]+)/)?.[1];
  if (!handle) {
    throw new Error(`Could not extract handle from ${search.items[0].url}`);
  }
  console.log(
    `1) search_products (${search.latencyMs}ms, ${search.mode}): ${search.items[0].title}`,
  );

  const detail = await wr.run("ridge.com", "get_product", { handle });
  if (!detail.ok || !detail.items[0]?.variantId) {
    throw new Error("Product detail step failed");
  }
  const product = detail.items[0];
  const variantId = Number(product.variantId);
  console.log(
    `2) get_product (${detail.latencyMs}ms, ${detail.mode}): variant=${variantId} inStock=${product.available}`,
  );

  if (!product.available) {
    console.log("3) add_to_cart skipped: selected variant is currently out of stock.");
    return;
  }

  const cart = await wr.run("ridge.com", "add_to_cart", {
    variantId,
    quantity: 1,
  });
  if (!cart.ok || !cart.postActionVerified) {
    throw new Error("Cart write verification failed");
  }
  const totalMs = Math.round(performance.now() - t0);
  console.log(
    `3) add_to_cart (${cart.latencyMs}ms, POST write, postActionVerified=${cart.postActionVerified}): ${cart.items[0].title}`,
  );
  console.log(
    `\nTotal 3-step live flow: ${totalMs}ms | 0 browser tabs | 0 LLM tokens`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
