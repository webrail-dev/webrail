import { createWebRail } from "webrail";

/**
 * Three store steps over direct HTTPS, without a browser or a language model:
 *   1) search_products            find a product
 *   2) list_collection_products   price, stock and variantId of the products in a collection
 *   3) add_to_cart                put one in a new cart and read the cart back to check it
 *
 * Step 3 is a preview unless you pass --add. The last line is a checkout link for a person to open:
 * webrail never pays.
 *
 * `get_product` returns more detail about one product. Many stores answer it with HTTP 429, so this
 * example does not depend on it.
 *
 * Step 1 works right after install. Steps 2 and 3 need the shared catalog: run `npx -y webrail init`
 * once, or set WEBRAIL_API_KEY and WEBRAIL_REGISTRY_URL.
 *
 * Run: npx tsx examples/multi-step-shopping.ts [--add]
 */
async function main() {
  const wr = createWebRail();
  const dryRun = !process.argv.includes("--add");

  const search = await wr.run("ridge.com", "search_products", { query: "wallet" }, { limit: 3 });
  if (!search.ok) throw new Error(`Search failed: ${search.error}`);
  console.log(`1) search_products (${search.latencyMs} ms): ${search.items.map((p) => p.title).join(", ")}`);

  const listed = await wr.run("ridge.com", "list_collection_products", { handle: "wallets" }, { limit: 20 });
  if (!listed.ok) throw new Error(`Product list failed: ${listed.error}`);
  const product = listed.items.find((p) => p.available);
  if (!product) throw new Error("Nothing in stock in this collection.");
  console.log(
    `2) list_collection_products (${listed.latencyMs} ms): ${product.title}, $${product.price}, variant ${product.variantId}`,
  );

  const cart = await wr.commerce.checkoutHandoff("ridge.com", String(product.variantId), 1, { dryRun });
  if (!cart.ok) throw new Error(`Cart failed: ${cart.error}`);
  console.log(
    dryRun
      ? "3) add_to_cart: preview only, nothing was sent. Pass --add to create the cart."
      : `3) add_to_cart (${cart.latencyMs} ms): cart checked = ${cart.cartVerified}`,
  );
  console.log(`Checkout link: ${cart.checkoutUrl}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
