import { DEFAULT_BLOCK_INDICATORS, sanitizeBlueprint, type Blueprint } from "../schema/blueprint.js";
import { normalizeDomain } from "../registry/store.js";

/**
 * Generates a verified zero-eval Shopify storefront search blueprint for any standard Shopify domain.
 * Unlocks millions of Shopify storefronts with a single deterministic direct-HTTPS JSON wire pattern.
 */
export function createShopifySearchBlueprint(rawDomain: string, baseOrigin?: string): Blueprint {
  const domain = normalizeDomain(rawDomain);
  const origin = baseOrigin ? baseOrigin.replace(/\/+$/, "") : `https://${domain}`;
  return sanitizeBlueprint({
    id: `${domain}/search_products`,
    domain,
    intent: "search_products",
    description: `Search ${domain} Shopify storefront directly via compiled /search/suggest.json wire endpoint.`,
    version: 1,
    updatedAt: new Date().toISOString(),
    source: "seed",
    inputs: {
      query: {
        type: "string",
        required: true,
        default: "shirt",
        description: "Product search query",
      },
      limit: {
        type: "number",
        required: false,
        default: 10,
      },
    },
    tier1_http: {
      method: "GET",
      urlTemplate: `${origin}/search/suggest.json`,
      queryParams: {
        q: "{{query}}",
        "resources[type]": "product",
        // Shopify Predictive Search API enforces 1 <= resources[limit] <= 10 (HTTP 422 above 10);
        // request the API maximum of 10 and let extractor slice to smaller caller limits.
        "resources[limit]": "10",
      },
      headers: {
        accept: "application/json",
      },
      impersonate: "chrome",
      responseType: "json",
      blockIndicators: [...DEFAULT_BLOCK_INDICATORS],
      itemsPath: "resources.results.products",
      fields: {
        title: { path: "title", transform: "trim", regexGroup: 1 },
        handle: { path: "handle", transform: "trim", regexGroup: 1 },
        price: { path: "price", transform: "price", regexGroup: 1 },
        vendor: { path: "vendor", transform: "trim", regexGroup: 1 },
        url: {
          path: "url",
          transform: "url",
          urlPrefix: origin,
          regexGroup: 1,
        },
        imageUrl: {
          path: "image",
          fallbackPaths: ["featured_image.url"],
          transform: "url",
          urlPrefix: origin,
          regexGroup: 1,
        },
      },
    },
    tier2_dom: {
      steps: [
        {
          action: "goto",
          urlTemplate: `${origin}/search?q={{query}}`,
          waitUntil: "domcontentloaded",
        },
        { action: "waitMs", ms: 2000 },
      ],
      itemSelector: 'a[href*="/products/"]',
      fields: {
        title: { selector: "@self", transform: "trim", regexGroup: 1 },
        url: {
          selector: "@self",
          attr: "href",
          transform: "url",
          urlPrefix: origin,
          regexGroup: 1,
        },
      },
    },
    outputContract: {
      minItems: 1,
      requiredFields: ["title", "url"],
      minFieldCoverage: 0.7,
    },
    telemetry: {
      runs: 0,
      tier1Hits: 0,
      tier2Fallbacks: 0,
      heals: 0,
      avgTier1Ms: 0,
      preferredMode: "direct",
      directFailStreak: 0,
    },
  });
}
