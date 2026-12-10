import * as cheerio from "cheerio";
import { executeHttp } from "../engine/http-client.js";
import { assertSafePublicUrl } from "../engine/net-guard.js";
import {
  detectBlock,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  verifyOutput,
  type ExtractedItem,
} from "../engine/extractor.js";
import { normalizeDomain } from "../registry/store.js";
import {
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  scrubUrlPathTokens,
  type Blueprint,
  type FieldExtractRule,
} from "../schema/blueprint.js";
import { classifyRecordedVisibility } from "./recorder.js";
import { alignSemanticFields } from "./diff-infer.js";
import { inferHtmlBlueprintFromPages } from "./html-infer.js";
import { createShopifySearchBlueprint } from "./shopify-template.js";

export type Tier15Strategy =
  | "direct_json"
  | "shopify_suggest"
  | "shopify_products"
  | "woocommerce_rest"
  | "wordpress_rest"
  | "nextdata"
  | "jsonld"
  | "rss_atom"
  | "static_html"
  | "none";

export interface Tier15DiscoveryOptions {
  url: string;
  intent: string;
  query?: string;
  visibility?: "public" | "private";
  orgId?: string;
  limit?: number;
  timeoutMs?: number;
  /** Override localhost SSRF policy explicitly (defaults to false in production, true in VITEST/WEBRAIL_ALLOW_LOCALHOST). */
  allowLocalhost?: boolean;
}

export interface Tier15DiscoveryResult {
  ok: boolean;
  tier: "tier1.5_http_discovery";
  strategy: Tier15Strategy;
  latencyMs: number;
  blocked?: boolean;
  loginRequired?: boolean;
  needsBrowser: boolean;
  blueprint?: Blueprint;
  items: ExtractedItem[];
  summary: string;
}

function allowLocalhostInEnv(): boolean {
  return process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true";
}

function findPrimaryJsonArray(
  obj: unknown,
  prefix = "",
  depth = 0,
): { path: string; items: Record<string, unknown>[]; score: number } | null {
  if (depth > 5 || obj === null || obj === undefined) return null;
  if (Array.isArray(obj)) {
    const records = obj.filter(
      (x): x is Record<string, unknown> =>
        typeof x === "object" && x !== null && !Array.isArray(x),
    );
    if (records.length >= 2) {
      const keys = Object.keys(records[0]);
      const rich = keys.filter((k) =>
        /title|name|headline|price|url|link|href|handle|slug|description|summary|author|id/i.test(k),
      );
      return {
        path: prefix,
        items: records,
        score: records.length * 2 + rich.length * 10 + Math.min(keys.length, 10),
      };
    }
    return null;
  }
  if (typeof obj === "object") {
    let best: { path: string; items: Record<string, unknown>[]; score: number } | null = null;
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const next = prefix ? `${prefix}.${k}` : k;
      const cand = findPrimaryJsonArray(v, next, depth + 1);
      if (cand && (!best || cand.score > best.score)) {
        best = cand;
      }
    }
    return best;
  }
  return null;
}

function extractQueryFromUrl(urlObj: URL, explicitQuery?: string): { key?: string; value?: string } {
  if (explicitQuery?.trim()) {
    for (const [k, v] of urlObj.searchParams.entries()) {
      if (v.trim().toLowerCase() === explicitQuery.trim().toLowerCase()) {
        return { key: k, value: explicitQuery.trim() };
      }
    }
    return { key: "q", value: explicitQuery.trim() };
  }
  for (const [k, v] of urlObj.searchParams.entries()) {
    if (/^(q|query|search|s|k|keyword|term)$/i.test(k) && v.trim().length >= 2) {
      return { key: k, value: v.trim() };
    }
  }
  return {};
}

function isSpaShellHtml(html: string): boolean {
  const $ = cheerio.load(html);
  const bodyText = $("body").clone().find("script,style,noscript").remove().end().text().replace(/\s+/g, " ").trim();
  const hasRootMount = $("#root, #app, #__next, [data-reactroot], app-root").length > 0;
  return hasRootMount && bodyText.length < 220;
}

function buildVerifiedJsonBlueprint(opts: {
  domain: string;
  intent: string;
  urlTemplate: string;
  queryParams?: Record<string, string>;
  itemsPath?: string;
  fields: Record<string, FieldExtractRule>;
  description: string;
  visibility?: "public" | "private";
  orgId?: string;
  inputs?: Blueprint["inputs"];
  origin: string;
  rawBody: string;
  limit: number;
}): { blueprint: Blueprint; items: ExtractedItem[] } | null {
  const isLocal = (() => {
    try {
      const h = new URL(opts.urlTemplate.replace(/\{\{[^}]+\}\}/g, "x")).hostname;
      return h === "127.0.0.1" || h === "localhost" || h === "::1";
    } catch {
      return false;
    }
  })();

  const requiredFields = opts.fields.title
    ? ["title"]
    : [Object.keys(opts.fields)[0]].filter(Boolean);
  if (requiredFields.length === 0) return null;

  const blueprint = sanitizeBlueprint({
    id: `${opts.domain}/${opts.intent}`,
    domain: opts.domain,
    intent: opts.intent,
    actionKind: "read",
    visibility: opts.visibility ?? "public",
    orgId: opts.orgId,
    description: opts.description,
    version: 1,
    updatedAt: new Date().toISOString(),
    source: "learned",
    inputs: opts.inputs ?? {},
    tier1_http: {
      method: "GET",
      urlTemplate: opts.urlTemplate,
      queryParams: opts.queryParams && Object.keys(opts.queryParams).length > 0 ? opts.queryParams : undefined,
      headers: { accept: "application/json" },
      impersonate: isLocal ? "none" : "chrome",
      responseType: "json",
      itemsPath: opts.itemsPath || undefined,
      fields: opts.fields,
    },
    outputContract: {
      minItems: 1,
      requiredFields,
      minFieldCoverage: 0.7,
    },
  });

  const items = extractFromJson(
    opts.rawBody,
    blueprint.tier1_http!.itemsPath,
    blueprint.tier1_http!.fields,
    opts.origin,
    opts.limit,
  );
  const check = verifyOutput(items, blueprint.outputContract, opts.limit);
  if (!check.valid || items.length === 0) return null;
  return { blueprint, items };
}

/**
 * Tier 1.5 Browserless HTTP Auto-Discovery.
 * Attempts pure-HTTP discovery (Direct JSON, Shopify Storefront, WooCommerce/WordPress REST,
 * __NEXT_DATA__, JSON-LD, RSS/Atom, Semantic SSR HTML) in ~300-500ms with ZERO browser launched.
 * Respects bot/CAPTCHA walls (never bypasses) and enforces strict SSRF protection.
 */
export async function discoverTier15Http(
  opts: Tier15DiscoveryOptions,
): Promise<Tier15DiscoveryResult> {
  const start = performance.now();
  const limit = Math.max(1, Math.min(opts.limit ?? 10, 50));
  const timeoutMs = Math.max(1500, Math.min(opts.timeoutMs ?? 8000, 15000));
  const allowLocal = opts.allowLocalhost ?? allowLocalhostInEnv();

  let urlObj: URL;
  try {
    urlObj = new URL(opts.url);
  } catch {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs: Math.round(performance.now() - start),
      needsBrowser: false,
      items: [],
      summary: `Invalid URL for Tier 1.5 discovery: ${opts.url}`,
    };
  }

  await assertSafePublicUrl(urlObj.toString(), { allowLocalhost: allowLocal });
  const domain = normalizeDomain(urlObj.hostname);
  const origin = urlObj.origin;
  const effectiveVisibility = classifyRecordedVisibility({
    explicitVisibility: opts.visibility,
    hostname: urlObj.hostname,
  });
  const isLocal =
    urlObj.hostname === "127.0.0.1" ||
    urlObj.hostname === "localhost" ||
    urlObj.hostname === "::1";
  const impersonate = isLocal ? "none" : "chrome";
  const queryInfo = extractQueryFromUrl(urlObj, opts.query);

  let primaryRes: Awaited<ReturnType<typeof executeHttp>>;
  try {
    primaryRes = await executeHttp({
      url: urlObj.toString(),
      method: "GET",
      impersonate,
      timeoutMs,
      enforcePublicHost: !allowLocal,
    });
  } catch (err) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs: Math.round(performance.now() - start),
      needsBrowser: true,
      items: [],
      summary: `Tier 1.5 HTTP fetch failed (${err instanceof Error ? err.message : String(err)}); falling back to Tier 2 browser.`,
    };
  }

  // Check HTTP 401 authentication wall BEFORE detectBlock so login walls are never misclassified as bot blocks
  if (primaryRes.status === 401) {
    const latencyMs = Math.round(performance.now() - start);
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs,
      loginRequired: true,
      needsBrowser: true,
      items: [],
      summary: `Login required on ${domain} (HTTP 401, ${latencyMs}ms). Attach your already-logged-in Chrome privately via: npx webrail compile <url> <intent> --private --cdp http://127.0.0.1:9222`,
    };
  }

  const blockReason = detectBlock(primaryRes.status, primaryRes.body, []);
  if (blockReason) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs: Math.round(performance.now() - start),
      blocked: true,
      needsBrowser: false,
      items: [],
      summary: `Target returned bot/access block (${blockReason}); respecting boundary without bypass.`,
    };
  }

  const contentType = String(primaryRes.headers["content-type"] ?? "").toLowerCase();
  const trimmedBody = primaryRes.body.trim();
  const safePathLabel = (() => {
    try {
      const scrubbed = scrubUrlPathTokens(urlObj.toString()).urlTemplate;
      return new URL(scrubbed.replace(/\{\{[^}]+\}\}/g, "param")).pathname;
    } catch {
      return "/endpoint";
    }
  })();

  // Strategy 1: Direct JSON endpoint
  if (
    primaryRes.status >= 200 &&
    primaryRes.status < 300 &&
    (contentType.includes("json") || trimmedBody.startsWith("{") || trimmedBody.startsWith("["))
  ) {
    try {
      const parsed = JSON.parse(trimmedBody) as unknown;
      const found = findPrimaryJsonArray(parsed);
      if (found && found.items.length >= 1) {
        const fields = alignSemanticFields(found.items[0], origin);
        if (fields.title || Object.keys(fields).length >= 2) {
          const qp: Record<string, string> = {};
          const inputs: Blueprint["inputs"] = {};
          let inlineScrubbed = 0;
          for (const [k, v] of urlObj.searchParams.entries()) {
            if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
              inlineScrubbed++;
              const safeParam = k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|_+$/g, "") || "token";
              qp[k] = `{{${safeParam}}}`;
              inputs[safeParam] = {
                type: "string",
                required: true,
                description: `Runtime credential/token parameter (${safeParam}); never stored in blueprints.`,
              };
            } else if (queryInfo.key && k === queryInfo.key) {
              qp[k] = "{{query}}";
              inputs.query = {
                type: "string",
                required: true,
                default: queryInfo.value,
                description: `Search query for ${domain}/${opts.intent}`,
              };
            } else {
              qp[k] = v;
            }
          }
          const built = buildVerifiedJsonBlueprint({
            domain,
            intent: opts.intent,
            urlTemplate: `${origin}${urlObj.pathname}`,
            queryParams: qp,
            itemsPath: found.path || undefined,
            fields,
            description: `Tier 1.5 direct JSON discovery for ${domain} (${safePathLabel})`,
            visibility: inlineScrubbed > 0 ? "private" : effectiveVisibility,
            orgId: opts.orgId,
            inputs,
            origin,
            rawBody: trimmedBody,
            limit,
          });
          if (built) {
            const scrubbed = scrubBlueprintCredentials(built.blueprint);
            const finalBp = sanitizeBlueprint({
              ...scrubbed.blueprint,
              visibility:
                inlineScrubbed + scrubbed.scrubbedCount > 0 ? "private" : effectiveVisibility,
            });
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: "direct_json",
              latencyMs,
              needsBrowser: false,
              blueprint: finalBp,
              items: built.items,
              summary: `Tier 1.5 compiled ${finalBp.id} via direct JSON in ${latencyMs}ms (0 browser, ${built.items.length} items).`,
            };
          }
        }
      }
    } catch {
      // Fall through to HTML strategies
    }
  }

  // Strategy 1b: Direct RSS / Atom XML endpoint
  if (
    primaryRes.status >= 200 &&
    primaryRes.status < 300 &&
    (contentType.includes("rss") ||
      contentType.includes("atom") ||
      contentType.includes("xml") ||
      /^<(?:rss|feed|\?xml)\b/i.test(trimmedBody))
  ) {
    const isAtom = /<entry\b/i.test(trimmedBody);
    const hasItems = isAtom || /<item\b/i.test(trimmedBody);
    if (hasItems) {
      const itemSelector = isAtom ? "entry" : "item";
      const fields: Record<string, FieldExtractRule> = isAtom
        ? {
            title: { selector: "title", transform: "trim", regexGroup: 1 },
            url: { selector: "link", attr: "href", transform: "url", urlPrefix: origin, regexGroup: 1 },
            publishedAt: { selector: "updated, published", transform: "trim", regexGroup: 1 },
          }
        : {
            title: { selector: "title", transform: "trim", regexGroup: 1 },
            url: { selector: "link", transform: "url", urlPrefix: origin, regexGroup: 1 },
            publishedAt: { selector: "pubDate", transform: "trim", regexGroup: 1 },
          };
      const rawRssBp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: "read",
        visibility: effectiveVisibility,
        orgId: opts.orgId,
        description: `Tier 1.5 RSS/Atom feed discovery for ${domain} (${safePathLabel})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs: {},
        tier1_http: {
          method: "GET",
          urlTemplate: urlObj.toString(),
          impersonate,
          responseType: "html",
          itemSelector,
          fields,
        },
        outputContract: {
          minItems: 1,
          requiredFields: ["title"],
          minFieldCoverage: 0.7,
        },
      });
      const scrubbedRss = scrubBlueprintCredentials(rawRssBp);
      const bp = sanitizeBlueprint({
        ...scrubbedRss.blueprint,
        visibility: scrubbedRss.scrubbedCount > 0 ? "private" : effectiveVisibility,
      });
      const items = extractFromHtml(trimmedBody, itemSelector, undefined, fields, origin, limit);
      const check = verifyOutput(items, bp.outputContract, limit);
      if (check.valid && items.length >= 1) {
        const latencyMs = Math.round(performance.now() - start);
        return {
          ok: true,
          tier: "tier1.5_http_discovery",
          strategy: "rss_atom",
          latencyMs,
          needsBrowser: false,
          blueprint: bp,
          items,
          summary: `Tier 1.5 compiled ${bp.id} via RSS/Atom feed in ${latencyMs}ms (0 browser, ${items.length} items).`,
        };
      }
    }
  }

  if (primaryRes.status < 200 || primaryRes.status >= 400 || !trimmedBody) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs: Math.round(performance.now() - start),
      needsBrowser: true,
      items: [],
      summary: `Tier 1.5 received HTTP ${primaryRes.status}; requires Tier 2 browser.`,
    };
  }

  const html = primaryRes.body;
  const $ = cheerio.load(html);

  // Strategy 2: Shopify Storefront native JSON auto-discovery (0 browser!)
  const looksShopify =
    /cdn\.shopify\.com|Shopify\.theme|myshopify\.com|shopify-section/i.test(html);
  if (looksShopify) {
    if (queryInfo.value) {
      const shopifyBp = createShopifySearchBlueprint(domain);
      shopifyBp.intent = opts.intent;
      shopifyBp.id = `${domain}/${opts.intent}`;
      shopifyBp.visibility = effectiveVisibility;
      if (opts.orgId) shopifyBp.orgId = opts.orgId;
      try {
        const suggestUrl = `${origin}/search/suggest.json?q=${encodeURIComponent(queryInfo.value)}&resources[type]=product&resources[limit]=${limit}`;
        await assertSafePublicUrl(suggestUrl, { allowLocalhost: allowLocal });
        const sRes = await executeHttp({
          url: suggestUrl,
          method: "GET",
          headers: { accept: "application/json" },
          impersonate,
          timeoutMs: Math.min(timeoutMs, 5000),
          enforcePublicHost: !allowLocal,
        });
        if (sRes.status >= 200 && sRes.status < 300) {
          const items = extractFromJson(
            sRes.body,
            shopifyBp.tier1_http!.itemsPath,
            shopifyBp.tier1_http!.fields,
            origin,
            limit,
          );
          if (items.length >= 1) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: "shopify_suggest",
              latencyMs,
              needsBrowser: false,
              blueprint: shopifyBp,
              items,
              summary: `Tier 1.5 auto-discovered Shopify storefront search for ${domain} in ${latencyMs}ms (0 browser, ${items.length} products).`,
            };
          }
        }
      } catch {
        // try /products.json fallback below
      }
    }

    // Only fall back to unsearchable /products.json when no search query was requested
    // (prevents saving an unsearchable catalog blueprint under a search intent on 0 search matches).
    if (!queryInfo.value) {
      try {
        const prodUrl = `${origin}/products.json?limit=${Math.min(limit, 25)}`;
        await assertSafePublicUrl(prodUrl, { allowLocalhost: allowLocal });
        const pRes = await executeHttp({
          url: prodUrl,
          method: "GET",
          headers: { accept: "application/json" },
          impersonate,
          timeoutMs: Math.min(timeoutMs, 5000),
          enforcePublicHost: !allowLocal,
        });
        if (pRes.status >= 200 && pRes.status < 300) {
          const built = buildVerifiedJsonBlueprint({
            domain,
            intent: opts.intent,
            urlTemplate: `${origin}/products.json`,
            queryParams: { limit: "{{limit}}" },
            itemsPath: "products",
            fields: {
              title: { path: "title", transform: "trim", regexGroup: 1 },
              handle: { path: "handle", transform: "trim", regexGroup: 1 },
              price: { path: "variants.0.price", transform: "price", regexGroup: 1 },
              vendor: { path: "vendor", transform: "trim", regexGroup: 1 },
              url: {
                path: "handle",
                transform: "url",
                urlPrefix: `${origin}/products/`,
                regexGroup: 1,
              },
            },
            description: `Tier 1.5 auto-discovered Shopify /products.json catalog for ${domain}`,
            visibility: effectiveVisibility,
            orgId: opts.orgId,
            inputs: { limit: { type: "number", required: false, default: 10 } },
            origin,
            rawBody: pRes.body,
            limit,
          });
          if (built) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: "shopify_products",
              latencyMs,
              needsBrowser: false,
              blueprint: built.blueprint,
              items: built.items,
              summary: `Tier 1.5 auto-discovered Shopify catalog for ${domain} in ${latencyMs}ms (0 browser, ${built.items.length} products).`,
            };
          }
        }
      } catch {
        // continue to next strategy
      }
    }
  }

  // Strategy 3: WordPress / WooCommerce REST API auto-discovery (same-origin only)
  const wpApiLink = $('link[rel="https://api.w.org/"]').attr("href")?.trim();
  const looksWordPress = Boolean(wpApiLink) || /\/wp-content\/|wp-json/i.test(html);
  if (looksWordPress) {
    const wpBase = (() => {
      if (wpApiLink) {
        try {
          const parsed = new URL(wpApiLink, origin);
          if (parsed.origin === origin) return parsed.toString().replace(/\/+$/, "");
        } catch {
          // ignore
        }
      }
      return `${origin}/wp-json`;
    })();

    const wpCandidates: Array<{
      strategy: "woocommerce_rest" | "wordpress_rest";
      endpoint: string;
      fields: Record<string, FieldExtractRule>;
      desc: string;
    }> = [
      {
        strategy: "woocommerce_rest",
        endpoint: `${wpBase}/wc/store/v1/products`,
        fields: {
          title: { path: "name", transform: "decode_html", regexGroup: 1 },
          price: { path: "prices.price", transform: "price_cents", regexGroup: 1 },
          currency: { path: "prices.currency_code", transform: "trim", regexGroup: 1 },
          url: { path: "permalink", transform: "url", urlPrefix: origin, regexGroup: 1 },
        },
        desc: `Tier 1.5 WooCommerce Store API discovery for ${domain}`,
      },
      {
        strategy: "wordpress_rest",
        endpoint: `${wpBase}/wp/v2/posts`,
        fields: {
          title: { path: "title.rendered", transform: "decode_html", regexGroup: 1 },
          url: { path: "link", transform: "url", urlPrefix: origin, regexGroup: 1 },
          publishedAt: { path: "date", transform: "trim", regexGroup: 1 },
        },
        desc: `Tier 1.5 WordPress REST API discovery for ${domain}`,
      },
    ];

    for (const cand of wpCandidates) {
      try {
        const probeUrl = queryInfo.value
          ? `${cand.endpoint}?per_page=${Math.min(limit, 20)}&search=${encodeURIComponent(queryInfo.value)}`
          : `${cand.endpoint}?per_page=${Math.min(limit, 20)}`;
        await assertSafePublicUrl(probeUrl, { allowLocalhost: allowLocal });
        const wRes = await executeHttp({
          url: probeUrl,
          method: "GET",
          headers: { accept: "application/json" },
          impersonate,
          timeoutMs: Math.min(timeoutMs, 4000),
          enforcePublicHost: !allowLocal,
        });
        if (wRes.status >= 200 && wRes.status < 300) {
          const qp: Record<string, string> = { per_page: "{{limit}}" };
          const inputs: Blueprint["inputs"] = {
            limit: { type: "number", required: false, default: 10 },
          };
          if (queryInfo.value) {
            qp.search = "{{query}}";
            inputs.query = {
              type: "string",
              required: false,
              default: queryInfo.value,
              description: `Search query for ${domain}`,
            };
          }
          const built = buildVerifiedJsonBlueprint({
            domain,
            intent: opts.intent,
            urlTemplate: cand.endpoint,
            queryParams: qp,
            fields: cand.fields,
            description: cand.desc,
            visibility: effectiveVisibility,
            orgId: opts.orgId,
            inputs,
            origin,
            rawBody: wRes.body,
            limit,
          });
          if (built) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: cand.strategy,
              latencyMs,
              needsBrowser: false,
              blueprint: built.blueprint,
              items: built.items,
              summary: `Tier 1.5 compiled ${built.blueprint.id} via ${cand.strategy} in ${latencyMs}ms (0 browser, ${built.items.length} items).`,
            };
          }
        }
      } catch {
        // try next WP candidate
      }
    }
  }

  // Strategy 4: __NEXT_DATA__, Schema.org JSON-LD, and Semantic Static HTML via html-infer
  const inferred = inferHtmlBlueprintFromPages(
    [
      {
        timestamp: Date.now(),
        url: urlObj.toString(),
        pathname: urlObj.pathname,
        status: primaryRes.status,
        html,
      },
    ],
    {
      intent: opts.intent,
      domain,
      visibility: effectiveVisibility,
      orgId: opts.orgId,
    },
  );

  if (inferred?.blueprint?.tier1_http) {
    const t1 = inferred.blueprint.tier1_http;
    let items: ExtractedItem[] = [];
    if (t1.responseType === "nextdata") {
      items = extractFromNextData(html, t1.itemsPath, t1.fields, origin, limit);
    } else if (t1.responseType === "jsonld") {
      items = extractFromJsonLd(html, t1.jsonLdType, t1.itemsPath, t1.fields, origin, limit);
    } else if (t1.responseType === "html" && t1.itemSelector) {
      items = extractFromHtml(html, t1.itemSelector, undefined, t1.fields, origin, limit);
    }
    const check = verifyOutput(items, inferred.blueprint.outputContract, limit);
    if (check.valid && items.length >= 1) {
      const strategy: Tier15Strategy =
        inferred.responseType === "nextdata"
          ? "nextdata"
          : inferred.responseType === "jsonld"
            ? "jsonld"
            : "static_html";
      const latencyMs = Math.round(performance.now() - start);
      return {
        ok: true,
        tier: "tier1.5_http_discovery",
        strategy,
        latencyMs,
        needsBrowser: false,
        blueprint: inferred.blueprint,
        items,
        summary: `Tier 1.5 compiled ${inferred.blueprint.id} via ${strategy} in ${latencyMs}ms (0 browser, ${items.length} items).`,
      };
    }
  }

  // Strategy 5: Same-origin RSS / Atom feed discovery
  const feedHref = $(
    'link[rel~="alternate"][type="application/rss+xml"], link[rel~="alternate"][type="application/atom+xml"], link[rel~="alternate"][type="text/xml"]',
  )
    .first()
    .attr("href")
    ?.trim();
  if (feedHref) {
    try {
      const feedUrl = new URL(feedHref, origin);
      if (feedUrl.origin === origin) {
        await assertSafePublicUrl(feedUrl.toString(), { allowLocalhost: allowLocal });
        const fRes = await executeHttp({
          url: feedUrl.toString(),
          method: "GET",
          headers: { accept: "application/rss+xml, application/atom+xml, application/xml, text/xml" },
          impersonate,
          timeoutMs: Math.min(timeoutMs, 4000),
          enforcePublicHost: !allowLocal,
        });
        if (fRes.status >= 200 && fRes.status < 300) {
          const isAtom = /<entry\b/i.test(fRes.body);
          const itemSelector = isAtom ? "entry" : "item";
          const fields: Record<string, FieldExtractRule> = isAtom
            ? {
                title: { selector: "title", transform: "trim", regexGroup: 1 },
                url: { selector: "link", attr: "href", transform: "url", urlPrefix: origin, regexGroup: 1 },
                publishedAt: { selector: "updated, published", transform: "trim", regexGroup: 1 },
              }
            : {
                title: { selector: "title", transform: "trim", regexGroup: 1 },
                url: { selector: "link", transform: "url", urlPrefix: origin, regexGroup: 1 },
                publishedAt: { selector: "pubDate", transform: "trim", regexGroup: 1 },
              };
          const bp = sanitizeBlueprint({
            id: `${domain}/${opts.intent}`,
            domain,
            intent: opts.intent,
            actionKind: "read",
            visibility: effectiveVisibility,
            orgId: opts.orgId,
            description: `Tier 1.5 RSS/Atom feed discovery for ${domain} (${feedUrl.pathname})`,
            version: 1,
            updatedAt: new Date().toISOString(),
            source: "learned",
            inputs: {},
            tier1_http: {
              method: "GET",
              urlTemplate: feedUrl.toString(),
              impersonate,
              responseType: "html",
              itemSelector,
              fields,
            },
            outputContract: {
              minItems: 1,
              requiredFields: ["title"],
              minFieldCoverage: 0.7,
            },
          });
          const items = extractFromHtml(fRes.body, itemSelector, undefined, fields, origin, limit);
          const check = verifyOutput(items, bp.outputContract, limit);
          if (check.valid && items.length >= 1) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: "rss_atom",
              latencyMs,
              needsBrowser: false,
              blueprint: bp,
              items,
              summary: `Tier 1.5 compiled ${bp.id} via RSS/Atom feed in ${latencyMs}ms (0 browser, ${items.length} items).`,
            };
          }
        }
      }
    } catch {
      // fall through
    }
  }

  const spaDetected = isSpaShellHtml(html);
  const pageTitle = $("title").first().text().trim();
  const hasPasswordInput = $('input[type="password"]').length > 0;
  const loginWallDetected =
    hasPasswordInput ||
    /\b(?:sign in|log in|login|authenticate)\b/i.test(pageTitle);
  const latencyMs = Math.round(performance.now() - start);
  if (loginWallDetected) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs,
      loginRequired: true,
      needsBrowser: true,
      items: [],
      summary: `Login required on ${domain} (${latencyMs}ms). Attach your already-logged-in Chrome privately via: npx webrail compile <url> <intent> --private --cdp http://127.0.0.1:9222`,
    };
  }
  return {
    ok: false,
    tier: "tier1.5_http_discovery",
    strategy: "none",
    latencyMs,
    needsBrowser: true,
    items: [],
    summary: spaDetected
      ? `Tier 1.5 detected client-side JS SPA shell on ${domain} in ${latencyMs}ms; escalating cleanly to Tier 2 browser.`
      : `Tier 1.5 found no structured public HTTP surface on ${domain} in ${latencyMs}ms; escalating to Tier 2 browser.`,
  };
}
