import { assessDiscoveryQuality, describeLowQuality } from "./discovery-quality.js";
import { isDeepStrictEqual } from "node:util";
import { loadPage } from "../engine/bounded-dom.js";
import { getSharedBrowser } from "../engine/dom-runner.js";
import { executeHttp } from "../engine/http-client.js";
import { drawnHtml } from "../engine/page-settle.js";
import { assertSafePublicUrl, isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import {
  connectToLocalCdp,
  DOM_MUTATION_BLOCKED,
  installBinaryResourceBlocker,
  installPageSsrfGuards,
  resolveConfiguredCdpUrl,
  type LocalCdpConnection,
  type PersistentProfileConnection,
} from "../engine/cdp-fallback.js";
import { openSavedBrowser } from "../engine/session-browser.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import {
  assertZeroPciDomStep,
  assertZeroPciRenderedRequest,
  isOfflineMode,
  isReplaySafeHttpRequest,
  isWriteIntentName,
  resolveMonotonicVisibility,
} from "../engine/safety-policy.js";

export { assertSafePublicUrl };
import {
  buildRequestUrl,
  detectBlock,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  interpolateTemplate,
  verifyOutput,
  type ExtractedItem,
} from "../engine/extractor.js";
import {
  isSafeCssSelector,
  sanitizeBlueprint,
  sanitizeHeaders,
  scrubBlueprintCredentials,
  type Blueprint,
  type FieldExtractRule,
  type OutputContract,
  type Tier1Http,
} from "../schema/blueprint.js";
import { normalizeDomain } from "../registry/store.js";
import { alignSemanticFields, findBestArrayOrObject, sanitizeVisibleTextSamples } from "./diff-infer.js";
import { captureVisibleDomTextSamples } from "./recorder.js";
import type { DomTextCue } from "./learn-types.js";
import {
  synthesizeBlueprintWithLlm,
  type LlmTransportFn,
} from "./llm-synthesizer.js";
import { createSessionRecorder } from "./recorder.js";
import { isAnotherList } from "./page-check.js";
import { asksForList, isOnScreen, readScreenLists, type ScreenList } from "./screen-list.js";
import { inferHtmlBlueprintFromPages } from "./html-infer.js";
import type {
  HealOptions as BaseHealOptions,
  HealResult,
  LearnOptions as BaseLearnOptions,
  LearnResult,
} from "./learn-types.js";

export interface LearnOptions extends BaseLearnOptions {
  /** Optional policy hook enforced BEFORE initial connect, browser navigations, and HTTP verification probes. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  cwd?: string;
  policyPath?: string;
  skipPolicy?: boolean;
}

export interface HealOptions extends BaseHealOptions {
  /** Optional policy hook enforced BEFORE browser navigations and HTTP probes during self-heal. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  cwd?: string;
  policyPath?: string;
  skipPolicy?: boolean;
}

export { synthesizeBlueprintWithLlm };
export type { HealResult, LearnResult, LlmTransportFn };

interface CapturedJsonEndpoint {
  url: string;
  method: string;
  requestHeaders: Record<string, string>;
  postData?: string;
  body: string;
  parsed: unknown;
}

export function findBestArrayInJson(
  obj: unknown,
  prefix = "",
  depth = 0,
): { path: string; items: Record<string, unknown>[]; score: number } | null {
  if (depth > 6 || obj === null || obj === undefined) return null;
  let best: { path: string; items: Record<string, unknown>[]; score: number } | null =
    null;

  if (Array.isArray(obj)) {
    const objs = obj.filter(
      (x): x is Record<string, unknown> =>
        typeof x === "object" && x !== null && !Array.isArray(x),
    );
    if (objs.length >= 2) {
      const sampleKeys = Object.keys(objs[0]);
      const richKeys = sampleKeys.filter((k) =>
        /title|name|text|headline|price|url|link|href|permalink|handle|rating|score|points|author|description|sku|id/i.test(
          k,
        ),
      );
      const score =
        objs.length * 2 + richKeys.length * 10 + Math.min(sampleKeys.length, 12);
      best = { path: prefix || "$", items: objs, score };
    }
    return best;
  }

  if (typeof obj === "object") {
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const nextPath = prefix ? `${prefix}.${k}` : k;
      const cand = findBestArrayInJson(v, nextPath, depth + 1);
      if (cand && (!best || cand.score > best.score)) {
        best = cand;
      }
    }
  }
  return best;
}

function flattenPrimitivePaths(
  obj: Record<string, unknown>,
  prefix = "",
  depth = 0,
): Array<{ path: string; value: unknown }> {
  if (depth > 3) return [];
  const out: Array<{ path: string; value: unknown }> = [];
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k;
    if (v === null || v === undefined) continue;
    if (
      typeof v === "string" ||
      typeof v === "number" ||
      typeof v === "boolean"
    ) {
      out.push({ path: p, value: v });
    } else if (
      Array.isArray(v) &&
      v.length > 0 &&
      typeof v[0] === "object" &&
      v[0] !== null
    ) {
      out.push(
        ...flattenPrimitivePaths(
          v[0] as Record<string, unknown>,
          `${p}.0`,
          depth + 1,
        ),
      );
    } else if (typeof v === "object" && !Array.isArray(v)) {
      out.push(
        ...flattenPrimitivePaths(v as Record<string, unknown>, p, depth + 1),
      );
    }
  }
  return out;
}

function inferJsonFields(
  items: Record<string, unknown>[],
  origin: string,
): Record<string, FieldExtractRule> {
  const sample = flattenPrimitivePaths(items[0]);
  const fields: Record<string, FieldExtractRule> = {};

  const pick = (
    patterns: RegExp[],
    fallbackFilter?: (v: unknown) => boolean,
  ) => {
    for (const pat of patterns) {
      const hit = sample.find((s) => pat.test(s.path));
      if (hit) return hit.path;
    }
    if (fallbackFilter) {
      const hit = sample.find((s) => fallbackFilter(s.value));
      if (hit) return hit.path;
    }
    return undefined;
  };

  const titlePath = pick(
    [/(^|\.)(title|name|full_name|headline|product_title|subject)$/i],
    (v) =>
      typeof v === "string" &&
      v.length >= 6 &&
      v.length <= 200 &&
      !String(v).startsWith("http"),
  );
  if (titlePath) {
    fields.title = { path: titlePath, transform: "trim", regexGroup: 1 };
  }

  const urlPath = pick(
    [/(^|\.)(url|html_url|permalink|link|href|product_url|canonical_url)$/i],
    (v) => typeof v === "string" && (v.startsWith("http") || v.startsWith("/")),
  );
  if (urlPath) {
    fields.url = {
      path: urlPath,
      transform: "url",
      urlPrefix: origin,
      regexGroup: 1,
    };
  }

  const pricePath = pick([
    /(^|\.)(price|price_min|sale_price|offers\.price|amount|cost)$/i,
  ]);
  if (pricePath) {
    fields.price = { path: pricePath, transform: "price", regexGroup: 1 };
  }

  const scorePath = pick([
    /(^|\.)(points|score|ups|stars|stargazers_count|rating|reviews_count)$/i,
  ]);
  if (scorePath) {
    fields.score = { path: scorePath, transform: "number", regexGroup: 1 };
  }

  const authorPath = pick([
    /(^|\.)(author|owner\.login|vendor|brand|subreddit)$/i,
  ]);
  if (authorPath) {
    fields.author = { path: authorPath, transform: "trim", regexGroup: 1 };
  }

  return fields;
}

function generalizeUrlForQuery(
  rawUrl: string,
  queryParamName?: string,
  querySampleValue?: string,
): { urlTemplate: string; queryParams: Record<string, string> } {
  const parsed = new URL(rawUrl);
  const queryParams: Record<string, string> = {};
  const sampleLower = querySampleValue?.toLowerCase().trim();

  for (const [k, v] of parsed.searchParams.entries()) {
    if (
      queryParamName &&
      sampleLower &&
      (v.toLowerCase().includes(sampleLower) || k === queryParamName)
    ) {
      queryParams[k] = `{{${queryParamName}}}`;
    } else if (
      queryParamName &&
      /^(q|k|query|search|keyword|s|term)$/i.test(k)
    ) {
      queryParams[k] = `{{${queryParamName}}}`;
    } else {
      queryParams[k] = v;
    }
  }

  return {
    urlTemplate: `${parsed.origin}${parsed.pathname}`,
    queryParams,
  };
}

interface DomDiscoveryCandidate {
  itemSelector: string;
  fields: Record<string, FieldExtractRule>;
  items: ExtractedItem[];
  score: number;
}

const CANDIDATE_CARD_SELECTORS = [
  'div[data-component-type="s-search-result"]',
  "tr.athing",
  "article.Box-row",
  "div.clus",
  "div.SearchSnippet",
  "li.story",
  "li.cl-static-search-result",
  "li.new-listing-container",
  "shreddit-post",
  "article[data-testid]",
  "[data-testid='result']",
  ".product-card",
  ".grid-product",
  "[class*='ProductCard']",
  "[class*='product-card']",
  "[class*='search-result']",
  "article",
  "li.repo-list-item",
  "div.Box-row",
  "div[data-asin]",
];

function discoverDomBlueprintFromHtml(
  html: string,
  origin: string,
  requiredFields: string[],
  limit: number,
): DomDiscoveryCandidate | null {
  const $ = loadPage(html);
  let best: DomDiscoveryCandidate | null = null;

  for (const cardSel of CANDIDATE_CARD_SELECTORS) {
    const cards = $(cardSel);
    if (cards.length < 2) continue;

    const fields: Record<string, FieldExtractRule> = {};
    const sampleCard = cards.first();

    const titleCandidates = [
      "a h2 span",
      "h2.a-text-normal span",
      "h2 a span",
      "h2 span",
      "h2 a",
      "h2",
      "h3 a",
      "h3",
      ".titleline > a",
      "a.u-url",
      "a.ourh",
      "div.title",
      "a[data-testid*='title']",
      "a[href]",
    ];
    for (const sel of titleCandidates) {
      const txt = sampleCard
        .find(sel)
        .first()
        .text()
        .replace(/\s+/g, " ")
        .trim();
      if (txt.length >= 6 && txt.length <= 260) {
        fields.title = {
          selector: sel,
          fallbackSelectors: ["h2", "h3", "a"],
          transform: "trim",
          regexGroup: 1,
        };
        break;
      }
    }

    const urlCandidates = [
      "h2 a",
      ".titleline > a",
      "a.u-url",
      "a.ourh",
      "a.a-link-normal[href*='/dp/']",
      "a[href*='/products/']",
      "a[href^='http']",
      "a[href^='/']",
      "a[href]",
    ];
    for (const sel of urlCandidates) {
      const href = sampleCard.find(sel).first().attr("href");
      if (href && !href.startsWith("#") && !href.startsWith("javascript:")) {
        fields.url = {
          selector: sel,
          fallbackSelectors: ["a[href]"],
          attr: "href",
          transform: "url",
          urlPrefix: origin,
          regexGroup: 1,
        };
        break;
      }
    }

    const priceCandidates = [
      ".a-price .a-offscreen",
      "div.price",
      "[data-price]",
      "[class*='price']",
    ];
    for (const sel of priceCandidates) {
      const txt = sampleCard.find(sel).first().text().trim();
      if (/\$\s*\d/.test(txt) || /^\d+(\.\d{2})?$/.test(txt)) {
        fields.price = {
          selector: sel,
          transform: "price",
          regexGroup: 1,
        };
        break;
      }
    }

    const ratingCandidates = [
      "span.a-icon-alt",
      "[aria-label*='out of 5']",
      "[class*='rating']",
    ];
    for (const sel of ratingCandidates) {
      const txt = sampleCard.find(sel).first().text().trim();
      if (/\d\.\d/.test(txt)) {
        fields.rating = {
          selector: sel,
          transform: "number",
          regexGroup: 1,
        };
        break;
      }
    }

    if (!fields.title) continue;

    const effectiveReq = requiredFields.length > 0 ? requiredFields : ["title"];
    if (!effectiveReq.every((f) => f in fields)) continue;
    const items = extractFromHtml(html, cardSel, undefined, fields, origin, limit);
    const contract: OutputContract = {
      minItems: 2,
      requiredFields: effectiveReq,
      minFieldCoverage: 0.6,
    };
    const check = verifyOutput(items, contract);
    if (!check.valid) continue;

    const matchedReqCount = requiredFields.filter((f) => f in fields).length;
    const score =
      matchedReqCount * 40 +
      Object.keys(fields).length * 15 +
      Math.min(items.length, 20) * 3 +
      check.coverage * 20;

    if (!best || score > best.score) {
      best = { itemSelector: cardSel, fields, items, score };
    }
  }

  return best;
}

export async function learnFromUrl(opts: LearnOptions): Promise<LearnResult> {
  // First the way `compile` and agents read a page, so that every command saves the same action for it.
  if (!opts.querySampleValue && !opts.requiredFields && !isWriteIntentName(opts.intent)) {
    const { discoverTier15Http } = await import("./tier15-discovery.js");
    const found = await discoverTier15Http({
      url: opts.url,
      intent: opts.intent,
      ...(opts.domain ? { domain: opts.domain } : {}),
      ...(opts.limit ? { limit: opts.limit } : {}),
      ...(opts.private ? { visibility: "private" as const } : {}),
      ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}),
      allowLocalhost: opts.allowLocalhost,
      offline: opts.offline,
    }).catch(() => null);
    if (found?.ok && found.blueprint && !(await isAnotherList(found, { url: opts.url, intent: opts.intent, allowLocalhost: opts.allowLocalhost, policyCheck: opts.policyCheck }))) {
      const { checkWithAnotherWord } = await import("./another-word.js");
      const better = await checkWithAnotherWord(found.blueprint, found.items, { url: opts.url, intent: opts.intent, allowLocalhost: opts.allowLocalhost, policyCheck: opts.policyCheck });
      return {
        ok: true,
        blueprint: better?.blueprint ?? found.blueprint,
        items: better?.items ?? found.items,
        tier1Verified: true,
        summary: found.summary,
        llmTokensUsed: 0,
      };
    }
  }
  const learned = await learnFromUrlUnchecked(opts);
  if (!learned.ok || opts.querySampleValue) return learned;
  const t1 = learned.blueprint?.tier1_http;
  const quality = assessDiscoveryQuality({
    items: learned.items,
    intent: opts.intent,
    requestedUrl: opts.url,
    source: t1?.itemSelector ?? t1?.itemsPath,
  });
  if (quality.ok) return learned;
  return {
    ok: false,
    items: [],
    tier1Verified: false,
    summary: describeLowQuality(quality, normalizeDomain(opts.domain ?? new URL(opts.url).hostname)),
    llmTokensUsed: learned.llmTokensUsed,
  };
}

async function learnFromUrlUnchecked(opts: LearnOptions): Promise<LearnResult> {
  // Enforce offline mode strictly before ANY HTTP or Playwright browser network activity
  if (isOfflineMode(opts.offline)) {
    return {
      ok: false,
      items: [],
      tier1Verified: false,
      summary: "OFFLINE_BLOCKED: Refused to run browser/HTTP learnFromUrl in offline mode.",
      llmTokensUsed: 0,
    };
  }
  if (isWriteIntentName(opts.intent)) {
    return {
      ok: false,
      items: [],
      tier1Verified: false,
      summary: `WRITE_INTENT_BLOCKED: "${opts.intent}" is a write/mutating intent and cannot be learned via passive read-only URL discovery. Use interactive recording instead.`,
      llmTokensUsed: 0,
    };
  }
  const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
  // Enforce policy BEFORE DNS/browser/HTTP traffic
  opts.policyCheck?.(opts.url, "read");
  const urlObj = await assertSafePublicUrl(opts.url, { allowLocalhost: allowLocal });
  const domain = normalizeDomain(opts.domain ?? urlObj.hostname);
  const origin = urlObj.origin;
  const requiredFields = opts.requiredFields ?? ["title", "url"];
  const limit = opts.limit ?? 10;
  const learnVisibility: "public" | "private" = opts.private ? "private" : "public";

  const capturedJson: CapturedJsonEndpoint[] = [];
  const browser = await getSharedBrowser();
  const context = await browser.newContext({
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    viewport: { width: 1280, height: 800 },
    locale: "en-US",
  });

  let renderedHtml = "";
  let finalUrl = opts.url;
  let effectiveVisibleTextSamples: string[] = sanitizeVisibleTextSamples(opts.visibleTextSamples);
  let effectiveVisibleDomCues: DomTextCue[] = [];
  let seen: ScreenList | undefined;
  let ssrfGuard: { dispose: () => void } | null = null;
  try {
    const page = await context.newPage();
    // Guards every redirect hop as well, which `context.route` alone does not.
    let blockedNavigation: string | null = null;
    ssrfGuard = await installPageSsrfGuards(page, {
      allowLocalhost: allowLocal,
      isolatedContext: true,
      policyCheck: opts.policyCheck,
      cwd: opts.cwd,
      policyPath: opts.policyPath,
      skipPolicy: opts.skipPolicy,
      actionKind: "read",
      onNavigationBlock: (reason) => {
        blockedNavigation ??= reason;
      },
    });
    // Registered after the guard so that it runs first and hands everything else on to it.
    await installBinaryResourceBlocker(context);
    page.on("response", async (resp) => {
      try {
        if (resp.status() !== 200) return;
        const ct = resp.headers()["content-type"] ?? "";
        if (!ct.includes("application/json") && !ct.includes("+json")) return;
        const reqUrl = resp.url();
        if (/\.(js|css|svg|png|woff2?)(\?|$)/i.test(reqUrl)) return;
        const text = await resp.text();
        if (text.length < 40 || text.length > 2_000_000) return;
        const parsed = JSON.parse(text);
        capturedJson.push({
          url: reqUrl,
          method: resp.request().method(),
          requestHeaders: sanitizeHeaders(resp.request().headers()),
          postData: resp.request().postData() ?? undefined,
          body: text,
          parsed,
        });
      } catch {
        // Ignore non-JSON or aborted responses
      }
    });

    try {
      await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: 20000 });
    } catch (err) {
      throw blockedNavigation ? new Error(blockedNavigation) : err;
    }
    await page.waitForTimeout(1800);
    renderedHtml = await drawnHtml(page);
    finalUrl = page.url();
    // Checked after reading, so a navigation in between cannot slip past. A blocked navigation
    // leaves the browser's own error page behind, whose URL is not http(s).
    if (!/^https?:\/\//i.test(finalUrl)) {
      throw new Error(blockedNavigation ?? `Could not load ${opts.url}.`);
    }
    await assertSafePublicUrl(finalUrl, { allowLocalhost: allowLocal });
    if (asksForList(opts.intent)) seen = (await readScreenLists(page, opts.intent))?.[0];
    if (effectiveVisibleTextSamples.length === 0 && !page.isClosed()) {
      const capturedDom = await captureVisibleDomTextSamples(page, { timeoutMs: 1_500 }).catch(
        () => ({ visibleTextSamples: [] as string[], visibleDomCues: [] as DomTextCue[] }),
      );
      effectiveVisibleTextSamples = capturedDom.visibleTextSamples;
      effectiveVisibleDomCues = capturedDom.visibleDomCues;
    }
  } finally {
    ssrfGuard?.dispose();
    await context.close().catch(() => {});
  }

  /** Data that does not hold the list on the page is another list, however good it looks. */
  const isSeen = (items: ExtractedItem[]) => !seen || isOnScreen(items, seen);
  const queryParamName =
    opts.queryParamName ?? (opts.querySampleValue ? "query" : undefined);
  const inputs: Blueprint["inputs"] = queryParamName
    ? {
        [queryParamName]: {
          type: "string",
          required: true,
          default: opts.querySampleValue,
          description: `Search parameter for ${domain}/${opts.intent}`,
        },
        limit: { type: "number", required: false, default: 10 },
      }
    : { limit: { type: "number", required: false, default: 10 } };

  const testParams: Record<string, string | number | boolean> =
    queryParamName && opts.querySampleValue
      ? { [queryParamName]: opts.querySampleValue, limit }
      : { limit };

  // Signal 1: Captured XHR/Fetch JSON or GraphQL endpoint (GET or safe public POST)
  let bestJsonCandidate: {
    endpoint: CapturedJsonEndpoint;
    itemsPath: string;
    fields: Record<string, FieldExtractRule>;
    score: number;
  } | null = null;

  const hasDomSamples =
    effectiveVisibleTextSamples.length > 0 || effectiveVisibleDomCues.length > 0;
  for (const ep of capturedJson) {
    if (ep.method !== "GET" && ep.method !== "POST") continue;
    // Never auto-replay unproven/mutating POST endpoints during learnFromUrl (3.1)
    if (
      ep.method === "POST" &&
      !isReplaySafeHttpRequest({
        method: "POST",
        actionKind: "read",
        urlTemplate: ep.url,
        bodyTemplate: ep.postData,
      })
    ) {
      continue;
    }
    const domArr = hasDomSamples
      ? findBestArrayOrObject(ep.parsed, {
          visibleTextSamples: effectiveVisibleTextSamples,
          visibleDomCues: effectiveVisibleDomCues,
        })
      : null;
    const legacyArr = !domArr ? findBestArrayInJson(ep.parsed) : null;
    const items = domArr?.items ?? legacyArr?.items;
    const itemsPath = domArr?.path ?? legacyArr?.path ?? "";
    if (!items || items.length === 0) continue;
    let fields = hasDomSamples
      ? alignSemanticFields(items[0]!, origin, {
          visibleTextSamples: effectiveVisibleTextSamples,
          visibleDomCues: effectiveVisibleDomCues,
          sampleItems: items.slice(0, 12),
        })
      : inferJsonFields(items, origin);
    if (!fields.title) {
      fields = inferJsonFields(items, origin);
    }
    if (!fields.title) continue;
    if (!isSeen(extractFromJson(ep.body, itemsPath, fields, origin, 20))) continue;
    const domBonus =
      domArr && (domArr.domMatchCount ?? 0) > 0
        ? Math.min((domArr.domMatchCount ?? 0) * 15, 90) + Math.round((domArr.domMatchRatio ?? 0) * 40)
        : 0;
    const baseScore = legacyArr?.score ?? Math.min(items.length, 20);
    const score = baseScore + domBonus + Object.keys(fields).length * 20;
    if (!bestJsonCandidate || score > bestJsonCandidate.score) {
      bestJsonCandidate = { endpoint: ep, itemsPath, fields, score };
    }
  }

  if (bestJsonCandidate) {
    const ep = bestJsonCandidate.endpoint;
    const { urlTemplate, queryParams } = generalizeUrlForQuery(
      ep.url,
      queryParamName,
      opts.querySampleValue,
    );
    const t1: Tier1Http = {
      method: ep.method === "POST" ? "POST" : "GET",
      urlTemplate,
      queryParams,
      headers: sanitizeHeaders({
        accept: "application/json",
        ...(ep.method === "POST" ? { "content-type": "application/json" } : {}),
      }),
      ...(ep.method === "POST" && ep.postData ? { bodyTemplate: ep.postData } : {}),
      impersonate: "chrome",
      responseType: "json",
      blockIndicators: ["Robot Check", "Just a moment...", "Access Denied"],
      itemsPath: bestJsonCandidate.itemsPath,
      fields: bestJsonCandidate.fields,
    };

    const testUrl = buildRequestUrl(t1.urlTemplate, t1.queryParams, testParams);
    try {
      assertZeroPciRenderedRequest(testUrl, t1.bodyTemplate, t1.headers);
      if (
        !isReplaySafeHttpRequest({
          method: t1.method,
          actionKind: "read",
          urlTemplate: testUrl,
          bodyTemplate: t1.bodyTemplate,
        })
      ) {
        throw new Error("POLICY_REPLAY_BLOCKED: Rendered candidate request is not replay-safe.");
      }
      const resp = await executeHttp({
        method: t1.method,
        url: testUrl,
        headers: t1.headers,
        body: t1.bodyTemplate,
        impersonate: "chrome",
        offline: opts.offline,
        actionKind: "read",
        policyCheck: opts.policyCheck,
      });
      if (!detectBlock(resp.status, resp.body, t1.blockIndicators)) {
        const items = extractFromJson(
          resp.body,
          t1.itemsPath,
          t1.fields,
          origin,
          limit,
        );
        // Never weaken caller's requiredFields to [] when candidate fields lack them
        const contract: OutputContract = {
          minItems: 1,
          requiredFields: requiredFields.length > 0 ? requiredFields : ["title"],
          minFieldCoverage: 0.6,
        };
        const check = verifyOutput(items, contract);
        if (check.valid && isSeen(items)) {
          const bp = sanitizeBlueprint({
            id: `${domain}/${opts.intent}`,
            domain,
            intent: opts.intent,
            actionKind: "read",
            visibility: opts.private ? "private" : "public",
            description: `Auto-compiled JSON wire blueprint for ${domain}/${opts.intent}`,
            version: 1,
            updatedAt: new Date().toISOString(),
            source: "learned",
            inputs,
            tier1_http: t1,
            outputContract: contract,
            telemetry: {
              runs: 0,
              tier1Hits: 0,
              tier2Fallbacks: 0,
              heals: 0,
              avgTier1Ms: resp.latencyMs,
              preferredMode: "direct",
              directFailStreak: 0,
              lastVerifiedAt: new Date().toISOString(),
            },
          });
          return {
            ok: true,
            blueprint: bp,
            items,
            tier1Verified: true,
            summary: `Auto-discovered ${t1.method} JSON wire (${t1.urlTemplate}) verified in ${resp.latencyMs}ms (${items.length} items)`,
            llmTokensUsed: 0,
          };
        }
      }
    } catch {
      // Continue to Signal 2 (__NEXT_DATA__)
    }
  }

  // Signal 2: Inline Next.js __NEXT_DATA__ structured JSON (immune to CSS layout churn)
  const $rendered = loadPage(renderedHtml);
  const nextRaw = $rendered("script#__NEXT_DATA__").first().text().trim();
  if (nextRaw) {
    try {
      const nextParsed = JSON.parse(nextRaw) as unknown;
      const domArr = hasDomSamples
        ? findBestArrayOrObject(nextParsed, {
            visibleTextSamples: effectiveVisibleTextSamples,
            visibleDomCues: effectiveVisibleDomCues,
          })
        : null;
      const legacyArr = !domArr ? findBestArrayInJson(nextParsed) : null;
      const items = domArr?.items ?? legacyArr?.items;
      const itemsPath = domArr?.path ?? legacyArr?.path ?? "";
      if (items && items.length > 0) {
        let fields = hasDomSamples
          ? alignSemanticFields(items[0]!, origin, {
              visibleTextSamples: effectiveVisibleTextSamples,
              visibleDomCues: effectiveVisibleDomCues,
              sampleItems: items.slice(0, 12),
            })
          : inferJsonFields(items, origin);
        if (!fields.title) {
          fields = inferJsonFields(items, origin);
        }
        if (fields.title) {
          const arr = { path: itemsPath, items };
          const { urlTemplate, queryParams } = generalizeUrlForQuery(
            finalUrl,
            queryParamName,
            opts.querySampleValue,
          );
          const testUrl = buildRequestUrl(urlTemplate, queryParams, testParams);
          const resp = await executeHttp({
            method: "GET",
            url: testUrl,
            headers: { accept: "text/html,application/xhtml+xml" },
            impersonate: "chrome",
            offline: opts.offline,
            actionKind: "read",
            policyCheck: opts.policyCheck,
          });
          if (!detectBlock(resp.status, resp.body, ["Access Denied", "Robot Check"])) {
            const items = extractFromNextData(
              resp.body,
              arr.path,
              fields,
              origin,
              limit,
            );
            const contract: OutputContract = {
              minItems: 1,
              requiredFields: requiredFields.length > 0 ? requiredFields : ["title"],
              minFieldCoverage: 0.6,
            };
            if (verifyOutput(items, contract).valid && isSeen(items)) {
              const bp = sanitizeBlueprint({
                id: `${domain}/${opts.intent}`,
                domain,
                intent: opts.intent,
                actionKind: "read",
                visibility: learnVisibility,
                description: `Auto-compiled Next.js __NEXT_DATA__ blueprint for ${domain}/${opts.intent}`,
                version: 1,
                updatedAt: new Date().toISOString(),
                source: "learned",
                inputs,
                tier1_http: {
                  method: "GET",
                  urlTemplate,
                  queryParams,
                  headers: { accept: "text/html,application/xhtml+xml" },
                  impersonate: "chrome",
                  responseType: "nextdata",
                  blockIndicators: ["Access Denied", "Robot Check"],
                  itemsPath: arr.path,
                  fields,
                },
                outputContract: contract,
                telemetry: {
                  runs: 0,
                  tier1Hits: 0,
                  tier2Fallbacks: 0,
                  heals: 0,
                  avgTier1Ms: resp.latencyMs,
                  preferredMode: "direct",
                  directFailStreak: 0,
                  lastVerifiedAt: new Date().toISOString(),
                },
              });
              return {
                ok: true,
                blueprint: bp,
                items,
                tier1Verified: true,
                summary: `Auto-discovered __NEXT_DATA__ (${arr.path}) verified in ${resp.latencyMs}ms (${items.length} items)`,
                llmTokensUsed: 0,
              };
            }
          }
        }
      }
    } catch {
      // Continue to Signal 3 (JSON-LD)
    }
  }

  // Signal 3: Inline Schema.org JSON-LD blocks (Product, Article, JobPosting, NewsArticle)
  for (const ldType of ["Product", "JobPosting", "NewsArticle", "Article"]) {
    const ldFields: Record<string, FieldExtractRule> = {
      title: { path: "name", fallbackPaths: ["headline", "title"], transform: "trim", regexGroup: 1 },
      url: { path: "url", transform: "url", urlPrefix: origin, regexGroup: 1 },
      price: { path: "offers.price", transform: "price", regexGroup: 1 },
    };
    const previewItems = extractFromJsonLd(
      renderedHtml,
      ldType,
      undefined,
      ldFields,
      origin,
      limit,
    );
    const ldContract: OutputContract = {
      minItems: 2,
      requiredFields: requiredFields.length > 0 ? requiredFields : ["title"],
      minFieldCoverage: 0.7,
    };
    if (verifyOutput(previewItems, ldContract).valid) {
      const { urlTemplate, queryParams } = generalizeUrlForQuery(
        finalUrl,
        queryParamName,
        opts.querySampleValue,
      );
      try {
        const resp = await executeHttp({
          method: "GET",
          url: buildRequestUrl(urlTemplate, queryParams, testParams),
          headers: { accept: "text/html,application/xhtml+xml" },
          impersonate: "chrome",
          offline: opts.offline,
          actionKind: "read",
          policyCheck: opts.policyCheck,
        });
        if (!detectBlock(resp.status, resp.body, ["Access Denied", "Robot Check"])) {
          const items = extractFromJsonLd(resp.body, ldType, undefined, ldFields, origin, limit);
          if (verifyOutput(items, ldContract).valid && isSeen(items)) {
            const bp = sanitizeBlueprint({
              id: `${domain}/${opts.intent}`,
              domain,
              intent: opts.intent,
              actionKind: "read",
              visibility: learnVisibility,
              description: `Auto-compiled JSON-LD (${ldType}) blueprint for ${domain}/${opts.intent}`,
              version: 1,
              updatedAt: new Date().toISOString(),
              source: "learned",
              inputs,
              tier1_http: {
                method: "GET",
                urlTemplate,
                queryParams,
                headers: { accept: "text/html,application/xhtml+xml" },
                impersonate: "chrome",
                responseType: "jsonld",
                jsonLdType: ldType,
                blockIndicators: ["Access Denied", "Robot Check"],
                fields: ldFields,
              },
              outputContract: ldContract,
              telemetry: {
                runs: 0,
                tier1Hits: 0,
                tier2Fallbacks: 0,
                heals: 0,
                avgTier1Ms: resp.latencyMs,
                preferredMode: "direct",
                directFailStreak: 0,
                lastVerifiedAt: new Date().toISOString(),
              },
            });
            return {
              ok: true,
              blueprint: bp,
              items,
              tier1Verified: true,
              summary: `Auto-discovered JSON-LD (${ldType}) verified in ${resp.latencyMs}ms (${items.length} items)`,
              llmTokensUsed: 0,
            };
          }
        }
      } catch {
        // Fall through
      }
    }
  }

  // Signal 4: Structural HTML/DOM auto-discovery (legacy card selectors + generic html-infer engine)
  const drawn = discoverDomBlueprintFromHtml(
    renderedHtml,
    origin,
    requiredFields,
    limit,
  );
  const domDisc = drawn && isSeen(drawn.items) ? drawn : null;
  if (!domDisc) {
    // Signal 4B: Try generic structural HTML/KV/JSON-LD/NextData inference (0 LLM tokens)
    try {
      const genericInferred = inferHtmlBlueprintFromPages(
        [
          {
            timestamp: Date.now(),
            url: finalUrl,
            pathname: new URL(finalUrl).pathname,
            status: 200,
            html: renderedHtml,
            method: "GET",
          },
        ],
        {
          intent: opts.intent,
          domain,
          actionKind: "read",
          sampleQuery: opts.querySampleValue,
        },
      );
      if (genericInferred?.blueprint.tier1_http) {
        const gBp = genericInferred.blueprint;
        const gT1 = gBp.tier1_http!;
        const gUrl = buildRequestUrl(gT1.urlTemplate, gT1.queryParams, testParams);
        const resp = await executeHttp({
          method: gT1.method,
          url: gUrl,
          headers: gT1.headers,
          impersonate: gT1.impersonate,
          offline: opts.offline,
          actionKind: "read",
          policyCheck: opts.policyCheck,
        });
        if (!detectBlock(resp.status, resp.body, gT1.blockIndicators)) {
          const items =
            gT1.responseType === "nextdata"
              ? extractFromNextData(resp.body, gT1.itemsPath, gT1.fields, origin, limit)
              : gT1.responseType === "jsonld"
                ? extractFromJsonLd(resp.body, gT1.jsonLdType, gT1.itemsPath, gT1.fields, origin, limit)
                : extractFromHtml(
                    resp.body,
                    gT1.itemSelector ?? "",
                    gT1.fallbackItemSelectors,
                    gT1.fields,
                    origin,
                    limit,
                    gT1.dedupeBy,
                  );
          const contract: OutputContract = {
            minItems: 1,
            requiredFields: requiredFields.length > 0 ? requiredFields : ["title"],
            minFieldCoverage: 0.6,
          };
          if (verifyOutput(items, contract, limit).valid && items.length >= 1 && isSeen(items)) {
            const finalized = sanitizeBlueprint({
              ...gBp,
              visibility: resolveMonotonicVisibility(learnVisibility, gBp.visibility),
              inputs: Object.keys(gBp.inputs).length > 0 ? gBp.inputs : inputs,
              outputContract: contract,
              telemetry: {
                runs: 0,
                tier1Hits: 0,
                tier2Fallbacks: 0,
                heals: 0,
                avgTier1Ms: resp.latencyMs,
                preferredMode: "direct",
                directFailStreak: 0,
                lastVerifiedAt: new Date().toISOString(),
              },
            });
            return {
              ok: true,
              blueprint: finalized,
              items,
              tier1Verified: true,
              summary: `Auto-discovered HTML blueprint (${genericInferred.selectorSummary}) verified via direct HTTP in ${resp.latencyMs}ms (${items.length} items)`,
              llmTokensUsed: 0,
            };
          }
        }
      }
    } catch {
      // Fall through to verified LLM Synthesizer fallback
    }

    // Verified LLM Blueprint Synthesizer fallback (strictly opt-in + live-verified)
    const allowLlm =
      opts.allowLlmAssist === true ||
      (opts.allowLlmAssist !== false && process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true");
    if (allowLlm) {
      const llm = await synthesizeBlueprintWithLlm({
        domain,
        intent: opts.intent,
        actionKind: "read",
        visibility: learnVisibility,
        finalUrl,
        exchanges: capturedJson
          .filter((ep) => ep.method === "GET" || ep.method === "POST")
          .map((ep) => ({
            method: ep.method === "POST" ? "POST" : "GET",
            url: ep.url,
            postData: ep.postData,
            status: 200,
            responseJson: ep.parsed,
          })),
        htmlPages: renderedHtml
          ? [{ url: finalUrl, status: 200, html: renderedHtml, method: "GET" }]
          : [],
        sampleQuery: opts.querySampleValue,
        requiredFields,
        allowLlmAssist: true,
        allowLocalhost: allowLocal,
        offline: opts.offline,
        llmCall: opts.llmCall,
      });
      if (llm.ok && llm.blueprint) {
        return {
          ok: true,
          blueprint: llm.blueprint,
          items: llm.items.slice(0, limit),
          tier1Verified: llm.verifiedDirect,
          summary: llm.summary,
          llmTokensUsed: llm.llmTokensUsed,
        };
      }
      return {
        ok: false,
        items: [],
        tier1Verified: false,
        summary: llm.summary,
        llmTokensUsed: llm.llmTokensUsed,
      };
    }
    return {
      ok: false,
      items: [],
      tier1Verified: false,
      summary: `Could not auto-discover repeating JSON, __NEXT_DATA__, JSON-LD, or DOM structure on ${finalUrl}`,
      llmTokensUsed: 0,
    };
  }

  const { urlTemplate, queryParams } = generalizeUrlForQuery(
    finalUrl,
    queryParamName,
    opts.querySampleValue,
  );

  const t1Html: Tier1Http = {
    method: "GET",
    urlTemplate,
    queryParams,
    headers: {
      accept:
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    },
    impersonate: "chrome",
    responseType: "html",
    blockIndicators: [
      "Robot Check",
      "Enter the characters you see below",
      "Sorry, we just need to make sure you're not a robot",
      "Just a moment...",
      "Access Denied",
    ],
    itemSelector: domDisc.itemSelector,
    fields: domDisc.fields,
  };

  const gotoTemplate = (() => {
    const qParts = Object.entries(queryParams).map(
      ([k, v]) => `${encodeURIComponent(k)}=${v}`,
    );
    return qParts.length > 0 ? `${urlTemplate}?${qParts.join("&")}` : urlTemplate;
  })();

  const contract: OutputContract = {
    minItems: 1,
    requiredFields: requiredFields.length > 0 ? requiredFields : ["title"],
    minFieldCoverage: 0.6,
  };

  let tier1Verified = false;
  let verifiedItems = domDisc.items;
  let t1Ms = 0;

  try {
    const testUrl = buildRequestUrl(
      t1Html.urlTemplate,
      t1Html.queryParams,
      testParams,
    );
    const resp = await executeHttp({
      method: "GET",
      url: testUrl,
      headers: t1Html.headers,
      impersonate: "chrome",
      offline: opts.offline,
      actionKind: "read",
      policyCheck: opts.policyCheck,
    });
    if (!detectBlock(resp.status, resp.body, t1Html.blockIndicators)) {
      const items = extractFromHtml(
        resp.body,
        domDisc.itemSelector,
        undefined,
        domDisc.fields,
        origin,
        limit,
      );
      const check = verifyOutput(items, contract);
      if (check.valid) {
        tier1Verified = true;
        verifiedItems = items;
        t1Ms = resp.latencyMs;
      }
    }
  } catch {
    tier1Verified = false;
  }

  const bp = sanitizeBlueprint({
    id: `${domain}/${opts.intent}`,
    domain,
    intent: opts.intent,
    actionKind: "read",
    visibility: learnVisibility,
    description: `Auto-compiled HTML/DOM blueprint for ${domain}/${opts.intent}`,
    version: 1,
    updatedAt: new Date().toISOString(),
    source: "learned",
    inputs,
    tier1_http: tier1Verified ? t1Html : undefined,
    tier2_dom: {
      steps: [
        {
          action: "goto",
          urlTemplate: gotoTemplate,
          waitUntil: "domcontentloaded",
        },
        {
          action: "waitForSelector",
          selector: domDisc.itemSelector,
          timeoutMs: 8000,
        },
      ],
      itemSelector: domDisc.itemSelector,
      fields: domDisc.fields,
    },
    outputContract: contract,
    telemetry: {
      runs: 0,
      tier1Hits: 0,
      tier2Fallbacks: 0,
      heals: 0,
      avgTier1Ms: t1Ms,
      preferredMode: tier1Verified ? "direct" : "browser",
      directFailStreak: 0,
      lastVerifiedAt: new Date().toISOString(),
    },
  });

  return {
    ok: true,
    blueprint: bp,
    items: verifiedItems,
    tier1Verified,
    summary: tier1Verified
      ? `Auto-discovered HTML blueprint (${domDisc.itemSelector}) verified via direct HTTP in ${t1Ms}ms (${verifiedItems.length} items)`
      : `Auto-discovered DOM blueprint (${domDisc.itemSelector}) verified via browser mode (${verifiedItems.length} items)`,
    llmTokensUsed: 0,
  };
}

function withoutLimit(params: Record<string, unknown>): Record<string, string> {
  return Object.fromEntries(Object.entries(params).filter(([k]) => k !== "limit").map(([k, v]) => [k, String(v)]));
}

export async function healBlueprint(
  ...args: Parameters<typeof healBlueprintUnchecked>
): Promise<HealResult> {
  const [broken, params, limit = 10, opts = {}] = args;
  if (broken.actionKind !== "write" && !isOfflineMode(opts.offline) && (opts.known || opts.askModel)) {
    const { repairAction } = await import("./repair.js");
    const done = await repairAction(broken, params, {
      known: opts.known,
      session: opts.session,
      askModel: opts.askModel,
      policyCheck: opts.policyCheck,
      allowLocalhost: opts.allowLocalhost,
      offline: opts.offline,
      browser: opts.browser,
      deadlineAt: opts.deadlineAt,
    });
    if (done.ok) {
      return {
        ok: true,
        repairedBlueprint: done.blueprint,
        items: done.items.slice(0, limit),
        ...(opts.known ? { proof: done.items } : {}),
        itemsAreForKnownRun: opts.known !== undefined && !isDeepStrictEqual(withoutLimit(opts.known.params), withoutLimit(params)),
        ...(done.isPartial ? { notFoundAgain: done.missing } : {}),
        ...(done.way === "model" || done.way === "examples" ? { isPointedAt: true } : {}),
        summary: `Found the same list again (${done.way.replace("_", " ")})${done.missing.length ? `, without ${done.missing.join(", ")}` : ""}`,
        llmTokensUsed: done.tokensUsed,
      };
    }
    const stop = done.signedOut || done.noAnswer || done.isNotBroken;
    // Browser steps that were recorded can lead to the list even when its records are new.
    const hasSteps = broken.tier2_dom?.steps.some((s) => /^(?:fill|click|select|press)$/.test(s.action)) ?? false;
    if (stop || opts.session || opts.browser === false || (opts.known && !hasSteps)) {
      return { ok: false, items: [], summary: done.reason, llmTokensUsed: done.tokensUsed, signedOut: done.signedOut, noAnswer: done.noAnswer, isNotBroken: done.isNotBroken };
    }
  }
  if (opts.session || broken.sessionRequired) {
    // A visitor sees another page than the person who is signed in, so nothing there can stand in for it.
    return { ok: false, items: [], summary: "What this action returned is not known yet, so another list cannot take its place.", llmTokensUsed: 0 };
  }
  // It is made on the page that was right before, and only what gives the same there takes the place of the saved action.
  const known = opts.known?.records.length ? opts.known : undefined;
  const found = await healBlueprintUnchecked(broken, known ? { ...params, ...known.params } : params, known ? Math.max(limit, 10) : limit, opts);
  const healed: HealResult = {
    ...found,
    ...(known ? { proof: found.items } : {}),
    ...(known && !isDeepStrictEqual(withoutLimit(known.params), withoutLimit(params)) ? { itemsAreForKnownRun: true } : {}),
  };
  if (healed.ok && healed.repairedBlueprint) {
    // Another list of the page may look just as good. The old one had these fields, so this one has them too.
    const old = Object.keys(broken.tier1_http?.fields ?? broken.tier2_dom?.fields ?? {});
    const empty = old.filter((f) => !healed.items.some((i) => i[f] !== null && i[f] !== undefined && i[f] !== ""));
    // Recorded steps lead to the same place again. Without them, records that lost their links are others.
    const wasLed = broken.tier2_dom?.steps.some((s) => /^(?:fill|click|select|press)$/.test(s.action)) ?? false;
    if (old.length > 0 && (empty.length > old.length / 2 || (!wasLed && empty.includes("url")))) {
      return { ok: false, items: [], summary: `Another list was found, without ${empty.join(", ")}.`, llmTokensUsed: healed.llmTokensUsed };
    }
  }
  // Only plain lists: a search result is already checked against its query.
  if (!healed.ok || Object.keys(broken.inputs).some((k) => k !== "limit")) return healed;
  const goto = broken.tier2_dom?.steps.find((s) => s.action === "goto");
  const t1 = healed.repairedBlueprint?.tier1_http;
  const quality = assessDiscoveryQuality({
    items: healed.items,
    intent: broken.intent,
    requestedUrl: (goto?.action === "goto" ? goto.urlTemplate : broken.tier1_http?.urlTemplate) ?? "",
    source: t1?.itemSelector ?? t1?.itemsPath,
  });
  if (quality.ok) return healed;
  return {
    ok: false,
    items: [],
    summary: describeLowQuality(quality, broken.domain),
    llmTokensUsed: healed.llmTokensUsed,
  };
}

async function healBlueprintUnchecked(
  broken: Blueprint,
  params: Record<string, string | number | boolean>,
  limit = 10,
  healOpts: HealOptions = {},
): Promise<HealResult> {
  // Security invariant: NEVER auto-heal write actions or run network heal while offline
  if (broken.actionKind === "write") {
    return {
      ok: false,
      items: [],
      summary: "Refused to auto-heal write blueprint (prevents duplicate remote mutations).",
      llmTokensUsed: 0,
    };
  }
  if (isOfflineMode(healOpts.offline)) {
    return {
      ok: false,
      items: [],
      summary: "OFFLINE_BLOCKED: Refused to run browser/LLM self-heal in offline mode.",
      llmTokensUsed: 0,
    };
  }

  const allowLocal = healOpts.allowLocalhost ?? isLocalhostAllowedByEnv();
  const allowLlm =
    healOpts.allowLlmAssist !== undefined
      ? healOpts.allowLlmAssist
      : process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true";

  // What was searched for, also when something else was chosen before it.
  const queryKey = ["query", "q", "search", "keyword"].find((k) => k in broken.inputs) ?? Object.keys(broken.inputs).find((k) => k !== "limit");
  const queryVal = queryKey ? String(params[queryKey] ?? "") : undefined;

  // Replay saved parameterized browser action recipe (`tier2_dom.steps`) when present!
  const hasInteractiveRecipe = Boolean(
    broken.tier2_dom?.steps.some(
      (s) =>
        s.action === "fill" ||
        s.action === "click" ||
        s.action === "select" ||
        s.action === "press",
    ),
  );

  if (broken.tier2_dom && hasInteractiveRecipe) {
    // Private authenticated browser healing is strictly opt-in for visibility='private' only
    const explicitCdp =
      broken.visibility === "private" && healOpts.cdpUrl
        ? resolveConfiguredCdpUrl(healOpts.cdpUrl)
        : undefined;
    const explicitProfile =
      broken.visibility === "private" && !explicitCdp && healOpts.useProfile === true;
    const isAuthSession = Boolean(explicitCdp || explicitProfile);

    // Never replay mutating interactive DOM clicks/fills inside a logged-in CDP/profile
    // browser session during automatic self-heal unless explicitly authorized!
    if (isAuthSession && !healOpts.allowAuthenticatedDomMutation) {
      return {
        ok: false,
        items: [],
        summary:
          "CDP_MUTATION_BLOCKED: Refused to replay interactive DOM self-heal steps inside a logged-in browser session without explicit allowAuthenticatedDomMutation authorization.",
        llmTokensUsed: 0,
      };
    }

    let cdpConn: LocalCdpConnection | null = null;
    let profileConn: PersistentProfileConnection | null = null;
    let context: import("playwright").BrowserContext | null = null;
    let page: import("playwright").Page;

    if (explicitCdp) {
      cdpConn = await connectToLocalCdp(explicitCdp, {
        reuseExistingPage: healOpts.reuseExistingPage,
      });
      page = cdpConn.page;
    } else if (explicitProfile) {
      profileConn = await openSavedBrowser(`https://${broken.domain}/`);
      page = profileConn.page;
    } else {
      const browser = await getSharedBrowser();
      context = await browser.newContext({
        userAgent:
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
        viewport: { width: 1280, height: 860 },
        locale: "en-US",
      });
      page = await context.newPage();
    }

    let navigationSsrfError: string | null = null;
    let sawUnauthWall = false;
    const onAuthStatus = (resp: import("playwright").Response) => {
      const st = resp.status();
      if (!isAuthSession && (st === 401 || st === 403)) {
        sawUnauthWall = true;
      }
    };
    page.on("response", onAuthStatus);

    const ssrfGuard = await installPageSsrfGuards(page, {
      allowLocalhost: allowLocal,
      isolatedContext: !explicitCdp,
      preservePageGlobals: Boolean(cdpConn && !cdpConn.createdPage),
      policyCheck: healOpts.policyCheck,
      cwd: healOpts.cwd,
      policyPath: healOpts.policyPath,
      skipPolicy: healOpts.skipPolicy,
      actionKind: "read",
      blockStateChanges: true,
      onNavigationBlock: (reason) => {
        if (!navigationSsrfError) navigationSsrfError = reason;
      },
    });
    const recorder = createSessionRecorder(page, {
      intent: broken.intent,
      domain: broken.domain,
      actionKind: "read",
      visibility: broken.visibility,
      orgId: broken.orgId,
      sampleQuery: queryVal || undefined,
    });

    try {
      for (const step of broken.tier2_dom.steps) {
        if (navigationSsrfError) break;
        switch (step.action) {
          case "goto": {
            const url = interpolateTemplate(step.urlTemplate, params, true);
            healOpts.policyCheck?.(url, "read");
            await assertSafePublicUrl(url, { allowLocalhost: allowLocal });
            await page.goto(url, { waitUntil: step.waitUntil, timeout: 20_000 });
            recorder.noteActionStep({ action: "goto", url });
            break;
          }
          case "waitForSelector": {
            if (!isSafeCssSelector(step.selector)) {
              throw new Error(`Unsafe CSS selector in heal recipe: ${step.selector}`);
            }
            await page
              .waitForSelector(step.selector, { timeout: step.timeoutMs })
              .catch(() => {});
            break;
          }
          case "fill": {
            if (!isSafeCssSelector(step.selector)) {
              throw new Error(`Unsafe CSS selector in heal recipe: ${step.selector}`);
            }
            const val = interpolateTemplate(step.valueTemplate, params, false);
            assertZeroPciDomStep(step, val);
            if (isLikelyPaymentCard(val)) {
              throw new Error("ZERO_PCI_BLOCKED: Refused to fill card number during self-heal");
            }
            await page.fill(step.selector, val, { timeout: 8000 });
            recorder.noteActionStep({ action: "fill", selector: step.selector, value: val });
            break;
          }
          case "select": {
            if (!isSafeCssSelector(step.selector)) {
              throw new Error(`Unsafe CSS selector in heal recipe: ${step.selector}`);
            }
            const val = interpolateTemplate(step.valueTemplate, params, false);
            assertZeroPciDomStep(step, val);
            await page.selectOption(step.selector, val, { timeout: 8000 });
            recorder.noteActionStep({ action: "select", selector: step.selector, value: val });
            break;
          }
          case "click": {
            if (!isSafeCssSelector(step.selector)) {
              throw new Error(`Unsafe CSS selector in heal recipe: ${step.selector}`);
            }
            assertZeroPciDomStep(step);
            await page.click(step.selector, { timeout: 8000 });
            recorder.noteActionStep({ action: "click", selector: step.selector });
            await page.waitForLoadState("networkidle", { timeout: 2500 }).catch(() => {});
            await page.waitForTimeout(250);
            break;
          }
          case "press": {
            if (!isSafeCssSelector(step.selector)) {
              throw new Error(`Unsafe CSS selector in heal recipe: ${step.selector}`);
            }
            assertZeroPciDomStep(step);
            await page.press(step.selector, step.key, { timeout: 8000 });
            recorder.noteActionStep({ action: "press", selector: step.selector, key: step.key });
            await page.waitForLoadState("networkidle", { timeout: 2500 }).catch(() => {});
            await page.waitForTimeout(250);
            break;
          }
          case "waitMs": {
            await page.waitForTimeout(step.ms);
            break;
          }
        }
      }

      if (navigationSsrfError) {
        return {
          ok: false,
          items: [],
          summary: String(navigationSsrfError).startsWith(DOM_MUTATION_BLOCKED)
            ? String(navigationSsrfError)
            : `Self-heal blocked by SSRF guard: ${navigationSsrfError}`,
          llmTokensUsed: 0,
        };
      }

      // Check CAPTCHA / anti-bot wall -> fail closed immediately (never bypass!)
      const pageCheckText = await page
        .evaluate(() => (document.title + "\n" + (document.body?.innerText || "").slice(0, 4000)))
        .catch(() => "");
      const blockReason = detectBlock(200, pageCheckText, [
        "Just a moment...",
        "Checking your browser before accessing",
        "Verify you are human",
        "cf-challenge",
        "Enter the characters you see below",
        "Robot Check",
        "Access Denied",
      ]);
      if (blockReason) {
        return {
          ok: false,
          items: [],
          summary: `Self-heal stopped: target presented anti-bot/CAPTCHA wall (${blockReason}).`,
          llmTokensUsed: 0,
        };
      }
      if (sawUnauthWall) {
        return {
          ok: false,
          items: [],
          summary: "Self-heal stopped: target returned HTTP 401/403 authentication required.",
          llmTokensUsed: 0,
        };
      }

      await recorder.flush();
      const compiled = await recorder.compileAndVerify({
        intent: broken.intent,
        domain: broken.domain,
        actionKind: "read",
        visibility: broken.visibility,
        orgId: broken.orgId,
        allowLlmAssist: allowLlm,
        llmCall: healOpts.llmCall,
        requiredFields: broken.outputContract.requiredFields,
      });

      const tokensUsed = compiled.llmTokensUsed ?? 0;
      if (!compiled.ok || !compiled.blueprint || !compiled.verifiedDirect) {
        return {
          ok: false,
          items: [],
          summary: `Action-recipe self-heal did not pass live HTTP verification: ${compiled.summary}`,
          llmTokensUsed: tokensUsed,
        };
      }

      const contractCheck = verifyOutput(compiled.sampleItems, broken.outputContract, limit);
      if (!contractCheck.valid) {
        return {
          ok: false,
          items: [],
          summary: `Action-recipe self-heal candidate failed outputContract (${contractCheck.reason}).`,
          llmTokensUsed: tokensUsed,
        };
      }

      const mergedInputs: Blueprint["inputs"] =
        Object.keys(broken.inputs).length > 0 ? { ...broken.inputs } : {};
      for (const [k, def] of Object.entries(compiled.blueprint.inputs)) {
        if (!mergedInputs[k]) {
          mergedInputs[k] = {
            ...def,
            ...(def.default !== undefined && queryVal && String(def.default) === queryVal
              ? { default: def.type === "number" ? 1 : def.type === "boolean" ? false : "sample" }
              : {}),
          };
        }
      }

      const updatedTier2 = {
        ...broken.tier2_dom,
        ...(compiled.blueprint.tier1_http?.responseType === "html" &&
        compiled.blueprint.tier1_http.itemSelector
          ? {
              itemSelector: compiled.blueprint.tier1_http.itemSelector,
              fields: compiled.blueprint.tier1_http.fields,
            }
          : {}),
      };

      // Monotonic visibility: NEVER downgrade newly classified `private` back to `public`!
      const mergedVisibility = resolveMonotonicVisibility(
        broken.visibility,
        compiled.blueprint.visibility,
      );

      const repairedRaw = sanitizeBlueprint({
        ...compiled.blueprint,
        id: broken.id,
        domain: broken.domain,
        intent: broken.intent,
        actionKind: broken.actionKind,
        visibility: mergedVisibility,
        orgId: broken.orgId ?? compiled.blueprint.orgId,
        description: broken.description || compiled.blueprint.description,
        version: broken.version + 1,
        source: "healed",
        inputs: mergedInputs,
        tier2_dom: updatedTier2,
        outputContract: broken.outputContract,
        telemetry: {
          ...broken.telemetry,
          heals: (broken.telemetry?.heals ?? 0) + 1,
          preferredMode: "direct",
          directFailStreak: 0,
          lastVerifiedAt: new Date().toISOString(),
        },
      });
      const repaired = sanitizeBlueprint(scrubBlueprintCredentials(repairedRaw).blueprint);

      return {
        ok: true,
        repairedBlueprint: repaired,
        items: compiled.sampleItems.slice(0, limit),
        summary: `Healed v${broken.version} -> v${repaired.version} via action-recipe replay: ${compiled.summary}`,
        llmTokensUsed: tokensUsed,
      };
    } catch (err) {
      return {
        ok: false,
        items: [],
        summary: `Action-recipe self-heal failed: ${err instanceof Error ? err.message : String(err)}`,
        llmTokensUsed: 0,
      };
    } finally {
      page.off("response", onAuthStatus);
      ssrfGuard.dispose();
      recorder.detach();
      if (cdpConn) await cdpConn.release();
      else if (profileConn) await profileConn.release();
      else if (context) await context.close().catch(() => {});
    }
  }

  // Single-URL fallback self-heal (GET blueprints without interactive action recipe)
  let targetUrl: string | undefined;

  if (broken.tier2_dom) {
    const gotoStep = broken.tier2_dom.steps.find((s) => s.action === "goto");
    if (gotoStep && gotoStep.action === "goto") {
      targetUrl = interpolateTemplate(gotoStep.urlTemplate, params, true);
    }
  }
  if (!targetUrl && broken.tier1_http) {
    targetUrl = buildRequestUrl(
      broken.tier1_http.urlTemplate,
      broken.tier1_http.queryParams,
      params,
    );
  }
  if (!targetUrl) {
    targetUrl = `https://${broken.domain}`;
  }

  const learned = await learnFromUrl({
    url: targetUrl,
    domain: broken.domain,
    intent: broken.intent,
    queryParamName: queryKey,
    querySampleValue: queryVal,
    requiredFields: broken.outputContract.requiredFields,
    limit,
    allowLlmAssist: allowLlm,
    allowLocalhost: allowLocal,
    private: broken.visibility === "private",
    offline: healOpts.offline,
    llmCall: healOpts.llmCall,
    policyCheck: healOpts.policyCheck,
    cwd: healOpts.cwd,
    policyPath: healOpts.policyPath,
    skipPolicy: healOpts.skipPolicy,
  });

  // Require verified direct HTTP AND strict compliance with original broken.outputContract!
  if (!learned.ok || !learned.blueprint || !learned.tier1Verified) {
    return {
      ok: false,
      items: [],
      summary: learned.summary || "Single-URL self-heal did not pass direct HTTP verification.",
      llmTokensUsed: learned.llmTokensUsed,
    };
  }

  const singleUrlContractCheck = verifyOutput(learned.items, broken.outputContract, limit);
  if (!singleUrlContractCheck.valid) {
    return {
      ok: false,
      items: [],
      summary: `Single-URL self-heal failed original outputContract (${singleUrlContractCheck.reason}).`,
      llmTokensUsed: learned.llmTokensUsed,
    };
  }

  const scrubbedLearnedInputs: Blueprint["inputs"] = {};
  for (const [k, def] of Object.entries(learned.blueprint.inputs)) {
    scrubbedLearnedInputs[k] = {
      ...def,
      ...(def.default !== undefined && queryVal && String(def.default) === queryVal
        ? { default: def.type === "number" ? 1 : def.type === "boolean" ? false : "sample" }
        : {}),
    };
  }

  // Monotonic visibility on single-URL heal path too!
  const mergedVisibility = resolveMonotonicVisibility(
    broken.visibility,
    learned.blueprint.visibility,
  );

  const repaired = sanitizeBlueprint({
    ...learned.blueprint,
    id: broken.id,
    domain: broken.domain,
    intent: broken.intent,
    actionKind: broken.actionKind,
    visibility: mergedVisibility,
    orgId: broken.orgId ?? learned.blueprint.orgId,
    description: broken.description || learned.blueprint.description,
    version: broken.version + 1,
    source: "healed",
    inputs:
      Object.keys(broken.inputs).length > 0
        ? broken.inputs
        : scrubbedLearnedInputs,
    outputContract: broken.outputContract,
    telemetry: {
      ...broken.telemetry,
      heals: (broken.telemetry?.heals ?? 0) + 1,
      preferredMode: "direct",
      directFailStreak: 0,
      lastVerifiedAt: new Date().toISOString(),
    },
  });

  return {
    ok: true,
    repairedBlueprint: repaired,
    items: learned.items.slice(0, limit),
    summary: `Healed v${broken.version} -> v${repaired.version}: ${learned.summary}`,
    llmTokensUsed: learned.llmTokensUsed,
  };
}
