import * as cheerio from "cheerio";
import type { AnyNode } from "domhandler";
import {
  sanitizeBlueprint,
  type Blueprint,
  type FieldExtractRule,
} from "../schema/blueprint.js";
import { normalizeDomain } from "../registry/store.js";
import {
  alignSemanticFields,
  inferDynamicParameters,
  isSafeRecordedDefaultValue,
  resolveSafeRecordedDefault,
} from "./diff-infer.js";

export interface RecordedHtmlPage {
  timestamp: number;
  url: string;
  pathname: string;
  status: number;
  html: string;
}

export interface HtmlInferenceResult {
  blueprint: Blueprint;
  responseType: "html" | "jsonld" | "nextdata";
  twoUrlDiffUsed: boolean;
  selectorSummary: string;
}

const UTILITY_CLASS_REGEX =
  /^(?:flex|grid|block|inline|hidden|relative|absolute|fixed|sticky|container|wrapper|row|col|gap-|p-|px-|py-|pt-|pb-|pl-|pr-|m-|mx-|my-|mt-|mb-|ml-|mr-|w-|h-|min-|max-|text-|font-|leading-|tracking-|bg-|border|rounded|shadow|overflow-|z-|opacity-|transition|duration-|ease-|hover:|focus:|active:|sm:|md:|lg:|xl:|2xl:|dark:|items-|justify-|self-|space-|divide-|ring-|cursor-|select-|pointer-|sr-only|clearfix|active|selected|open|closed|disabled|first|last|odd|even|css-[a-z0-9]+|sc-[a-z0-9]+|jsx-[0-9]+|_[a-z0-9]{5,})$/i;

const BOILERPLATE_LINK_TEXT =
  /^(?:read more|learn more|view more|see more|details|view details|buy now|shop now|add to cart|quick view|quick add|sign in|log in|register|menu|home|next|prev|previous|back|close|skip|share|save|more)$/i;

const PRICE_REGEX = /(?:[$€£¥₩]\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|KRW))/i;

function isSemanticClass(cls: string): boolean {
  if (!cls || cls.length < 3 || cls.length > 42) return false;
  if (!/^[a-z][a-z0-9_-]*$/i.test(cls)) return false;
  if (UTILITY_CLASS_REGEX.test(cls)) return false;
  // Reject CSS-module / bundler random hashes with lots of digits or uppercase-lowercase entropy
  const digits = (cls.match(/\d/g) ?? []).length;
  if (digits >= 4) return false;
  return true;
}

function escapeCssIdent(ident: string): string {
  return ident.replace(/[^a-zA-Z0-9_-]/g, "");
}

function findBestArray(
  obj: unknown,
  prefix = "",
  depth = 0,
): { path: string; items: Record<string, unknown>[] } | null {
  if (depth > 5 || !obj || typeof obj !== "object") return null;
  if (Array.isArray(obj)) {
    const records = obj.filter(
      (x): x is Record<string, unknown> =>
        Boolean(x) && typeof x === "object" && !Array.isArray(x),
    );
    if (records.length >= 2) return { path: prefix, items: records };
    return null;
  }
  let best: { path: string; items: Record<string, unknown>[] } | null = null;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const nextPath = prefix ? `${prefix}.${k}` : k;
    const cand = findBestArray(v, nextPath, depth + 1);
    if (cand && (!best || cand.items.length > best.items.length)) {
      best = cand;
    }
  }
  return best;
}

function tryInferJsonLd(
  $: cheerio.CheerioAPI,
  origin: string,
): { jsonLdType?: string; itemsPath?: string; fields: Record<string, FieldExtractRule> } | null {
  const scripts = $('script[type="application/ld+json"]');
  for (let i = 0; i < scripts.length; i++) {
    const raw = $(scripts[i]).html()?.trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw) as unknown;
      const nodes: Record<string, unknown>[] = Array.isArray(parsed)
        ? parsed.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === "object")
        : parsed && typeof parsed === "object"
          ? [parsed as Record<string, unknown>]
          : [];
      for (const node of nodes) {
        const typeVal = typeof node["@type"] === "string" ? node["@type"] : undefined;
        if (typeVal === "ItemList" && Array.isArray(node.itemListElement) && node.itemListElement.length >= 2) {
          const first = node.itemListElement[0] as Record<string, unknown>;
          const sample =
            first && typeof first.item === "object" && first.item
              ? (first.item as Record<string, unknown>)
              : first;
          if (sample) {
            const fields = alignSemanticFields(sample, origin);
            if (fields.title) {
              // Prefix with "item." if nested inside ListItem.item
              const nested = Boolean(first && typeof first.item === "object" && first.item);
              const adjusted: Record<string, FieldExtractRule> = {};
              for (const [k, rule] of Object.entries(fields)) {
                adjusted[k] = nested && rule.path
                  ? { ...rule, path: `item.${rule.path}` }
                  : rule;
              }
              return { jsonLdType: "ItemList", itemsPath: "itemListElement", fields: adjusted };
            }
          }
        }
      }
      if (nodes.length >= 2) {
        const fields = alignSemanticFields(nodes[0], origin);
        if (fields.title) {
          const t = typeof nodes[0]["@type"] === "string" ? nodes[0]["@type"] : undefined;
          return { jsonLdType: t, fields };
        }
      }
    } catch {
      // ignore malformed JSON-LD
    }
  }
  return null;
}

function tryInferNextData(
  $: cheerio.CheerioAPI,
  origin: string,
): { itemsPath?: string; fields: Record<string, FieldExtractRule> } | null {
  const raw = $("script#__NEXT_DATA__").first().html()?.trim();
  if (!raw || raw.length > 800_000) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    const found = findBestArray(parsed);
    if (!found || found.items.length < 2) return null;
    const fields = alignSemanticFields(found.items[0], origin);
    if (!fields.title) return null;
    return { itemsPath: found.path || undefined, fields };
  } catch {
    return null;
  }
}

interface CandidateHtmlRule {
  itemSelector: string;
  fields: Record<string, FieldExtractRule>;
  score: number;
  matchedCount: number;
}

const MAX_INFER_HTML_CHARS = 512 * 1024;
const MAX_CANDIDATE_SELECTORS = 60;

function inferRepeatingCardSelector(
  html: string,
): CandidateHtmlRule | null {
  const boundedHtml =
    html.length > MAX_INFER_HTML_CHARS ? html.slice(0, MAX_INFER_HTML_CHARS) : html;
  const $ = cheerio.load(boundedHtml);
  // Strip chrome & non-content blocks before scanning for repeating cards
  $("script, style, noscript, svg, template, header, footer, nav, aside").remove();

  const candidateSelectors = new Set<string>();

  // 1) Collect data-testid / data-component-type / itemtype attributes
  $("[data-testid], [data-component-type], [itemtype]").each((_i, el) => {
    if (candidateSelectors.size >= MAX_CANDIDATE_SELECTORS) return false;
    const $el = $(el);
    const tid = $el.attr("data-testid")?.trim();
    if (tid && /^[a-zA-Z0-9_-]{2,48}$/.test(tid)) {
      candidateSelectors.add(`[data-testid="${tid}"]`);
    }
    const comp = $el.attr("data-component-type")?.trim();
    if (comp && /^[a-zA-Z0-9_-]{2,48}$/.test(comp)) {
      candidateSelectors.add(`[data-component-type="${comp}"]`);
    }
  });

  // 2) Collect semantic tag.class pairs from content elements
  const classFreq = new Map<string, number>();
  let scannedNodes = 0;
  $("article, li, tr, div, section").each((_i, el) => {
    if (++scannedNodes > 4000) return false;
    const tag = (el as { tagName?: string }).tagName?.toLowerCase();
    if (!tag) return;
    const rawClass = $(el).attr("class") ?? "";
    for (const cls of rawClass.split(/\s+/)) {
      if (isSemanticClass(cls)) {
        const key = `${tag}.${escapeCssIdent(cls)}`;
        classFreq.set(key, (classFreq.get(key) ?? 0) + 1);
      }
    }
  });
  for (const [sel, count] of classFreq.entries()) {
    if (candidateSelectors.size >= MAX_CANDIDATE_SELECTORS) break;
    if (count >= 3 && count <= 120) {
      candidateSelectors.add(sel);
    }
  }

  // 3) Add structural fallbacks
  for (const fallback of ["article", "main li", "tbody tr", "table tr"]) {
    const count = $(fallback).length;
    if (count >= 3 && count <= 120) {
      candidateSelectors.add(fallback);
    }
  }

  const titleProbes = [
    "h1 a",
    "h2 a",
    "h3 a",
    "h4 a",
    "h1",
    "h2",
    "h3",
    "h4",
    '[class*="title"] a',
    '[class*="title"]',
    '[class*="name"] a',
    '[class*="name"]',
    "a[href]",
  ];

  const priceProbes = [
    '[class*="price"]',
    '[data-testid*="price"]',
    "span",
    "p",
  ];

  let best: CandidateHtmlRule | null = null;

  for (const sel of candidateSelectors) {
    const nodes = $(sel).toArray();
    if (nodes.length < 3 || nodes.length > 120) continue;

    // Avoid outer wrapper elements that contain many other candidate cards (too huge)
    const sample = nodes.slice(0, 10);
    const avgTextLen =
      sample.reduce((sum, n) => sum + $(n).text().replace(/\s+/g, " ").trim().length, 0) /
      sample.length;
    if (avgTextLen < 8 || avgTextLen > 1200) continue;

    // Pick best title sub-selector inside cards
    let bestTitleSel: string | null = null;
    let bestTitleUniqueCount = 0;
    let bestTitleTexts: string[] = [];

    for (const probe of titleProbes) {
      const texts: string[] = [];
      for (const card of sample) {
        const raw = $(card).find(probe).first().text().replace(/\s+/g, " ").trim();
        if (raw.length >= 4 && raw.length <= 180 && !BOILERPLATE_LINK_TEXT.test(raw)) {
          texts.push(raw);
        }
      }
      const unique = new Set(texts).size;
      if (texts.length >= Math.ceil(sample.length * 0.7) && unique >= Math.ceil(texts.length * 0.7)) {
        if (unique > bestTitleUniqueCount) {
          bestTitleUniqueCount = unique;
          bestTitleSel = probe;
          bestTitleTexts = texts;
        }
        // Prefer headings or explicit title classes over generic a[href] once found
        if (probe !== "a[href]" && unique >= Math.min(3, sample.length)) break;
      }
    }

    if (!bestTitleSel) continue;

    // Check URL link extraction: prefer anchor inside the title heading or a safe semantic/path-prefixed
    // non-author link over generic first `a[href]` (zero `:has()` selectors to stay ReDoS-safe).
    const AUTHOR_OR_TAG_HREF_RE = /^\/(?:user|users|author|authors|organization|org|orgs|tag|tags|category|categories)\//i;
    let urlSel: string | null = null;
    const dynamicPathProbes: string[] = [];
    const pathPrefixCounts = new Map<string, number>();
    for (const card of sample) {
      const anchors = $(card).find("a[href]").toArray();
      const seenCardPrefixes = new Set<string>();
      for (const a of anchors) {
        const href = $(a).attr("href")?.trim() ?? "";
        if (!href || href.startsWith("#") || href.toLowerCase().startsWith("javascript:")) continue;
        if (AUTHOR_OR_TAG_HREF_RE.test(href)) continue;
        const m = /^(\/[a-z0-9_-]{2,24}\/)/i.exec(href);
        if (m && !seenCardPrefixes.has(m[1])) {
          seenCardPrefixes.add(m[1]);
          pathPrefixCounts.set(m[1], (pathPrefixCounts.get(m[1]) ?? 0) + 1);
        }
      }
    }
    for (const [pfx, cnt] of pathPrefixCounts.entries()) {
      if (cnt >= Math.ceil(sample.length * 0.7)) {
        dynamicPathProbes.push(`a[href^="${pfx}"]`);
      }
    }

    const urlProbes =
      bestTitleSel.endsWith(" a") || bestTitleSel === "a[href]"
        ? [bestTitleSel, ...dynamicPathProbes, "a[href]"]
        : [
            `${bestTitleSel} a[href]`,
            'a[class*="title"][href]',
            'a[class*="name"][href]',
            ...dynamicPathProbes,
            "a[href]",
          ];
    for (const up of urlProbes) {
      let validHrefCount = 0;
      let nonAuthorHrefCount = 0;
      for (const card of sample) {
        const href = $(card).find(up).first().attr("href")?.trim();
        if (href && !href.startsWith("#") && !href.toLowerCase().startsWith("javascript:")) {
          validHrefCount++;
          if (!AUTHOR_OR_TAG_HREF_RE.test(href)) nonAuthorHrefCount++;
        }
      }
      if (validHrefCount >= Math.ceil(sample.length * 0.6)) {
        if (up !== "a[href]" || nonAuthorHrefCount >= Math.ceil(sample.length * 0.5) || !urlSel) {
          urlSel = up;
          if (nonAuthorHrefCount >= Math.ceil(sample.length * 0.5)) break;
        }
      }
    }

    // Check optional price sub-selector
    let priceSel: string | null = null;
    for (const pp of priceProbes) {
      let priceHits = 0;
      for (const card of sample) {
        const el = $(card).find(pp).filter((_i: number, node: AnyNode) => {
          const txt = $(node).text().replace(/\s+/g, " ").trim();
          return txt.length <= 40 && PRICE_REGEX.test(txt);
        }).first();
        if (el.length > 0) priceHits++;
      }
      if (priceHits >= Math.ceil(sample.length * 0.5)) {
        // Only keep explicit price selectors to avoid matching arbitrary spans
        if (pp.includes("price")) {
          priceSel = pp;
          break;
        }
      }
    }

    // Check optional summary/description sub-selector
    let summarySel: string | null = null;
    for (const sp of ['[class*="desc"]', '[class*="summary"]', '[class*="excerpt"]', "p"]) {
      let hits = 0;
      for (let i = 0; i < sample.length; i++) {
        const txt = $(sample[i]).find(sp).first().text().replace(/\s+/g, " ").trim();
        if (txt.length >= 16 && txt.length <= 300 && txt !== bestTitleTexts[i]) {
          hits++;
        }
      }
      if (hits >= Math.ceil(sample.length * 0.6)) {
        summarySel = sp;
        break;
      }
    }

    const fields: Record<string, FieldExtractRule> = {
      title: { selector: bestTitleSel, transform: "trim", regexGroup: 1 },
    };
    if (urlSel) {
      fields.url = { selector: urlSel, attr: "href", transform: "url", regexGroup: 1 };
    }
    if (priceSel) {
      fields.price = { selector: priceSel, transform: "price", regexGroup: 1 };
    }
    if (summarySel) {
      fields.summary = { selector: summarySel, transform: "trim", regexGroup: 1 };
    }

    const isSemanticSel =
      sel.includes("product") ||
      sel.includes("item") ||
      sel.includes("card") ||
      sel.includes("result") ||
      sel.includes("job") ||
      sel.includes("story") ||
      sel.includes("post") ||
      sel.includes("listing") ||
      sel.includes("athing") ||
      sel.startsWith("[data-");

    let score = bestTitleUniqueCount * 12;
    if (urlSel) score += 40;
    if (priceSel) score += 35;
    if (summarySel) score += 15;
    if (isSemanticSel) score += 30;
    if (nodes.length >= 4 && nodes.length <= 60) score += 25;
    if (bestTitleSel.startsWith("h")) score += 20;

    if (!best || score > best.score) {
      best = { itemSelector: sel, fields, score, matchedCount: nodes.length };
    }
  }

  return best && best.score >= 70 ? best : null;
}

/**
 * Deterministic zero-eval HTML Blueprint Auto-Compiler:
 * Turns visited pure-SSR HTML pages (or Next.js / JSON-LD pages) into a direct-HTTP
 * Blueprint with 2-URL Diff parameter inference (`{{query}}`), requiring zero LLM calls.
 */
export function inferHtmlBlueprintFromPages(
  pages: RecordedHtmlPage[],
  opts: {
    intent: string;
    domain?: string;
    visibility?: "public" | "private";
    orgId?: string;
  },
): HtmlInferenceResult | null {
  if (pages.length === 0) return null;

  // Prefer pages that look like search/listing pages (have query params or richer HTML), latest first
  const rankedPages = [...pages].sort((a, b) => {
    const ua = new URL(a.url);
    const ub = new URL(b.url);
    const scorePage = (u: URL, p: RecordedHtmlPage) => {
      let s = 0;
      if (u.searchParams.has("q") || u.searchParams.has("query") || u.searchParams.has("s") || u.searchParams.has("search")) {
        s += 100;
      }
      if (/\/(search|products|collections|jobs|careers|items|listings|news|articles|catalog)/i.test(u.pathname)) {
        s += 40;
      }
      if (p.html.length > 2000) s += 20;
      return s;
    };
    const diff = scorePage(ub, b) - scorePage(ua, a);
    return diff !== 0 ? diff : b.timestamp - a.timestamp;
  });

  for (const primary of rankedPages.slice(0, 5)) {
    const urlObj = new URL(primary.url);
    const domain = normalizeDomain(opts.domain ?? urlObj.hostname);
    const boundedPrimaryHtml =
      primary.html.length > MAX_INFER_HTML_CHARS
        ? primary.html.slice(0, MAX_INFER_HTML_CHARS)
        : primary.html;
    const $ = cheerio.load(boundedPrimaryHtml);

    // Check 2-URL Diff against another visited HTML page on the same pathname
    const sibling = pages.find(
      (p) => p.pathname === primary.pathname && p.url !== primary.url,
    );
    let urlTemplate = `${urlObj.origin}${urlObj.pathname}`;
    let queryParams: Record<string, string> = {};
    const inputs: Blueprint["inputs"] = {};
    let twoUrlDiffUsed = false;

    if (sibling) {
      const diff = inferDynamicParameters(
        { method: "GET", url: primary.url },
        { method: "GET", url: sibling.url },
        "query",
      );
      urlTemplate = diff.urlTemplate;
      queryParams = diff.queryParams;
      twoUrlDiffUsed = diff.inferredParams.length > 0;
      for (const pName of diff.inferredParams) {
        const origKey = diff.inferredOriginalKeys?.[pName] ?? pName;
        const recordedVal =
          diff.inferredSampleValues?.[pName] ??
          urlObj.searchParams.get(origKey) ??
          urlObj.searchParams.get(pName) ??
          (pName === "query" ? (urlObj.searchParams.get("q") ?? urlObj.searchParams.get("query")) : null) ??
          "";
        const resolved = resolveSafeRecordedDefault({
          paramName: pName,
          origKey,
          sampleVal: recordedVal || "sample",
          recordedVal,
        });
        inputs[pName] = {
          type: "string",
          required: true,
          ...(resolved.isSecret ? {} : { default: resolved.defaultValue }),
        };
      }
    } else {
      for (const [k, v] of urlObj.searchParams.entries()) {
        if (/^(q|query|search|keyword|term|s)$/i.test(k) && v.trim()) {
          queryParams[k] = "{{query}}";
          inputs.query = {
            type: "string",
            required: true,
            default: isSafeRecordedDefaultValue(v) ? v : "sample",
          };
        } else {
          queryParams[k] = v;
        }
      }
    }

    const baseImpersonate =
      urlObj.hostname === "127.0.0.1" || urlObj.hostname === "localhost"
        ? ("none" as const)
        : ("chrome" as const);

    // Tier A: JSON-LD embedded inside HTML
    const jsonLd = tryInferJsonLd($, urlObj.origin);
    if (jsonLd) {
      const bp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: "read",
        visibility: opts.visibility ?? "public",
        orgId: opts.orgId,
        description: `Compiled HTML JSON-LD blueprint (${urlObj.pathname})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs,
        tier1_http: {
          method: "GET",
          urlTemplate,
          queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
          headers: { accept: "text/html,application/xhtml+xml" },
          impersonate: baseImpersonate,
          responseType: "jsonld",
          jsonLdType: jsonLd.jsonLdType,
          itemsPath: jsonLd.itemsPath,
          fields: jsonLd.fields,
        },
        outputContract: {
          minItems: 1,
          requiredFields: ["title"],
          minFieldCoverage: 0.7,
        },
      });
      return {
        blueprint: bp,
        responseType: "jsonld",
        twoUrlDiffUsed,
        selectorSummary: `jsonld(${jsonLd.jsonLdType ?? "auto"})`,
      };
    }

    // Tier B: Next.js __NEXT_DATA__ embedded inside HTML
    const nextData = tryInferNextData($, urlObj.origin);
    if (nextData) {
      const bp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: "read",
        visibility: opts.visibility ?? "public",
        orgId: opts.orgId,
        description: `Compiled HTML __NEXT_DATA__ blueprint (${urlObj.pathname})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs,
        tier1_http: {
          method: "GET",
          urlTemplate,
          queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
          headers: { accept: "text/html,application/xhtml+xml" },
          impersonate: baseImpersonate,
          responseType: "nextdata",
          itemsPath: nextData.itemsPath,
          fields: nextData.fields,
        },
        outputContract: {
          minItems: 1,
          requiredFields: ["title"],
          minFieldCoverage: 0.7,
        },
      });
      return {
        blueprint: bp,
        responseType: "nextdata",
        twoUrlDiffUsed,
        selectorSummary: `nextdata(${nextData.itemsPath ?? "root"})`,
      };
    }

    // Tier C: Pure SSR HTML repeating card selector auto-inference
    const cardRule = inferRepeatingCardSelector(primary.html);
    if (cardRule) {
      const bp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: "read",
        visibility: opts.visibility ?? "public",
        orgId: opts.orgId,
        description: `Compiled SSR HTML blueprint (${urlObj.pathname}, selector=${cardRule.itemSelector})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs,
        tier1_http: {
          method: "GET",
          urlTemplate,
          queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
          headers: { accept: "text/html,application/xhtml+xml" },
          impersonate: baseImpersonate,
          responseType: "html",
          itemSelector: cardRule.itemSelector,
          fields: cardRule.fields,
        },
        outputContract: {
          minItems: 1,
          requiredFields: ["title"],
          minFieldCoverage: 0.7,
        },
      });
      return {
        blueprint: bp,
        responseType: "html",
        twoUrlDiffUsed,
        selectorSummary: `html(${cardRule.itemSelector}, ${cardRule.matchedCount} cards)`,
      };
    }
  }

  return null;
}
