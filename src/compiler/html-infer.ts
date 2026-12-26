import { subjectWords } from "./intent-subject.js";
import * as cheerio from "cheerio";
import { loadPage } from "../engine/bounded-dom.js";

type CheerioAnyNode = ReturnType<cheerio.CheerioAPI>[number];
import {
  DEFAULT_BLOCK_INDICATORS,
  findTemplatePlaceholders,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSafeCssSelector,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  type Blueprint,
  type FieldExtractRule,
  type PreFlightStep,
  type SecretParts,
} from "../schema/blueprint.js";
import { normalizeDomain } from "../registry/store.js";
import {
  isLikelyReadOnlySearchPost,
  isReplaySafeHttpRequest,
} from "../engine/safety-policy.js";
import {
  classifyHttpResponseFailure,
  encodeJsonKeySegment,
  extractEmbeddedStateObjects,
  extractReadableElementText,
  extractSectionSummary,
  extractSectionUrl,
  getByPath,
  hasUnrenderedTemplate,
  isInlineNavParagraph,
  stripTagBlocksLinear,
} from "../engine/extractor.js";
import {
  alignSemanticFields,
  generalizeRecordedRequestBody,
  inferDynamicParameters,
  isSafeRecordedDefaultValue,
  resolveSafeRecordedDefault,
} from "./diff-infer.js";
import type { ScreenRules } from "./screen-list.js";
import { findConfirmation, findPageTokens, inputsOfForm, withPageTokens, type PageTokens } from "./sent-form.js";

export interface RecordedHtmlPage {
  timestamp: number;
  url: string;
  pathname: string;
  status: number;
  html: string;
  method?: "GET" | "POST";
  postData?: string;
  requestContentType?: string;
  /** True when the raw captured request (URL, headers, or body) contained PCI signals before normalization. */
  hadPci?: boolean;
  /** The site answered the form by sending the browser on to this page. */
  isAfterRedirect?: boolean;
}

export interface HtmlInferenceResult {
  blueprint: Blueprint;
  responseType: "html" | "jsonld" | "nextdata";
  twoUrlDiffUsed: boolean;
  selectorSummary: string;
  /** Exact captured HTML page selected during inference (used for replay authorization & capture extraction). */
  selectedPage?: RecordedHtmlPage;
  /** Strictly in-memory runtime values for live verification when numeric/ID defaults are scrubbed from the blueprint. */
  runtimeVerifyParams?: Record<string, string>;
}

const UTILITY_CLASS_REGEX =
  /^(?:flex(?:-[a-z0-9_-]+)?|grow(?:-[a-z0-9_-]+)?|shrink(?:-[a-z0-9_-]+)?|basis-[a-z0-9_-]+|order-[a-z0-9_-]+|truncate|grid(?:-[a-z0-9_-]+)?|block|inline(?:-[a-z0-9_-]+)?|hidden|relative|absolute|fixed|sticky|container(?:-[a-z0-9_-]+)?|wrapper(?:__[a-z0-9_-]+)?|content-wrapper|inner-wrapper|row(?:-[a-z0-9_-]+)?|(?:post|card|item)-row|col(?:-[a-z0-9_-]+)?|[a-z]+-col-(?:xs|sm|md|lg|xl)-\d+|(?:responsive-)?columns?(?:__[a-z0-9_-]+)?|[a-z0-9_-]*-shell|g-[0-9]+|gx-[0-9]+|gy-[0-9]+|gap-[a-z0-9_-]+|d-(?:flex|grid|block|none|inline)(?:-[a-z0-9_-]+)?|text-(?:xs|sm|base|lg|xl|[2-9]xl|left|center|right|justify|start|end|wrap|nowrap|balance|pretty|ellipsis|clip|truncate|transparent|current|inherit|black|white|slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose|primary|secondary|muted|danger|warning|success|info|dark|light|body|reset|decoration|underline|uppercase|lowercase|capitalize|opacity)(?:-[a-z0-9_.-]+)?|(?:p|px|py|pt|pb|pl|pr|m|mx|my|mt|mb|ml|mr|w|h|min-w|max-w|min-h|max-h|font|leading|tracking|bg|border|rounded|shadow|overflow|z|opacity|transition|duration|ease|items|justify|align|self|space|divide|ring|cursor|select|pointer|u)-[a-z0-9_.-]+|(?:hover|focus|active|sm|md|lg|xl|2xl|dark):[a-z0-9_-]+|sr-only|clearfix|active|selected|open|closed|disabled|first|last|odd|even|section|subscreen|e-parent|e-con(?:-[a-z0-9_-]+)?|elementor-(?:widget|element|column|section|row|container)(?:[-_][a-z0-9_-]+)?|wp-block-(?:button|buttons|spacer|separator|group|columns?|cover|image)|textwidget|Mui[A-Z][a-zA-Z0-9_-]*|chakra-[a-z0-9_-]+|swiper-wrapper|embla(?:__viewport|__container)?|menu-[a-z0-9_-]+|nav-[a-z0-9_-]+|navbar-[a-z0-9_-]+|sitemap-[a-z0-9_-]+|elementor-sitemap-[a-z0-9_-]+|css-[a-z0-9]+|sc-[a-z0-9]+|jsx-[0-9]+|_[a-z0-9]{5,})$/i;

const BOILERPLATE_LINK_TEXT =
  /^(?:(?:read|learn|view|see|discover|explore)\s+more(?:\s+(?:about\s+)?(?:this|our)\s+\w+)?|details|view details|buy now|shop now|add to cart|quick view|quick add|sign in|log in|sign up|register|get started|start free trial|try free|get code|show code|copy code|get deal|view deal|claim now|watch now|play now|download|open app|get app|download app|how it works|menu|home|next|prev|previous|back|close|skip|share|save|more|skip to (?:main )?content|search|submit|subscribe|accept|accept all|reject all|manage cookies|cookie settings)$/i;

const PRICE_REGEX = /(?:[$€£¥₩]\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|KRW))/i;

const PRICE_ONLY_TITLE_RE =
  /^(?:(?:from|dès|ab|starting\s+at|only)\s+)?(?:[$€£¥₩₹]\s?\d[\d.,\s]*|\d[\d.,\s]*\s?(?:[$€£¥₩₹%]|USD|EUR|GBP|KRW|JPY))(?:\s*(?:off|%|only))?$/i;

const METADATA_ONLY_TITLE_RE =
  /^(?:[\d.,]+\s*[kmb]?\+?|\d+\s*(?:min(?:ute)?s?\s*read|secs?\s*read|hrs?|hours?|days?|views?|likes?|comments?)|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{4})$/i;

const MACHINE_SLUG_TITLE_RE =
  /^(?:[a-z0-9]+(?:_[a-z0-9]+)+|[a-z0-9]+(?:-[a-z0-9]+){2,})$/;

function isSemanticClass(cls: string): boolean {
  if (!cls || cls.length < 3 || cls.length > 42) return false;
  if (!/^[a-z_][a-z0-9_-]*$/i.test(cls)) return false;
  if (UTILITY_CLASS_REGEX.test(cls)) return false;
  // Reject CSS-module / Vite / bundler random hashes (e.g. AccordionItem-module_wrapper_NKgtHS, _content_j6dyq_59)
  if (/-module_/i.test(cls)) return false;
  if (/^_[a-zA-Z0-9-]+_[a-z0-9]{4,}(?:_\d+)?$/.test(cls)) return false;
  if (/_[A-Za-z0-9]{5,}$/.test(cls) && /[A-Z]/.test(cls.slice(-6)) && /[a-z]/.test(cls.slice(-6))) {
    return false;
  }
  // Reject short random styled-components / CSS-module minified hashes (e.g. bFsVrq, VVEz-, _67gjE, N-8PF, F0R5H, gcl0Z)
  const strippedEdge = cls.replace(/^[-_]+|[-_]+$/g, "");
  if (strippedEdge.length <= 10) {
    const hasEdgeDashOrUnderscore = strippedEdge.length !== cls.length;
    const hasLower = /[a-z]/.test(strippedEdge);
    const hasUpper = /[A-Z]/.test(strippedEdge);
    const hasDigit = /\d/.test(strippedEdge);
    if (hasEdgeDashOrUnderscore && (hasUpper || hasDigit) && strippedEdge.length <= 8) {
      return false;
    }
    if (!strippedEdge.includes("-") && !strippedEdge.includes("_")) {
      if (hasLower && hasUpper) {
        const transitions = (strippedEdge.match(/[a-z][A-Z]|[A-Z][a-z]/g) ?? []).length;
        const endsWithSingleUpper = /[a-z][A-Z]$/.test(strippedEdge);
        const endsWithMultiUpper = /[a-z][A-Z]{2,}$/.test(strippedEdge);
        const startsLowerMultiUpper =
          /^[a-z]/.test(strippedEdge) && (strippedEdge.match(/[A-Z]/g) ?? []).length >= 2;
        if (hasDigit || endsWithSingleUpper || endsWithMultiUpper || startsLowerMultiUpper || transitions >= 3) {
          return false;
        }
      }
      if (hasUpper && hasDigit && strippedEdge.length <= 7 && !/^[A-Z]{2,4}\d$/.test(strippedEdge)) {
        return false;
      }
    }
  }
  const digits = (cls.match(/\d/g) ?? []).length;
  if (digits >= 4) return false;
  return true;
}

function escapeCssIdent(ident: string): string {
  return ident.replace(/[^a-zA-Z0-9_-]/g, "");
}

const BOILERPLATE_JSON_ARRAY_KEY_RE =
  /(?:^(?:banners?|announcements?|promos?|promotions?|phrases?|tabList|tabs?|nav(?:igation|Menu|Items|Links)?|menus?|mainMenu|subMenu(?:Items)?|headerMenu|footerMenu|megaMenu|sidebarMenu|menuItems|bottomColumns?|footerColumns?|sideColumns?|headers?|footers?|footerLinks?|breadcrumbs?|locales?|languages?|translations?|dictionar(?:y|ies)|currencies?|countries?|cookies?|consent|socials?|socialLinks?|testimonials?|logos?|partners?|sponsors?|faqs?|popups?|modals?|alerts?|toasts?|notifications?|scripts?|meta|seo|tracking|analytics|experiments?|featureFlags?|configs?|widgets?|logs?|themes?|fonts?|styles?|breakpoints?|routes?|adPaths?|adsTargeting|layoutContext|leftMenuLinks?|report|reports|legal|copyright|compliance|icp|beian|friendLinks?)$|(?:AppConfig|ExternalConfig|FooterLinks|MenuLinks|MainMenu|SubMenuItems|MenuItems|BottomColumns?|FooterColumns?|LocaleDictionaries|AdsTargeting|CookieConsent|BannerConfig|WidgetConfig|ThemeConfig|FeatureFlag|Banners?|Promos?|Promotions?|Sliders?)$)/i;

/**
 * Resolves a candidate URL against a document base while preserving case-sensitive path, query, and `#fragment`.
 * Never lowercases the path/query/hash so distinct URLs like `/Item/Ab` vs `/Item/ab` or `#s1` vs `#s2` stay distinct.
 */
function normalizeUrlIdentity(href: string, base?: string): string {
  const trimmed = href.trim();
  if (!trimmed) return "";
  try {
    const u = base ? new URL(trimmed, base) : new URL(trimmed);
    const normPath = u.pathname.length > 1 && u.pathname.endsWith("/") ? u.pathname.slice(0, -1) : u.pathname;
    return `${u.origin}${normPath}${u.search}${u.hash}`;
  } catch {
    return trimmed;
  }
}

const LAYOUT_ENUM_TITLE_RE =
  /^(?:channel|banner|widget|module|card|section|block|slot|ad|ads|nav|menu|tab|link|item|list|grid|row|col|box|panel|header|footer|sidebar|hero|promo|popup|modal|placeholder|default|none|null|empty|unknown)$/i;

function scoreJsonArrayCandidate(
  records: Record<string, unknown>[],
  origin: string,
  isAsked = false,
): { score: number; fields: Record<string, FieldExtractRule> } | null {
  if (records.length < 2) return null;
  // Omit persisted `urlPrefix` for same-document embedded JSON so runtime `resp.finalUrl` resolves relative URLs
  const fields = alignSemanticFields(records[0], undefined);
  if (!fields.title) return null;

  const titlePath = fields.title.path;
  if (!titlePath) return null;
  const urlPath = fields.url?.path;
  const sample = records.slice(0, 12);
  const titles: string[] = [];
  const urls: string[] = [];
  let machineSlugCount = 0;
  let hashtagSpamCount = 0;
  for (const r of sample) {
    const v = getByPath(r, titlePath);
    if (typeof v === "string" && v.trim().length >= 2) {
      const trimmed = v.trim();
      if (MACHINE_SLUG_TITLE_RE.test(trimmed)) machineSlugCount++;
      if ((trimmed.match(/(?:^|\s)#\S+/g) ?? []).length >= 2) hashtagSpamCount++;
      titles.push(trimmed.toLowerCase());
    }
    if (urlPath) {
      const uv = getByPath(r, urlPath);
      if (typeof uv === "string" && uv.trim()) {
        urls.push(normalizeUrlIdentity(uv, origin));
      }
    }
  }
  if (titles.length < 2) return null;
  // Reject internal machine-identifier lists (e.g. "news_news_top", "channel_feed_id")
  if (!isAsked && machineSlugCount >= Math.ceil(titles.length * 0.5)) return null;
  const uniqueTitles = new Set(titles).size;
  const uniqueUrls = new Set(urls).size;
  const isLowercaseLayoutEnum = !isAsked && titles.every((t) => LAYOUT_ENUM_TITLE_RE.test(t));
  const hasDistinctUrls =
    !isLowercaseLayoutEnum &&
    urls.length >= Math.ceil(sample.length * 0.9) &&
    uniqueUrls >= 2 &&
    uniqueUrls / urls.length >= 0.85;
  // Reject low-entropy / duplicated widget/config lists unless items represent distinct human-titled URLs
  if ((uniqueTitles / titles.length < 0.65 || uniqueTitles < 2) && !hasDistinctUrls) return null;

  const distinctCount = Math.max(uniqueTitles, hasDistinctUrls ? uniqueUrls : 0);
  let score = distinctCount * 8 + Object.keys(fields).length * 14 - hashtagSpamCount * 35;
  if (fields.url) score += 45;
  if (fields.price) score += 35;
  if (fields.summary) score += 25;
  if (records.length >= 3 && records.length <= 100) score += 20;
  return { score, fields };
}

const bearsName = (key: string, asked: ReadonlySet<string>): boolean => asked.size > 0 && [...subjectWords(key)].some((word) => asked.has(word));

function findBestArray(
  obj: unknown,
  origin: string,
  prefix = "",
  depth = 0,
  asked: ReadonlySet<string> = new Set(),
): { path: string; items: Record<string, unknown>[]; score: number; fields: Record<string, FieldExtractRule> } | null {
  if (depth > 8 || !obj || typeof obj !== "object") return null;
  if (Array.isArray(obj)) {
    const records = obj.filter(
      (x): x is Record<string, unknown> =>
        Boolean(x) && typeof x === "object" && !Array.isArray(x),
    );
    // A list that bears the name of what was asked for comes before a longer or richer one beside it.
    const isAsked = bearsName(prefix.split(".").filter((part) => !/^\d+$/.test(part)).at(-1) ?? "", asked);
    const scored = scoreJsonArrayCandidate(records, origin, isAsked);
    if (scored && isAsked) scored.score += 60;
    let best: {
      path: string;
      items: Record<string, unknown>[];
      score: number;
      fields: Record<string, FieldExtractRule>;
    } | null = scored
      ? { path: prefix, items: records, score: scored.score, fields: scored.fields }
      : null;
    // Also inspect first 2 non-null object elements using their ORIGINAL array indices (so leading nulls never shift indices!)
    if (depth <= 6) {
      let inspected = 0;
      for (let i = 0; i < obj.length && inspected < 2; i++) {
        const el = obj[i];
        if (!el || typeof el !== "object" || Array.isArray(el)) continue;
        inspected++;
        const subPath = prefix ? `${prefix}.${i}` : String(i);
        const nested = findBestArray(el, origin, subPath, depth + 1, asked);
        if (nested && (!best || nested.score > best.score + 15)) {
          best = nested;
        }
      }
    }
    return best;
  }
  let best: {
    path: string;
    items: Record<string, unknown>[];
    score: number;
    fields: Record<string, FieldExtractRule>;
  } | null = null;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (BOILERPLATE_JSON_ARRAY_KEY_RE.test(k) && !bearsName(k, asked)) continue;
    const escapedKey = encodeJsonKeySegment(k);
    const nextPath = prefix ? `${prefix}.${escapedKey}` : escapedKey;
    const cand = findBestArray(v, origin, nextPath, depth + 1, asked);
    if (cand && (!best || cand.score > best.score)) {
      best = cand;
    }
  }
  return best;
}

const ABOUT_THE_SITE_RE =
  /^(?:Organization|Corporation|LocalBusiness|Brand|Person|WebSite|(?:Collection|About|Contact|FAQ|Item|Profile|SearchResults)?Page|WebPage(?:Element)?|SiteNavigationElement|WP(?:Header|Footer|SideBar)|BreadcrumbList|SearchAction|ImageObject|ContactPoint|PostalAddress|ItemList|ListItem)$/i;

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
      const top: Record<string, unknown>[] = Array.isArray(parsed)
        ? parsed.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === "object")
        : parsed && typeof parsed === "object"
          ? [parsed as Record<string, unknown>]
          : [];
      const nodes = top.flatMap((node) =>
        Array.isArray(node["@graph"])
          ? [node, ...node["@graph"].filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === "object" && !Array.isArray(x))]
          : [node],
      );
      for (const node of nodes) {
        const typeVal = typeof node["@type"] === "string" ? node["@type"] : undefined;
        if (typeVal === "ItemList" && Array.isArray(node.itemListElement) && node.itemListElement.length >= 2) {
          const first = node.itemListElement[0] as Record<string, unknown>;
          const sample =
            first && typeof first.item === "object" && first.item
              ? (first.item as Record<string, unknown>)
              : first;
          if (sample) {
            const fields = alignSemanticFields(sample, undefined);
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
      // Several records of one kind are a list. The site, its owner and the page itself are none.
      const byKind = new Map<string, Record<string, unknown>[]>();
      for (const node of nodes) {
        const kind = Array.isArray(node["@type"]) ? node["@type"][0] : node["@type"];
        if (typeof kind !== "string" || ABOUT_THE_SITE_RE.test(kind)) continue;
        byKind.set(kind, [...(byKind.get(kind) ?? []), node]);
      }
      const [most] = [...byKind].sort((a, b) => b[1].length - a[1].length);
      if (most && most[1].length >= 2) {
        const fields = alignSemanticFields(most[1][0]!, undefined);
        if (fields.title) return { jsonLdType: most[0], fields };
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
  intent: string,
): { itemsPath?: string; fields: Record<string, FieldExtractRule> } | null {
  const raw = $("script#__NEXT_DATA__").first().html()?.trim();
  if (!raw || raw.length > 1_500_000) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    const found = findBestArray(parsed, origin, "", 0, subjectWords(intent));
    if (!found || found.items.length < 2) return null;
    // Require either a url/price/summary field or >= 3 rich unique titles so app config blobs never pass
    const hasRichField = Boolean(found.fields.url || found.fields.price || found.fields.summary);
    if (!hasRichField && found.items.length < 3) return null;
    if (!hasRichField && found.score < 50) return null;
    return { itemsPath: found.path || undefined, fields: found.fields };
  } catch {
    return null;
  }
}

function chooseBestJsonDedupeBy(
  items: Record<string, unknown>[],
  fields: Record<string, FieldExtractRule>,
  baseUrl?: string,
): string | undefined {
  const sample = items.slice(0, 12);
  if (fields.url?.path) {
    const urls = sample
      .map((r) => normalizeUrlIdentity(String(getByPath(r, fields.url!.path!) ?? ""), baseUrl))
      .filter(Boolean);
    const uniqueUrls = new Set(urls).size;
    if (urls.length >= Math.ceil(sample.length * 0.6) && uniqueUrls >= Math.ceil(urls.length * 0.8)) {
      return "url";
    }
  }
  if (fields.title?.path) {
    const titles = sample
      .map((r) => String(getByPath(r, fields.title!.path!) ?? "").trim().toLowerCase())
      .filter(Boolean);
    const uniqueTitles = new Set(titles).size;
    if (titles.length >= 2 && uniqueTitles >= Math.ceil(titles.length * 0.9)) {
      return "title";
    }
  }
  return undefined;
}

function tryInferEmbeddedStateJson(
  html: string,
  origin: string,
  intent: string,
): {
  itemsPath: string;
  fields: Record<string, FieldExtractRule>;
  label: string;
  sourceId: string;
  dedupeBy?: string;
} | null {
  const embedded = extractEmbeddedStateObjects(html);
  if (embedded.length === 0) return null;
  let best: {
    itemsPath: string;
    fields: Record<string, FieldExtractRule>;
    label: string;
    sourceId: string;
    dedupeBy?: string;
    score: number;
  } | null = null;
  for (const entry of embedded) {
    const found = findBestArray(entry.data, origin, "", 0, subjectWords(intent));
    if (!found || !found.path || found.items.length < 4) continue;
    if (!found.fields.title) continue;
    const hasRichField = Boolean(found.fields.url || found.fields.price || found.fields.summary);
    if (!hasRichField) continue;
    // Prefer rich article/news/feed arrays with actual URLs and multi-word titles
    const titleKey = found.fields.title.path;
    const avgTitleLen = titleKey
      ? found.items
          .slice(0, 10)
          .reduce((s, r) => s + String(getByPath(r, titleKey) ?? "").trim().length, 0) /
        Math.min(10, found.items.length)
      : 0;
    if (avgTitleLen < 4) continue;
    // Reject short external footer/partner link lists in embedded JSON (e.g. regulatory/legal link arrays)
    const urlKey = found.fields.url?.path;
    const isAsked = bearsName(found.path.split(".").filter((part) => !/^\d+$/.test(part)).at(-1) ?? "", subjectWords(intent));
    // The new Next.js sends its menus the same way as its content.
    if (!isAsked && entry.sourceId === "app:next-stream" && avgTitleLen < 14 && found.items.length < 8) continue;
    if (urlKey && avgTitleLen < 14 && !isAsked) {
      const pageRoot = getRootHost(origin);
      let extUrls = 0;
      const sampleItems = found.items.slice(0, 10);
      for (const it of sampleItems) {
        const rawU = String(getByPath(it, urlKey) ?? "").trim();
        if (rawU && /^https?:\/\//i.test(rawU)) {
          const rHost = getRootHost(rawU);
          if (pageRoot && rHost && rHost !== pageRoot) extUrls++;
        }
      }
      if (extUrls >= Math.ceil(sampleItems.length * 0.5)) continue;
    }
    let totalScore = found.score;
    if (avgTitleLen >= 18) totalScore += 45;
    else if (avgTitleLen >= 12) totalScore += 20;
    else if (avgTitleLen < 8) totalScore -= 25;
    if (found.fields.url) totalScore += 30;
    if (totalScore >= 95 && (!best || totalScore > best.score)) {
      best = {
        itemsPath: found.path,
        fields: found.fields,
        label: entry.label,
        sourceId: entry.sourceId,
        dedupeBy: chooseBestJsonDedupeBy(found.items, found.fields, origin),
        score: totalScore,
      };
    }
  }
  return best
    ? {
        itemsPath: best.itemsPath,
        fields: best.fields,
        label: best.label,
        sourceId: best.sourceId,
        dedupeBy: best.dedupeBy,
      }
    : null;
}

interface CandidateHtmlRule {
  itemSelector: string;
  fields: Record<string, FieldExtractRule>;
  score: number;
  matchedCount: number;
  dedupeBy?: string;
}

const MAX_INFER_HTML_CHARS = 768 * 1024;
const MAX_CANDIDATE_SELECTORS = 160;

/**
 * Strips heavy inline <script>, <style>, <svg>, <noscript>, and <template> blocks in strictly linear O(N) time
 * BEFORE bounding HTML length so large modern pages never lose their actual body content during selector inference.
 */
function stripNonContentMarkupBeforeBound(html: string): string {
  let stripped = stripTagBlocksLinear(html, "script", "");
  stripped = stripTagBlocksLinear(stripped, "style", "");
  stripped = stripTagBlocksLinear(stripped, "noscript", "");
  stripped = stripTagBlocksLinear(stripped, "svg", "");
  stripped = stripTagBlocksLinear(stripped, "template", "");
  return stripped.length > MAX_INFER_HTML_CHARS
    ? stripped.slice(0, MAX_INFER_HTML_CHARS)
    : stripped;
}

const BOILERPLATE_CONTAINER_CLASS_RE =
  /(?:^|[\s_-])(?:cookie|consent|onetrust|gdpr|ccpa|privacy-banner|cmp-|newsletter|subscribe|sitemap|menubar|navbar|topbar|sidebar|breadcrumb|pagination|modal|popup|drawer|site-?header|site-?footer|top-?nav|main-?nav|nav|navigation|sub-?menu|submenu|mega-?menu|dropdown-?menu|footer-?menu|footermenu|header-?menu|headerlistmenu|headeroverlay|(?:[a-z0-9]+-)?menu-(?:suggested|dropdown|drawer|panel|overlay|tray)[a-z0-9_-]*|clause|seo-?text|video-?js|vjs-|video-?player|plyr)(?:$|[\s_-])/i;

function stripBoilerplateContainers($: cheerio.CheerioAPI): void {
  $("script, style, noscript, svg, template").remove();
  const totalLen = $("body").text().replace(/\s+/g, " ").trim().length;
  const maxRemovable = totalLen >= 200 ? totalLen * 0.45 : Infinity;

  // Strip structural chrome, consent dialogs, and hidden wrappers WITH a safety guard so
  // Next.js/React streaming SSR wrappers carrying >45% of the page's visible text are NEVER wiped.
  $(
    'header, footer, nav, aside, [hidden], [aria-hidden="true"], [style*="display:none"], [style*="display: none"], [role="navigation"], [role="banner"], [role="contentinfo"], [role="dialog"], [aria-modal="true"]',
  ).each((_i, el) => {
    const tag = (el as { tagName?: string }).tagName?.toLowerCase();
    if (!tag || tag === "body" || tag === "html" || tag === "main") return;
    // Per HTML5 spec, <header> inside <main>, <article>, or <section> is a content heading block, not site chrome.
    // Also preserve top-level hero <header> banners that contain a substantive <h1> (strip only inner <nav> inside them).
    if (tag === "header") {
      if ($(el).closest("main, article, section").length > 0) return;
      const h1Text = $(el).find("h1").first().text().replace(/\s+/g, " ").trim();
      if (h1Text.length >= 8) {
        $(el).find("nav").remove();
        return;
      }
    }
    const len = $(el).text().replace(/\s+/g, " ").trim().length;
    if (len <= maxRemovable) {
      $(el).remove();
    }
  });

  if (totalLen < 200) return;
  $("[class], [id]").each((_i, el) => {
    const tag = (el as { tagName?: string }).tagName?.toLowerCase();
    if (!tag || tag === "body" || tag === "html" || tag === "main") return;
    const ident = `${$(el).attr("class") ?? ""} ${$(el).attr("id") ?? ""}`;
    if (!BOILERPLATE_CONTAINER_CLASS_RE.test(ident)) return;
    const len = $(el).text().replace(/\s+/g, " ").trim().length;
    if (len < maxRemovable) {
      $(el).remove();
    }
  });
}

function getRootHost(urlOrOrigin: string): string {
  try {
    const host = new URL(urlOrOrigin).hostname.toLowerCase().replace(/^www\./, "");
    const parts = host.split(".").filter(Boolean);
    return parts.length <= 2 ? host : parts.slice(-2).join(".");
  } catch {
    return "";
  }
}

const SEMANTIC_CLASS_HINT_RE =
  /(?:article|news|story|stories|post|item|card|product|offer|deal|coupon|listing|entry|result|course|program|job|event|video|clip|movie|film|show|guide|feature|service|category|promo|teaser|feed|topic|module)/i;

/** Shops often cut a long name ("A Light in the ...") and keep the whole one in the link's title attribute. */
function hasFullTitleInAttribute($: cheerio.CheerioAPI, cards: CheerioAnyNode[], selector: string): boolean {
  let cut = 0;
  for (const card of cards) {
    const $title = $(card).find(selector).first();
    const shown = $title.text().replace(/\s+/g, " ").trim();
    const full = ($title.attr("title") ?? "").replace(/\s+/g, " ").trim();
    const start = shown.replace(/\s*(?:\.{3}|\u2026)$/, "");
    if (!full || !full.toLowerCase().startsWith(start.toLowerCase())) return false;
    if (start !== shown) cut++;
  }
  return cut > 0;
}

/** Parts that carry a card whose text is its content, such as a quote or a review. */
const TEXT_CARD_INTENT_RE = /quote|review|testimonial|comment|feedback/i;
const TEXT_CARD_PROBES = ["blockquote", '[class*="text"]', '[class*="content"]', '[class*="body"]'];

function inferRepeatingCardSelector(
  html: string,
  origin?: string,
  opts: { textCards?: boolean; intent?: string } = {},
): CandidateHtmlRule | null {
  const boundedHtml = stripNonContentMarkupBeforeBound(html);
  const $ = loadPage(boundedHtml);
  // Detect pages whose primary headings are unrendered Vue/Angular/Mustache templates (`{{...}}`)
  // BEFORE stripping display:none/v-cloak containers so hidden SPA templates are accurately spotted.
  let unrenderedHeadingCount = 0;
  $("h1, h2, h3").slice(0, 25).each((_i, el) => {
    if (findTemplatePlaceholders($(el).text()).length > 0) unrenderedHeadingCount++;
  });
  // Strip chrome & non-content blocks before scanning for repeating cards
  stripBoilerplateContainers($);

  const candidateSelectors = new Set<string>();

  // 1) Collect semantic test-id / component-type / Schema.org microdata itemtype attributes
  $("[data-testid], [data-test], [data-qa], [data-qaid], [data-cy], [data-component-type], [itemtype]").each((_i, el) => {
    if (candidateSelectors.size >= MAX_CANDIDATE_SELECTORS) return false;
    const $el = $(el);
    for (const attrName of ["data-testid", "data-test", "data-qa", "data-qaid", "data-cy", "data-component-type"]) {
      const val = $el.attr(attrName)?.trim();
      if (val && /^[a-zA-Z0-9_-]{2,48}$/.test(val)) {
        candidateSelectors.add(`[${attrName}="${val}"]`);
      }
    }
    const itemtype = $el.attr("itemtype")?.trim();
    if (itemtype && /^https?:\/\/schema\.org\/[A-Za-z0-9_-]{2,48}$/i.test(itemtype)) {
      candidateSelectors.add(`[itemtype="${itemtype}"]`);
    }
  });

  // 2) Collect semantic tag.class pairs from content elements, prioritizing semantic content names
  const classFreq = new Map<string, number>();
  let scannedNodes = 0;
  $("article, li, tr, div, section, a").each((_i, el) => {
    if (++scannedNodes > 12000) return false;
    const tag = (el as { tagName?: string }).tagName?.toLowerCase();
    if (!tag) return;
    // Include anchor cards (`<a class="card"><div>...</div></a>`) ONLY when they wrap structured child blocks
    if (tag === "a" && $(el).children("div, p, h1, h2, h3, h4, span, article, section").length === 0) {
      return;
    }
    const rawClass = $(el).attr("class") ?? "";
    for (const cls of rawClass.split(/\s+/)) {
      if (isSemanticClass(cls)) {
        const key = `${tag}.${escapeCssIdent(cls)}`;
        classFreq.set(key, (classFreq.get(key) ?? 0) + 1);
      }
    }
  });
  const sortedClasses = Array.from(classFreq.entries())
    .filter(([, count]) => count >= 3 && count <= 250)
    .sort(([selA, cntA], [selB, cntB]) => {
      const prioA = (selA.startsWith("article.") ? 4 : 0) + (SEMANTIC_CLASS_HINT_RE.test(selA) ? 2 : 0);
      const prioB = (selB.startsWith("article.") ? 4 : 0) + (SEMANTIC_CLASS_HINT_RE.test(selB) ? 2 : 0);
      if (prioB !== prioA) return prioB - prioA;
      return cntB - cntA;
    });
  for (const [sel] of sortedClasses) {
    if (candidateSelectors.size >= MAX_CANDIDATE_SELECTORS) break;
    candidateSelectors.add(sel);
  }

  // 3) Add structural fallbacks (covers modern Tailwind / utility-class & semantic HTML5 sites)
  for (const fallback of [
    "main article",
    "article",
    "main section",
    "section",
    "main li",
    "tbody tr",
    "table tr",
  ]) {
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

  const pageRootHost = origin ? getRootHost(origin) : "";
  let best: CandidateHtmlRule | null = null;

  for (const sel of candidateSelectors) {
    const nodes = $(sel).toArray();
    if (nodes.length < 3 || nodes.length > 250) continue;

    // Avoid outer wrapper elements that contain many other candidate cards (too huge)
    const sample = nodes.slice(0, 10);
    const avgTextLen =
      sample.reduce((sum, n) => sum + extractReadableElementText($, $(n)).length, 0) /
      sample.length;
    if (avgTextLen < 8 || avgTextLen > 1200) continue;

    // Track whether a <section>/shell/band wrapper groups massive nested heading grids together
    const isSectionBandSel =
      sel === "section" ||
      sel === "main section" ||
      sel.startsWith("section.") ||
      /(?:^div\.)[a-z0-9_-]*(?:section|shell|band|container|wrapper|layout)$/i.test(sel);
    const innerHeadingCounts = isSectionBandSel
      ? sample.map((n) => $(n).find("h1, h2, h3, h4").length)
      : [];
    const avgInnerHeadings =
      innerHeadingCounts.length > 0
        ? innerHeadingCounts.reduce((a, b) => a + b, 0) / innerHeadingCounts.length
        : 0;
    const maxInnerHeadings =
      innerHeadingCounts.length > 0 ? Math.max(...innerHeadingCounts) : 0;

    // Pre-compute sample-level distinct URL count so valid product/article grids with repeated titles
    // across distinct URLs (e.g. identical model name at `/item/1`, `/item/2`, `/item/3`) are not rejected
    // before URL identity is evaluated.
    const preSampleUrls = new Set<string>();
    for (const card of sample) {
      const h = extractSectionUrl($, $(card)) ?? $(card).find("a[href]").first().attr("href")?.trim();
      if (h && !h.startsWith("#") && !h.toLowerCase().startsWith("javascript:")) {
        preSampleUrls.add(normalizeUrlIdentity(h, origin));
      }
    }
    const sampleHasDistinctUrls =
      preSampleUrls.size >= 2 && preSampleUrls.size >= Math.ceil(sample.length * 0.75);

    // Pick best title sub-selector inside cards
    let bestTitleSel: string | null = null;
    let bestTitleUniqueCount = 0;
    let bestTitleTexts: string[] = [];

    for (const probe of opts.textCards ? TEXT_CARD_PROBES : titleProbes) {
      const texts: string[] = [];
      for (const card of sample) {
        const raw = extractReadableElementText($, $(card).find(probe).first());
        if (
          raw.length >= (opts.textCards ? 20 : 4) &&
          raw.length <= (opts.textCards ? 600 : 180) &&
          !BOILERPLATE_LINK_TEXT.test(raw) &&
          !PRICE_ONLY_TITLE_RE.test(raw) &&
          !METADATA_ONLY_TITLE_RE.test(raw)
        ) {
          texts.push(raw);
        }
      }
      const unique = new Set(texts.map((t) => t.toLowerCase())).size;
      const isGenericAnchorProbe = probe === "a[href]";
      const hasMultiWordHumanTitle = texts.some((t) => /\s/.test(t));
      const meetsIdentityBar =
        (unique >= Math.ceil(texts.length * 0.7) && unique >= 2) ||
        (!isGenericAnchorProbe && hasMultiWordHumanTitle && sampleHasDistinctUrls && unique >= 1);
      if (texts.length >= Math.ceil(sample.length * 0.7) && meetsIdentityBar) {
        const effectiveScore =
          unique >= 2 ? unique : sampleHasDistinctUrls ? Math.min(preSampleUrls.size, 2) : 0;
        if (effectiveScore > bestTitleUniqueCount || !bestTitleSel) {
          bestTitleUniqueCount = unique;
          bestTitleSel = probe;
          bestTitleTexts = texts;
        }
        // Prefer headings or explicit title classes over generic a[href] once found
        if (probe !== "a[href]" && (unique >= Math.min(3, sample.length) || sampleHasDistinctUrls)) break;
      }
    }

    if (!bestTitleSel || (bestTitleUniqueCount < 2 && !sampleHasDistinctUrls)) continue;

    // Check URL link extraction: prefer anchor inside the title heading, safe path-prefixed link,
    // descendant a[href], or enclosing card-wrapping anchor (`@section_url`).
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
        // The only link of a quote or review often leads to its author, which is not the card's address.
        if (opts.textCards && nonAuthorHrefCount < Math.ceil(sample.length * 0.5)) continue;
        if (up !== "a[href]" || nonAuthorHrefCount >= Math.ceil(sample.length * 0.5) || !urlSel) {
          urlSel = up;
          if (nonAuthorHrefCount >= Math.ceil(sample.length * 0.5)) break;
        }
      }
    }
    // Enclosing anchor support: <a href="/article/..."><div class="card"><h3>Title</h3></div></a>
    if (!urlSel && !opts.textCards) {
      let wrappingHits = 0;
      for (const card of sample) {
        const href = extractSectionUrl($, $(card));
        if (href && !href.startsWith("#") && !href.toLowerCase().startsWith("javascript:")) {
          wrappingHits++;
        }
      }
      if (wrappingHits >= Math.ceil(sample.length * 0.6)) {
        urlSel = "@section_url";
      }
    }

    // Headline-over-kicker preference: if a plain heading (h1-h4) is a repeated category kicker
    // (e.g. "Latest In Health", "Featured In Tech") while the card's primary anchor carries the real
    // article headline, promote the anchor text to `title` and keep the kicker as `category`.
    let categorySel: string | null = null;
    if (
      /^h[1-4]$/.test(bestTitleSel) &&
      urlSel &&
      urlSel !== "@section_url" &&
      !urlSel.startsWith(`${bestTitleSel} `)
    ) {
      const prefixCounts = new Map<string, number>();
      let kickerPrefixHits = 0;
      for (const t of bestTitleTexts) {
        if (/^(?:latest|featured|more|new|top|category|topic)\s+(?:in|from|on|:)\b/i.test(t)) {
          kickerPrefixHits++;
        }
        const words = t.toLowerCase().split(/\s+/).slice(0, 2).join(" ");
        if (words.length >= 4) prefixCounts.set(words, (prefixCounts.get(words) ?? 0) + 1);
      }
      const maxSharedPrefix = Math.max(0, ...prefixCounts.values());
      const looksLikeKicker =
        kickerPrefixHits >= Math.ceil(bestTitleTexts.length * 0.5) ||
        (bestTitleTexts.length >= 4 && maxSharedPrefix >= Math.ceil(bestTitleTexts.length * 0.6));
      if (looksLikeKicker) {
        const anchorTexts: string[] = [];
        for (const card of sample) {
          const at = extractReadableElementText($, $(card).find(urlSel).first());
          if (at.length >= 16 && at.length <= 200 && !BOILERPLATE_LINK_TEXT.test(at)) {
            anchorTexts.push(at);
          }
        }
        const uniqueAnchors = new Set(anchorTexts.map((a) => a.toLowerCase())).size;
        if (
          anchorTexts.length >= Math.ceil(sample.length * 0.7) &&
          uniqueAnchors >= Math.ceil(anchorTexts.length * 0.7)
        ) {
          categorySel = bestTitleSel;
          bestTitleSel = urlSel;
          bestTitleTexts = anchorTexts;
          bestTitleUniqueCount = uniqueAnchors;
        }
      }
    }

    // Check optional price sub-selector
    let priceSel: string | null = null;
    for (const pp of priceProbes) {
      let priceHits = 0;
      for (const card of sample) {
        const el = $(card).find(pp).filter((_i: number, node: CheerioAnyNode) => {
          const txt = extractReadableElementText($, $(node));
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

    // Check optional summary/description sub-selector (prefer <p> before broad [class*="body"]/[class*="text"]
    // so wrapper divs never echo the card title glued onto the description, and require >=2 distinct summaries
    // on non-price cards so repeated timestamps like "Last Verified: Dec 15" never masquerade as summaries)
    let summarySel: string | null = null;
    for (const sp of [
      '[class*="desc"]',
      '[class*="summary"]',
      '[class*="excerpt"]',
      '[class*="answer"]',
      "p",
      '[class*="body"]',
      '[class*="text"]',
    ]) {
      let hits = 0;
      const seenSumNorm = new Set<string>();
      for (let i = 0; i < sample.length; i++) {
        const txt = extractReadableElementText($, $(sample[i]).find(sp).first());
        const titleForCard = bestTitleTexts[i] ?? "";
        const lowerTxt = txt.toLowerCase();
        const lowerTitle = titleForCard.toLowerCase();
        const isTitleEcho =
          Boolean(lowerTitle) &&
          (lowerTxt === lowerTitle ||
            lowerTxt.startsWith(lowerTitle) ||
            (lowerTitle.length >= 4 && lowerTxt.includes(lowerTitle) && txt.length - titleForCard.length < 22) ||
            (lowerTxt.length < 80 && lowerTitle.includes(lowerTxt)));
        const isCtaOnly =
          /^(?:play(?:\s+the)?\s+video|watch(?:\s+now|\s+video)?|learn\s+more|read\s+more|view\s+more|see\s+more|show\s+more|explore(?:\s+more)?|get\s+started|click\s+here|buy\s+now|shop\s+now|sign\s+up|subscribe|download|call\s+us|contact\s+us)$/i.test(
            txt,
          ) || /video player is loading|current time \d+:\d+|stream type live/i.test(txt);
        const isAuthorBylineOnly =
          txt.length < 60 &&
          !/[.!?。！？](?:\s|$)/.test(txt) &&
          (/^(?:by|di|par|von|por|de)\s+[A-ZÀ-ÿ]/i.test(txt) ||
            /^last\s+(?:verified|updated|checked)\s*:/i.test(txt) ||
            /^(?:\d{1,2}:\d{2}\s*\/\s*)?\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}(?:\s+\S+){0,3}$/i.test(txt) ||
            /^(?:\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{4})(?:\s+(?:by\s+)?\S+){0,4}$/i.test(
              txt,
            ));
        if (
          txt.length >= 12 &&
          txt.length <= 360 &&
          !isTitleEcho &&
          !isCtaOnly &&
          !isAuthorBylineOnly &&
          !/\{\{[^}]+\}\}|\$\{[^}]+\}/.test(txt)
        ) {
          hits++;
          seenSumNorm.add(lowerTxt);
        }
      }
      if (
        hits >= Math.ceil(sample.length * 0.55) &&
        (seenSumNorm.size >= Math.max(2, Math.ceil(hits * 0.5)) || Boolean(priceSel))
      ) {
        summarySel = sp;
        break;
      }
    }

    // Fallback: deterministic card-remainder `@section_summary` for cards using <div>/<ul>/<span> descriptions
    if (!summarySel && !opts.textCards) {
      let remainderHits = 0;
      const seenRemNorm = new Set<string>();
      for (let i = 0; i < sample.length; i++) {
        const rem = extractSectionSummary($, $(sample[i]), bestTitleTexts[i]);
        if (rem && rem.length >= 14 && !/^last\s+(?:verified|updated|checked)\s*:/i.test(rem)) {
          remainderHits++;
          seenRemNorm.add(rem.toLowerCase());
        }
      }
      if (
        remainderHits >= Math.ceil(sample.length * 0.55) &&
        (seenRemNorm.size >= Math.max(2, Math.ceil(remainderHits * 0.5)) || Boolean(priceSel))
      ) {
        summarySel = "@section_summary";
      }
    }

    // Reject coarse whole-page <section>/shell bands that contain massive 15+ heading grids,
    // lack explicit summaries, or leave either of their first two sections without a description.
    if (isSectionBandSel && avgInnerHeadings >= 2.2) {
      const leadHaveExplicitSummary =
        Boolean(summarySel) &&
        summarySel !== "@section_summary" &&
        sample
          .slice(0, 2)
          .every((node) => extractReadableElementText($, $(node).find(summarySel!).first()).length >= 12);
      if (maxInnerHeadings >= 15 || !leadHaveExplicitSummary) {
        continue;
      }
    }

    // Optional author & publication date sub-selectors (enriches editorial/news cards cleanly)
    let authorSel: string | null = null;
    for (const ap of ['[rel="author"]', '[class*="author"]']) {
      let hits = 0;
      for (let i = 0; i < sample.length; i++) {
        const at = extractReadableElementText($, $(sample[i]).find(ap).first());
        const tForCard = (bestTitleTexts[i] ?? "").toLowerCase();
        if (at.length >= 3 && at.length <= 60 && at.toLowerCase() !== tForCard && !/\{\{[^}]+\}\}/.test(at)) {
          hits++;
        }
      }
      if (hits >= Math.ceil(sample.length * 0.55)) {
        authorSel = ap;
        break;
      }
    }
    let dateSel: string | null = null;
    let dateAttr: string | undefined;
    for (const dp of ["time[datetime]", "time", '[class*="date"]']) {
      let textHits = 0;
      let attrHits = 0;
      for (let i = 0; i < sample.length; i++) {
        const $node = $(sample[i]).find(dp).first();
        if ($node.length === 0) continue;
        const dt = extractReadableElementText($, $node);
        const tForCard = (bestTitleTexts[i] ?? "").toLowerCase();
        if (dt.length >= 4 && dt.length <= 45 && dt.toLowerCase() !== tForCard && /\d/.test(dt) && !/\{\{[^}]+\}\}/.test(dt)) {
          textHits++;
        } else if (dp === "time[datetime]") {
          const dtAttr = ($node.attr("datetime") ?? "").trim();
          if (dtAttr.length >= 4 && dtAttr.length <= 45 && /\d/.test(dtAttr)) {
            attrHits++;
          }
        }
      }
      if (textHits >= Math.ceil(sample.length * 0.55)) {
        dateSel = dp;
        dateAttr = undefined;
        break;
      }
      if (dp === "time[datetime]" && textHits + attrHits >= Math.ceil(sample.length * 0.55)) {
        dateSel = dp;
        dateAttr = "datetime";
        break;
      }
    }

    const fields: Record<string, FieldExtractRule> = {
      title: {
        selector: bestTitleSel,
        ...(hasFullTitleInAttribute($, sample, bestTitleSel) ? { attr: "title" } : {}),
        transform: "trim",
        regexGroup: 1,
      },
    };
    if (urlSel) {
      fields.url =
        urlSel === "@section_url"
          ? { selector: "@section_url", transform: "url", regexGroup: 1 }
          : { selector: urlSel, attr: "href", transform: "url", regexGroup: 1 };
    }
    if (priceSel) {
      fields.price = { selector: priceSel, transform: "price", regexGroup: 1 };
    }
    if (summarySel) {
      fields.summary = { selector: summarySel, transform: "trim", regexGroup: 1 };
    }
    if (categorySel) {
      fields.category = { selector: categorySel, transform: "trim", regexGroup: 1 };
    }
    if (authorSel) {
      fields.author = { selector: authorSel, transform: "trim", regexGroup: 1 };
    }
    if (dateSel) {
      fields.publishedAt = {
        selector: dateSel,
        ...(dateAttr ? { attr: dateAttr } : {}),
        transform: "trim",
        regexGroup: 1,
      };
    }

    // Quality & anti-noise scoring: prefer rich main-content cards over FAQs, testimonials, app promos, form labels, and tag/nav lists
    const hasTemplatePlaceholder = bestTitleTexts.some((t) => findTemplatePlaceholders(t).length > 0);
    if (hasTemplatePlaceholder) continue;
    const colonLabelCount = bestTitleTexts.filter((t) => /:\s*$/.test(t) && t.length <= 36).length;
    if (colonLabelCount >= Math.ceil(bestTitleTexts.length * 0.5)) continue;
    const appPromoTitleCount = bestTitleTexts.filter((t) =>
      /^(?:download|get|open|install)\s+(?:the\s+)?(?:[a-z0-9._-]+\s+){0,3}app\b/i.test(t),
    ).length;
    let appDeeplinkHrefCount = 0;
    const avgTitleLen =
      bestTitleTexts.length > 0
        ? bestTitleTexts.reduce((acc, t) => acc + t.length, 0) / bestTitleTexts.length
        : 0;
    const questionTitleRatio =
      bestTitleTexts.length > 0
        ? bestTitleTexts.filter((t) => /\?\s*$/.test(t) || /^Q:\s*/i.test(t)).length /
          bestTitleTexts.length
        : 0;
    const looksFaq =
      (/accordion|faq/i.test(sel) || questionTitleRatio >= 0.6) && !urlSel && !priceSel;
    let quoteSummaryCount = 0;
    const summaryPrefixes: string[] = [];
    if (summarySel) {
      for (let i = 0; i < sample.length; i++) {
        const sTxt =
          summarySel === "@section_summary"
            ? (extractSectionSummary($, $(sample[i]), bestTitleTexts[i]) ?? "")
            : extractReadableElementText($, $(sample[i]).find(summarySel).first());
        const trimmedS = sTxt.trim();
        if (/^[“"«]/.test(trimmedS)) quoteSummaryCount++;
        if (trimmedS.length >= 10) summaryPrefixes.push(trimmedS.slice(0, 35).toLowerCase());
      }
    }
    const maxCardSummaryPrefixFreq = summaryPrefixes.reduce(
      (bestCnt, p) => Math.max(bestCnt, summaryPrefixes.filter((x) => x === p).length),
      0,
    );
    // Reject small secondary boilerplate/monthly-announcement widgets (<=6 non-product cards with 3+ identical opening sentences)
    if (!priceSel && nodes.length <= 6 && maxCardSummaryPrefixFreq >= 3) continue;
    let testimonialHrefCount = 0;
    let tagOrSearchHrefCount = 0;
    let sameRootHrefCount = 0;
    let externalHrefCount = 0;
    const sampledCardUrls: string[] = [];
    if (urlSel) {
      for (const card of sample) {
        const href =
          urlSel === "@section_url"
            ? (extractSectionUrl($, $(card)) ?? "")
            : ($(card).find(urlSel).first().attr("href")?.trim() ?? "");
        if (href) sampledCardUrls.push(normalizeUrlIdentity(href, origin));
        if (/\/(?:testimonials?|alumni-success-stories|customer-stories|success-stories|reviews?)\//i.test(href)) {
          testimonialHrefCount++;
        }
        if (/(?:\/tags?\/|tags(?:\[\]|%5B%5D)=|advanced-search|\/category\/|\/categories\/)/i.test(href)) {
          tagOrSearchHrefCount++;
        }
        if (/(?:\/app-?store\/|\/play-?store\/|\/download-?app|\/get-?app|\/mobile-?app\/)/i.test(href)) {
          appDeeplinkHrefCount++;
        }
        if (href && pageRootHost) {
          try {
            const resolved = new URL(href, origin);
            const hRoot = getRootHost(resolved.origin);
            if (hRoot && hRoot === pageRootHost) sameRootHrefCount++;
            else if (hRoot) externalHrefCount++;
          } catch {
            // ignore
          }
        }
      }
    }
    const meetSpotlightTitleCount = bestTitleTexts.filter((t) =>
      /^(?:meet|say hello to)\s+[A-Z]/i.test(t),
    ).length;
    const looksTestimonial =
      (/(?:review|testimonial|quote|feedback|ur-card|comment-?item|user-?comment)/i.test(sel) && !priceSel) ||
      (quoteSummaryCount >= Math.ceil(sample.length * 0.6) && !priceSel) ||
      (testimonialHrefCount >= Math.ceil(sample.length * 0.6) && !priceSel) ||
      (meetSpotlightTitleCount >= Math.ceil(bestTitleTexts.length * 0.6) && !summarySel && !priceSel);
    const looksUnsummarizedCarousel =
      /(?:carousel|slide(?:r)?|swiper|tab-?item)/i.test(sel) && !summarySel && !priceSel;
    const looksAppDownloadPromo =
      appPromoTitleCount >= Math.ceil(bestTitleTexts.length * 0.5) ||
      appDeeplinkHrefCount >= Math.ceil(sample.length * 0.5);
    const looksThinTagList =
      avgTitleLen < 24 &&
      !summarySel &&
      !priceSel &&
      tagOrSearchHrefCount >= Math.ceil(sample.length * 0.5);
    const looksGenericLayoutContainer =
      /^(?:div|section)\.(?:post-entry|content|block|box|module|panel|col|row|group|container|wrapper)/i.test(
        sel,
      ) && bestTitleTexts.length < sample.length;
    const isBareTitleOnly = !urlSel && !summarySel && !priceSel;

    const isArticleSel =
      sel === "article" || sel === "main article" || sel.startsWith("article.");
    const isSemanticSel =
      isArticleSel ||
      sel.includes("product") ||
      sel.includes("item") ||
      sel.includes("card") ||
      sel.includes("result") ||
      sel.includes("job") ||
      sel.includes("story") ||
      sel.includes("post") ||
      sel.includes("news") ||
      sel.includes("offer") ||
      sel.includes("deal") ||
      sel.includes("listing") ||
      sel.includes("athing") ||
      sel.startsWith("[data-") ||
      sel.startsWith("[itemtype=");

    const uniqueCardUrlCount = new Set(sampledCardUrls).size;
    // If titles repeated (< 2 unique), require >= 2 distinct extracted URLs AND real product/article context (summary or price)
    if (bestTitleUniqueCount < 2 && (uniqueCardUrlCount < 2 || (!summarySel && !priceSel))) continue;

    let score =
      (bestTitleUniqueCount >= 2 ? bestTitleUniqueCount : Math.min(uniqueCardUrlCount, 4)) * 12;
    if (urlSel) score += 45;
    if (priceSel) score += 45;
    if (summarySel) score += 75;
    if (authorSel) score += 25;
    if (dateSel) score += 20;
    if (isSemanticSel) score += 30;
    if (isArticleSel) score += 45;
    if (nodes.length >= 4 && nodes.length <= 60) score += 25;
    if (
      nodes.length >= 16 &&
      urlSel &&
      (summarySel || priceSel || authorSel || dateSel) &&
      pageRootHost &&
      sameRootHrefCount >= Math.ceil(sample.length * 0.6)
    ) {
      score += 30;
    }
    if (bestTitleSel.startsWith("h") || categorySel) score += 25;
    if (avgTitleLen >= 18 && avgTitleLen <= 120) score += 20;
    if (bestTitleTexts.length === sample.length) score += 15;
    if (pageRootHost && sameRootHrefCount >= Math.ceil(sample.length * 0.6)) score += 35;
    if (pageRootHost && externalHrefCount >= Math.ceil(sample.length * 0.6)) {
      score -= 80;
      if (/slider|carousel/i.test(sel)) score -= 30;
    }
    if (looksFaq) continue;
    if (looksAppDownloadPromo) score -= 140;
    // On most pages these are decoration; not when they are what was asked for.
    if (looksTestimonial && !TEXT_CARD_INTENT_RE.test(opts.intent ?? "")) score -= 180;
    if (looksUnsummarizedCarousel) score -= 25;
    if (looksThinTagList) score -= 200;
    if (looksGenericLayoutContainer) score -= 35;
    if (isBareTitleOnly) {
      score -= sel === "main li" || sel === "li" ? 120 : 80;
      if (avgTitleLen < 16) score -= 60;
    }

    // Prefer URL deduplication when cards have >= 2 distinct URLs so same-title products/articles at different URLs survive
    // while desktop/mobile duplicate cards collapse cleanly. Fall back to title deduplication when URLs are absent or sparse.
    const uniqueCardTitleCount = new Set(bestTitleTexts.map((t) => t.toLowerCase())).size;
    const cardDedupeBy =
      fields.url &&
      sampledCardUrls.length >= Math.ceil(sample.length * 0.5) &&
      uniqueCardUrlCount >= 2
        ? "url"
        : uniqueCardTitleCount >= 2
          ? "title"
          : undefined;

    if (!best || score > best.score) {
      best = { itemSelector: sel, fields, score, matchedCount: nodes.length, dedupeBy: cardDedupeBy };
    }
  }

  if (!best) return null;
  const bestHasRichField = Boolean(best.fields.url || best.fields.summary || best.fields.price);
  // If primary page headings contain unrendered Vue/Angular `{{...}}` templates and we only found
  // a secondary link-only widget without summaries or headings, escalate to local browser fallback.
  if (
    unrenderedHeadingCount >= 2 &&
    !best.fields.summary &&
    !best.fields.price &&
    !best.fields.title?.selector?.startsWith("h")
  ) {
    return null;
  }
  const minScore = bestHasRichField ? 70 : 95;
  return best.score >= minScore ? best : null;
}

const SEMANTIC_HEADING_BOILERPLATE_RE =
  /^(?:menu|navigation|search|filter|filters|sort|sort\s+by|login|log in|sign in|sign up|register|subscribe|newsletter|follow us|connect|contact us|about us|privacy|privacy\s+(?:choices|settings|preferences|policy)|your\s+privacy(?:\s+choices)?|we\s+value\s+your\s+privacy|manage\s+(?:consent|cookies|preferences)|cookie\s+(?:settings|preferences|policy)|terms|cookie|cookies|share|more|related|popular|recent|trending|categories|tags|quick links|useful links|footer|copyright|notifications?|inbox|none,?\s*yet\.{0,3}|empty|loading\.{0,3}|loading…|settings?|preferences?|account|profile|dashboard|close|cancel|confirm|save)$/i;

/**
 * Tier E: Universal Semantic Page-Sections / Editorial / Legacy HTML Fallback.
 * Runs ONLY when Tiers A-D find no structured JSON-LD list, __NEXT_DATA__, repeating card grid,
 * or key-value table on an open, non-SPA, non-blocked HTML page (corporate sites, docs, encyclopedias, utilities).
 */
function inferSemanticSectionsRule(
  html: string,
  origin: string,
): {
  responseType: "html" | "jsonld";
  itemSelector?: string;
  jsonLdType?: string;
  dedupeBy?: "url" | "title";
  fields: Record<string, FieldExtractRule>;
  summary: string;
} | null {
  const stripped = stripNonContentMarkupBeforeBound(html);
  const $clean = loadPage(stripped);
  // Count unrendered Vue/Mustache template headings BEFORE stripping display:none / v-show containers
  // so hidden unhydrated templates escalate cleanly to local browser fallback.
  let templateHeadingCount = 0;
  $clean("h1, h2, h3, h4").each((_i, el) => {
    const t = $clean(el).text();
    if (/\{\{[^}]{1,40}\}\}|\$\{[^}]{1,40}\}/.test(t)) templateHeadingCount++;
  });
  // Strip chrome, consent dialogs, drawers, and footer SEO blocks safely before scanning sections
  stripBoilerplateContainers($clean);
  const visibleBodyText = $clean("body").text().replace(/\s+/g, " ").trim();
  const hasRootMount =
    /\sid=["']__NEXT_DATA__["']/i.test(html) ||
    $clean("#root, #app, #__next, [data-reactroot], app-root").length > 0;
  const loadingPlaceholders = (visibleBodyText.match(/loading(?:\.{2,3}|…)/gi) ?? []).length;
  // Never short-circuit client-side JS SPA shells, unhydrated "Loading..." apps, or unrendered Vue/Mustache
  // template pages: let local browser fallback render them and capture their live JSON feeds.
  if (
    visibleBodyText.length < 160 ||
    (hasRootMount && visibleBodyText.length < 280) ||
    (loadingPlaceholders >= 2 && visibleBodyText.length < 700) ||
    templateHeadingCount >= 2
  ) {
    return null;
  }

  // E1: Scoped semantic headings inside <main>, <article>, or document body, preferring single-level
  // heading lists when rich so parent section dividers and child card headings never collide or duplicate.
  const headingCandidates = [
    "main h2",
    "main h3",
    "main h2, main h3",
    "main h1, main h2, main h3",
    "main h1, main h2, main h3, main h4",
    "main h2, main h3, main h4, main h5",
    "article h2",
    "article h3",
    "article h2, article h3",
    "h2",
    "h3",
    "h2, h3",
    "h1, h2, h3",
    "h1, h2, h3, h4",
    "h2, h3, h4, h5",
  ];
  let bestHeadingRule: {
    itemSelector: string;
    fields: Record<string, FieldExtractRule>;
    dedupeBy: "url" | "title";
    summary: string;
    score: number;
  } | null = null;

  for (const sel of headingCandidates) {
    const nodes = $clean(sel).toArray();
    if (nodes.length < 3 || nodes.length > 80) continue;
    const validTitles: string[] = [];
    const extractedSummaries: string[] = [];
    const seenHeadingLower = new Set<string>();
    const seenUnlinkedHeadingLower = new Set<string>();
    const seenSummaryLower = new Set<string>();
    const seenUrlIdentity = new Set<string>();
    let withUrls = 0;
    let dupeUrls = 0;
    let leadWithoutUrl = 0;
    let nonEmptySeen = 0;
    let withSummaries = 0;
    let uniqueSummaries = 0;
    let dupeSummaries = 0;
    let emptyBoth = 0;
    let faqQuestionCount = 0;
    let templateCount = 0;
    for (const node of nodes.slice(0, 45)) {
      if (validTitles.length >= 20) break;
      const $node = $clean(node);
      if ($node.closest('[class*="faq"], [id*="faq"], [class*="accordion"]').length > 0) {
        faqQuestionCount++;
        continue;
      }
      const txt = extractReadableElementText($clean, $node);
      if (hasUnrenderedTemplate(txt)) {
        templateCount++;
        continue;
      }
      if (/^Q:\s*/i.test(txt)) {
        faqQuestionCount++;
        continue;
      }
      if (txt.length <= 45 && /^(?:on|for|in|to|of|with|by|at|from|and|or)\s+[a-z]/.test(txt)) {
        continue;
      }
      if (
        txt.length >= 4 &&
        txt.length <= 180 &&
        !SEMANTIC_HEADING_BOILERPLATE_RE.test(txt) &&
        !/^(?:testimonials?|what\s+(?:our\s+)?(?:customers?|users?|clients?)\s+say)\b/i.test(txt) &&
        !PRICE_ONLY_TITLE_RE.test(txt) &&
        !METADATA_ONLY_TITLE_RE.test(txt)
      ) {
        const href = extractSectionUrl($clean, $node);
        const hasValidUrl = Boolean(href && !href.startsWith("#") && !href.toLowerCase().startsWith("javascript:"));
        const uKey = hasValidUrl && href ? normalizeUrlIdentity(href, origin) : "";
        const key = txt.toLowerCase();
        // Order-independent identity deduplication matching runtime `extractFromHtml` semantics:
        // linked sections dedupe exact `(title, url)` duplicates while counting duplicate URLs for scoring;
        // unlinked sections dedupe solely by `seenUnlinkedHeadingLower` so linked titles never suppress unlinked sections.
        if (uKey) {
          if (seenHeadingLower.has(key) && seenUrlIdentity.has(uKey)) continue;
          seenHeadingLower.add(key);
          withUrls++;
          if (seenUrlIdentity.has(uKey)) dupeUrls++;
          else seenUrlIdentity.add(uKey);
        } else {
          if (seenUnlinkedHeadingLower.has(key)) continue;
          seenUnlinkedHeadingLower.add(key);
          seenHeadingLower.add(key);
        }
        validTitles.push(txt);
        const sum = extractSectionSummary($clean, $node, txt);
        const hasValidSum = Boolean(sum && sum.length >= 16);
        if (hasValidSum && sum) {
          withSummaries++;
          extractedSummaries.push(sum.toLowerCase());
          const sKey = sum.toLowerCase();
          if (seenSummaryLower.has(sKey)) dupeSummaries++;
          else {
            seenSummaryLower.add(sKey);
            uniqueSummaries++;
          }
        }
        if (!hasValidUrl && !hasValidSum) {
          emptyBoth++;
        } else {
          if (nonEmptySeen < 4 && !hasValidUrl) leadWithoutUrl++;
          nonEmptySeen++;
        }
      }
    }
    let summaryTitleOverlaps = 0;
    for (const sumLow of extractedSummaries) {
      if (validTitles.some((t) => t.length >= 10 && sumLow.includes(t.toLowerCase()))) {
        summaryTitleOverlaps++;
      }
    }
    if (templateCount >= 2 || (templateCount >= 1 && validTitles.length < 4)) continue;
    const uniqueTitles = new Set(validTitles.map((t) => t.toLowerCase())).size;
    const uniqueUrls = seenUrlIdentity.size;
    const willEmitUrl = withUrls >= Math.ceil(validTitles.length * 0.3);
    // Order-independent distinct count: when `fields.url` will be emitted, count distinct URLs + distinct unlinked titles;
    // otherwise count distinct titles.
    const unique = willEmitUrl
      ? seenUrlIdentity.size + seenUnlinkedHeadingLower.size
      : uniqueTitles;
    if (unique < 3) continue;

    const avgTitleLen =
      validTitles.reduce((acc, t) => acc + t.length, 0) / Math.max(1, validTitles.length);
    const hasRichContext =
      uniqueSummaries >= Math.ceil(validTitles.length * 0.3) ||
      withUrls >= Math.ceil(validTitles.length * 0.3);
    // Reject bare short UI-shell panel labels (0 summaries AND 0 URLs), or un-scoped Next.js/SPA global
    // heading fallbacks with 0 summaries (typically footer link columns on hydrated JS apps).
    if (!hasRichContext) {
      if (hasRootMount || visibleBodyText.length < 900 || avgTitleLen < 20 || unique < 4) {
        continue;
      }
    }
    if (
      hasRootMount &&
      uniqueSummaries < Math.ceil(validTitles.length * 0.3) &&
      !sel.startsWith("main") &&
      !sel.startsWith("article")
    ) {
      continue;
    }

    const fields: Record<string, FieldExtractRule> = {
      title: { selector: "@self", transform: "trim", regexGroup: 1 },
    };
    if (withUrls >= Math.ceil(validTitles.length * 0.3)) {
      fields.url = { selector: "@section_url", transform: "url", regexGroup: 1 };
    }
    if (uniqueSummaries >= Math.ceil(validTitles.length * 0.3)) {
      fields.summary = { selector: "@section_summary", transform: "trim", regexGroup: 1 };
    }
    const questionTitles = validTitles.filter((t) => /\?\s*$/.test(t)).length;
    const isFaqHeadingList =
      (questionTitles >= Math.ceil(validTitles.length * 0.5) && withUrls === 0) ||
      (sel.includes("h5") && questionTitles >= 3) ||
      (faqQuestionCount >= 3 && withUrls === 0 && unique <= faqQuestionCount);
    if (isFaqHeadingList) continue;
    const isSingleLevel = !sel.includes(",");
    const effectiveOutputCount = Math.max(1, unique - emptyBoth);
    const cappedUnique = Math.min(effectiveOutputCount, 10);
    const cappedSum = Math.min(uniqueSummaries, 10);
    const cappedUrls = Math.min(uniqueUrls, 10);
    const summaryRatio = uniqueSummaries / effectiveOutputCount;
    const urlRatio = uniqueUrls / effectiveOutputCount;
    const isSinglePrimaryH2 = isSingleLevel && /\bh2\b/.test(sel) && uniqueSummaries >= 4;
    const hasHeroH1 =
      /\bh1\b/.test(sel) &&
      nodes.some((n) => String((n as { tagName?: string }).tagName ?? "").toLowerCase() === "h1");
    // Penalize nested h3-only heading lists whose first 4 items are all unlinked tutorial sub-steps
    // when URLs only appear much later down the page
    const isUnlinkedLeadSubsteps =
      isSingleLevel && /\bh3\b/.test(sel) && withUrls > 0 && leadWithoutUrl >= 4;
    const score =
      cappedUnique * 10 +
      cappedSum * 22 +
      cappedUrls * 18 +
      Math.round(summaryRatio * 100) +
      Math.round(urlRatio * 60) -
      dupeSummaries * 45 -
      dupeUrls * 15 -
      summaryTitleOverlaps * 45 -
      emptyBoth * 12 -
      (isUnlinkedLeadSubsteps ? 220 : 0) +
      (isSinglePrimaryH2 ? (uniqueUrls >= 2 ? 165 : 95) : isSingleLevel && unique >= 4 ? 40 : 0) +
      (hasHeroH1 ? 30 : 0) +
      (sel.startsWith("main") || sel.startsWith("article") ? 15 : 0) +
      (!sel.includes("h1") && !sel.includes("h5") && unique >= 4 ? 20 : 0);
    const headingDedupeBy: "url" | "title" =
      fields.url && uniqueUrls >= 2 && uniqueUrls >= Math.ceil(withUrls * 0.7)
        ? "url"
        : "title";
    if (!bestHeadingRule || score > bestHeadingRule.score) {
      bestHeadingRule = {
        itemSelector: sel,
        fields,
        dedupeBy: headingDedupeBy,
        summary: `html-headings(${sel}, ${unique} sections, sum=${withSummaries}, url=${withUrls})`,
        score,
      };
    }
  }

  if (bestHeadingRule) {
    return {
      responseType: "html",
      itemSelector: bestHeadingRule.itemSelector,
      dedupeBy: bestHeadingRule.dedupeBy,
      fields: bestHeadingRule.fields,
      summary: bestHeadingRule.summary,
    };
  }

  // E2: Single-object Schema.org JSON-LD (WebPage, Organization, SoftwareApplication, Article, Product)
  // Require BOTH a real title AND a substantive description (>=20 chars) so bare `{"title":"Site","url":"..."}`
  // stubs never short-circuit richer local browser extraction.
  const $raw = loadPage(html.length > 1_800_000 ? html.slice(0, 1_800_000) : html);
  const ldScripts = $raw('script[type="application/ld+json"]');
  for (let i = 0; i < ldScripts.length; i++) {
    const raw = $raw(ldScripts[i]).html()?.trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw) as unknown;
      const list: Record<string, unknown>[] = [];
      const collect = (n: unknown) => {
        if (!n || typeof n !== "object") return;
        if (Array.isArray(n)) {
          n.forEach(collect);
          return;
        }
        const rec = n as Record<string, unknown>;
        if (Array.isArray(rec["@graph"])) {
          (rec["@graph"] as unknown[]).forEach(collect);
        }
        list.push(rec);
      };
      collect(parsed);
      for (const node of list) {
        const t = Array.isArray(node["@type"]) ? String(node["@type"][0] ?? "") : String(node["@type"] ?? "");
        if (!/^(?:WebSite|WebPage|Organization|Corporation|SoftwareApplication|Article|NewsArticle|BlogPosting|Product|LocalBusiness)$/i.test(t)) {
          continue;
        }
        const fields = alignSemanticFields(node, undefined);
        const summaryPath = fields.summary?.path;
        const summaryVal = summaryPath ? String(getByPath(node, summaryPath) ?? "").trim() : "";
        if (fields.title && fields.summary && summaryVal.length >= 20) {
          return {
            responseType: "jsonld",
            jsonLdType: t,
            fields,
            summary: `jsonld-entity(${t})`,
          };
        }
      }
    } catch {
      // ignore malformed JSON-LD
    }
  }

  // E3: Legacy / editorial HTML substantive paragraphs (excluding inline bullet-link navbars,
  // short colon-ending referral callouts, & footer SEO)
  const metaDescLen =
    ($raw('meta[name="description"]').first().attr("content")?.trim().length ?? 0) ||
    ($raw('meta[property="og:description"]').first().attr("content")?.trim().length ?? 0);
  const hasPortalForm = $raw("form").length > 0;
  for (const pSel of ["main p", "article p", "p"]) {
    const pNodes = $clean(pSel).toArray();
    const substantive: string[] = [];
    let withLinks = 0;
    let colonEndingCount = 0;
    for (const p of pNodes.slice(0, 25)) {
      const $p = $clean(p);
      if (isInlineNavParagraph($clean, $p)) continue;
      const txt = extractReadableElementText($clean, $p);
      if (txt.length >= 35 && txt.length <= 500 && !/\{\{[^}]+\}\}/.test(txt)) {
        substantive.push(txt);
        if (/:\s*$/.test(txt)) colonEndingCount++;
        const href = extractSectionUrl($clean, $p);
        if (href && !href.startsWith("#") && !href.toLowerCase().startsWith("javascript:")) {
          withLinks++;
        }
      }
    }
    const unique = new Set(substantive.map((t) => t.toLowerCase())).size;
    // Reject sparse callout/referral notices ending in colons on interactive form portals so Tier F Page Overview wins cleanly
    if (unique <= 6 && colonEndingCount >= 2) continue;
    if (unique <= 4 && metaDescLen >= 80 && hasPortalForm) continue;
    // On heading-less classic portals (<=1 h2/h3) that have a clear meta description and no embedded
    // paragraph links, prefer Tier F Page Overview (title + description + primary directory links)
    // instead of slicing unstructured intro prose into fake "title" items.
    const totalSubHeadings = $clean("h2, h3").length;
    if (pSel === "p" && totalSubHeadings <= 1 && metaDescLen >= 30 && withLinks < Math.ceil(substantive.length * 0.5)) {
      continue;
    }
    if (unique >= 3) {
      const fields: Record<string, FieldExtractRule> = {
        title: { selector: "@self", transform: "trim", regexGroup: 1 },
      };
      if (withLinks >= Math.ceil(substantive.length * 0.3)) {
        fields.url = { selector: "@section_url", transform: "url", regexGroup: 1 };
      }
      return {
        responseType: "html",
        itemSelector: pSel,
        fields,
        summary: `html-paragraphs(${pSel}, ${unique} blocks, url=${withLinks})`,
      };
    }
  }

  return null;
}

const OVERVIEW_BAD_TITLE_RE =
  /^(?:404|403|500|502|503|error|not found|page not found|access denied|just a moment\.{0,3}|redirecting\.{0,3}|loading\.{0,3}|untitled|document|home|index)$/i;

const OVERVIEW_ELIGIBLE_INPUT_TYPES = new Set([
  "text",
  "search",
  "url",
  "number",
  "email",
  "tel",
]);

function buildSingleFormSelector(
  $: cheerio.CheerioAPI,
  $primaryForm: cheerio.Cheerio<any>,
  fullFormCount: number,
  tailHtml?: string,
): string | null {
  if ($primaryForm.length === 0) return null;
  const targetNode = $primaryForm.get(0);
  const tailHasForms = Boolean(tailHtml && /<form\b/i.test(tailHtml));
  const candidates: string[] = [];
  const formId = $primaryForm.attr("id")?.trim() ?? "";
  if (
    /^[a-zA-Z_][a-zA-Z0-9_-]{0,60}$/.test(formId) &&
    (!tailHasForms || !new RegExp(`\\bid\\s*=\\s*["']?${formId}(?=["'\\s>])`, "i").test(tailHtml!))
  ) {
    candidates.push(`form#${formId}`);
  }
  const formName = $primaryForm.attr("name")?.trim() ?? "";
  if (
    /^[a-zA-Z_][a-zA-Z0-9_-]{0,60}$/.test(formName) &&
    (!tailHasForms || !new RegExp(`\\bname\\s*=\\s*["']?${formName}(?=["'\\s>])`, "i").test(tailHtml!))
  ) {
    candidates.push(`form[name="${formName}"]`);
  }
  const formAction = $primaryForm.attr("action")?.trim() ?? "";
  if (
    /^\/[a-zA-Z0-9._/-]{0,80}$/.test(formAction) &&
    !formAction.includes('"') &&
    (!tailHasForms || !tailHtml!.includes(formAction))
  ) {
    candidates.push(`form[action="${formAction}"]`);
  }
  const formClasses = ($primaryForm.attr("class") ?? "").trim().split(/\s+/).filter(isSemanticClass);
  for (const cls of formClasses.slice(0, 2)) {
    if (!tailHasForms || !tailHtml!.includes(cls)) {
      candidates.push(`form.${escapeCssIdent(cls)}`);
    }
  }
  if (!tailHasForms && fullFormCount === 1 && $("form[action]").length === 1 && $primaryForm.is("form[action]")) {
    candidates.push("form[action]");
  }
  if (!tailHasForms && fullFormCount === 1 && $("form").length === 1) {
    candidates.push("form");
  }
  // Try parent-scoped `:nth-of-type(N)` ONLY when no additional forms exist beyond the inspected slice
  if (!tailHasForms) {
    const $parent = $primaryForm.parent();
    if ($parent.length === 1) {
      const siblingForms = $parent.children("form").toArray();
      const sibIdx = siblingForms.indexOf(targetNode);
      if (sibIdx >= 0) {
        const pTag = String(($parent.get(0) as { tagName?: string } | undefined)?.tagName ?? "").toLowerCase();
        const pId = $parent.attr("id")?.trim() ?? "";
        if (/^[a-zA-Z_][a-zA-Z0-9_-]{0,60}$/.test(pId)) {
          candidates.push(`#${pId} > form:nth-of-type(${sibIdx + 1})`);
        } else if (/^(?:body|main|header|section|article|div)$/.test(pTag)) {
          candidates.push(`${pTag} > form:nth-of-type(${sibIdx + 1})`);
        }
        candidates.push(`form:nth-of-type(${sibIdx + 1})`);
      }
    }
  }
  for (const cand of candidates) {
    if (!isSafeCssSelector(cand)) continue;
    const m = $(cand);
    if (m.length === 1 && m.get(0) === targetNode) {
      return cand;
    }
  }
  // Never fall back to a broad selector that merges multiple forms
  return null;
}

/**
 * Tier F: Truthful Page-Overview + Interactive Forms/Links compiler for open minimal/utility/search
 * homepages (e.g. search engines, URL shorteners, speed tests) that genuinely have no browsable feed.
 * Strictly guarded against WAF/login/geo blocks and blank error pages.
 */
export function inferPageOverviewRule(
  html: string,
  pageUrl: string,
): { fields: Record<string, FieldExtractRule>; summary: string } | null {
  const bounded = html.length > 512_000 ? html.slice(0, 512_000) : html;
  // Overlap by 16 chars so a `<form` opening tag straddling byte 512,000 is always detected
  const tailHtml = html.length > 512_000 ? html.slice(Math.max(0, 512_000 - 16)) : undefined;
  if (
    classifyHttpResponseFailure({
      status: 200,
      body: bounded,
      finalUrl: pageUrl,
      contentType: "text/html",
      blockIndicators: DEFAULT_BLOCK_INDICATORS,
      checkLoginAndGeo: true,
    })
  ) {
    return null;
  }
  const $ = loadPage(bounded);
  const titleText = $("title").first().text().replace(/\s+/g, " ").trim() || $("h1").first().text().replace(/\s+/g, " ").trim();
  if (!titleText || titleText.length < 2 || titleText.length > 180 || OVERVIEW_BAD_TITLE_RE.test(titleText)) {
    return null;
  }
  const metaDesc =
    $('meta[name="description"]').first().attr("content")?.replace(/\s+/g, " ").trim() ||
    $('meta[property="og:description"]').first().attr("content")?.replace(/\s+/g, " ").trim() ||
    "";
  const fullFormCount = (html.match(/<form\b/gi) ?? []).length;
  const totalFormCount = Math.max($("form").length, fullFormCount);
  const $primaryForm = $("form[action]").first().length > 0 ? $("form[action]").first() : $("form").first();
  const primaryFormSelector = buildSingleFormSelector($, $primaryForm, totalFormCount, tailHtml);
  const formAction = primaryFormSelector ? ($(primaryFormSelector).first().attr("action")?.trim() || "") : "";
  const hasAmbiguousMultipleForms = totalFormCount > 1 && !primaryFormSelector;
  const $inputScope: cheerio.Cheerio<any> = primaryFormSelector
    ? $(primaryFormSelector)
    : hasAmbiguousMultipleForms
      ? $()
      : $.root();
  let hasUntypedInput = false;
  let hasTextarea = false;
  const matchedInputTypes = new Set<string>();
  const inputNames = $inputScope
    .find("input[name], textarea[name]")
    .toArray()
    .filter((el) => {
      const tag = String((el as { tagName?: string }).tagName ?? "").toLowerCase();
      if (tag === "textarea") {
        hasTextarea = true;
        return true;
      }
      const rawTypeAttr = $(el).attr("type");
      if (rawTypeAttr === undefined) {
        hasUntypedInput = true;
        return true;
      }
      const t = rawTypeAttr.toLowerCase().trim();
      if (OVERVIEW_ELIGIBLE_INPUT_TYPES.has(t)) {
        matchedInputTypes.add(t);
        return true;
      }
      return false;
    })
    .map((el) => $(el).attr("name")?.trim())
    .filter((n): n is string => Boolean(n && n.length >= 1));
  const primaryLinks = $("a[href]")
    .toArray()
    .filter((el) => {
      const href = $(el).attr("href")?.trim() ?? "";
      const txt = $(el).text().replace(/\s+/g, " ").trim();
      return Boolean(href && !href.startsWith("#") && !href.toLowerCase().startsWith("javascript:") && txt.length >= 2 && txt.length <= 60);
    });

  // Require substantive meta description (>=25 chars) OR a real form + primary links
  if (metaDesc.length < 25 && !(formAction && primaryLinks.length >= 2)) {
    return null;
  }

  const fields: Record<string, FieldExtractRule> = {
    title: {
      selector: "title",
      fallbackSelectors: ["h1"],
      transform: "decode_html",
      regexGroup: 1,
    },
  };
  if (metaDesc.length >= 15) {
    fields.summary = {
      selector: 'meta[name="description"]',
      attr: "content",
      fallbackSelectors: ['meta[property="og:description"]'],
      transform: "decode_html",
      regexGroup: 1,
    };
  }
  const canonicalHref =
    $('link[rel="canonical"]').first().attr("href")?.trim() ||
    $('meta[property="og:url"]').first().attr("content")?.trim();
  // Omit persisted `urlPrefix` so runtime `resp.finalUrl` resolves document-relative URLs without storing page query tokens
  if (canonicalHref && !canonicalHref.startsWith("#")) {
    fields.url = {
      selector: $('link[rel="canonical"]').first().attr("href")?.trim()
        ? 'link[rel="canonical"]'
        : 'meta[property="og:url"]',
      attr: $('link[rel="canonical"]').first().attr("href")?.trim() ? "href" : "content",
      transform: "url",
      regexGroup: 1,
    };
  } else {
    fields.url = {
      selector: "@page_url",
      transform: "url",
      regexGroup: 1,
    };
  }
  if (formAction && primaryFormSelector && !formAction.toLowerCase().startsWith("javascript:")) {
    fields.formAction = {
      selector: primaryFormSelector,
      attr: "action",
      transform: "url",
      regexGroup: 1,
    };
  }
  if (inputNames.length > 0) {
    const scopePrefix = primaryFormSelector ? `${primaryFormSelector} ` : "";
    const candidateClauses: string[] = [];
    if (hasUntypedInput) candidateClauses.push(`${scopePrefix}input:not([type])[name]`);
    for (const t of Array.from(matchedInputTypes).sort()) {
      candidateClauses.push(`${scopePrefix}input[type="${t}"][name]`);
    }
    if (hasTextarea) candidateClauses.push(`${scopePrefix}textarea[name]`);
    const safeClauses: string[] = [];
    for (const clause of candidateClauses) {
      if (safeClauses.length >= 6) break;
      const candidateSel = [...safeClauses, clause].join(", ");
      if (isSafeCssSelector(candidateSel)) {
        safeClauses.push(clause);
      }
    }
    if (safeClauses.length > 0) {
      fields.inputs = {
        selector: safeClauses.join(", "),
        attr: "name",
        joinAll: true,
        transform: "trim",
        regexGroup: 1,
      };
    }
  }
  if (primaryLinks.length >= 2) {
    fields.links = {
      selector: "a[href]",
      joinAll: true,
      transform: "trim",
      regexGroup: 1,
    };
  }
  return {
    fields,
    summary: `html-overview(${Object.keys(fields).join(",")})`,
  };
}

const KV_BOILERPLATE_LABEL_RE =
  /^(?:information|layout|safer\s+layout|safer\s+table\s+layout|menu|navigation|search|filter|sort|actions?|options?|help|print|close|back|next|prev|previous|home|login|sign\s*in)$/i;

const KV_DYNAMIC_DATE_LABEL_RE = /\d{1,2}\/\d{1,2}\/\d{2,4}|\d{4}-\d{2}-\d{2}|\*/;

const KV_PRIMARY_TITLE_LABEL_RE =
  /^(?:legal\s*name|company\s*name|entity\s*name|carrier\s*name|business\s*name|organization\s*name|full\s*name|account\s*name|vendor\s*name|provider\s*name|applicant\s*name|product\s*name|record\s*name|name|title|subject|headline)$/i;

const KV_SECONDARY_TITLE_LABEL_RE =
  /\b(?:legal\s*name|company|entity|carrier|organization|business|dba|name|title)\b/i;

function toSafeCamelKey(rawLabel: string): string | null {
  const cleaned = rawLabel
    .replace(/\(s\)/gi, "s")
    .replace(/[^a-zA-Z0-9]+/g, " ")
    .trim();
  if (!cleaned) return null;
  const parts = cleaned.split(/\s+/).filter(Boolean).slice(0, 4);
  if (parts.length === 0) return null;
  let key = parts
    .map((p, idx) => {
      const lower = p.toLowerCase();
      return idx === 0 ? lower : lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join("");
  if (/^\d/.test(key)) key = `field_${key}`;
  return key.slice(0, 40) || null;
}

interface CandidateKvRule {
  fields: Record<string, FieldExtractRule>;
  pairCount: number;
  titleLabel: string;
}

/**
 * Tier D: Deterministic HTML Key-Value Record Table Auto-Compiler.
 * Extracts structured single-record portals (<TH>/<TD>, <DT>/<DD>, colon-labeled <TD>/<TD>)
 * common across government, carrier, insurance, BGV, and legacy ERP/ASP.NET/JSP portals.
 */
function inferKeyValueTableRule(html: string): CandidateKvRule | null {
  const boundedHtml =
    html.length > MAX_INFER_HTML_CHARS ? html.slice(0, MAX_INFER_HTML_CHARS) : html;
  const $ = loadPage(boundedHtml);
  $("script, style, noscript, svg, template").remove();

  const pairs: Array<{ rawLabel: string; normLabel: string; val: string }> = [];
  const seen = new Set<string>();

  const pushPair = (rawK: string, rawV: string) => {
    const cleanLabel = rawK
      .replace(/\u00a0/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .replace(/(?<!:):+$/, "")
      .trim();
    if (!cleanLabel || cleanLabel.length < 2 || cleanLabel.length > 56) return;
    if (KV_BOILERPLATE_LABEL_RE.test(cleanLabel) || KV_DYNAMIC_DATE_LABEL_RE.test(cleanLabel)) {
      return;
    }
    const normLabel = cleanLabel.toLowerCase();
    if (seen.has(normLabel)) return;
    const cleanVal = rawV.replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim();
    if (!cleanVal || cleanVal.length > 600) return;
    seen.add(normLabel);
    pairs.push({ rawLabel: cleanLabel, normLabel, val: cleanVal });
  };

  let scanned = 0;
  $("th, dt").each((_i, node) => {
    if (++scanned > 600) return false;
    const $node = $(node);
    if ($node.find("table").length > 0) return undefined;
    const tag = (node as { tagName?: string }).tagName?.toLowerCase();
    const $val = tag === "th" ? $node.next("td") : $node.next("dd");
    if ($val.length === 0) return undefined;
    if ($val.find("table, form, input, select, textarea, button").length > 0) return undefined;
    pushPair($node.text(), $val.text());
    return undefined;
  });

  if (pairs.length < 4) {
    let scannedRows = 0;
    $("tr").each((_i, row) => {
      if (++scannedRows > 400) return false;
      const $cells = $(row).children("td");
      if ($cells.length !== 2 && $cells.length !== 4) return undefined;
      for (let c = 0; c < $cells.length; c += 2) {
        const $k = $cells.eq(c);
        const $v = $cells.eq(c + 1);
        if (
          $k.find("table").length > 0 ||
          $v.find("table, form, input, select, textarea, button").length > 0
        ) {
          continue;
        }
        const rawK = $k.text().replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim();
        if (!rawK.endsWith(":")) continue;
        pushPair(rawK, $v.text());
      }
      return undefined;
    });
  }

  if (pairs.length < 4) return null;

  // Pick the strongest primary record title/name field
  const titlePair =
    pairs.find((p) => KV_PRIMARY_TITLE_LABEL_RE.test(p.rawLabel)) ??
    pairs.find((p) => KV_SECONDARY_TITLE_LABEL_RE.test(p.rawLabel) && p.val.length >= 2) ??
    pairs.find((p) => /[a-zA-Z]{2,}/.test(p.val)) ??
    pairs[0]!;

  const fields: Record<string, FieldExtractRule> = {
    title: { labelMatch: titlePair.rawLabel, transform: "trim", regexGroup: 1 },
  };

  let added = 1;
  for (const p of pairs) {
    if (added >= 14) break;
    if (p.normLabel === titlePair.normLabel) continue;
    const fieldKey = toSafeCamelKey(p.rawLabel);
    if (!fieldKey || fieldKey === "title" || fieldKey in fields) continue;
    fields[fieldKey] = { labelMatch: p.rawLabel, transform: "trim", regexGroup: 1 };
    added++;
  }

  return {
    fields,
    pairCount: pairs.length,
    titleLabel: titlePair.rawLabel,
  };
}

const SINGLE_FORM_QUERY_KEY_RE =
  /^(?:q|query|query_string|search|search_?term|search_?query|search_?text|keyword|keywords|term|terms|s|k|kw|lookup|usdot|dot|mc|ein|vin|tracking|order_?id|case_?id|license|id|number)$/i;

/**
 * Deterministic zero-eval HTML Blueprint Auto-Compiler:
 * Turns visited pure-SSR HTML pages (or Next.js / JSON-LD / legacy POST form key-value pages)
 * into a direct-HTTP Blueprint with 2-URL/form Diff parameter inference (`{{query}}`), requiring zero LLM calls.
 */
export function inferHtmlBlueprintFromPages(
  pages: RecordedHtmlPage[],
  opts: HtmlInferenceOptions,
): HtmlInferenceResult | null {
  const steps = new Map<string, PageTokens>();
  const placeholders = new Set<string>();
  const ready = pages.map((page) => {
    if (page.method !== "POST" || !page.postData) return page;
    const found = findPageTokens(pages, { url: page.url, body: page.postData, contentType: page.requestContentType });
    if (!found) return page;
    for (const t of found.tokens) placeholders.add(`{{${t.asParam}}}`);
    const postData = withPageTokens(page.postData, page.requestContentType, found.tokens);
    steps.set(postData, found);
    return { ...page, postData };
  });
  const result = inferFromPages(ready, opts, placeholders);
  const found = result?.selectedPage?.postData !== undefined ? steps.get(result.selectedPage.postData) : undefined;
  if (!result || !found || !result.blueprint.tier1_http) return result;
  return { ...result, blueprint: sanitizeBlueprint({ ...result.blueprint, inputs: inputsOfForm(found, result.blueprint.inputs), tier1_http: { ...result.blueprint.tier1_http, preFlight: [found.step] } }) };
}

interface HtmlInferenceOptions {
    intent: string;
    domain?: string;
    visibility?: "public" | "private";
    orgId?: string;
    actionKind?: "read" | "write";
    sampleQuery?: string;
    typedInputs?: string[];
    /** Allow Tier F truthful page-overview fallback for minimal/utility/search homepages with no browsable feed. */
    allowPageOverview?: boolean;
    /** Skip Tiers A-E and directly compile Tier F truthful page-overview (used when rendered DOM selectors fail live HTTP verification). */
    onlyPageOverview?: boolean;
    /** Rules for the list the person sees, when this page holds it. Nothing else is taken from the page then. */
    onScreen?: (page: RecordedHtmlPage) => ScreenRules | null;
    /** What a person typed or chose. It becomes an input whatever its field is called. */
    enteredValues?: ReadonlySet<string>;
    secrets?: SecretParts;
}

function inferFromPages(
  pages: RecordedHtmlPage[],
  opts: HtmlInferenceOptions,
  pageTokens: ReadonlySet<string>,
): HtmlInferenceResult | null {
  if (pages.length === 0) return null;

  // Prefer pages that look like submitted form results or search/listing pages, latest first
  const rankedPages = [...pages].sort((a, b) => {
    const ua = new URL(a.url);
    const ub = new URL(b.url);
    const scorePage = (u: URL, p: RecordedHtmlPage) => {
      let s = 0;
      if (p.method === "POST" && p.postData) s += 130;
      if (u.searchParams.has("q") || u.searchParams.has("query") || u.searchParams.has("s") || u.searchParams.has("search")) {
        s += 100;
      }
      if (/\/(search|query|lookup|products|collections|jobs|careers|items|listings|news|articles|catalog|result|snapshot)/i.test(u.pathname)) {
        s += 40;
      }
      if (p.html.length > 2000) s += 20;
      return s;
    };
    const diff = scorePage(ub, b) - scorePage(ua, a);
    return diff !== 0 ? diff : b.timestamp - a.timestamp;
  });

  const typedCandidates = [
    ...(opts.typedInputs ?? []),
    ...(opts.sampleQuery ? [opts.sampleQuery] : []),
  ]
    .map((s) => s.trim())
    .filter((s) => s.length >= 1 && s.length <= 120);

  for (const primary of rankedPages.slice(0, 5)) {
    let primaryEffectiveWrite = opts.actionKind === "write";
    try {
    // Never compile an HTML blueprint from an HTTP error (>=400), WAF challenge, login wall, or geo-restriction interstitial
    if (
      primary.status >= 400 ||
      classifyHttpResponseFailure({
        status: primary.status,
        body: primary.html,
        finalUrl: primary.url,
        contentType: "text/html",
        blockIndicators: DEFAULT_BLOCK_INDICATORS,
        checkLoginAndGeo: true,
      })
    ) {
      continue;
    }
    const urlObj = new URL(primary.url);
    const domain = normalizeDomain(opts.domain ?? urlObj.hostname);
    const primaryMethod: "GET" | "POST" = primary.method === "POST" ? "POST" : "GET";
    // Never compile an unsubmitted GET page (including Tier E/F page overviews) as a write action!
    if (opts.actionKind === "write" && primaryMethod === "GET") {
      continue;
    }
    // Allow up to 1.8MB before slicing so bottom-of-page <script id="__NEXT_DATA__"> is preserved
    const boundedPrimaryHtml =
      primary.html.length > 1_800_000
        ? primary.html.slice(0, 1_800_000)
        : primary.html;
    const $ = loadPage(boundedPrimaryHtml);

    // Check 2-URL / 2-Form Diff against another visited HTML page on the same pathname & method
    const sibling = pages.find(
      (p) =>
        (p.method ?? "GET") === primaryMethod &&
        p.pathname === primary.pathname &&
        (p.url !== primary.url || (primaryMethod === "POST" && p.postData !== primary.postData)),
    );
    let urlTemplate = `${urlObj.origin}${urlObj.pathname}`;
    let queryParams: Record<string, string> = {};
    let bodyTemplate: string | undefined = primaryMethod === "POST" ? primary.postData : undefined;
    const inputs: Blueprint["inputs"] = {};
    const runtimeVerifyParams: Record<string, string> = {};
    let twoUrlDiffUsed = false;

    const htmlSearchValToParam = new Map<string, string>();
    const htmlCompilerJsonPaths = new Set<string>();
    const htmlCompilerTypedParams = new Set<string>();
    const htmlCompilerFormKeys = new Set<string>();
    if (sibling) {
      const diff = inferDynamicParameters(
        { method: primaryMethod, url: primary.url, body: primary.postData },
        { method: primaryMethod, url: sibling.url, body: sibling.postData },
        "query",
      );
      urlTemplate = diff.urlTemplate;
      queryParams = diff.queryParams;
      if (primaryMethod === "POST" && diff.bodyTemplate !== undefined) {
        bodyTemplate = diff.bodyTemplate;
      }
      for (const p of diff.inferredBodyJsonPaths ?? []) htmlCompilerJsonPaths.add(p);
      for (const fk of diff.inferredBodyFormKeys ?? []) htmlCompilerFormKeys.add(fk);
      twoUrlDiffUsed = diff.inferredParams.length > 0;
      for (const pName of diff.inferredParams) {
        const origKey = diff.inferredOriginalKeys?.[pName] ?? pName;
        const inferredType = diff.inferredParamTypes?.[pName] ?? "string";
        if (inferredType === "number" || inferredType === "boolean") {
          htmlCompilerTypedParams.add(pName);
        }
        const recordedVal =
          diff.inferredSampleValues?.[pName] ??
          urlObj.searchParams.get(origKey) ??
          urlObj.searchParams.get(pName) ??
          (pName === "query" ? (urlObj.searchParams.get("q") ?? urlObj.searchParams.get("query")) : null) ??
          "";
        if (
          isPaymentPciParamKey(pName) ||
          isPaymentPciParamKey(origKey) ||
          isPaymentCardText(recordedVal)
        ) {
          delete queryParams[origKey];
          delete queryParams[pName];
          continue;
        }
        const resolved = resolveSafeRecordedDefault({
          paramName: pName,
          origKey,
          sampleVal: recordedVal || "sample",
          recordedVal,
        });
        if (!resolved.isSecret && recordedVal) {
          runtimeVerifyParams[pName] = recordedVal;
        }
        const safeDefault =
          resolved.isSecret
            ? undefined
            : inferredType === "number"
              ? Number.isFinite(Number(recordedVal))
                ? Number(recordedVal)
                : undefined
              : inferredType === "boolean"
                ? recordedVal === "true"
                : resolved.defaultValue && resolved.defaultValue !== "sample"
                  ? resolved.defaultValue
                  : isSafeRecordedDefaultValue(recordedVal)
                    ? recordedVal
                    : undefined;
        inputs[pName] = {
          type: inferredType,
          required: true,
          ...(safeDefault !== undefined ? { default: safeDefault } : {}),
        };
      }
    } else {
      for (const [k, v] of urlObj.searchParams.entries()) {
        if (isPaymentPciParamKey(k) || isPaymentCardText(v)) {
          continue;
        }
        if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
          const safeParam = k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "token";
          queryParams[k] = `{{${safeParam}}}`;
          inputs[safeParam] = { type: "string", required: true };
        } else if (
          (/^(?:q|query|search|search_?query|search_?term|search_?text|keyword|keywords|term|terms|s|k|kw)$/i.test(k) && v.trim()) ||
          (v.trim() && typedCandidates.includes(v.trim()))
        ) {
          // Reuse an existing param ONLY when mirrored search params carry the EXACT same value;
          // allocate unique suffixed names (`query_2`) when distinct values collide on `"query"`.
          const exactVal = v.trim();
          const existingMapped = htmlSearchValToParam.get(exactVal);
          if (existingMapped) {
            queryParams[k] = `{{${existingMapped}}}`;
          } else {
            let pName = !inputs.query
              ? "query"
              : k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "param";
            if (inputs[pName]) {
              let n = 2;
              while (inputs[`${pName}_${n}`]) n++;
              pName = `${pName}_${n}`;
            }
            htmlSearchValToParam.set(exactVal, pName);
            queryParams[k] = `{{${pName}}}`;
            runtimeVerifyParams[pName] = v;
            inputs[pName] = {
              type: "string",
              required: true,
              ...(isSafeRecordedDefaultValue(v) ? { default: v } : {}),
            };
          }
        } else {
          queryParams[k] = v;
        }
      }
    }

    // Reject multipart/form-data POSTs for direct-HTTP synthesis; multipart uploads require dedicated form encoding
    if (
      primaryMethod === "POST" &&
      primary.requestContentType &&
      /multipart\/form-data/i.test(primary.requestContentType)
    ) {
      continue;
    }

    // Determine write vs read-only search POST classification BEFORE generalizing the POST body
    // so HTML-response writes share the exact same write-body generalization & encoding preservation
    // as JSON-response writes.
    const isReadOnlyPost =
      primaryMethod === "POST" &&
      (isReplaySafeHttpRequest({
        method: "POST",
        actionKind: "read",
        urlTemplate,
        queryParams,
        bodyTemplate,
      }) ||
        isReplaySafeHttpRequest({
          method: "POST",
          actionKind: "read",
          urlTemplate: primary.url,
          bodyTemplate: primary.postData,
        }) ||
        isLikelyReadOnlySearchPost({
          url: primary.url,
          bodyTemplate: primary.postData ?? bodyTemplate,
          queryParams,
        }));
    if (opts.actionKind === "write" && isReadOnlyPost) {
      continue;
    }
    const effectiveActionKind: "read" | "write" =
      opts.actionKind ?? (primaryMethod === "POST" && !isReadOnlyPost ? "write" : "read");
    primaryEffectiveWrite = effectiveActionKind === "write";

    let resolvedPostContentType = "application/x-www-form-urlencoded";
    if (primaryMethod === "POST" && bodyTemplate) {
      const genHtmlPost = generalizeRecordedRequestBody({
        bodyTemplate,
        isWriteCandidate: effectiveActionKind === "write",
        requestContentType: primary.requestContentType,
        inputs,
        compilerTemplatedJsonPaths: htmlCompilerJsonPaths,
        compilerTypedJsonParamNames: htmlCompilerTypedParams,
        compilerTemplatedFormKeys: htmlCompilerFormKeys,
        sharedSearchValToParam: htmlSearchValToParam,
        typedSearchValues: typedCandidates,
        runtimeVerifyParams,
        compilerExactBodyPlaceholders: pageTokens,
        ...(opts.enteredValues ? { enteredValues: opts.enteredValues } : {}),
        secrets: opts.secrets,
      });
      if (genHtmlPost.writeFailed) {
        // Fail closed when HTML-response write body cannot be safely generalized (never retain literal content)
        if (effectiveActionKind === "write") return null;
        continue;
      }
      bodyTemplate = genHtmlPost.bodyTemplate;
      if (genHtmlPost.detectedEncoding === "json") {
        resolvedPostContentType = "application/json";
      } else if (genHtmlPost.detectedEncoding === "form") {
        resolvedPostContentType = "application/x-www-form-urlencoded";
      } else if (primary.requestContentType) {
        // Unsupported non-JSON / non-form POST content-type -> reject rather than mislabeling as form-urlencoded
        if (effectiveActionKind === "write") return null;
        continue;
      }
    } else if (primaryMethod === "POST" && primary.requestContentType) {
      const ctLow = primary.requestContentType.toLowerCase();
      if (ctLow.includes("application/json") || ctLow.includes("+json")) {
        resolvedPostContentType = "application/json";
      } else if (!ctLow.includes("application/x-www-form-urlencoded")) {
        if (effectiveActionKind === "write") return null;
        continue;
      }
    }

    const baseImpersonate =
      urlObj.hostname === "127.0.0.1" || urlObj.hostname === "localhost"
        ? ("none" as const)
        : ("chrome" as const);
    const requestHeaders: Record<string, string> =
      primaryMethod === "POST"
        ? {
            "content-type": resolvedPostContentType,
            accept: "text/html,application/xhtml+xml",
          }
        : { accept: "text/html,application/xhtml+xml" };
    if (effectiveActionKind === "write") {
      // Required write inputs must not carry silent fallback defaults
      for (const def of Object.values(inputs)) {
        if (def.required && def.default !== undefined) {
          delete def.default;
        }
      }
    }
    const verifyParamPayload =
      Object.keys(runtimeVerifyParams).length > 0 ? runtimeVerifyParams : undefined;

    if (opts.onScreen) {
      const seen = effectiveActionKind === "write" ? null : opts.onScreen(primary);
      if (!seen || seen.responseType === "json") continue;
      return {
        blueprint: sanitizeBlueprint({
          id: `${domain}/${opts.intent}`,
          domain,
          intent: opts.intent,
          actionKind: effectiveActionKind,
          visibility: opts.visibility ?? "public",
          orgId: opts.orgId,
          description: `Compiled from the list on the page (${primaryMethod} ${urlObj.pathname})`,
          version: 1,
          updatedAt: new Date().toISOString(),
          source: "learned",
          inputs,
          tier1_http: {
            method: primaryMethod,
            urlTemplate,
            queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
            headers: requestHeaders,
            ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
            impersonate: baseImpersonate,
            responseType: seen.responseType,
            ...(seen.embeddedSource ? { embeddedSource: seen.embeddedSource, isExactPath: true } : {}),
            ...(seen.itemsPath ? { itemsPath: seen.itemsPath } : {}),
            ...(seen.itemSelector ? { itemSelector: seen.itemSelector } : {}),
            ...(seen.dedupeBy ? { dedupeBy: seen.dedupeBy } : {}),
            fields: seen.fields,
          },
          outputContract: { minItems: 1, requiredFields: [seen.fields.title ? "title" : Object.keys(seen.fields)[0]!], minFieldCoverage: 0.7 },
        }),
        responseType: seen.responseType,
        twoUrlDiffUsed,
        selectorSummary: `the list on the page (${seen.itemSelector ?? seen.itemsPath})`,
        selectedPage: primary,
        ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
      };
    }

    if (opts.onlyPageOverview) {
      if (primaryMethod === "GET" && effectiveActionKind !== "write") {
        const overview = inferPageOverviewRule(primary.html, primary.url);
        if (overview) {
          const bp = sanitizeBlueprint({
            id: `${domain}/${opts.intent}`,
            domain,
            intent: opts.intent,
            actionKind: effectiveActionKind,
            visibility: opts.visibility ?? "public",
            orgId: opts.orgId,
            description: `Compiled page-overview HTML blueprint (${primaryMethod} ${urlObj.pathname}, ${overview.summary})`,
            version: 1,
            updatedAt: new Date().toISOString(),
            source: "learned",
            inputs,
            tier1_http: {
              method: primaryMethod,
              urlTemplate,
              queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
              headers: requestHeaders,
              impersonate: baseImpersonate,
              responseType: "html",
              itemSelector: "html",
              fields: overview.fields,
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
            selectorSummary: overview.summary,
            selectedPage: primary,
            ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
          };
        }
      }
      continue;
    }

    // A form that was sent: what counts is that the site says it took it. Its menus and its lists say nothing about that.
    if (primaryMethod === "POST" && effectiveActionKind === "write" && !inferKeyValueTableRule(primary.html)) {
      const before = pages.filter((p) => (p.method ?? "GET") === "GET" && p.timestamp <= primary.timestamp && p.html !== primary.html).at(-1);
      const entered = [...(opts.enteredValues ?? []), ...typedCandidates, ...new URLSearchParams(primary.postData ?? "").values()];
      const said = findConfirmation(primary.html, before, entered);
      if (said) {
        return {
          blueprint: sanitizeBlueprint({
            id: `${domain}/${opts.intent}`,
            domain,
            intent: opts.intent,
            actionKind: effectiveActionKind,
            visibility: opts.visibility ?? "public",
            orgId: opts.orgId,
            description: `Sends the form (POST ${urlObj.pathname}) and reads the confirmation`,
            version: 1,
            updatedAt: new Date().toISOString(),
            source: "learned",
            inputs,
            tier1_http: {
              method: primaryMethod,
              urlTemplate,
              queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
              headers: requestHeaders,
              ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
              impersonate: baseImpersonate,
              responseType: "html",
              itemSelector: "body",
              fields: said.fields,
            },
            outputContract: { minItems: 1, requiredFields: ["title"], minFieldCoverage: 0.7 },
          }),
          responseType: "html",
          twoUrlDiffUsed,
          selectorSummary: "the confirmation of the site",
          selectedPage: primary,
          ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
        };
      }
    }

    // Tier A: JSON-LD embedded inside HTML
    const jsonLd = tryInferJsonLd($, primary.url);
    if (jsonLd) {
      const bp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: effectiveActionKind,
        visibility: opts.visibility ?? "public",
        orgId: opts.orgId,
        description: `Compiled HTML JSON-LD blueprint (${primaryMethod} ${urlObj.pathname})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs,
        tier1_http: {
          method: primaryMethod,
          urlTemplate,
          queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
          headers: requestHeaders,
          ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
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
        selectedPage: primary,
        ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
      };
    }

    // Tier B: Next.js __NEXT_DATA__ embedded inside HTML
    const nextData = tryInferNextData($, primary.url, opts.intent);
    if (nextData) {
      const bp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: effectiveActionKind,
        visibility: opts.visibility ?? "public",
        orgId: opts.orgId,
        description: `Compiled HTML __NEXT_DATA__ blueprint (${primaryMethod} ${urlObj.pathname})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs,
        tier1_http: {
          method: primaryMethod,
          urlTemplate,
          queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
          headers: requestHeaders,
          ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
          impersonate: baseImpersonate,
          responseType: "nextdata",
          embeddedSource: "__NEXT_DATA__",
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
        selectedPage: primary,
        ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
      };
    }

    // Tier B2: Embedded SSR JSON hydration state (`<script type="application/json">` or `window.* = {...}`)
    // Require `url` or `price` on embedded JSON so unlinked secondary widgets never preempt rich linked HTML cards.
    const embeddedJson = tryInferEmbeddedStateJson(primary.html, primary.url, opts.intent);
    if (embeddedJson && (embeddedJson.fields.url || embeddedJson.fields.price)) {
      const bp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: effectiveActionKind,
        visibility: opts.visibility ?? "public",
        orgId: opts.orgId,
        description: `Compiled embedded SSR JSON blueprint (${primaryMethod} ${urlObj.pathname})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs,
        tier1_http: {
          method: primaryMethod,
          urlTemplate,
          queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
          headers: requestHeaders,
          ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
          impersonate: baseImpersonate,
          responseType: "nextdata",
          embeddedSource: embeddedJson.sourceId,
          itemsPath: embeddedJson.itemsPath,
          ...(embeddedJson.dedupeBy ? { dedupeBy: embeddedJson.dedupeBy } : {}),
          fields: embeddedJson.fields,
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
        selectorSummary: `embedded-json(${embeddedJson.itemsPath})`,
        selectedPage: primary,
        ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
      };
    }

    // Tier C: Pure SSR HTML repeating card selector auto-inference
    const cardRule =
      inferRepeatingCardSelector(primary.html, primary.url, { intent: opts.intent }) ??
      inferRepeatingCardSelector(primary.html, primary.url, { intent: opts.intent, textCards: true });
    // If Tier C only found a sparse <=3-card strip, a bare zero-summary category/tab slider,
    // or a bare generic `main li` link list (no summary, no price), check whether Tier E1
    // semantic headings provide a strictly richer >=4-section outline with summaries.
    const isSparseLinklessSectionBandCard =
      Boolean(cardRule) &&
      !cardRule!.fields.price &&
      !cardRule!.fields.url &&
      cardRule!.matchedCount <= 4 &&
      /^(?:main\s+)?section$/.test(cardRule!.itemSelector);
    const isThinCardOrBareSlider =
      Boolean(cardRule) &&
      !cardRule!.fields.price &&
      (isSparseLinklessSectionBandCard ||
        (!cardRule!.fields.summary &&
          !cardRule!.fields.author &&
          !cardRule!.fields.publishedAt &&
          (cardRule!.matchedCount <= 3 ||
            /(?:slide(?:r)?|swiper|carousel|tab-?item|categor)/i.test(cardRule!.itemSelector) ||
            (cardRule!.itemSelector === "main li" && !cardRule!.fields.title?.selector?.startsWith("h")) ||
            (!cardRule!.itemSelector.startsWith("article") && cardRule!.matchedCount <= 8))) ||
        cardRule!.matchedCount <= 3);
    const preferRicherSectionsOverThinCards =
      isThinCardOrBareSlider &&
      primaryMethod === "GET" &&
      effectiveActionKind !== "write" &&
      (() => {
        const sec = inferSemanticSectionsRule(primary.html, primary.url);
        if (!sec || sec.responseType !== "html" || !sec.fields.summary) return false;
        const m = /,\s*(\d+)\s+sections,\s*sum=(\d+)/.exec(sec.summary);
        const secCount = m ? Number(m[1]) : 0;
        const sumCount = m ? Number(m[2]) : 0;
        if (!cardRule!.fields.summary) {
          // For 4..8-card non-article link boxes (without summary/price/author/date), require rich >=6-section
          // semantic outline with >=75% summary coverage before overriding.
          if (
            cardRule!.matchedCount > 3 &&
            !/(?:slide(?:r)?|swiper|carousel|tab-?item|categor)/i.test(cardRule!.itemSelector) &&
            cardRule!.itemSelector !== "main li"
          ) {
            return secCount >= 6 && sumCount >= Math.ceil(secCount * 0.75);
          }
          return secCount >= 4;
        }
        // For sparse <=4 linkless generic `<section>` bands (which often drop the <h1> hero),
        // prefer semantic headings when they capture >=4 sections including hero/URLs with >=60% summaries.
        if (
          isSparseLinklessSectionBandCard &&
          secCount >= 4 &&
          sumCount >= Math.ceil(secCount * 0.6) &&
          (secCount >= 5 || Boolean(sec.fields.url) || /\bh1\b/.test(sec.itemSelector ?? ""))
        ) {
          return true;
        }
        // Otherwise only override an already-summarized <=3-card block when headings cover >=6 sections
        // with high summary coverage (>=75% summarized) so we never trade rich cards for empty headings.
        return secCount >= 6 && sumCount >= Math.ceil(secCount * 0.75);
      })();
    if (cardRule && !preferRicherSectionsOverThinCards) {
      const isSectionBandCard = cardRule.itemSelector.startsWith("section.");
      const bp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: effectiveActionKind,
        visibility: opts.visibility ?? "public",
        orgId: opts.orgId,
        description: `Compiled SSR HTML blueprint (${primaryMethod} ${urlObj.pathname}, selector=${cardRule.itemSelector})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs,
        tier1_http: {
          method: primaryMethod,
          urlTemplate,
          queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
          headers: requestHeaders,
          ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
          impersonate: baseImpersonate,
          responseType: "html",
          itemSelector: cardRule.itemSelector,
          ...(cardRule.dedupeBy ? { dedupeBy: cardRule.dedupeBy } : {}),
          ...(isSectionBandCard ? { editorialFilter: true } : {}),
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
        selectedPage: primary,
        ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
      };
    }

    // Tier D: Legacy HTML Key-Value Record Table (<TH>/<TD>, <DT>/<DD>) on submitted POST forms or parameterized lookups
    if (primaryMethod === "POST" || Object.keys(inputs).length > 0) {
      const kvRule = inferKeyValueTableRule(primary.html);
      if (kvRule) {
        const bp = sanitizeBlueprint({
          id: `${domain}/${opts.intent}`,
          domain,
          intent: opts.intent,
          actionKind: effectiveActionKind,
          visibility: opts.visibility ?? "public",
          orgId: opts.orgId,
          description: `Compiled HTML key-value record blueprint (${primaryMethod} ${urlObj.pathname}, ${Object.keys(kvRule.fields).length} fields)`,
          version: 1,
          updatedAt: new Date().toISOString(),
          source: "learned",
          inputs,
          tier1_http: {
            method: primaryMethod,
            urlTemplate,
            queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
            headers: requestHeaders,
            ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
            impersonate: baseImpersonate,
            responseType: "html",
            itemSelector: "body",
            fields: kvRule.fields,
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
          selectorSummary: `html-kv(${Object.keys(kvRule.fields).length} fields, title=${kvRule.titleLabel})`,
          selectedPage: primary,
          ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
        };
      }
    }

    // Tier E: Universal Semantic Page-Sections / Entity JSON-LD / Editorial HTML Fallback
    // (only for open non-SPA GET read pages when Tiers A-D found no repeating card grid or key-value table)
    if (primaryMethod === "GET" && effectiveActionKind !== "write") {
      const editorialRule = inferSemanticSectionsRule(primary.html, primary.url);
      if (editorialRule) {
        const bp = sanitizeBlueprint({
          id: `${domain}/${opts.intent}`,
          domain,
          intent: opts.intent,
          actionKind: effectiveActionKind,
          visibility: opts.visibility ?? "public",
          orgId: opts.orgId,
          description: `Compiled editorial HTML blueprint (${primaryMethod} ${urlObj.pathname}, ${editorialRule.summary})`,
          version: 1,
          updatedAt: new Date().toISOString(),
          source: "learned",
          inputs,
          tier1_http:
            editorialRule.responseType === "jsonld"
              ? {
                  method: primaryMethod,
                  urlTemplate,
                  queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
                  headers: requestHeaders,
                  impersonate: baseImpersonate,
                  responseType: "jsonld",
                  jsonLdType: editorialRule.jsonLdType,
                  fields: editorialRule.fields,
                }
              : {
                  method: primaryMethod,
                  urlTemplate,
                  queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
                  headers: requestHeaders,
                  impersonate: baseImpersonate,
                  responseType: "html",
                  itemSelector: editorialRule.itemSelector,
                  dedupeBy: editorialRule.dedupeBy ?? "title",
                  editorialFilter: true,
                  fields: editorialRule.fields,
                },
          outputContract: {
            minItems: 1,
            requiredFields: ["title"],
            minFieldCoverage: 0.7,
          },
        });
        return {
          blueprint: bp,
          responseType: editorialRule.responseType,
          twoUrlDiffUsed,
          selectorSummary: editorialRule.summary,
          selectedPage: primary,
          ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
        };
      }
    }
    // Tier F: Truthful Page-Overview + Forms/Links fallback for open minimal/utility/search homepages
    // (strictly disabled for write intents; only enabled for read discovery when no browsable feed exists)
    if (primaryMethod === "GET" && effectiveActionKind !== "write" && opts.allowPageOverview) {
      const overview = inferPageOverviewRule(primary.html, primary.url);
      if (overview) {
        const bp = sanitizeBlueprint({
          id: `${domain}/${opts.intent}`,
          domain,
          intent: opts.intent,
          actionKind: effectiveActionKind,
          visibility: opts.visibility ?? "public",
          orgId: opts.orgId,
          description: `Compiled page-overview HTML blueprint (${primaryMethod} ${urlObj.pathname}, ${overview.summary})`,
          version: 1,
          updatedAt: new Date().toISOString(),
          source: "learned",
          inputs,
          tier1_http: {
            method: primaryMethod,
            urlTemplate,
            queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
            headers: requestHeaders,
            impersonate: baseImpersonate,
            responseType: "html",
            itemSelector: "html",
            fields: overview.fields,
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
            selectorSummary: overview.summary,
            selectedPage: primary,
            ...(verifyParamPayload ? { runtimeVerifyParams: verifyParamPayload } : {}),
          };
        }
      }
    } catch {
      // Convert blueprint schema-bound errors (e.g. ZodError too_big on 16KB bodyTemplate)
      // into clean null / terminal compilation failure instead of throwing uncaught exceptions.
      if (primaryEffectiveWrite) return null;
      continue;
    }
  }

  return null;
}
