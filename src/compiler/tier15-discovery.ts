import { WEBRAIL } from "../config/own-command.js";
import { feedFor, interfaceNamedIn, sectionOf } from "./official-ways.js";
import { addressFor, descriptionsNamedOn } from "./api-description.js";
import { getRegistrableDomain } from "../engine/public-suffix.js";
import { findJobBoards, isListOfJobs, linksToOpenPositions } from "./job-boards.js";
import net from "node:net";
import { loadPage } from "../engine/bounded-dom.js";
import { executeHttp } from "../engine/http-client.js";
import { assertSafePublicUrl, isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import {
  isOfflineMode,
  MAX_EXTRACTION_LIMIT,
  parseStrictReadLimitParam,
} from "../engine/safety-policy.js";
import { isHostBoundToDomain } from "../engine/host-binding.js";
import {
  buildRequestUrl,
  classifyHttpResponseFailure,
  looksForPerson,
  detectLoginWall,
  encodeJsonKeySegment,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  formatSafeOriginUrl,
  sanitizeDiagnosticMessage,
  verifyOutput,
  type ExtractedItem,
  type PageFailureKind,
} from "../engine/extractor.js";
import { normalizeDomain } from "../registry/store.js";
import {
  DEFAULT_BLOCK_INDICATORS,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  scrubUrlPathTokens,
  type Blueprint,
  type FieldExtractRule,
} from "../schema/blueprint.js";
import {
  answerType,
  evaluateCandidateOutputContract,
  toCandidateBlueprint,
  validateCandidateBlueprint,
} from "./action-bot.js";
import { loadSiteOwnerFile, type OfficialAction } from "./site-owner-file.js";
import { addPaging } from "./paging-infer.js";
import type { PageResponse } from "../engine/paging.js";
import { classifyRecordedVisibility } from "./recorder.js";
import { alignSemanticFields } from "./diff-infer.js";
import { inferHtmlBlueprintFromPages } from "./html-infer.js";
import type { RecordKind } from "./intent-subject.js";
import { createShopifySearchBlueprint } from "./shopify-template.js";
import {
  assessDiscoveryQuality,
  assessSubject,
  describeLowQuality,
  type DiscoveryQuality,
  type DiscoveryQualityCode,
} from "./discovery-quality.js";

export type Tier15Strategy =
  | "site_owner_file"
  | "job_board"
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
  /** Set when compiling: an official action may then be checked with the example its site gives. */
  useExampleInputs?: boolean;
  requiredFields?: string[];
  visibility?: "public" | "private";
  orgId?: string;
  limit?: number;
  /** Optional explicit upstream `?limit=`/`?per_page=` size for paginated APIs (separate from local extraction `limit`). */
  upstreamRequestLimit?: number;
  timeoutMs?: number;
  /** Override localhost SSRF policy explicitly (defaults to false in production, true with WEBRAIL_ALLOW_LOCALHOST). */
  allowLocalhost?: boolean;
  /** Explicit offline mode override (blocks all HTTP discovery egress). */
  offline?: boolean;
  /** Optional policy hook enforced BEFORE initial connect and EVERY discovery probe/redirect hop. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
}

export interface Tier15DiscoveryResult {
  ok: boolean;
  tier: "tier1.5_http_discovery";
  strategy: Tier15Strategy;
  latencyMs: number;
  blocked?: boolean;
  loginRequired?: boolean;
  /** The site says that it wants no programs. */
  saysNo?: boolean;
  /** It answered with a check for people. */
  looksForPerson?: boolean;
  serviceUnavailable?: boolean;
  failureKind?: PageFailureKind;
  /** Set when the page was readable but only held menus, category tiles, headings or an unrelated feed. */
  lowQuality?: DiscoveryQualityCode;
  needsBrowser: boolean;
  blueprint?: Blueprint;
  items: ExtractedItem[];
  summary: string;
}

function allowLocalhostInEnv(): boolean {
  return isLocalhostAllowedByEnv();
}

const BOILERPLATE_JSON_ARRAY_KEY_RE =
  /(?:^(?:banners?|announcements?|promos?|promotions?|nav(?:igation)?|menus?|headers?|footers?|footerLinks?|breadcrumbs?|locales?|languages?|translations?|dictionar(?:y|ies)|currencies?|countries?|cookies?|consent|socials?|socialLinks?|testimonials?|logos?|partners?|sponsors?|faqs?|popups?|modals?|alerts?|toasts?|notifications?|scripts?|meta|seo|tracking|analytics|experiments?|featureFlags?|configs?|widgets?|logs?|themes?|fonts?|styles?|breakpoints?|routes?|adPaths?|adsTargeting|layoutContext|leftMenuLinks?)$|(?:AppConfig|ExternalConfig|FooterLinks|MenuLinks|LocaleDictionaries|AdsTargeting|CookieConsent|BannerConfig|WidgetConfig|ThemeConfig|FeatureFlag))/i;

const QUERY_STOPWORDS = new Set([
  "the", "and", "for", "with", "from", "that", "this", "best", "top", "new", "buy", "shop", "online",
]);

const CJK_SCRIPT_RE = /[\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF]/;

function itemsMatchSearchQuery(items: ExtractedItem[], query: string): boolean {
  // Unicode-aware tokenization so CJK / accented queries are validated instead of collapsing to [] (4.7)
  const tokens = query
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((t) => {
      if (!t || QUERY_STOPWORDS.has(t)) return false;
      return CJK_SCRIPT_RE.test(t) ? t.length >= 1 : t.length >= 2;
    });
  if (tokens.length === 0) return true;
  return items.some((item) => {
    const hay = Object.values(item)
      .filter((v) => typeof v === "string" || typeof v === "number")
      .join(" ")
      .toLowerCase();
    return tokens.some((t) => hay.includes(t));
  });
}

const RESULT_ENVELOPE_ARRAY_KEY_RE =
  /^(?:results?|items?|data|hits|records?|entries|products?|articles?|posts?|stories|listings?|docs?|list|nodes|edges|rows|elements|matches|objects|entities|search_?results?)$/i;

const RESULT_WRAPPER_OBJECT_KEY_RE =
  /^(?:data|response|payload|result|results|search|search_?results?|search_?response|search_?data|query|query_?results?|catalog|products?|product_?search|content|body|page|feed|list|listing|listings|collection|hits|items|connection|edges|nodes)$/i;

type PrimaryJsonArrayResult =
  | { kind: "array"; path: string; items: Record<string, unknown>[]; score: number }
  | { kind: "empty_envelope" }
  | null;

function scoreJsonRecordArray(
  arr: unknown[],
  path: string,
  minRecords: number,
  fromEnvelopeKey: boolean,
): { path: string; items: Record<string, unknown>[]; score: number } | null {
  const records = arr.filter(
    (x): x is Record<string, unknown> =>
      typeof x === "object" && x !== null && !Array.isArray(x),
  );
  if (records.length < minRecords) return null;
  const keys = Object.keys(records[0]);
  const rich = keys.filter((k) =>
    /title|name|headline|price|url|link|href|handle|slug|description|summary|author|id/i.test(k),
  );
  if (records.length === 1 && rich.length === 0 && keys.length < 2) return null;
  return {
    path,
    items: records,
    score:
      Math.min(records.length, 25) * 2 +
      rich.length * 10 +
      Math.min(keys.length, 10) +
      (fromEnvelopeKey ? 100 : 0),
  };
}

/**
 * Identifies the primary result envelope BEFORE evaluating auxiliary arrays (such as `recommendations`
 * or `related`), preserving empty primary envelopes (`{ results: [], recommendations: [...] }`) and
 * allowing single-record primary/root arrays.
 */
function findPrimaryEnvelopeFirst(
  obj: unknown,
  prefix = "",
  depth = 0,
): PrimaryJsonArrayResult {
  if (depth > 5 || obj === null || obj === undefined || typeof obj !== "object" || Array.isArray(obj)) {
    return null;
  }
  let bestPrimary: { path: string; items: Record<string, unknown>[]; score: number } | null = null;
  let sawEmptyPrimary = false;
  const entries = Object.entries(obj as Record<string, unknown>);

  // Direct primary envelope array keys at this level take strict precedence over all auxiliary keys
  for (const [k, v] of entries) {
    if (!RESULT_ENVELOPE_ARRAY_KEY_RE.test(k) || !Array.isArray(v)) continue;
    if (v.length === 0) {
      sawEmptyPrimary = true;
      continue;
    }
    const escaped = encodeJsonKeySegment(k);
    const next = prefix ? `${prefix}.${escaped}` : escaped;
    const scored = scoreJsonRecordArray(v, next, 1, true);
    if (scored && (!bestPrimary || scored.score > bestPrimary.score)) {
      bestPrimary = scored;
    }
  }
  if (bestPrimary) {
    return { kind: "array", ...bestPrimary };
  }
  if (sawEmptyPrimary) {
    return { kind: "empty_envelope" };
  }

  // Recurse into standard response wrapper objects (`data`, `response`, `payload`, `result`)
  for (const [k, v] of entries) {
    if (!RESULT_WRAPPER_OBJECT_KEY_RE.test(k)) continue;
    if (!v || typeof v !== "object" || Array.isArray(v)) continue;
    const escaped = encodeJsonKeySegment(k);
    const next = prefix ? `${prefix}.${escaped}` : escaped;
    const nested = findPrimaryEnvelopeFirst(v, next, depth + 1);
    if (nested) return nested;
  }
  return null;
}

function findAuxiliaryJsonArray(
  obj: unknown,
  prefix = "",
  depth = 0,
): { path: string; items: Record<string, unknown>[]; score: number } | null {
  if (depth > 5 || obj === null || obj === undefined) return null;
  if (Array.isArray(obj)) {
    return scoreJsonRecordArray(obj, prefix, depth === 0 ? 1 : 2, false);
  }
  if (typeof obj === "object") {
    let best: { path: string; items: Record<string, unknown>[]; score: number } | null = null;
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (BOILERPLATE_JSON_ARRAY_KEY_RE.test(k)) continue;
      const escaped = encodeJsonKeySegment(k);
      const next = prefix ? `${prefix}.${escaped}` : escaped;
      const cand = findAuxiliaryJsonArray(v, next, depth + 1);
      if (cand && (!best || cand.score > best.score)) {
        best = cand;
      }
    }
    return best;
  }
  return null;
}

function findPrimaryJsonArray(obj: unknown): PrimaryJsonArrayResult {
  if (Array.isArray(obj)) {
    if (obj.length === 0) return { kind: "empty_envelope" };
    const scored = scoreJsonRecordArray(obj, "", 1, true);
    return scored ? { kind: "array", ...scored } : null;
  }
  const primary = findPrimaryEnvelopeFirst(obj);
  if (primary) return primary;
  const aux = findAuxiliaryJsonArray(obj);
  return aux ? { kind: "array", ...aux } : null;
}

/** Also inside brackets, as in `conditions[term]`. */
const SEMANTIC_SEARCH_PARAM_RE =
  /^(?:\w{1,30}\[)?(?:q|query|search|search_?query|search_?term|search_?text|s|k|kw|keyword|keywords|term|terms|text|find|prompt)\]?$/i;
const WP_PAGINATION_ALIAS_RE =
  /^(?:per_?page|limit|page_?size|count|size|max_?results|max_?items|num)$/i;

/**
 * Rewrites a redirected pathname segment matching `queryValue` to `{{query}}` ONLY when:
 * 1) The pathname changed across a redirect.
 * 2) The segment is NOT part of the LCS alignment of fixed segments from `origPathname`
 * (so shifted routes like `/wp-json/wp/v2/posts` -> `/en/wp-json/wp/v2/posts` NEVER corrupt
 * `/posts` when searching `"posts"`).
 * 3) There is at most ONE unprotected matching segment (multiple matches like `/find/find?q=find`
 * are flagged `ambiguous: true` so callers reject ambiguous substitutions cleanly).
 */
function rewriteRedirectedSearchPath(
  origPathname: string,
  finalPathname: string,
  queryValue?: string,
): { pathname: string; matched: boolean; ambiguous: boolean } {
  if (!queryValue?.trim() || origPathname === finalPathname) {
    return { pathname: finalPathname, matched: false, ambiguous: false };
  }
  const lowerQ = queryValue.trim().toLowerCase();
  const normSegVal = (s: string): string => {
    try {
      return decodeURIComponent(s).trim().toLowerCase();
    } catch {
      return s.trim().toLowerCase();
    }
  };
  const origNonEmpty = origPathname.split("/").filter(Boolean).map(normSegVal);
  const finalSegs = finalPathname.split("/");
  const finalNonEmptyIndices: number[] = [];
  const finalNonEmpty: string[] = [];
  for (let i = 0; i < finalSegs.length; i++) {
    if (finalSegs[i]) {
      finalNonEmptyIndices.push(i);
      finalNonEmpty.push(normSegVal(finalSegs[i]!));
    }
  }
  // Establish exact protection invariance across ALL optimal maximum-length LCS alignments between
  // `origNonEmpty` and `finalNonEmpty` using prefix (`pref`) and suffix (`suff`) DP tables:
  //   - `finalNonEmpty[j]` CAN be matched in some optimal alignment iff
  //       exists i: origNonEmpty[i] === finalNonEmpty[j] && pref[i][j] + 1 + suff[i + 1][j + 1] === L
  //   - `finalNonEmpty[j]` CAN be unmatched in some optimal alignment iff
  //       exists i in [0..m]: pref[i][j] + suff[i][j + 1] === L
  // If ANY query-matching segment has BOTH `canBeMatched` AND `canBeUnmatched` (e.g.
  // `/old/search?q=search` -> `/search/search?q=search` or `/search` -> `/search/search`), its
  // protected status is NOT invariant across optimal alignments -> reject with `ambiguous: true`.
  const m = origNonEmpty.length;
  const n = finalNonEmpty.length;
  if (m > 64 || n > 64) {
    const hasAnyMatch = finalSegs.some((seg) => {
      if (!seg) return false;
      const normSeg = normSegVal(seg);
      return seg.toLowerCase() === lowerQ || normSeg === lowerQ;
    });
    return { pathname: finalPathname, matched: false, ambiguous: hasAnyMatch };
  }
  const pref: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      if (origNonEmpty[i - 1] === finalNonEmpty[j - 1]) {
        pref[i]![j] = pref[i - 1]![j - 1]! + 1;
      } else {
        pref[i]![j] = Math.max(pref[i - 1]![j]!, pref[i]![j - 1]!);
      }
    }
  }
  const suff: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (origNonEmpty[i] === finalNonEmpty[j]) {
        suff[i]![j] = suff[i + 1]![j + 1]! + 1;
      } else {
        suff[i]![j] = Math.max(suff[i + 1]![j]!, suff[i]![j + 1]!);
      }
    }
  }
  const lcsLen = pref[m]![n]!;

  const unprotectedMatches: number[] = [];
  for (let j = 0; j < n; j++) {
    const segIdx = finalNonEmptyIndices[j]!;
    const seg = finalSegs[segIdx]!;
    const normSeg = finalNonEmpty[j]!;
    if (seg.toLowerCase() !== lowerQ && normSeg !== lowerQ) continue;

    let canBeMatched = false;
    for (let i = 0; i < m; i++) {
      if (origNonEmpty[i] === normSeg && pref[i]![j]! + 1 + suff[i + 1]![j + 1]! === lcsLen) {
        canBeMatched = true;
        break;
      }
    }
    let canBeUnmatched = false;
    for (let i = 0; i <= m; i++) {
      if (pref[i]![j]! + suff[i]![j + 1]! === lcsLen) {
        canBeUnmatched = true;
        break;
      }
    }
    if (canBeMatched && canBeUnmatched) {
      return { pathname: finalPathname, matched: false, ambiguous: true };
    }
    if (!canBeMatched) {
      unprotectedMatches.push(segIdx);
    }
  }

  if (unprotectedMatches.length > 1) {
    return { pathname: finalPathname, matched: false, ambiguous: true };
  }
  if (unprotectedMatches.length === 1) {
    const rewritten = [...finalSegs];
    rewritten[unprotectedMatches[0]!] = "{{query}}";
    return { pathname: rewritten.join("/"), matched: true, ambiguous: false };
  }
  return { pathname: finalPathname, matched: false, ambiguous: false };
}
const AMBIGUOUS_METADATA_PARAM_RE =
  /^(?:lang|language|locale|hl|gl|tab|page|p|limit|per_?page|offset|sort|order|dir|type|format|view|mode|theme|currency|country|region|version|v|ref|source|utm_[a-z0-9_]+|callback|_)$/i;

/** The words that an address asks for. What only says how to show the answer, or where somebody came from, is none of them. */
export function askedWords(address: string): string[] {
  const { value } = extractQueryFromUrl(new URL(address));
  return value && value.length <= 80 && /\p{L}/u.test(value) ? [value] : [];
}

function extractQueryFromUrl(
  urlObj: URL,
  explicitQuery?: string,
): { key?: string; keys?: string[]; value?: string; matchedInUrl?: boolean } {
  if (explicitQuery?.trim()) {
    const qVal = explicitQuery.trim();
    const lowerQ = qVal.toLowerCase();
    const entries = Array.from(urlObj.searchParams.entries());
    // 1) Collect ALL explicit semantic search parameters whose value matches `explicitQuery`
    // using exact case-sensitive matching first (preserving distinct `q=US&k=us`).
    const exactSemanticKeys = Array.from(
      new Set(
        entries
          .filter(([k, v]) => SEMANTIC_SEARCH_PARAM_RE.test(k) && v.trim() === qVal)
          .map(([k]) => k),
      ),
    );
    const ciMatchedEntries =
      exactSemanticKeys.length === 0
        ? entries.filter(([k, v]) => SEMANTIC_SEARCH_PARAM_RE.test(k) && v.trim().toLowerCase() === lowerQ)
        : [];
    // Allow case-insensitive fallback ONLY when all matching entries share ONE unambiguous original value
    // (so `?q=US&k=us` with explicit query `"Us"` NEVER collapses distinct values).
    const ciDistinctVals = new Set(ciMatchedEntries.map(([, v]) => v.trim()));
    const semanticKeys =
      exactSemanticKeys.length > 0
        ? exactSemanticKeys
        : ciDistinctVals.size === 1
          ? Array.from(new Set(ciMatchedEntries.map(([k]) => k)))
          : [];
    if (semanticKeys.length > 0) {
      return { key: semanticKeys[0], keys: semanticKeys, value: qVal, matchedInUrl: true };
    }
    // 2) Otherwise accept a non-ambiguous, non-sensitive parameter ONLY when the match is unambiguous (exactly 1)
    const nonAmbiguousMatches = entries.filter(
      ([k, v]) =>
        !AMBIGUOUS_METADATA_PARAM_RE.test(k) &&
        !isSensitiveParamKey(k) &&
        v.trim().toLowerCase() === lowerQ,
    );
    if (nonAmbiguousMatches.length === 1) {
      const k = nonAmbiguousMatches[0][0];
      return { key: k, keys: [k], value: qVal, matchedInUrl: true };
    }
    return { value: qVal, matchedInUrl: false };
  }
  const semanticEntries = Array.from(urlObj.searchParams.entries()).filter(
    ([k, v]) => {
      const trimmed = v.trim();
      return (
        SEMANTIC_SEARCH_PARAM_RE.test(k) &&
        (trimmed.length >= 2 || (trimmed.length >= 1 && CJK_SCRIPT_RE.test(trimmed)))
      );
    },
  );
  if (semanticEntries.length > 0) {
    const primaryVal = semanticEntries[0][1].trim();
    // Exact case-sensitive match preserves case-distinct query params like `?q=US&k=us`
    const matchedKeys = Array.from(
      new Set(
        semanticEntries
          .filter(([, v]) => v.trim() === primaryVal)
          .map(([k]) => k),
      ),
    );
    return { key: matchedKeys[0], keys: matchedKeys, value: primaryVal, matchedInUrl: true };
  }
  return {};
}

function isSpaShellHtml(html: string): boolean {
  const $ = loadPage(html);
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
  dedupeBy?: string;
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
      ...(opts.dedupeBy ? { dedupeBy: opts.dedupeBy } : {}),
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
    opts.dedupeBy,
  );
  const check = verifyOutput(items, blueprint.outputContract, opts.limit);
  if (!check.valid || items.length === 0) return null;
  return { blueprint, items };
}

/**
 * The site's own action for what is asked, checked against a live answer, or null when the site publishes
 * none. Only reads: discovery never sends anything that could change the site.
 */
async function tryOfficialAction(
  opts: Tier15DiscoveryOptions,
  site: { url: string; query?: string; limit: number; timeoutMs: number; allowLocal: boolean },
): Promise<{ blueprint: Blueprint; items: ExtractedItem[] } | null> {
  const file = await loadSiteOwnerFile(site.url, { allowLocalhost: site.allowLocal, policyCheck: opts.policyCheck });
  const reads = file.actions.filter(
    ({ blueprint }) => blueprint.actionKind === "read" && blueprint.tier1_http?.method === "GET",
  );
  const required = ({ blueprint }: OfficialAction): string[] =>
    Object.entries(blueprint.inputs).flatMap(([name, def]) => (def.required && def.default === undefined ? [name] : []));
  const official =
    reads.find(({ blueprint }) => blueprint.intent === opts.intent) ??
    (site.query && /search|find/.test(opts.intent)
      ? reads.find((action) => /search|find/.test(action.blueprint.intent) && required(action).length === 1)
      : undefined);
  if (!official) return null;

  const { blueprint } = official;
  const params: Record<string, string | number | boolean> = { limit: site.limit };
  for (const [name, def] of Object.entries(blueprint.inputs)) {
    if (def.default !== undefined) params[name] = def.default;
    else if (opts.useExampleInputs && !site.query && def.example !== undefined) params[name] = def.example;
  }
  const open = required(official).filter((name) => params[name] === undefined);
  if (site.query && open.length === 1) params[open[0]!] = site.query;
  else if (open.length > 0) return null;

  const candidate = toCandidateBlueprint(official);
  if (!validateCandidateBlueprint(candidate, blueprint.domain, { allowLocalhost: site.allowLocal }).ok) return null;
  const url = buildRequestUrl(blueprint.tier1_http!.urlTemplate, blueprint.tier1_http!.queryParams, params);
  const res = await executeHttp({
    url,
    method: "GET",
    headers: blueprint.tier1_http!.headers ?? {},
    impersonate: "none",
    timeoutMs: site.timeoutMs,
    enforcePublicHost: !site.allowLocal,
    offline: opts.offline,
    actionKind: "read",
    policyCheck: opts.policyCheck,
  });
  const finalHost = new URL(res.finalUrl || url).hostname;
  if (res.status !== 200 || !isHostBoundToDomain(finalHost, blueprint.domain, { credentialed: true })) return null;
  if (!official.describesAnswer) {
    candidate.tier1_http.responseType = answerType(res.headers, candidate.tier1_http.responseType);
  }
  const checked = evaluateCandidateOutputContract(candidate, res, url, { limit: site.limit });
  if (!checked.ok) return null;
  const t1 = checked.executableBlueprint.tier1_http!;
  const origin = new URL(url).origin;
  const items =
    t1.responseType === "json"
      ? extractFromJson(res.body, t1.itemsPath, t1.fields, origin, site.limit)
      : extractFromHtml(res.body, t1.itemSelector ?? "", t1.fallbackItemSelectors, t1.fields, origin, site.limit);
  return items.length > 0 ? { blueprint: checked.executableBlueprint, items } : null;
}

/**
 * Automatic First-Run Direct-HTTP Discovery.
 * Attempts pure-HTTP discovery (Direct JSON, Shopify Storefront, WooCommerce/WordPress REST,
 * __NEXT_DATA__, JSON-LD, RSS/Atom, Semantic SSR HTML) in ~300-500ms with ZERO browser launched.
 * Respects bot/CAPTCHA walls (never bypasses) and enforces strict SSRF protection.
 */
/** Looks up the address of a list in the description that the site gives of its interface, when a page names one. */
async function addressFromDescription(opts: Tier15DiscoveryOptions): Promise<string | null> {
  const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
  const ask = (url: string) =>
    executeHttp({ url, method: "GET", headers: { accept: "application/json,text/html,*/*" }, timeoutMs: 6_000, maxResponseBytes: 8 * 1024 * 1024, enforcePublicHost: !allowLocal, offline: opts.offline, actionKind: "read", policyCheck: opts.policyCheck }).then((r) => (r.status === 200 ? r : null)).catch(() => null);
  const page = await ask(opts.url);
  if (!page) return null;
  const at = page.finalUrl ?? opts.url;
  const site = getRegistrableDomain(new URL(at).hostname);
  const isOwn = (url: string) => new URL(url).hostname === new URL(at).hostname || (site !== null && getRegistrableDomain(new URL(url).hostname) === site);
  const named = descriptionsNamedOn(page.body, at).filter(isOwn);
  for (const url of named.slice(0, 3)) {
    const file = await ask(url);
    if (!file) continue;
    if (url.endsWith(".js")) {
      named.push(...descriptionsNamedOn(file.body, url).filter((u) => isOwn(u) && !named.includes(u)));
      const next = named.at(-1);
      const inside = next && next !== url ? await ask(next) : null;
      const address = inside ? addressFor(parsed(inside.body), next!, opts.intent) : null;
      if (address && isOwn(address)) return address;
      continue;
    }
    const address = addressFor(parsed(file.body), url, opts.intent);
    if (address && isOwn(address)) return address;
  }
  return null;
}
const parsed = (text: string): unknown => {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
};

interface SeenPage {
  page?: PageResponse;
  /** What the site said when it refused. */
  refusal?: string;
}

/** The way a site keeps for programs, when it does not want them on its pages and says where to go instead. */
async function officialWay(opts: Tier15DiscoveryOptions, refusal: string): Promise<Tier15DiscoveryResult | null> {
  const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
  const { origin, hostname } = new URL(opts.url);
  const domain = normalizeDomain(hostname);
  const read = async (url: string, summary: string): Promise<Tier15DiscoveryResult | null> => {
    const listed = await discoverFirstPage({ ...opts, url }, {}).catch(() => null);
    if (!listed?.ok || !listed.blueprint || listed.items.length < 2) return null;
    return { ...listed, blueprint: sanitizeBlueprint({ ...listed.blueprint, id: `${domain}/${opts.intent}`, domain }), summary };
  };
  for (const url of interfaceNamedIn(refusal, opts)) {
    const found = await read(url, `${domain} keeps its pages for people and names an interface for programs, so that is used.`);
    if (found) return found;
  }
  const section = sectionOf(opts.url);
  if (section !== null && /news|article|headline|stor(?:y|ies)|post|blog/i.test(opts.intent) && !opts.query && !new URL(opts.url).search) {
    const lists = await Promise.all(["/rss", "/feeds"].map((path) =>
      executeHttp({ url: `${origin}${path}`, method: "GET", headers: { accept: "text/html" }, impersonate: "chrome", timeoutMs: 5_000, enforcePublicHost: !allowLocal, offline: opts.offline, actionKind: "read", policyCheck: opts.policyCheck }).then((r) => (r.status === 200 ? r : null)).catch(() => null)));
    for (const list of lists) {
      const feed = list && feedFor(list.body, list.finalUrl ?? origin, section);
      const found = feed ? await read(feed, `${domain} refuses programs on its pages and offers this as a feed, so the feed is used.`) : null;
      if (found) return found;
    }
  }
  return null;
}

/**
 * The same list from the feed of the site, for one answer of an action that reads a page which now refuses. Some sites open their
 * pages to programs one time and not the next. Null when the site offers none, or it lacks what the action promises.
 */
export async function officialVersionOf(bp: Blueprint, opts: Pick<Tier15DiscoveryOptions, "policyCheck" | "offline" | "allowLocalhost" | "timeoutMs"> = {}): Promise<Blueprint | null> {
  const t1 = bp.tier1_http;
  if (!t1 || t1.method !== "GET" || t1.responseType === "json" || bp.visibility !== "public" || bp.actionKind === "write") return null;
  if (/\{\{/.test(t1.urlTemplate) || Object.keys(t1.queryParams ?? {}).length > 0 || Object.keys(bp.inputs).some((name) => name !== "limit") || !URL.canParse(t1.urlTemplate)) return null;
  const found = await officialWay({ ...opts, url: t1.urlTemplate, intent: bp.intent }, "").catch(() => null);
  const next = found?.ok ? found.blueprint?.tier1_http : undefined;
  if (!next || next.urlTemplate === t1.urlTemplate) return null;
  const isWhole = bp.outputContract.requiredFields.every((name) => found!.items.filter((item) => item[name] !== undefined && item[name] !== "").length >= found!.items.length * 0.8);
  return isWhole ? sanitizeBlueprint({ ...bp, tier1_http: next }) : null;
}

export async function discoverTier15Http(
  opts: Tier15DiscoveryOptions,
): Promise<Tier15DiscoveryResult> {
  const seen: SeenPage = {};
  let found = await discoverFirstPage(opts, seen);
  if (!found.ok && !found.blocked && !found.loginRequired && !opts.query) {
    const address = await addressFromDescription(opts).catch(() => null);
    const listed = address ? await discoverFirstPage({ ...opts, url: address }, seen).catch(() => null) : null;
    // The action belongs to the site that was asked for, also when its interface has a host of its own.
    if (listed?.ok && listed.blueprint) {
      const domain = normalizeDomain(new URL(opts.url).hostname);
      found = { ...listed, blueprint: sanitizeBlueprint({ ...listed.blueprint, id: `${domain}/${opts.intent}`, domain }), summary: `Found the address in the description that ${domain} gives of its interface.` };
    }
  }
  if (found.blocked && opts.visibility !== "private") found = (await officialWay(opts, seen.refusal ?? "").catch(() => null)) ?? found;
  if (!found.ok && looksForPerson(seen.refusal ?? "")) found = { ...found, looksForPerson: true };
  if (!found.ok || !found.blueprint) return found;
  return {
    ...found,
    blueprint: await addPaging(found.blueprint, {
      params: opts.query ? { query: opts.query, q: opts.query } : {},
      offline: opts.offline,
      policyCheck: opts.policyCheck,
      firstPage: seen.page,
    }),
  };
}

async function discoverFirstPage(
  opts: Tier15DiscoveryOptions,
  seen: SeenPage,
): Promise<Tier15DiscoveryResult> {
  const start = performance.now();
  if (isOfflineMode(opts.offline)) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs: 0,
      needsBrowser: false,
      items: [],
      summary: "OFFLINE_BLOCKED: Direct HTTP discovery blocked in offline mode.",
    };
  }
  const optLimitCheck = parseStrictReadLimitParam(opts.limit);
  if (!optLimitCheck.ok) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs: 0,
      needsBrowser: false,
      items: [],
      summary: `INVALID_PARAM: ${optLimitCheck.error}`,
    };
  }
  const limit = Math.min(optLimitCheck.provided ? optLimitCheck.value : 10, MAX_EXTRACTION_LIMIT);
  // Preserve exact finite `upstreamRequestLimit` (including `0`, negative, or fractional `2.4`) without
  // clamping to `1` or rounding so Cold discovery executes the exact same upstream query as Warm replay.
  const upstreamLimit =
    opts.upstreamRequestLimit !== undefined && Number.isFinite(opts.upstreamRequestLimit)
      ? opts.upstreamRequestLimit
      : limit;
  // Fixed bounded discovery sample completely independent of caller `limit` (whether limit is 1 or 10000).
  // Caller `limit` is applied strictly AFTER strategy selection and verification.
  const DISCOVERY_SAMPLE_LIMIT = 10;
  const callerRequiredFields = Array.from(
    new Set((opts.requiredFields ?? []).map((f) => f.trim()).filter(Boolean)),
  );
  const applyCallerRequiredFields = (
    bp: Blueprint,
    sampleItems: ExtractedItem[],
    outItems: ExtractedItem[],
    evalLimit: number,
  ): Blueprint | null => {
    if (callerRequiredFields.length === 0) return bp;
    const declaredFields = bp.tier1_http?.fields ?? {};
    if (callerRequiredFields.some((rf) => !(rf in declaredFields))) {
      return null;
    }
    const mergedReq = Array.from(
      new Set([...(bp.outputContract?.requiredFields ?? []), ...callerRequiredFields]),
    );
    const updated = sanitizeBlueprint({
      ...bp,
      outputContract: {
        ...bp.outputContract,
        requiredFields: mergedReq,
      },
    });
    const sampleCheck = verifyOutput(sampleItems, updated.outputContract, DISCOVERY_SAMPLE_LIMIT);
    const outCheck = verifyOutput(outItems, updated.outputContract, evalLimit);
    if (!sampleCheck.valid || !outCheck.valid) {
      return null;
    }
    return updated;
  };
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
      summary: "Invalid URL for direct HTTP discovery.",
    };
  }

  await assertSafePublicUrl(urlObj.toString(), { allowLocalhost: allowLocal });
  const domain = normalizeDomain(urlObj.hostname);
  const safeLoginOrigin = formatSafeOriginUrl(urlObj.toString());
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

  // Runs next to the page request, so a site without the file costs no extra waiting time.
  const officialLookup = tryOfficialAction(opts, {
    url: urlObj.toString(),
    query: queryInfo.value,
    limit,
    timeoutMs: Math.min(timeoutMs, 5000),
    allowLocal,
  }).catch(() => null);
  const officialResult = async (): Promise<Tier15DiscoveryResult | null> => {
    const found = await officialLookup;
    if (!found) return null;
    const named = sanitizeBlueprint({
      ...found.blueprint,
      id: `${domain}/${opts.intent}`,
      domain,
      intent: opts.intent,
      visibility: effectiveVisibility,
      orgId: opts.orgId,
      source: "learned",
    });
    const blueprint = applyCallerRequiredFields(named, found.items, found.items, limit);
    if (!blueprint) return null;
    return {
      ok: true,
      tier: "tier1.5_http_discovery",
      strategy: "site_owner_file",
      latencyMs: Math.round(performance.now() - start),
      needsBrowser: false,
      blueprint,
      items: found.items,
      summary: `Used the official action ${found.blueprint.intent} that ${found.blueprint.domain} publishes for agents.`,
    };
  };

  let primaryRes: Awaited<ReturnType<typeof executeHttp>>;
  try {
    primaryRes = await executeHttp({
      url: urlObj.toString(),
      method: "GET",
      headers: {
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
      },
      impersonate,
      timeoutMs,
      // Some pages carry megabytes of data after everything that is shown.
      maxResponseBytes: 8 * 1024 * 1024,
      cutLongAnswer: true,
      enforcePublicHost: !allowLocal,
      offline: opts.offline,
      actionKind: "read",
      policyCheck: opts.policyCheck,
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    if (/POLICY_[A-Z_]+/.test(rawMsg)) {
      throw err;
    }
    const official = await officialResult();
    if (official) return official;
    const safeErr = sanitizeDiagnosticMessage(rawMsg);
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs: Math.round(performance.now() - start),
      needsBrowser: true,
      items: [],
      summary: `Direct HTTP fetch failed (${safeErr}); using browser fallback.`,
    };
  }

  // What the site publishes for agents comes before anything guessed from its pages.
  const official = await officialResult();
  if (official) return official;

  // Use the post-redirect final URL & origin for relative link resolution and same-origin probes,
  // while keeping `domain` bound to the caller's requested hostname so subsequent runs always find the blueprint.
  // Also handle bare-apex root soft-404 / 404 misconfigurations (e.g. apex DNS serving a "link does not exist"
  // placeholder while `www.<host>/` hosts the real homepage) cleanly with full SSRF validation.
  let effectiveFinalUrl = primaryRes.finalUrl || urlObj.toString();
  let effectiveUrlObj = urlObj;
  try {
    const parsedFinal = new URL(effectiveFinalUrl);
    if (parsedFinal.protocol === "http:" || parsedFinal.protocol === "https:") {
      effectiveUrlObj = parsedFinal;
    } else {
      effectiveFinalUrl = urlObj.toString();
      effectiveUrlObj = urlObj;
    }
  } catch {
    effectiveFinalUrl = urlObj.toString();
    effectiveUrlObj = urlObj;
  }

  const isBareApexRoot =
    !isLocal &&
    net.isIP(urlObj.hostname) === 0 &&
    !urlObj.hostname.includes(":") &&
    !urlObj.hostname.toLowerCase().startsWith("www.") &&
    (urlObj.pathname === "/" || urlObj.pathname === "") &&
    !urlObj.search &&
    effectiveUrlObj.hostname.toLowerCase() === urlObj.hostname.toLowerCase();
  if (isBareApexRoot) {
    const looksApexSoft404 =
      primaryRes.status === 404 ||
      (primaryRes.status === 200 &&
        primaryRes.body.length < 60_000 &&
        /<(?:title|h1)\b[^>]*>[^<]{0,120}\b(?:link\s+does\s+not\s+exist|page\s+not\s+found|404\s+not\s+found|does\s+not\s+exist)\b/i.test(
          primaryRes.body,
        ));
    if (looksApexSoft404) {
      const wwwUrl = `${urlObj.protocol}//www.${urlObj.hostname}/`;
      try {
        await assertSafePublicUrl(wwwUrl, { allowLocalhost: allowLocal });
        const wwwRes = await executeHttp({
          url: wwwUrl,
          method: "GET",
          headers: {
            accept: "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
          },
          impersonate,
          timeoutMs: Math.min(timeoutMs, 5000),
          enforcePublicHost: !allowLocal,
          offline: opts.offline,
          actionKind: "read",
          policyCheck: opts.policyCheck,
        });
        const wwwSoft404 =
          wwwRes.status !== 200 ||
          (wwwRes.body.length < 60_000 &&
            /<(?:title|h1)\b[^>]*>[^<]{0,120}\b(?:link\s+does\s+not\s+exist|page\s+not\s+found|404\s+not\s+found|does\s+not\s+exist)\b/i.test(
              wwwRes.body,
            ));
        if (!wwwSoft404 && wwwRes.body.length > primaryRes.body.length) {
          primaryRes = wwwRes;
          effectiveFinalUrl = wwwRes.finalUrl || wwwUrl;
          try {
            effectiveUrlObj = new URL(effectiveFinalUrl);
          } catch {
            effectiveUrlObj = new URL(wwwUrl);
          }
        }
      } catch {
        // Keep original apex response if www.<host> is unreachable or blocked
      }
    }
  }
  seen.page = { body: primaryRes.body, headers: primaryRes.headers, url: effectiveFinalUrl };
  const effectiveOrigin = effectiveUrlObj.origin;
  // Single authoritative permitted origin for same-origin RSS/WordPress discovery across redirects
  const allowedOrigin = effectiveOrigin;
  // Reconcile search query parameter key against the post-redirect final URL so `/search?q=boots` -> `/results?term=boots`
  // binds `term: "{{query}}"` instead of freezing `"term": "boots"`.
  const effectiveQueryInfo = extractQueryFromUrl(effectiveUrlObj, queryInfo.value ?? opts.query);
  const contentType = String(primaryRes.headers["content-type"] ?? "").toLowerCase();

  // Unified typed HTTP & HTML page failure classification (shared identically with Warm replay)
  if (primaryRes.status >= 400) seen.refusal = primaryRes.body;
  const pageFailure = classifyHttpResponseFailure({
    status: primaryRes.status,
    body: primaryRes.body,
    finalUrl: effectiveFinalUrl,
    contentType,
    blockIndicators: DEFAULT_BLOCK_INDICATORS,
  });
  if (pageFailure) {
    seen.refusal = primaryRes.body;
    const latencyMs = Math.round(performance.now() - start);
    // Nobody is signed in here. A public site that refuses such a visit wants no programs, and a sign-in changes nothing.
    if (pageFailure.isUnexplained && opts.visibility !== "private") {
      return {
        ok: false,
        tier: "tier1.5_http_discovery",
        strategy: "none",
        latencyMs,
        blocked: true,
        failureKind: "bot_blocked",
        needsBrowser: false,
        items: [],
        summary: `${domain} refused this visit without saying why (HTTP 403). Sites answer programs like this. If the page needs an account, sign in once with \`${WEBRAIL} login ${safeLoginOrigin}\`.`,
      };
    }
    if (pageFailure.kind === "auth_required") {
      return {
        ok: false,
        tier: "tier1.5_http_discovery",
        strategy: "none",
        latencyMs,
        loginRequired: true,
        failureKind: "auth_required",
        needsBrowser: true,
        items: [],
        summary: `Login required on ${domain} (${pageFailure.reason}, ${latencyMs}ms). Sign in once via \`${WEBRAIL} login ${safeLoginOrigin}\` or attach Chrome via: ${WEBRAIL} compile <url> <intent> --private --cdp http://127.0.0.1:9222`,
      };
    }
    if (pageFailure.kind === "service_unavailable") {
      return {
        ok: false,
        tier: "tier1.5_http_discovery",
        strategy: "none",
        latencyMs,
        serviceUnavailable: true,
        failureKind: "service_unavailable",
        needsBrowser: false,
        items: [],
        summary: `Target server is temporarily unavailable (${pageFailure.reason}, ${latencyMs}ms); retry shortly.`,
      };
    }
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs,
      blocked: true,
      failureKind: pageFailure.kind,
      ...(pageFailure.saysNo ? { saysNo: true } : {}),
      needsBrowser: false,
      items: [],
      summary:
        pageFailure.kind === "geo_restricted"
          ? `Target site is geo-restricted or discontinued in this region (${pageFailure.reason}); respecting boundary.`
          : `Target returned bot/access block (${pageFailure.reason}); respecting boundary without bypass.`,
    };
  }

  const trimmedBody = primaryRes.body.trim();
  const safePathLabel = (() => {
    try {
      const scrubbed = scrubUrlPathTokens(urlObj.toString()).urlTemplate;
      return new URL(scrubbed.replace(/\{\{[^}]+\}\}/g, "param")).pathname;
    } catch {
      return "/endpoint";
    }
  })();

  // Remembers why a well-formed but wrong candidate was turned down, so the caller hears the real reason.
  let rejectedQuality: Extract<DiscoveryQuality, { ok: false }> | null = null;
  const passesQuality = (
    items: ExtractedItem[],
    source: { path?: string; linkedFeed?: boolean; kind?: RecordKind },
  ): boolean => {
    const input = {
      items,
      intent: opts.intent,
      requestedUrl: urlObj.toString(),
      source: source.path,
      ...(source.kind ? { sourceKind: source.kind } : {}),
      ...(source.linkedFeed ? { linkedFeed: { pageHtml: primaryRes.body } } : {}),
    };
    // Search results were already matched against the query itself; they can still be of another kind.
    const quality = effectiveQueryInfo.value ? assessSubject(input) : assessDiscoveryQuality(input);
    if (quality.ok) return true;
    rejectedQuality ??= quality;
    return false;
  };
  /** For sources whose shape is already certain (a platform API, a JSON or feed URL): only the kind can be wrong. */
  const passesSubject = (items: ExtractedItem[], path: string | undefined, kind?: RecordKind): boolean => {
    const quality = assessSubject({
      items,
      intent: opts.intent,
      requestedUrl: urlObj.toString(),
      source: path,
      ...(kind ? { sourceKind: kind } : {}),
    });
    if (!quality.ok) rejectedQuality ??= quality;
    return quality.ok;
  };

  // A careers page shows pictures and sentences; the positions themselves stand at the service that keeps them.
  if (!queryInfo.value && isListOfJobs(opts.intent) && /^\s*(?:<!|<html|<head|<body)/i.test(primaryRes.body)) {
    const ask = async (url: string, accept: string) =>
      executeHttp({ url, method: "GET", headers: { accept }, impersonate, timeoutMs: Math.min(timeoutMs, 8_000), enforcePublicHost: !allowLocal, offline: opts.offline, actionKind: "read", policyCheck: opts.policyCheck }).catch(() => null);
    const page = primaryRes.finalUrl ?? urlObj.toString();
    let looked = primaryRes.body;
    let boards = findJobBoards(looked, page, domain, opts.intent);
    if (!boards.some((b) => !b.isGuess)) {
      const $ = loadPage(primaryRes.body);
      const links = $("a[href]").toArray().slice(0, 600).flatMap((el) => {
        const href = $(el).attr("href") ?? "";
        return URL.canParse(href, page) ? [{ text: $(el).text(), url: new URL(href, page).toString() }] : [];
      });
      for (const next of await Promise.all(linksToOpenPositions(links, page).map((url) => ask(url, "text/html")))) {
        if (!next || next.status !== 200) continue;
        const there = findJobBoards(next.body, next.finalUrl ?? page, domain, opts.intent);
        looked += next.body;
        if (there.some((b) => !b.isGuess) || boards.length === 0) boards = there;
      }
    }
    let most: { count: number; result: Tier15DiscoveryResult } | null = null;
    for (const { service, board, blueprint, isGuess } of boards) {
      if (isGuess && most) break;
      const t1 = blueprint.tier1_http!;
      const answer = await ask(buildRequestUrl(t1.urlTemplate, t1.queryParams, {}), "application/json");
      if (!answer || answer.status !== 200) continue;
      const items = extractFromJson(answer.body, t1.itemsPath, t1.fields, answer.finalUrl ?? t1.urlTemplate, limit, t1.dedupeBy, { allowAutoEnrich: false });
      if (items.length === 0) continue;
      // Another company can have the same name there.
      const isTheirs = !isGuess || items.slice(0, 10).some((item) => looked.includes(String(item.title)) || (typeof item.url === "string" && getRegistrableDomain(new URL(item.url).hostname) === getRegistrableDomain(domain)));
      if (!isTheirs) continue;
      const named = applyCallerRequiredFields(sanitizeBlueprint({ ...blueprint, visibility: effectiveVisibility, orgId: opts.orgId }), items, items, limit);
      if (!named) continue;
      // Beside the real one a company can have a small one, for people it might want later.
      const count = extractFromJson(answer.body, t1.itemsPath, t1.fields, undefined, 1_000, t1.dedupeBy, { allowAutoEnrich: false }).length;
      if (most && most.count >= count) continue;
      most = { count, result: { ok: true, tier: "tier1.5_http_discovery", strategy: "job_board", latencyMs: Math.round(performance.now() - start), needsBrowser: false, blueprint: named, items, summary: `Found the open positions of ${domain} at ${service} (${board}).` } };
    }
    if (most) return most.result;
  }

  // Strategy 1: Direct JSON endpoint
  if (
    primaryRes.status >= 200 &&
    primaryRes.status < 300 &&
    (contentType.includes("json") || trimmedBody.startsWith("{") || trimmedBody.startsWith("["))
  ) {
    try {
      const parsed = JSON.parse(trimmedBody) as unknown;
      const foundEnvelope = findPrimaryJsonArray(parsed);
      const isEmptyEnvelope = foundEnvelope?.kind === "empty_envelope";
      const found = foundEnvelope?.kind === "array" ? foundEnvelope : null;
      const isRootObj =
        !found &&
        !isEmptyEnvelope &&
        parsed !== null &&
        typeof parsed === "object" &&
        !Array.isArray(parsed);
      const sampleRec = found
        ? found.items[0]
        : isRootObj
          ? (parsed as Record<string, unknown>)
          : null;
      if (sampleRec) {
        // Omit persisted `urlPrefix` so runtime `resp.finalUrl` resolves document-relative URLs without storing query tokens
        const fields = alignSemanticFields(sampleRec, undefined, {
          preserveScalarFields: isRootObj,
          intent: opts.intent,
        });
        if (fields.title || Object.keys(fields).length >= 2) {
          const qp: Record<string, string> = {};
          const inputs: Blueprint["inputs"] = {};
          let inlineScrubbed = 0;
          let boundSearchQuery = false;
          for (const [k, v] of effectiveUrlObj.searchParams.entries()) {
            if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
              inlineScrubbed++;
              const safeParam = k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "token";
              qp[k] = `{{${safeParam}}}`;
              inputs[safeParam] = {
                type: "string",
                required: true,
                description: `Runtime credential/token parameter (${safeParam}); never stored in blueprints.`,
              };
            } else if (
              effectiveQueryInfo.matchedInUrl &&
              ((effectiveQueryInfo.keys && effectiveQueryInfo.keys.includes(k)) ||
                (effectiveQueryInfo.key && k === effectiveQueryInfo.key))
            ) {
              boundSearchQuery = true;
              qp[k] = "{{query}}";
              inputs.query = {
                type: "string",
                required: true,
                default: effectiveQueryInfo.value,
                description: `Search query for ${domain}/${opts.intent}`,
              };
            } else {
              qp[k] = v;
            }
          }
          const jsonPathRewrite = rewriteRedirectedSearchPath(
            urlObj.pathname,
            effectiveUrlObj.pathname,
            effectiveQueryInfo.value,
          );
          if (jsonPathRewrite.matched && effectiveQueryInfo.value) {
            boundSearchQuery = true;
            if (!inputs.query) {
              inputs.query = {
                type: "string",
                required: true,
                default: effectiveQueryInfo.value,
                description: `Search query for ${domain}/${opts.intent}`,
              };
            }
          }
          // Reject ambiguous path rewrites (e.g. `/find/find?q=find`) or unparameterizable queries
          if (!jsonPathRewrite.ambiguous && (!effectiveQueryInfo.value || boundSearchQuery)) {
            const built = buildVerifiedJsonBlueprint({
              domain,
              intent: opts.intent,
              urlTemplate: `${effectiveOrigin}${jsonPathRewrite.pathname}`,
              queryParams: qp,
              itemsPath: found?.path || undefined,
              fields,
              description: `Direct HTTP JSON discovery for ${domain} (${safePathLabel})`,
              visibility: inlineScrubbed > 0 ? "private" : effectiveVisibility,
              orgId: opts.orgId,
              inputs,
              origin: effectiveFinalUrl,
              rawBody: trimmedBody,
              limit: DISCOVERY_SAMPLE_LIMIT,
            });
            if (built && (!effectiveQueryInfo.value || itemsMatchSearchQuery(built.items, effectiveQueryInfo.value))) {
              const scrubbed = scrubBlueprintCredentials(built.blueprint);
              const finalBp = sanitizeBlueprint({
                ...scrubbed.blueprint,
                visibility:
                  inlineScrubbed + scrubbed.scrubbedCount > 0 ? "private" : effectiveVisibility,
              });
              const outItems =
                limit <= DISCOVERY_SAMPLE_LIMIT
                  ? built.items.slice(0, limit)
                  : extractFromJson(
                      trimmedBody,
                      finalBp.tier1_http!.itemsPath,
                      finalBp.tier1_http!.fields,
                      effectiveFinalUrl,
                      limit,
                    );
              const outCheck = verifyOutput(outItems, finalBp.outputContract, limit);
              const validatedJsonBp =
                outCheck.valid && outItems.length >= 1
                  ? applyCallerRequiredFields(finalBp, built.items, outItems, limit)
                  : null;
              if (validatedJsonBp && passesSubject(outItems, finalBp.tier1_http!.itemsPath)) {
                const latencyMs = Math.round(performance.now() - start);
                return {
                  ok: true,
                  tier: "tier1.5_http_discovery",
                  strategy: "direct_json",
                  latencyMs,
                  needsBrowser: false,
                  blueprint: validatedJsonBp,
                  items: outItems,
                  summary: `Direct HTTP discovery compiled ${validatedJsonBp.id} via direct JSON in ${latencyMs}ms (0 browser, ${outItems.length} items).`,
                };
              }
            }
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
      // Omit persisted `urlPrefix` so runtime `resp.finalUrl` resolves feed-relative links cleanly
      const fields: Record<string, FieldExtractRule> = isAtom
        ? {
            title: { selector: "title", transform: "trim", regexGroup: 1 },
            url: { selector: "link", attr: "href", transform: "url", regexGroup: 1 },
            publishedAt: { selector: "updated, published", transform: "trim", regexGroup: 1 },
          }
        : {
            title: { selector: "title", transform: "trim", regexGroup: 1 },
            url: { selector: "link", transform: "url", regexGroup: 1 },
            publishedAt: { selector: "pubDate", transform: "trim", regexGroup: 1 },
          };
      // Parameterize search query params (or reject frozen search feed) and scrub sensitive tokens
      const rssQp: Record<string, string> = {};
      const rssInputs: Blueprint["inputs"] = {};
      let rssInlineScrubbed = 0;
      let rssBoundSearch = false;
      for (const [k, v] of effectiveUrlObj.searchParams.entries()) {
        if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
          rssInlineScrubbed++;
          const safeParam =
            k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "token";
          rssQp[k] = `{{${safeParam}}}`;
          rssInputs[safeParam] = {
            type: "string",
            required: true,
            description: `Runtime credential/token parameter (${safeParam}); never stored in blueprints.`,
          };
        } else if (
          effectiveQueryInfo.matchedInUrl &&
          ((effectiveQueryInfo.keys && effectiveQueryInfo.keys.includes(k)) ||
            (effectiveQueryInfo.key && k === effectiveQueryInfo.key))
        ) {
          rssBoundSearch = true;
          rssQp[k] = "{{query}}";
          rssInputs.query = {
            type: "string",
            required: true,
            default: effectiveQueryInfo.value,
            description: `Search query for ${domain}/${opts.intent}`,
          };
        } else {
          rssQp[k] = v;
        }
      }
      const rssPathRewrite = rewriteRedirectedSearchPath(
        urlObj.pathname,
        effectiveUrlObj.pathname,
        effectiveQueryInfo.value,
      );
      if (rssPathRewrite.matched && effectiveQueryInfo.value) {
        rssBoundSearch = true;
        if (!rssInputs.query) {
          rssInputs.query = {
            type: "string",
            required: true,
            default: effectiveQueryInfo.value,
            description: `Search query for ${domain}/${opts.intent}`,
          };
        }
      }
      if (!rssPathRewrite.ambiguous && (!effectiveQueryInfo.value || rssBoundSearch)) {
        const rssUrlTemplate =
          rssPathRewrite.matched || Object.keys(rssQp).length > 0
            ? `${effectiveOrigin}${rssPathRewrite.pathname}`
            : effectiveFinalUrl;
        const rawRssBp = sanitizeBlueprint({
          id: `${domain}/${opts.intent}`,
          domain,
          intent: opts.intent,
          actionKind: "read",
          visibility: rssInlineScrubbed > 0 ? "private" : effectiveVisibility,
          orgId: opts.orgId,
          description: `Direct HTTP RSS/Atom feed discovery for ${domain} (${safePathLabel})`,
          version: 1,
          updatedAt: new Date().toISOString(),
          source: "learned",
          inputs: rssInputs,
          tier1_http: {
            method: "GET",
            urlTemplate: rssUrlTemplate,
            ...(Object.keys(rssQp).length > 0 ? { queryParams: rssQp } : {}),
            headers: { accept: "application/rss+xml, application/atom+xml, application/xml, text/xml" },
            impersonate,
            responseType: "html",
            itemSelector,
            dedupeBy: "url",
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
          visibility:
            rssInlineScrubbed + scrubbedRss.scrubbedCount > 0 ? "private" : effectiveVisibility,
        });
        const sampledItems = extractFromHtml(trimmedBody, itemSelector, undefined, fields, effectiveFinalUrl, DISCOVERY_SAMPLE_LIMIT, "url");
        const check = verifyOutput(sampledItems, bp.outputContract, DISCOVERY_SAMPLE_LIMIT);
        const rssQueryMatches =
          !effectiveQueryInfo.value || itemsMatchSearchQuery(sampledItems, effectiveQueryInfo.value);
        if (check.valid && sampledItems.length >= 1 && rssQueryMatches) {
          const outItems =
            limit <= DISCOVERY_SAMPLE_LIMIT
              ? sampledItems.slice(0, limit)
              : extractFromHtml(trimmedBody, itemSelector, undefined, fields, effectiveFinalUrl, limit, "url");
          const outCheck = verifyOutput(outItems, bp.outputContract, limit);
          const validatedRssBp =
            outCheck.valid && outItems.length >= 1
              ? applyCallerRequiredFields(bp, sampledItems, outItems, limit)
              : null;
          if (validatedRssBp && passesSubject(outItems, undefined)) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: "rss_atom",
              latencyMs,
              needsBrowser: false,
              blueprint: validatedRssBp,
              items: outItems,
              summary: `Direct HTTP discovery compiled ${validatedRssBp.id} via RSS/Atom feed in ${latencyMs}ms (0 browser, ${outItems.length} items).`,
            };
          }
        }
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
      summary: `Direct HTTP discovery received HTTP ${primaryRes.status}; requires browser fallback.`,
    };
  }

  const html = primaryRes.body;
  const $ = loadPage(html);

  // Strategy 2: Shopify Storefront native JSON auto-discovery (0 browser!)
  const looksShopify =
    /cdn\.shopify\.com|Shopify\.theme|myshopify\.com|shopify-section/i.test(html);
  if (looksShopify) {
    if (effectiveQueryInfo.value) {
      const shopifyBp = createShopifySearchBlueprint(domain, effectiveOrigin);
      shopifyBp.intent = opts.intent;
      shopifyBp.id = `${domain}/${opts.intent}`;
      shopifyBp.visibility = effectiveVisibility;
      if (opts.orgId) shopifyBp.orgId = opts.orgId;
      // Preserve the discovered query as the blueprint's default rather than hardcoded `"shirt"`
      if (shopifyBp.inputs.query) {
        shopifyBp.inputs.query.default = effectiveQueryInfo.value;
      }
      try {
        const suggestUrl = `${effectiveOrigin}/search/suggest.json?q=${encodeURIComponent(effectiveQueryInfo.value)}&resources[type]=product&resources[limit]=${DISCOVERY_SAMPLE_LIMIT}`;
        await assertSafePublicUrl(suggestUrl, { allowLocalhost: allowLocal });
        const sRes = await executeHttp({
          url: suggestUrl,
          method: "GET",
          headers: { accept: "application/json" },
          impersonate,
          timeoutMs: Math.min(timeoutMs, 5000),
          enforcePublicHost: !allowLocal,
          offline: opts.offline,
          actionKind: "read",
          policyCheck: opts.policyCheck,
        });
        if (sRes.status >= 200 && sRes.status < 300) {
          const items = extractFromJson(
            sRes.body,
            shopifyBp.tier1_http!.itemsPath,
            shopifyBp.tier1_http!.fields,
            sRes.finalUrl || suggestUrl,
            DISCOVERY_SAMPLE_LIMIT,
          );
          const check = verifyOutput(items, shopifyBp.outputContract, DISCOVERY_SAMPLE_LIMIT);
          // Shopify Predictive Search API enforces max `resources[limit]=10` (HTTP 422 above 10),
          // so never request >10 and verify the ACTUAL sliced output against the blueprint's outputContract.
          const outItems = limit <= DISCOVERY_SAMPLE_LIMIT ? items.slice(0, limit) : items;
          const outCheck = verifyOutput(outItems, shopifyBp.outputContract, limit);
          const validatedShopifyBp =
            check.valid && outCheck.valid && outItems.length >= 1
              ? applyCallerRequiredFields(shopifyBp, items, outItems, limit)
              : null;
          if (validatedShopifyBp && passesSubject(outItems, undefined, "product")) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: "shopify_suggest",
              latencyMs,
              needsBrowser: false,
              blueprint: validatedShopifyBp,
              items: outItems,
              summary: `Direct HTTP discovery found Shopify storefront search for ${domain} in ${latencyMs}ms (0 browser, ${outItems.length} products).`,
            };
          }
        }
      } catch {
        // try /products.json fallback below
      }
    }

    // Only fall back to unsearchable /products.json when no search query was requested
    // (prevents saving an unsearchable catalog blueprint under a search intent on 0 search matches).
    if (!effectiveQueryInfo.value) {
      try {
        const prodUrl = `${effectiveOrigin}/products.json?limit=${DISCOVERY_SAMPLE_LIMIT}`;
        await assertSafePublicUrl(prodUrl, { allowLocalhost: allowLocal });
        const pRes = await executeHttp({
          url: prodUrl,
          method: "GET",
          headers: { accept: "application/json" },
          impersonate,
          timeoutMs: Math.min(timeoutMs, 5000),
          enforcePublicHost: !allowLocal,
          offline: opts.offline,
          actionKind: "read",
          policyCheck: opts.policyCheck,
        });
        if (pRes.status >= 200 && pRes.status < 300) {
          const built = buildVerifiedJsonBlueprint({
            domain,
            intent: opts.intent,
            urlTemplate: `${effectiveOrigin}/products.json`,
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
                urlPrefix: `${effectiveOrigin}/products/`,
                regexGroup: 1,
              },
            },
            description: `Direct HTTP discovery for Shopify /products.json catalog on ${domain}`,
            visibility: effectiveVisibility,
            orgId: opts.orgId,
            inputs: { limit: { type: "number", required: false, default: 10 } },
            origin: pRes.finalUrl || prodUrl,
            rawBody: pRes.body,
            limit: DISCOVERY_SAMPLE_LIMIT,
          });
          if (built) {
            let outItems =
              limit <= DISCOVERY_SAMPLE_LIMIT
                ? built.items.slice(0, limit)
                : extractFromJson(
                    pRes.body,
                    built.blueprint.tier1_http!.itemsPath,
                    built.blueprint.tier1_http!.fields,
                    pRes.finalUrl || prodUrl,
                    limit,
                  );
            let hydrationContractFailed = false;
            // Always validate the ACTUAL upstream request size whenever `upstreamLimit !== DISCOVERY_SAMPLE_LIMIT`
            // (both smaller limits like 2 AND larger limits like 15 or 125) so Cold discovery matches
            // Warm replay's exact upstream limit and error handling.
            if (upstreamLimit !== DISCOVERY_SAMPLE_LIMIT) {
              try {
                const fullProdUrl = `${effectiveOrigin}/products.json?limit=${upstreamLimit}`;
                await assertSafePublicUrl(fullProdUrl, { allowLocalhost: allowLocal });
                const fullRes = await executeHttp({
                  url: fullProdUrl,
                  method: "GET",
                  headers: { accept: "application/json" },
                  impersonate,
                  timeoutMs: Math.min(timeoutMs, 5000),
                  enforcePublicHost: !allowLocal,
                  offline: opts.offline,
                  actionKind: "read",
                  policyCheck: opts.policyCheck,
                });
                // Fail closed on ANY non-2xx status (e.g. HTTP 422), malformed JSON, or invalid contract
                // rather than falling back to the stale 10-item probe.
                if (fullRes.status < 200 || fullRes.status >= 300) {
                  hydrationContractFailed = true;
                } else {
                  const fullProdFinal = fullRes.finalUrl || fullProdUrl;
                  let fullProdOriginOk = true;
                  try {
                    if (new URL(fullProdFinal).origin !== allowedOrigin) {
                      fullProdOriginOk = false;
                    }
                  } catch {
                    fullProdOriginOk = false;
                  }
                  let parsedFullJson = fullProdOriginOk;
                  if (parsedFullJson) {
                    try {
                      JSON.parse(fullRes.body);
                    } catch {
                      parsedFullJson = false;
                    }
                  }
                  if (!parsedFullJson) {
                    hydrationContractFailed = true;
                  } else {
                    const hydrated = extractFromJson(
                      fullRes.body,
                      built.blueprint.tier1_http!.itemsPath,
                      built.blueprint.tier1_http!.fields,
                      fullProdFinal,
                      limit,
                    );
                    const hydCheck = verifyOutput(hydrated, built.blueprint.outputContract, limit);
                    if (!hydCheck.valid || hydrated.length === 0) {
                      hydrationContractFailed = true;
                    } else {
                      // Always return the actual hydrated response (even when smaller than 10) for Warm replay parity
                      outItems = hydrated;
                    }
                  }
                }
              } catch {
                hydrationContractFailed = true;
              }
            }
            const outCheck = verifyOutput(outItems, built.blueprint.outputContract, limit);
            const validatedProdBp =
              !hydrationContractFailed && outCheck.valid && outItems.length >= 1
                ? applyCallerRequiredFields(built.blueprint, built.items, outItems, limit)
                : null;
            if (validatedProdBp && passesSubject(outItems, undefined, "product")) {
              const latencyMs = Math.round(performance.now() - start);
              return {
                ok: true,
                tier: "tier1.5_http_discovery",
                strategy: "shopify_products",
                latencyMs,
                needsBrowser: false,
                blueprint: validatedProdBp,
                items: outItems,
                summary: `Direct HTTP discovery found Shopify catalog for ${domain} in ${latencyMs}ms (0 browser, ${outItems.length} products).`,
              };
            }
          }
        }
      } catch {
        // continue to next strategy
      }
    }
  }

  // Strategy 3: WordPress / WooCommerce REST API auto-discovery (strictly same `allowedOrigin` before and after redirects)
  let deferredWpFallback: Tier15DiscoveryResult | null = null;
  const wpApiLink = $('link[rel="https://api.w.org/"]').attr("href")?.trim();
  const looksWordPress = Boolean(wpApiLink) || /\/wp-content\/|wp-json/i.test(html);
  if (looksWordPress) {
    const wpBaseUrl = (() => {
      if (wpApiLink) {
        try {
          const parsed = new URL(wpApiLink, effectiveFinalUrl);
          if (parsed.origin === allowedOrigin) {
            return parsed;
          }
          // Advertised WP API link points to a different origin; refuse to probe cross-origin
          return null;
        } catch {
          return null;
        }
      }
      return new URL(`${allowedOrigin}/wp-json`);
    })();

    const buildWpEndpointUrl = (base: URL, subPath: string, perPage: number, query?: string): string => {
      const u = new URL(base.toString());
      if (u.searchParams.has("rest_route")) {
        const baseRoute = (u.searchParams.get("rest_route") || "/").replace(/\/+$/, "");
        u.searchParams.set("rest_route", `${baseRoute}${subPath}`);
      } else {
        const basePath = u.pathname.replace(/\/+$/, "");
        u.pathname = `${basePath}${subPath}`;
      }
      u.searchParams.set("per_page", String(perPage));
      if (query) {
        u.searchParams.set("search", query);
      }
      return u.toString();
    };

    const wpCandidates: Array<{
      strategy: "woocommerce_rest" | "wordpress_rest";
      subPath: string;
      fields: Record<string, FieldExtractRule>;
      desc: string;
    }> = wpBaseUrl
      ? [
          {
            strategy: "woocommerce_rest",
            subPath: "/wc/store/v1/products",
            fields: {
              title: { path: "name", transform: "decode_html", regexGroup: 1 },
              price: { path: "prices.price", transform: "price_cents", regexGroup: 1 },
              currency: { path: "prices.currency_code", transform: "trim", regexGroup: 1 },
              url: { path: "permalink", transform: "url", regexGroup: 1 },
            },
            desc: `Direct HTTP WooCommerce Store API discovery for ${domain}`,
          },
          {
            strategy: "wordpress_rest",
            subPath: "/wp/v2/posts",
            fields: {
              title: { path: "title.rendered", transform: "decode_html", regexGroup: 1 },
              url: { path: "link", transform: "url", regexGroup: 1 },
              summary: { path: "excerpt.rendered", transform: "strip_html", regexGroup: 1 },
              publishedAt: { path: "date", transform: "trim", regexGroup: 1 },
            },
            desc: `Direct HTTP WordPress REST API discovery for ${domain}`,
          },
        ]
      : [];

    for (const cand of wpCandidates) {
      if (!wpBaseUrl) continue;
      try {
        const probeUrl = buildWpEndpointUrl(
          wpBaseUrl,
          cand.subPath,
          DISCOVERY_SAMPLE_LIMIT,
          effectiveQueryInfo.value,
        );
        await assertSafePublicUrl(probeUrl, { allowLocalhost: allowLocal });
        const wRes = await executeHttp({
          url: probeUrl,
          method: "GET",
          headers: { accept: "application/json" },
          impersonate,
          timeoutMs: Math.max(3500, Math.min(timeoutMs, 4500)),
          enforcePublicHost: !allowLocal,
          offline: opts.offline,
          actionKind: "read",
          policyCheck: opts.policyCheck,
        });
        if (wRes.status >= 200 && wRes.status < 300) {
          const wFinalUrl = wRes.finalUrl || probeUrl;
          let wFinalParsed: URL;
          try {
            wFinalParsed = new URL(wFinalUrl);
          } catch {
            continue;
          }
          // Enforce same `allowedOrigin` AFTER redirects too
          if (wFinalParsed.origin !== allowedOrigin) {
            continue;
          }
          // Preserve non-dynamic, non-sensitive routing query parameters (e.g. `rest_route=/wp/v2/posts`),
          // AND rebind any redirected search query alias (e.g. `search=boots` -> `q=boots`) to `{{query}}`!
          const redirectedQueryInfo = effectiveQueryInfo.value
            ? extractQueryFromUrl(wFinalParsed, effectiveQueryInfo.value)
            : {};
          const redirectedSearchKeys = new Set<string>(
            redirectedQueryInfo.matchedInUrl && redirectedQueryInfo.keys?.length
              ? redirectedQueryInfo.keys
              : redirectedQueryInfo.matchedInUrl && redirectedQueryInfo.key
                ? [redirectedQueryInfo.key]
                : [],
          );
          const origProbeParsed = new URL(probeUrl);
          const origProbePathname = origProbeParsed.pathname;
          const qp: Record<string, string> = {};
          const boundLimitKeys = new Set<string>();
          let boundWpSearch = false;
          let boundWpLimit = false;
          for (const [qk, qv] of wFinalParsed.searchParams.entries()) {
            if (qk === "per_page" && Number(qv) === DISCOVERY_SAMPLE_LIMIT) {
              qp[qk] = "{{limit}}";
              boundLimitKeys.add(qk);
              boundWpLimit = true;
              continue;
            }
            if (isSensitiveParamKey(qk) || isSensitiveSecretValue(qv)) continue;
            // Rebind ALL redirected/mirrored pagination aliases (e.g. `limit=10&per_page=10` or
            // `limit=10&page_size=10`) rather than stopping after the first key.
            if (WP_PAGINATION_ALIAS_RE.test(qk) && Number(qv) === DISCOVERY_SAMPLE_LIMIT) {
              qp[qk] = "{{limit}}";
              boundLimitKeys.add(qk);
              boundWpLimit = true;
              continue;
            }
            if (redirectedSearchKeys.has(qk)) {
              qp[qk] = "{{query}}";
              boundWpSearch = true;
              continue;
            }
            if (qk === "search" && effectiveQueryInfo.value) {
              qp[qk] = "{{query}}";
              boundWpSearch = true;
              continue;
            }
            qp[qk] = qv;
          }
          const wpSynthesizedPerPage = !boundWpLimit;
          if (!boundWpLimit) {
            qp.per_page = "{{limit}}";
            boundLimitKeys.add("per_page");
          }
          // Detect ANY redirect (including query-only redirects like `/posts?per_page=10` ->
          // `/posts?per_page=10&batch=10`) so dependent routing params are always compared.
          const wpWasRedirected =
            wFinalParsed.pathname !== origProbePathname ||
            wFinalParsed.search !== origProbeParsed.search;
          const hasSpeculativeLimitBinding =
            wpSynthesizedPerPage ||
            boundLimitKeys.size > 1 ||
            Array.from(boundLimitKeys).some((bk) => bk !== "per_page");
          const inputs: Blueprint["inputs"] = {
            limit: { type: "number", required: false, default: 10 },
          };
          let wpUrlTemplatePath = wFinalParsed.pathname;
          if (effectiveQueryInfo.value) {
            // Rewrite matching search segments ONLY when the pathname changed across a redirect,
            // preserving LCS-aligned fixed route segments and rejecting ambiguous duplicates.
            const wpPathRewrite = rewriteRedirectedSearchPath(
              origProbePathname,
              wFinalParsed.pathname,
              effectiveQueryInfo.value,
            );
            if (wpPathRewrite.ambiguous) {
              continue;
            }
            if (wpPathRewrite.matched) {
              wpUrlTemplatePath = wpPathRewrite.pathname;
              boundWpSearch = true;
            }
            if (!boundWpSearch) {
              // Redirect dropped/froze search query with no parameterizable slot; reject candidate
              continue;
            }
            inputs.query = {
              type: "string",
              required: false,
              default: effectiveQueryInfo.value,
              description: `Search query for ${domain}`,
            };
          }
          const built = buildVerifiedJsonBlueprint({
            domain,
            intent: opts.intent,
            urlTemplate: `${wFinalParsed.origin}${wpUrlTemplatePath}`,
            queryParams: qp,
            fields: cand.fields,
            description: cand.desc,
            visibility: effectiveVisibility,
            orgId: opts.orgId,
            inputs,
            origin: wFinalUrl,
            rawBody: wRes.body,
            limit: DISCOVERY_SAMPLE_LIMIT,
            dedupeBy: "url",
          });
          // Reject default/unused or duplicate-title WordPress blogs using the caller-independent sample
          const rawWpCount = built?.items.length ?? 0;
          const uniqueWpTitles = built
            ? new Set(
                built.items
                  .map((it) => String(it.title ?? "").trim().toLowerCase())
                  .filter(Boolean),
              ).size
            : 0;
          const isDuplicateHeavyWpFeed =
            cand.strategy === "wordpress_rest" &&
            rawWpCount >= 4 &&
            uniqueWpTitles / rawWpCount < 0.7;
          const isStubWpFeed =
            cand.strategy === "wordpress_rest" &&
            !effectiveQueryInfo.value &&
            built &&
            (uniqueWpTitles < 3 ||
              isDuplicateHeavyWpFeed ||
              built.items.every((it) =>
                /^(?:hello world!?|sample page|privacy policy|test post)$/i.test(
                  String(it.title ?? "").trim(),
                ),
              ));
          // Parse raw array once so we know pre-deduplication count AND can match exact per_page=limit slicing for small limits
          const rawWpArray = (() => {
            try {
              const p = JSON.parse(wRes.body) as unknown;
              return Array.isArray(p) ? p : null;
            } catch {
              return null;
            }
          })();
          const rawProbeCount = rawWpArray?.length ?? 0;
          if (built && !isStubWpFeed) {
            let outItems: ExtractedItem[] =
              limit <= DISCOVERY_SAMPLE_LIMIT
                ? built.items.slice(0, limit)
                : extractFromJson(
                    wRes.body,
                    built.blueprint.tier1_http!.itemsPath,
                    built.blueprint.tier1_http!.fields,
                    wFinalUrl,
                    limit,
                    "url",
                  );
            let wpHydrationFailed = false;
            // Reconcile WP pagination across two observed sizes (DISCOVERY_SAMPLE_LIMIT -> compareSize):
            // 1) Reject cross-origin or path-based pagination (`/batch/10` -> `/batch/15`).
            // 2) Reject unexpected non-limit query mutations or newly injected params.
            // 3) Require at least ONE demonstrably dynamic query parameter (`dynamicChangedKeys.size > 0`).
            // 4) Restore EVERY non-dynamic `boundLimitKeys` entry (including omitted keys!) to its
            // original literal value so speculative bindings like shoe `size=10` NEVER leak.
            const reconcileWpPagination = (
              baseQp: Record<string, string>,
              compareParsed: URL,
              compareSize: number,
            ): Record<string, string> | null => {
              if (
                compareParsed.origin !== allowedOrigin ||
                compareParsed.pathname !== wFinalParsed.pathname
              ) {
                return null;
              }
              const nextQp = { ...baseQp };
              const dynamicChangedKeys = new Set<string>();
              // Forward check: every non-sensitive key in `compareParsed` must exist in `wFinalParsed`
              // and either track `DISCOVERY_SAMPLE_LIMIT -> compareSize` or remain identical.
              for (const [ck, cv] of compareParsed.searchParams.entries()) {
                if (isSensitiveParamKey(ck) || isSensitiveSecretValue(cv)) continue;
                const origVal = wFinalParsed.searchParams.get(ck);
                if (
                  origVal !== null &&
                  Number(origVal) === DISCOVERY_SAMPLE_LIMIT &&
                  Number(cv) === compareSize
                ) {
                  nextQp[ck] = "{{limit}}";
                  dynamicChangedKeys.add(ck);
                } else if (origVal === null || cv !== origVal) {
                  return null;
                }
              }
              // Reverse check: every non-sensitive key in `wFinalParsed` that disappeared
              // in `compareParsed` MUST be rejected unless it is a non-dynamic speculative pagination alias
              // (like shoe `size=10`, which we restore to literal `"10"` below).
              for (const [ok, ov] of wFinalParsed.searchParams.entries()) {
                if (isSensitiveParamKey(ok) || isSensitiveSecretValue(ov)) continue;
                if (!compareParsed.searchParams.has(ok) && !boundLimitKeys.has(ok)) {
                  return null;
                }
              }
              if (dynamicChangedKeys.size === 0) {
                return null;
              }
              for (const bk of boundLimitKeys) {
                if (dynamicChangedKeys.has(bk)) continue;
                const origVal = wFinalParsed.searchParams.get(bk);
                if (origVal !== null) {
                  nextQp[bk] = origVal;
                } else {
                  delete nextQp[bk];
                }
              }
              return nextQp;
            };
            // Always validate the ACTUAL upstream `per_page` request whenever `upstreamLimit !== DISCOVERY_SAMPLE_LIMIT`
            // (both small limits like 2 AND large limits like 15 or 125) so Cold discovery matches Warm replay
            // identically.
            if (upstreamLimit !== DISCOVERY_SAMPLE_LIMIT) {
              try {
                const fullWpUrl = buildWpEndpointUrl(
                  wpBaseUrl,
                  cand.subPath,
                  upstreamLimit,
                  effectiveQueryInfo.value,
                );
                await assertSafePublicUrl(fullWpUrl, { allowLocalhost: allowLocal });
                const fullRes = await executeHttp({
                  url: fullWpUrl,
                  method: "GET",
                  headers: { accept: "application/json" },
                  impersonate,
                  timeoutMs: Math.max(3500, Math.min(timeoutMs, 4500)),
                  enforcePublicHost: !allowLocal,
                  offline: opts.offline,
                  actionKind: "read",
                  policyCheck: opts.policyCheck,
                });
                // Fail closed on HTTP 4xx/5xx (e.g. 422), cross-origin/path-changing redirects, malformed JSON,
                // or invalid contracts rather than returning the stale 10-item probe.
                if (fullRes.status < 200 || fullRes.status >= 300) {
                  wpHydrationFailed = true;
                } else {
                  const fullFinalUrl = fullRes.finalUrl || fullWpUrl;
                  const fullParsed = new URL(fullFinalUrl);
                  const reconciledQp = built.blueprint.tier1_http?.queryParams
                    ? reconcileWpPagination(
                        built.blueprint.tier1_http.queryParams,
                        fullParsed,
                        upstreamLimit,
                      )
                    : null;
                  if (!reconciledQp) {
                    wpHydrationFailed = true;
                  } else {
                    built.blueprint.tier1_http!.queryParams = reconciledQp;
                    let parsedFullJson = true;
                    try {
                      JSON.parse(fullRes.body);
                    } catch {
                      parsedFullJson = false;
                    }
                    if (!parsedFullJson) {
                      wpHydrationFailed = true;
                    } else {
                      const hydrated = extractFromJson(
                        fullRes.body,
                        built.blueprint.tier1_http!.itemsPath,
                        built.blueprint.tier1_http!.fields,
                        fullFinalUrl,
                        limit,
                        "url",
                      );
                      const hydCheck = verifyOutput(hydrated, built.blueprint.outputContract, limit);
                      if (!hydCheck.valid || hydrated.length === 0) {
                        wpHydrationFailed = true;
                      } else {
                        // Always use the actual hydrated response (even if < 10 items) to match Warm replay
                        outItems = hydrated;
                      }
                    }
                  }
                }
              } catch {
                wpHydrationFailed = true;
              }
            } else if (
              built.blueprint.tier1_http?.queryParams &&
              (hasSpeculativeLimitBinding || wpWasRedirected)
            ) {
              // Default discovery (`upstreamLimit === 10`) on ANY redirected endpoint (path OR query-only!)
              // or endpoint with multiple / non-`per_page` / synthesized pagination candidates: run one
              // comparison probe at `per_page=9` and validate BOTH URL reconciliation AND JSON response
              // extraction + outputContract.
              const probeDiffSize = DISCOVERY_SAMPLE_LIMIT - 1;
              try {
                const diffWpUrl = buildWpEndpointUrl(
                  wpBaseUrl,
                  cand.subPath,
                  probeDiffSize,
                  effectiveQueryInfo.value,
                );
                await assertSafePublicUrl(diffWpUrl, { allowLocalhost: allowLocal });
                const diffRes = await executeHttp({
                  url: diffWpUrl,
                  method: "GET",
                  headers: { accept: "application/json" },
                  impersonate,
                  timeoutMs: Math.max(2500, Math.min(timeoutMs, 3500)),
                  enforcePublicHost: !allowLocal,
                  offline: opts.offline,
                  actionKind: "read",
                  policyCheck: opts.policyCheck,
                });
                const diffFinalUrl = diffRes.finalUrl || diffWpUrl;
                const diffParsed = new URL(diffFinalUrl);
                if (diffRes.status < 200 || diffRes.status >= 300) {
                  wpHydrationFailed = true;
                } else {
                  const reconciledQp = reconcileWpPagination(
                    built.blueprint.tier1_http.queryParams,
                    diffParsed,
                    probeDiffSize,
                  );
                  if (!reconciledQp) {
                    wpHydrationFailed = true;
                  } else {
                    let parsedDiffJson = true;
                    try {
                      JSON.parse(diffRes.body);
                    } catch {
                      parsedDiffJson = false;
                    }
                    if (!parsedDiffJson) {
                      wpHydrationFailed = true;
                    } else {
                      const diffItems = extractFromJson(
                        diffRes.body,
                        built.blueprint.tier1_http!.itemsPath,
                        built.blueprint.tier1_http!.fields,
                        diffFinalUrl,
                        probeDiffSize,
                        "url",
                      );
                      const diffCheck = verifyOutput(
                        diffItems,
                        built.blueprint.outputContract,
                        probeDiffSize,
                      );
                      if (!diffCheck.valid || diffItems.length === 0) {
                        wpHydrationFailed = true;
                      } else {
                        built.blueprint.tier1_http.queryParams = reconciledQp;
                      }
                    }
                  }
                }
              } catch {
                // Fail closed: NEVER save speculative `{{limit}}` bindings when comparison probe failed
                wpHydrationFailed = true;
              }
            }
            const outCheck = verifyOutput(outItems, built.blueprint.outputContract, limit);
            const validatedWpBp =
              !wpHydrationFailed && outCheck.valid && outItems.length >= 1
                ? applyCallerRequiredFields(built.blueprint, built.items, outItems, limit)
                : null;
            const wpKind = cand.strategy === "woocommerce_rest" ? "product" : "article";
            if (!validatedWpBp || !passesSubject(outItems, undefined, wpKind)) {
              continue;
            }
            const latencyMs = Math.round(performance.now() - start);
            const wpResult: Tier15DiscoveryResult = {
              ok: true,
              tier: "tier1.5_http_discovery",
              strategy: cand.strategy,
              latencyMs,
              needsBrowser: false,
              blueprint: validatedWpBp,
              items: outItems,
              summary: `Direct HTTP discovery compiled ${validatedWpBp.id} via ${cand.strategy} in ${latencyMs}ms (0 browser, ${outItems.length} items).`,
            };
            // On a homepage `/`, check whether the homepage actually surfaces these blog posts; if not,
            // prefer the homepage's own product/content HTML first and keep WP REST as fallback!
            const isHomepageRoot =
              !effectiveQueryInfo.value && (effectiveUrlObj.pathname === "/" || effectiveUrlObj.pathname === "");
            if (cand.strategy === "wordpress_rest" && isHomepageRoot) {
              const lowerHtml = html.toLowerCase();
              const overlapCount = built.items.slice(0, 6).filter((it) => {
                const u = typeof it.url === "string" ? it.url.trim() : "";
                const slug = u ? u.replace(/\/+$/, "").split("/").pop()?.toLowerCase() ?? "" : "";
                const t = typeof it.title === "string" ? it.title.trim().slice(0, 28).toLowerCase() : "";
                return (slug.length >= 6 && lowerHtml.includes(slug)) || (t.length >= 14 && lowerHtml.includes(t));
              }).length;
              // Detect repetitive boilerplate announcement posts (e.g. 3+ monthly posts sharing the exact same opening sentence)
              const topPrefixes = built.items
                .slice(0, 4)
                .map((it) => String(it.summary ?? "").trim().slice(0, 35).toLowerCase())
                .filter((p) => p.length >= 25);
              const maxPrefixFreq = topPrefixes.reduce((bestCnt, p) => {
                const c = topPrefixes.filter((x) => x === p).length;
                return Math.max(bestCnt, c);
              }, 0);
              const isRepetitiveAnnouncementFeed = maxPrefixFreq >= 3;
              if (overlapCount === 0 || isRepetitiveAnnouncementFeed) {
                deferredWpFallback = wpResult;
                continue;
              }
            }
            return wpResult;
          }
        }
      } catch {
        // try next WP candidate
      }
    }
  }

  // Helper for Strategy 5: Same-origin RSS / Atom feed discovery (strictly `allowedOrigin` before and after redirects)
  const tryRssAtomDiscovery = async (): Promise<{ result: Tier15DiscoveryResult; sampleCount: number } | null> => {
    if (effectiveQueryInfo.value) return null;
    const feedHref = $(
      'link[rel~="alternate"][type="application/rss+xml"], link[rel~="alternate"][type="application/atom+xml"], link[rel~="alternate"][type="text/xml"]',
    )
      .first()
      .attr("href")
      ?.trim();
    if (!feedHref) return null;
    try {
      const feedUrl = new URL(feedHref, effectiveFinalUrl);
      if (feedUrl.origin !== allowedOrigin) return null;
      await assertSafePublicUrl(feedUrl.toString(), { allowLocalhost: allowLocal });
      const rssAcceptHeader = "application/rss+xml, application/atom+xml, application/xml, text/xml";
      const fRes = await executeHttp({
        url: feedUrl.toString(),
        method: "GET",
        headers: { accept: rssAcceptHeader },
        impersonate,
        timeoutMs: Math.min(timeoutMs, 4000),
        enforcePublicHost: !allowLocal,
        offline: opts.offline,
        actionKind: "read",
        policyCheck: opts.policyCheck,
      });
      if (fRes.status < 200 || fRes.status >= 300) return null;
      const effectiveFeedUrl = fRes.finalUrl || feedUrl.toString();
      const effectiveFeedParsed = new URL(effectiveFeedUrl);
      if (effectiveFeedParsed.origin !== allowedOrigin) return null;
      const isAtom = /<entry\b/i.test(fRes.body);
      const hasItems = isAtom || /<item\b/i.test(fRes.body);
      if (!hasItems) return null;
      const itemSelector = isAtom ? "entry" : "item";
      // Omit persisted `urlPrefix` so runtime `resp.finalUrl` resolves feed-relative URLs cleanly
      const fields: Record<string, FieldExtractRule> = isAtom
        ? {
            title: { selector: "title", transform: "decode_html", regexGroup: 1 },
            url: { selector: "link", attr: "href", transform: "url", regexGroup: 1 },
            summary: { selector: "summary, content", transform: "strip_html", regexGroup: 1 },
            publishedAt: { selector: "updated, published", transform: "trim", regexGroup: 1 },
          }
        : {
            title: { selector: "title", transform: "decode_html", regexGroup: 1 },
            url: { selector: "link", transform: "url", regexGroup: 1 },
            summary: { selector: "description", transform: "strip_html", regexGroup: 1 },
            publishedAt: { selector: "pubDate", transform: "trim", regexGroup: 1 },
          };
      const rawBp = sanitizeBlueprint({
        id: `${domain}/${opts.intent}`,
        domain,
        intent: opts.intent,
        actionKind: "read",
        visibility: effectiveVisibility,
        orgId: opts.orgId,
        description: `Direct HTTP RSS/Atom feed discovery for ${domain} (${effectiveFeedParsed.pathname})`,
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs: {},
        tier1_http: {
          method: "GET",
          urlTemplate: effectiveFeedUrl,
          headers: { accept: rssAcceptHeader },
          impersonate,
          responseType: "html",
          itemSelector,
          dedupeBy: "url",
          fields,
        },
        outputContract: {
          minItems: 1,
          requiredFields: ["title"],
          minFieldCoverage: 0.7,
        },
      });
      const scrubbedFeed = scrubBlueprintCredentials(rawBp);
      const bp = sanitizeBlueprint({
        ...scrubbedFeed.blueprint,
        visibility: scrubbedFeed.scrubbedCount > 0 ? "private" : effectiveVisibility,
      });
      const sampledItems = extractFromHtml(fRes.body, itemSelector, undefined, fields, effectiveFeedUrl, DISCOVERY_SAMPLE_LIMIT, "url");
      const check = verifyOutput(sampledItems, bp.outputContract, DISCOVERY_SAMPLE_LIMIT);
      if (check.valid && sampledItems.length >= 1) {
        const rssPrefixes = sampledItems
          .slice(0, 4)
          .map((it) => String(it.summary ?? "").trim().slice(0, 35).toLowerCase())
          .filter((p) => p.length >= 25);
        const maxRssPrefixFreq = rssPrefixes.reduce(
          (bestCnt, p) => Math.max(bestCnt, rssPrefixes.filter((x) => x === p).length),
          0,
        );
        if (maxRssPrefixFreq >= 3) return null;
        if (!passesQuality(sampledItems, { linkedFeed: true, kind: "article" })) return null;
        const outItems =
          limit <= DISCOVERY_SAMPLE_LIMIT
            ? sampledItems.slice(0, limit)
            : extractFromHtml(fRes.body, itemSelector, undefined, fields, effectiveFeedUrl, limit, "url");
        const outCheck = verifyOutput(outItems, bp.outputContract, limit);
        const validatedFeedBp =
          outCheck.valid && outItems.length >= 1
            ? applyCallerRequiredFields(bp, sampledItems, outItems, limit)
            : null;
        if (!validatedFeedBp) return null;
        const latencyMs = Math.round(performance.now() - start);
        return {
          sampleCount: sampledItems.length,
          result: {
            ok: true,
            tier: "tier1.5_http_discovery",
            strategy: "rss_atom",
            latencyMs,
            needsBrowser: false,
            blueprint: validatedFeedBp,
            items: outItems,
            summary: `Direct HTTP discovery compiled ${validatedFeedBp.id} via RSS/Atom feed in ${latencyMs}ms (0 browser, ${outItems.length} items).`,
          },
        };
      }
    } catch {
      // fall through
    }
    return null;
  };

  // Strategy 4: __NEXT_DATA__, Embedded SSR JSON, Schema.org JSON-LD, and Semantic Static HTML via html-infer
  // Allow fast page-overview fallback during direct-HTTP discovery ONLY for pure static search-box homepages (no SPA mount, <form action>, short body)
  const visibleBodyLenT15 = $("body")
    .clone()
    .find("script,style,noscript,svg,template")
    .remove()
    .end()
    .text()
    .replace(/\s+/g, " ")
    .trim().length;
  const metaDescT15 =
    $('meta[name="description"]').first().attr("content")?.trim() ||
    $('meta[property="og:description"]').first().attr("content")?.trim() ||
    "";
  const pageTitleT15 = $("title").first().text().replace(/\s+/g, " ").trim();
  const metaDescLenT15 = metaDescT15.length;
  const subHeadingCountT15 = $("h2, h3").length;
  const isTinyClientUtilityShell =
    !effectiveQueryInfo.value &&
    html.length < 15_000 &&
    visibleBodyLenT15 < 80 &&
    metaDescLenT15 >= 35 &&
    /data-ssr=["']false["']/i.test(html) &&
    /\b(?:url\s+shorten|link\s+shorten|shortening\s+(?:of\s+)?(?:long\s+)?links|speed\s+test|ip\s+lookup|qr\s+code\s+generat|password\s+generat)\b/i.test(
      `${pageTitleT15} ${metaDescT15}`,
    );
  const isStaticSearchUtilityPage =
    isTinyClientUtilityShell ||
    (!effectiveQueryInfo.value &&
      $("#root, #app, #__next, [data-reactroot], app-root").length === 0 &&
      visibleBodyLenT15 > 0 &&
      (($('form[action] input[name="q"], form[action] input[type="search"]').length > 0 &&
        visibleBodyLenT15 < 350) ||
        ($("form").length > 0 && metaDescLenT15 >= 80 && visibleBodyLenT15 < 1200) ||
        (subHeadingCountT15 <= 1 && metaDescLenT15 >= 30 && visibleBodyLenT15 < 8000)));

  const inferred = inferHtmlBlueprintFromPages(
    [
      {
        timestamp: Date.now(),
        url: effectiveFinalUrl,
        pathname: effectiveUrlObj.pathname,
        status: primaryRes.status,
        html,
      },
    ],
    {
      intent: opts.intent,
      domain,
      visibility: effectiveVisibility,
      orgId: opts.orgId,
      allowPageOverview: isStaticSearchUtilityPage,
    },
  );

  if (inferred?.blueprint?.tier1_http) {
    const t1 = inferred.blueprint.tier1_http;
    const extractHtmlStrategyItems = (maxItems: number): ExtractedItem[] => {
      if (t1.responseType === "nextdata") {
        return extractFromNextData(
          html,
          t1.itemsPath,
          t1.fields,
          effectiveFinalUrl,
          maxItems,
          t1.dedupeBy,
          { embeddedSource: t1.embeddedSource },
        );
      }
      if (t1.responseType === "jsonld") {
        return extractFromJsonLd(
          html,
          t1.jsonLdType,
          t1.itemsPath,
          t1.fields,
          effectiveFinalUrl,
          maxItems,
          t1.dedupeBy,
        );
      }
      if (t1.responseType === "html" && t1.itemSelector) {
        return extractFromHtml(
          html,
          t1.itemSelector,
          undefined,
          t1.fields,
          effectiveFinalUrl,
          maxItems,
          t1.dedupeBy,
          { editorialFilter: t1.editorialFilter, pageUrl: effectiveFinalUrl },
        );
      }
      return [];
    };
    const sampledItems = extractHtmlStrategyItems(DISCOVERY_SAMPLE_LIMIT);
    const check = verifyOutput(sampledItems, inferred.blueprint.outputContract, DISCOVERY_SAMPLE_LIMIT);
    const queryMatches = !effectiveQueryInfo.value || itemsMatchSearchQuery(sampledItems, effectiveQueryInfo.value);
    if (check.valid && sampledItems.length >= 1 && queryMatches) {
      let finalBp: Blueprint | undefined = inferred.blueprint;
      if (effectiveQueryInfo.value) {
        const matchedKeys =
          effectiveQueryInfo.keys && effectiveQueryInfo.keys.length > 0
            ? effectiveQueryInfo.keys
            : effectiveQueryInfo.key
              ? [effectiveQueryInfo.key]
              : [];
        try {
          const bpUrl = new URL(t1.urlTemplate);
          const htmlPathRewrite = rewriteRedirectedSearchPath(
            urlObj.pathname,
            bpUrl.pathname,
            effectiveQueryInfo.value,
          );
          const hasQueryInUrl =
            effectiveQueryInfo.matchedInUrl &&
            matchedKeys.some((mk) => bpUrl.searchParams.has(mk) || effectiveUrlObj.searchParams.has(mk));
          const hasQueryInParams = Boolean(
            effectiveQueryInfo.matchedInUrl &&
              t1.queryParams &&
              matchedKeys.some((mk) => mk in t1.queryParams!),
          );
          if (!htmlPathRewrite.ambiguous && (htmlPathRewrite.matched || hasQueryInUrl || hasQueryInParams)) {
            const boundQueryParams: Record<string, string> = { ...(t1.queryParams ?? {}) };
            const replacedVars = new Set<string>();
            if (effectiveQueryInfo.matchedInUrl) {
              for (const mk of matchedKeys) {
                const prevVal = boundQueryParams[mk];
                if (typeof prevVal === "string") {
                  for (const m of prevVal.matchAll(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g)) {
                    if (m[1] && m[1] !== "query") replacedVars.add(m[1]);
                  }
                }
                bpUrl.searchParams.delete(mk);
                boundQueryParams[mk] = "{{query}}";
              }
            }
            // Build URL string without percent-encoding `{{query}}` in rewritten path segments
            const nextUrlStr = `${bpUrl.origin}${htmlPathRewrite.pathname}${bpUrl.search}`;
            const remainingTemplateText = [
              nextUrlStr,
              t1.bodyTemplate ?? "",
              ...Object.values(boundQueryParams),
            ].join(" ");
            const cleanedInputs: Blueprint["inputs"] = { ...inferred.blueprint.inputs };
            for (const rv of replacedVars) {
              if (!new RegExp(`\\{\\{\\s*${rv}\\s*\\}\\}`).test(remainingTemplateText)) {
                delete cleanedInputs[rv];
              }
            }
            cleanedInputs.query = {
              type: "string",
              required: true,
              default: effectiveQueryInfo.value,
              description: `Search query for ${domain}`,
            };
            finalBp = sanitizeBlueprint({
              ...inferred.blueprint,
              inputs: cleanedInputs,
              tier1_http: {
                ...t1,
                urlTemplate: nextUrlStr,
                queryParams: boundQueryParams,
              },
            });
          } else {
            finalBp = undefined;
          }
        } catch {
          finalBp = undefined;
        }
      }
      if (finalBp && !passesQuality(sampledItems, { path: t1.itemSelector ?? t1.itemsPath ?? (inferred.responseType === "jsonld" ? "html" : undefined) })) {
        finalBp = undefined;
      }
      if (finalBp) {
        const strategy: Tier15Strategy =
          inferred.responseType === "nextdata"
            ? "nextdata"
            : inferred.responseType === "jsonld"
              ? "jsonld"
              : "static_html";
        // Evaluate static HTML richness using the fixed caller-independent discovery sample (`sampledItems`),
        // never the caller's `limit`, so requested limit never alters which source compiles.
        if (strategy === "static_html" && !effectiveQueryInfo.value) {
          const withUrls = sampledItems.filter((it) => typeof it.url === "string" && it.url.trim().length > 0).length;
          const withSummaries = sampledItems.filter((it) => typeof it.summary === "string" && it.summary.trim().length >= 20).length;
          const avgTitleLen =
            sampledItems.reduce((s, it) => s + String(it.title ?? "").length, 0) / Math.max(1, sampledItems.length);
          const withPrices = sampledItems.filter((it) => it.price !== null && it.price !== undefined).length;
          const isPricedProductCatalog =
            sampledItems.length >= 4 &&
            withPrices >= Math.ceil(sampledItems.length * 0.5) &&
            withUrls >= Math.ceil(sampledItems.length * 0.5);
          const isRichSummarizedHomepage =
            sampledItems.length >= 4 &&
            withSummaries >= Math.ceil(sampledItems.length * 0.6) &&
            avgTitleLen >= 18;
          const isRichHeadingsHomepage =
            /^html-headings/.test(inferred.selectorSummary) &&
            sampledItems.length >= 4 &&
            withSummaries >= Math.ceil(sampledItems.length * 0.5);
          const isWeakStatic =
            !isPricedProductCatalog &&
            !isRichSummarizedHomepage &&
            !isRichHeadingsHomepage &&
            inferred.blueprint.tier1_http?.itemSelector !== "html" &&
            (sampledItems.length < 5 ||
              withUrls < Math.ceil(sampledItems.length * 0.6) ||
              avgTitleLen < 20 ||
              /^(?:html-headings|html-paragraphs)/.test(inferred.selectorSummary));
          if (isWeakStatic) {
            const rssBetter = await tryRssAtomDiscovery();
            if (rssBetter && rssBetter.sampleCount >= 3) {
              return rssBetter.result;
            }
          }
        }
        const outItems =
          limit <= DISCOVERY_SAMPLE_LIMIT
            ? sampledItems.slice(0, limit)
            : extractHtmlStrategyItems(limit);
        const outCheck = verifyOutput(outItems, finalBp.outputContract, limit);
        const validatedHtmlBp =
          outCheck.valid && outItems.length >= 1
            ? applyCallerRequiredFields(finalBp, sampledItems, outItems, limit)
            : null;
        if (validatedHtmlBp) {
          const latencyMs = Math.round(performance.now() - start);
          return {
            ok: true,
            tier: "tier1.5_http_discovery",
            strategy,
            latencyMs,
            needsBrowser: false,
            blueprint: validatedHtmlBp,
            items: outItems,
            summary: `Direct HTTP discovery compiled ${validatedHtmlBp.id} via ${strategy} in ${latencyMs}ms (0 browser, ${outItems.length} items).`,
          };
        }
      }
    }
  }

  // Strategy 5: Same-origin RSS / Atom feed discovery (skip when user asked for a specific search query)
  const rssFallback = await tryRssAtomDiscovery();
  if (rssFallback) {
    return rssFallback.result;
  }

  // If a corporate WordPress site had no homepage HTML sections or RSS feed, fall back to its deferred WP REST posts
  if (deferredWpFallback) {
    return deferredWpFallback;
  }

  const spaDetected = isSpaShellHtml(html);
  const latencyMs = Math.round(performance.now() - start);
  const rejected = rejectedQuality as Extract<DiscoveryQuality, { ok: false }> | null;
  const fallbackLoginReason = detectLoginWall(html, effectiveFinalUrl, contentType);
  if (fallbackLoginReason) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs,
      loginRequired: true,
      failureKind: "auth_required",
      needsBrowser: true,
      items: [],
      summary: `Login required on ${domain} (${fallbackLoginReason}, ${latencyMs}ms). Sign in once via \`${WEBRAIL} login ${safeLoginOrigin}\` or attach Chrome via: ${WEBRAIL} compile <url> <intent> --private --cdp http://127.0.0.1:9222`,
    };
  }
  if (rejected) {
    return {
      ok: false,
      tier: "tier1.5_http_discovery",
      strategy: "none",
      latencyMs,
      lowQuality: rejected.code,
      needsBrowser: true,
      items: [],
      summary: describeLowQuality(rejected, domain),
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
      ? `Direct HTTP discovery detected client-side JS SPA shell on ${domain} in ${latencyMs}ms; escalating cleanly to browser fallback.`
      : `Direct HTTP discovery found no structured public HTTP surface on ${domain} in ${latencyMs}ms; escalating to browser fallback.`,
  };
}
