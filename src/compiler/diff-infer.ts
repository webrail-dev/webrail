import * as cheerio from "cheerio";
import {
  isSensitiveParamKey,
  isSensitiveSecretValue,
  type FieldExtractRule,
  type PreFlightStep,
} from "../schema/blueprint.js";

export interface ObservedRequestSample {
  method: "GET" | "POST";
  url: string;
  body?: string;
}

export interface DiffInferenceResult {
  urlTemplate: string;
  queryParams: Record<string, string>;
  bodyTemplate?: string;
  inferredParams: string[];
  inferredSampleValues?: Record<string, string>;
  inferredOriginalKeys?: Record<string, string>;
}

export const SAFE_RECORDED_DEFAULT_KEY_RE =
  /^(?:q|query|search|keyword|term|s|category|sort|filter|resource_types|lang|locale)$/i;

const UUID_DEFAULT_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isSafeRecordedDefaultValue(rawVal: string): boolean {
  const val = rawVal.trim();
  if (val.length < 1 || val.length > 40) return false;
  if (val.includes("@")) return false;
  if (!/^[a-zA-Z0-9 _.-]+$/.test(val)) return false;
  if (/^\d+$/.test(val)) return false;
  if (/\d{3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}/.test(val)) return false;
  if (/^\+?\d[\d\s().-]{6,}\d$/.test(val)) return false;
  if (UUID_DEFAULT_RE.test(val)) return false;
  if (
    val.length >= 10 &&
    /[0-9]/.test(val) &&
    /[a-z]/.test(val) &&
    /[A-Z]/.test(val) &&
    !/\s/.test(val)
  ) {
    return false;
  }
  return true;
}

export function resolveSafeRecordedDefault(opts: {
  paramName: string;
  origKey?: string;
  sampleVal: string;
  recordedVal?: string;
  hasExplicitSampleQuery?: boolean;
}): { isSecret: boolean; defaultValue?: string } {
  const origKey = opts.origKey ?? opts.paramName;
  const isSecret =
    isSensitiveParamKey(opts.paramName) ||
    isSensitiveParamKey(origKey) ||
    isSensitiveSecretValue(opts.sampleVal) ||
    (opts.recordedVal ? isSensitiveSecretValue(opts.recordedVal) : false);
  if (isSecret) {
    return { isSecret: true };
  }
  const keyAllowed =
    SAFE_RECORDED_DEFAULT_KEY_RE.test(origKey) || Boolean(opts.hasExplicitSampleQuery);
  if (keyAllowed && isSafeRecordedDefaultValue(opts.sampleVal)) {
    return { isSecret: false, defaultValue: opts.sampleVal };
  }
  return { isSecret: false, defaultValue: "sample" };
}

/**
 * Compiler v3: 2-Query Automatic Diffing.
 * Compares two live requests captured with different user inputs (e.g. "wallet" vs "backpack")
 * to deterministically pinpoint dynamic URL segments, query parameters, and JSON body fields.
 */
export function inferDynamicParameters(
  sampleA: ObservedRequestSample,
  sampleB: ObservedRequestSample,
  primaryParamName = "query",
): DiffInferenceResult {
  const urlA = new URL(sampleA.url);
  const urlB = new URL(sampleB.url);
  const inferredParams = new Set<string>();
  const inferredSampleValues: Record<string, string> = {};
  const inferredOriginalKeys: Record<string, string> = {};

  // 1) Diff URL path segments
  const segsA = urlA.pathname.split("/");
  const segsB = urlB.pathname.split("/");
  let pathParamIndex = 0;
  const templateSegs = segsA.map((seg, idx) => {
    if (idx < segsB.length && seg !== segsB[idx] && seg.length > 0 && segsB[idx].length > 0) {
      const paramName = pathParamIndex === 0 ? primaryParamName : `param${pathParamIndex + 1}`;
      pathParamIndex++;
      inferredParams.add(paramName);
      if (!(paramName in inferredSampleValues)) inferredSampleValues[paramName] = seg;
      if (!(paramName in inferredOriginalKeys)) inferredOriginalKeys[paramName] = "path";
      return `{{${paramName}}}`;
    }
    return seg;
  });
  const urlTemplate = `${urlA.origin}${templateSegs.join("/")}`;

  // 2) Diff query parameters
  const queryParams: Record<string, string> = {};
  let queryParamIndex = inferredParams.size;
  for (const [k, vA] of urlA.searchParams.entries()) {
    const vB = urlB.searchParams.get(k);
    if (vB !== null && vA !== vB) {
      const paramName =
        queryParamIndex === 0 ? primaryParamName : k.replace(/[^a-zA-Z0-9_]/g, "_") || `param${queryParamIndex + 1}`;
      queryParamIndex++;
      inferredParams.add(paramName);
      if (!(paramName in inferredSampleValues)) inferredSampleValues[paramName] = vA;
      if (!(paramName in inferredOriginalKeys)) inferredOriginalKeys[paramName] = k;
      queryParams[k] = `{{${paramName}}}`;
    } else {
      queryParams[k] = vA;
    }
  }

  // 3) Diff JSON POST body recursively (if both samples carry JSON)
  let bodyTemplate = sampleA.body;
  if (sampleA.body && sampleB.body) {
    try {
      const objA = JSON.parse(sampleA.body) as unknown;
      const objB = JSON.parse(sampleB.body) as unknown;
      let bodyDiffIdx = inferredParams.size;

      const diffNode = (a: unknown, b: unknown, keyHint: string): unknown => {
        if (
          (typeof a === "string" || typeof a === "number") &&
          typeof b === typeof a &&
          a !== b
        ) {
          const pName =
            bodyDiffIdx === 0
              ? primaryParamName
              : keyHint.replace(/[^a-zA-Z0-9_]/g, "_") || `param${bodyDiffIdx + 1}`;
          bodyDiffIdx++;
          inferredParams.add(pName);
          if (!(pName in inferredSampleValues)) inferredSampleValues[pName] = String(a);
          if (!(pName in inferredOriginalKeys)) inferredOriginalKeys[pName] = keyHint || "body";
          return `{{${pName}}}`;
        }
        if (Array.isArray(a) && Array.isArray(b)) {
          return a.map((item, idx) =>
            idx < b.length ? diffNode(item, b[idx], keyHint) : item,
          );
        }
        if (a && b && typeof a === "object" && typeof b === "object") {
          const out: Record<string, unknown> = {};
          const recA = a as Record<string, unknown>;
          const recB = b as Record<string, unknown>;
          for (const [k, val] of Object.entries(recA)) {
            out[k] = k in recB ? diffNode(val, recB[k], k) : val;
          }
          return out;
        }
        return a;
      };

      const templated = diffNode(objA, objB, "");
      bodyTemplate = JSON.stringify(templated);
    } catch {
      // Non-JSON body: keep sampleA verbatim
    }
  }

  return {
    urlTemplate,
    queryParams,
    ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
    inferredParams: Array.from(inferredParams),
    inferredSampleValues,
    inferredOriginalKeys,
  };
}

const CANONICAL_FIELD_ALIASES: Record<
  string,
  { canonical: string; transform: FieldExtractRule["transform"] }
> = {
  title: { canonical: "title", transform: "trim" },
  name: { canonical: "title", transform: "trim" },
  product_name: { canonical: "title", transform: "trim" },
  producttitle: { canonical: "title", transform: "trim" },
  itemtitle: { canonical: "title", transform: "trim" },
  headline: { canonical: "title", transform: "trim" },
  content: { canonical: "title", transform: "trim" },
  subject: { canonical: "title", transform: "trim" },
  summary: { canonical: "title", transform: "trim" },
  task: { canonical: "title", transform: "trim" },
  label: { canonical: "title", transform: "trim" },
  text: { canonical: "title", transform: "trim" },
  message: { canonical: "title", transform: "trim" },
  price: { canonical: "price", transform: "price" },
  amount: { canonical: "price", transform: "price" },
  sale_price: { canonical: "price", transform: "price" },
  cost: { canonical: "price", transform: "price" },
  url: { canonical: "url", transform: "url" },
  link: { canonical: "url", transform: "url" },
  href: { canonical: "url", transform: "url" },
  permalink: { canonical: "url", transform: "url" },
  available: { canonical: "available", transform: "boolean" },
  in_stock: { canonical: "available", transform: "boolean" },
  instock: { canonical: "available", transform: "boolean" },
  vendor: { canonical: "vendor", transform: "trim" },
  brand: { canonical: "vendor", transform: "trim" },
  location: { canonical: "location", transform: "trim" },
  department: { canonical: "department", transform: "trim" },
  description: { canonical: "summary", transform: "trim" },
  body: { canonical: "summary", transform: "trim" },
  status: { canonical: "status", transform: "trim" },
  state: { canonical: "status", transform: "trim" },
};

const NON_TITLE_KEY_RE =
  /(?:^(?:id|uid|uuid|guid|key|slug|hash|etag|cursor|token|secret|password|type|kind|role|color|colour|icon|avatar|image|img|src|mime|format|version|lang|locale|timezone|tz|date|time|created|updated|modified|deleted|added|completed|due)(?:_?(?:id|at|date|time|url|uri|src|key|hash|code))?$|_(?:id|uid|uuid|guid|key|hash|token|cursor|etag|at|date|time)$|(?:Id|Uuid|Key|Hash|Token|At)$)/;

const MACHINE_VALUE_RE =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,}|\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}.*)?|\d+(?:\.\d+)?|true|false|null|none|active|inactive|pending|open|closed|ok|error|https?:\/\/\S+|\/\S+)$/i;

function isLikelyOpaqueId(val: string): boolean {
  if (/\s/.test(val)) return false;
  if (val.length >= 10 && /[0-9]/.test(val) && /[a-z]/.test(val) && /[A-Z]/.test(val)) {
    return true;
  }
  return false;
}

const CURRENCY_VALUE_RE = /^(?:[$€£¥₩₹]\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|KRW|JPY))$/i;

/**
 * Semantic Schema Auto-Aligner:
 * Layer 1 maps known canonical keys across commerce, dev tools, and SaaS APIs.
 * Layer 2 falls back to deterministic value-shape inference (0 LLM tokens) when an unseen site
 * uses custom field names so compilation never depends on per-site hardcoded dictionaries.
 */
export function alignSemanticFields(
  sampleObject: Record<string, unknown>,
  baseOrigin?: string,
): Record<string, FieldExtractRule> {
  const fields: Record<string, FieldExtractRule> = {};
  for (const [rawKey, rawVal] of Object.entries(sampleObject)) {
    const normKey = rawKey.toLowerCase().replace(/[^a-z0-9_]/g, "");
    const mapped = CANONICAL_FIELD_ALIASES[normKey];
    if (!mapped) continue;
    if (mapped.canonical in fields) continue;
    if (rawVal === undefined || rawVal === null) continue;
    if (typeof rawVal === "string" && !rawVal.trim()) continue;
    fields[mapped.canonical] = {
      path: rawKey,
      transform: mapped.transform,
      regexGroup: 1,
      ...(mapped.transform === "url" && baseOrigin ? { urlPrefix: baseOrigin } : {}),
    };
  }

  // Layer 2: Value-shape structural fallback for arbitrary unseen field names
  if (!fields.title) {
    let bestKey: string | null = null;
    let bestScore = -1;
    for (const [rawKey, rawVal] of Object.entries(sampleObject)) {
      if (typeof rawVal !== "string") continue;
      const val = rawVal.trim();
      if (val.length < 3 || val.length > 240) continue;
      if (NON_TITLE_KEY_RE.test(rawKey)) continue;
      if (MACHINE_VALUE_RE.test(val) || isLikelyOpaqueId(val)) continue;
      if (!/[a-zA-Z\u00C0-\u024F\u3040-\u30FF\u4E00-\u9FFF\uAC00-\uD7AF]/.test(val)) continue;
      const hasSpaces = /\s/.test(val);
      const score = (hasSpaces ? 20 : 5) + Math.min(val.length, 80) * 0.1;
      if (score > bestScore) {
        bestScore = score;
        bestKey = rawKey;
      }
    }
    if (bestKey) {
      fields.title = { path: bestKey, transform: "trim", regexGroup: 1 };
    }
  }

  if (!fields.url) {
    for (const [rawKey, rawVal] of Object.entries(sampleObject)) {
      if (typeof rawVal !== "string") continue;
      const val = rawVal.trim();
      if (!/^https?:\/\/\S+$/i.test(val) && !/^\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/.test(val)) {
        continue;
      }
      if (/\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|css|js)(?:\?|$)/i.test(val)) continue;
      fields.url = {
        path: rawKey,
        transform: "url",
        regexGroup: 1,
        ...(baseOrigin ? { urlPrefix: baseOrigin } : {}),
      };
      break;
    }
  }

  if (!fields.price) {
    for (const [rawKey, rawVal] of Object.entries(sampleObject)) {
      if (typeof rawVal === "string" && CURRENCY_VALUE_RE.test(rawVal.trim())) {
        fields.price = { path: rawKey, transform: "price", regexGroup: 1 };
        break;
      }
    }
  }

  return fields;
}

/**
 * Compiler v3 Pre-Flight CSRF/Nonce Synthesizer:
 * Inspects an HTML page to emit a declarative 2-step PreFlightStep when forms require CSRF tokens.
 */
export function synthesizePreFlightCsrfStep(
  html: string,
  pageUrl: string,
): PreFlightStep | null {
  const $ = cheerio.load(html);

  const metaSelectors = [
    'meta[name="csrf-token"]',
    'meta[name="x-csrf-token"]',
    'meta[name="authenticity_token"]',
  ];
  for (const sel of metaSelectors) {
    const content = $(sel).first().attr("content")?.trim();
    if (content && content.length >= 6) {
      return {
        method: "GET",
        urlTemplate: pageUrl,
        extract: [
          {
            source: "html_meta",
            selectorOrPath: sel,
            regexGroup: 1,
            asParam: "csrfToken",
          },
        ],
      };
    }
  }

  const inputSelectors = [
    'input[name="_csrf"]',
    'input[name="csrf_token"]',
    'input[name="csrfmiddlewaretoken"]',
    'input[name="authenticity_token"]',
    'input[name="__RequestVerificationToken"]',
  ];
  for (const sel of inputSelectors) {
    const val = $(sel).first().attr("value")?.trim();
    if (val && val.length >= 6) {
      return {
        method: "GET",
        urlTemplate: pageUrl,
        extract: [
          {
            source: "html_input",
            selectorOrPath: sel,
            regexGroup: 1,
            asParam: "csrfToken",
          },
        ],
      };
    }
  }

  return null;
}
