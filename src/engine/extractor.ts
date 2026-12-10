import * as cheerio from "cheerio";
import {
  isSafeCssSelector,
  isSafeRegex,
  type FieldExtractRule,
  type InputParam,
  type OutputContract,
} from "../schema/blueprint.js";

export type ParamsMap = Record<string, string | number | boolean | undefined>;
export type ExtractedItem = Record<string, string | number | boolean | null>;

export function resolveParams(
  schema: Record<string, InputParam>,
  provided: ParamsMap,
): Record<string, string | number | boolean> {
  const resolved: Record<string, string | number | boolean> = {};
  for (const [key, def] of Object.entries(schema)) {
    const val = provided[key] ?? def.default;
    if (val === undefined) {
      if (def.required) {
        throw new Error(`Missing required input parameter: "${key}"`);
      }
      continue;
    }
    if (def.type === "number") {
      const n = Number(val);
      if (Number.isNaN(n)) {
        throw new Error(`Parameter "${key}" must be a number, got "${val}"`);
      }
      resolved[key] = n;
    } else if (def.type === "boolean") {
      resolved[key] =
        typeof val === "boolean"
          ? val
          : String(val).toLowerCase() === "true" || String(val) === "1";
    } else {
      resolved[key] = String(val);
    }
  }
  // Pass through any extra params provided (e.g. limit)
  for (const [key, val] of Object.entries(provided)) {
    if (!(key in resolved) && val !== undefined) {
      resolved[key] = val;
    }
  }
  return resolved;
}

export function interpolateTemplate(
  template: string,
  params: Record<string, string | number | boolean>,
  encodeUri = false,
): string {
  return template.replace(/\{\{\s*(json:)?([a-zA-Z0-9_]+)\s*\}\}/g, (_match, isJson, key) => {
    const val = params[key];
    if (isJson) {
      const jsonStr = JSON.stringify(val === undefined || val === null ? "" : val);
      return encodeUri ? encodeURIComponent(jsonStr) : jsonStr;
    }
    if (val === undefined || val === null) return "";
    const str = String(val);
    return encodeUri ? encodeURIComponent(str) : str;
  });
}

/**
 * Safely interpolates a request body template. When the template is a JSON object/array,
 * string placeholders embedded inside JSON quotes (`"{{query}}"`) are JSON-escaped so
 * quotes, backslashes, or newlines (e.g. `13" screen`) never produce malformed JSON.
 */
export function interpolateBodyTemplate(
  template: string,
  params: Record<string, string | number | boolean>,
): string {
  const trimmed = template.trimStart();
  const looksJson = trimmed.startsWith("{") || trimmed.startsWith("[");
  if (!looksJson) {
    return interpolateTemplate(template, params, false);
  }
  return template.replace(/\{\{\s*(json:)?([a-zA-Z0-9_]+)\s*\}\}/g, (match, isJson, key, offset: number, full: string) => {
    const val = params[key];
    if (isJson) {
      return JSON.stringify(val === undefined || val === null ? "" : val);
    }
    if (val === undefined || val === null) return "";
    // Check if placeholder sits inside a JSON string literal ("...{{key}}...")
    const before = full.slice(0, offset);
    let inString = false;
    let escaped = false;
    for (let i = 0; i < before.length; i++) {
      const ch = before[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\" && inString) {
        escaped = true;
        continue;
      }
      if (ch === '"') inString = !inString;
    }
    if (inString) {
      return JSON.stringify(String(val)).slice(1, -1);
    }
    if (typeof val === "number" || typeof val === "boolean") {
      return String(val);
    }
    return JSON.stringify(String(val));
  });
}

export function buildRequestUrl(
  urlTemplate: string,
  queryParams: Record<string, string> | undefined,
  params: Record<string, string | number | boolean>,
): string {
  const baseUrl = interpolateTemplate(urlTemplate, params, true);
  if (/\{\{[^}]*\}\}/.test(baseUrl)) {
    throw new Error("Rejected URL containing unresolved template placeholder");
  }
  if (!queryParams || Object.keys(queryParams).length === 0) {
    return baseUrl;
  }
  const url = new URL(baseUrl);
  for (const [k, tmpl] of Object.entries(queryParams)) {
    const value = interpolateTemplate(tmpl, params, false).trim();
    if (/\{\{[^}]*\}\}/.test(value)) {
      throw new Error(`Rejected query param "${k}" containing unresolved template placeholder`);
    }
    if (value !== "") {
      url.searchParams.set(k, value);
    }
  }
  return url.toString();
}

export function getByPath(obj: unknown, path: string): unknown {
  if (!path || path === "$") return obj;
  const parts = path.split(".").filter(Boolean);
  let cur: unknown = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined) return undefined;
    if (Array.isArray(cur)) {
      if (part === "*") {
        cur = cur[0];
        continue;
      }
      const idx = Number(part);
      if (Number.isNaN(idx)) return undefined;
      cur = cur[idx];
    } else if (typeof cur === "object") {
      if (part === "*") {
        const vals = Object.values(cur as Record<string, unknown>);
        cur = vals.length === 1 ? vals[0] : vals;
        continue;
      }
      cur = (cur as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return cur;
}

const NAMED_HTML_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "-",
  mdash: "-",
  lsquo: "'",
  rsquo: "'",
  ldquo: '"',
  rdquo: '"',
  hellip: "...",
  bull: "*",
  middot: "·",
  copy: "(c)",
  reg: "(R)",
  trade: "(TM)",
  euro: "EUR ",
  pound: "GBP ",
  yen: "JPY ",
};

/**
 * Deterministic zero-eval HTML entity decoder (named + decimal + hex entities).
 */
export function decodeHtmlEntities(input: string): string {
  if (!input.includes("&")) return input;
  return input.replace(
    /&(?:#x([0-9a-fA-F]{1,6})|#(\d{1,7})|([a-zA-Z]{2,10}));/g,
    (match, hex?: string, dec?: string, named?: string) => {
      if (hex) {
        const cp = Number.parseInt(hex, 16);
        if (cp >= 0x20 && cp <= 0x10ffff) {
          if (cp === 0xa0) return " ";
          try {
            return String.fromCodePoint(cp);
          } catch {
            return match;
          }
        }
        return " ";
      }
      if (dec) {
        const cp = Number.parseInt(dec, 10);
        if (cp >= 0x20 && cp <= 0x10ffff) {
          if (cp === 0xa0) return " ";
          try {
            return String.fromCodePoint(cp);
          } catch {
            return match;
          }
        }
        return " ";
      }
      if (named) {
        const mapped = NAMED_HTML_ENTITIES[named.toLowerCase()];
        if (mapped !== undefined) return mapped;
      }
      return match;
    },
  );
}

const UNICODE_SPACES_RE = /[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/g;
const INVISIBLE_FORMAT_RE = /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g;

/**
 * Strips invisible BiDi / zero-width formatting marks (e.g. Amazon U+200E LTRM)
 * and normalizes non-breaking / Unicode spaces (e.g. SEC table U+00A0) to ASCII space.
 */
export function normalizeInvisibleText(input: string): string {
  return input.replace(INVISIBLE_FORMAT_RE, "").replace(UNICODE_SPACES_RE, " ");
}

/**
 * Strips HTML tags (including double-escaped HTML like Greenhouse `&lt;p&gt;`)
 * and decodes HTML entities into clean, human/LLM-readable plain text.
 */
export function stripHtmlToText(raw: string, maxLen = 16_000): string {
  // Pass 1: remove script/style before decoding
  let out = raw
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ");
  // Decode entities first so double-encoded HTML (e.g. Greenhouse `&lt;p&gt;`) becomes tags
  out = decodeHtmlEntities(out);
  // Pass 2: remove scripts/styles and convert block boundaries to clean spacing
  out = out
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<(?:br|hr)\s*\/?>/gi, "\n")
    .replace(/<\/(?:p|div|li|tr|h[1-6]|section|article|blockquote)>/gi, "\n")
    .replace(/<li[^>]*>/gi, "- ")
    .replace(/<[^>]+>/g, " ");
  // Pass 3: decode any remaining entities, normalize invisible Unicode/NBSP, collapse whitespace
  out = normalizeInvisibleText(decodeHtmlEntities(out))
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t\f\v]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  return out.length > maxLen ? out.slice(0, maxLen).trimEnd() : out;
}

function coerceRawToString(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw === "string") return raw;
  if (typeof raw === "number" || typeof raw === "boolean") return String(raw);
  if (Array.isArray(raw)) {
    const parts: string[] = [];
    for (const el of raw.slice(0, 12)) {
      if (typeof el === "string" || typeof el === "number") {
        const s = String(el).trim();
        if (s) parts.push(s);
      } else if (el && typeof el === "object") {
        const rec = el as Record<string, unknown>;
        const candidate =
          rec.rendered ?? rec.name ?? rec.title ?? rec.label ?? rec.text ?? rec.value ?? rec.filename ?? rec.description;
        if (typeof candidate === "string" && candidate.trim()) {
          parts.push(candidate.trim());
        }
      }
    }
    return parts.length > 0 ? parts.join(", ") : null;
  }
  if (typeof raw === "object") {
    const rec = raw as Record<string, unknown>;
    const candidate =
      rec.rendered ?? rec.name ?? rec.title ?? rec.label ?? rec.text ?? rec.value ?? rec.filename ?? rec.description;
    if (typeof candidate === "string" || typeof candidate === "number") {
      return String(candidate);
    }
    return null;
  }
  return null;
}

export function applyTransform(
  raw: unknown,
  rule: FieldExtractRule,
  baseOrigin?: string,
): string | number | boolean | null {
  const coerced = coerceRawToString(raw);
  if (coerced === null) return null;
  let str =
    rule.transform === "base64_decode"
      ? coerced.trim()
      : rule.transform === "strip_html"
        ? normalizeInvisibleText(coerced).trim()
        : normalizeInvisibleText(coerced).replace(/\s+/g, " ").trim();
  if (!str) return null;

  if (rule.regex) {
    if (!isSafeRegex(rule.regex)) {
      throw new Error("Rejected unsafe blueprint regex pattern (ReDoS guard)");
    }
    const bounded = str.length > 1_024 ? str.slice(0, 1_024) : str;
    const m = bounded.match(new RegExp(rule.regex));
    if (!m) return null;
    str = (m[rule.regexGroup ?? 1] ?? m[0] ?? "").trim();
    if (!str) return null;
  }

  switch (rule.transform) {
    case "price": {
      const cleaned = str.replace(/,/g, "");
      const m = cleaned.match(/(\d+(?:\.\d{1,2})?)/);
      if (!m) return null;
      const num = Number(m[1]);
      return Number.isFinite(num) ? num : null;
    }
    case "price_cents": {
      const cleaned = str.replace(/,/g, "");
      const m = cleaned.match(/(\d+(?:\.\d{1,2})?)/);
      if (!m) return null;
      const num = Number(m[1]);
      if (!Number.isFinite(num)) return null;
      return cleaned.includes(".") ? num : Number((num / 100).toFixed(2));
    }
    case "number": {
      const cleaned = str.replace(/,/g, "");
      const m = cleaned.match(/-?\d+(?:\.\d+)?/);
      if (!m) return null;
      const num = Number(m[0]);
      return Number.isFinite(num) ? num : null;
    }
    case "boolean": {
      const lower = str.toLowerCase();
      return lower === "true" || lower === "1" || lower === "yes";
    }
    case "url": {
      const safeUrl = str.replace(/ /g, "%20");
      if (safeUrl.startsWith("http://") || safeUrl.startsWith("https://")) return safeUrl;
      if (safeUrl.startsWith("//")) return `https:${safeUrl}`;
      const prefix = rule.urlPrefix ?? baseOrigin ?? "";
      if (!prefix) return safeUrl;
      try {
        return new URL(safeUrl, prefix).toString();
      } catch {
        return `${prefix.replace(/\/$/, "")}/${safeUrl.replace(/^\//, "")}`;
      }
    }
    case "base64_decode": {
      const compact = str.replace(/\s+/g, "");
      if (!compact) return null;
      // Cap decoded output at 16KB for fast, bounded extraction
      const boundedB64 = compact.length > 24_000 ? compact.slice(0, 24_000) : compact;
      try {
        const decoded = Buffer.from(boundedB64, "base64").toString("utf-8").trim();
        return decoded ? decoded.slice(0, 16_000) : null;
      } catch {
        return null;
      }
    }
    case "strip_html": {
      const clean = stripHtmlToText(str, 16_000);
      return clean || null;
    }
    case "decode_html": {
      const decoded = normalizeInvisibleText(decodeHtmlEntities(str)).replace(/\s+/g, " ").trim();
      return decoded || null;
    }
    case "text":
    case "trim":
    default:
      return str;
  }
}

const SENSITIVE_KEY_RE =
  /(password|passwd|secret|token|cookie|session|auth|api[_-]?key|email|phone|ssn|credit|card|cvv|iban)/i;

function cleanEnrichedText(raw: string, maxLen = 160): string | null {
  const stripped = stripHtmlToText(raw, maxLen + 64).replace(/\s+/g, " ").trim();
  if (!stripped || stripped.length < 2) return null;
  // Skip bare URLs or raw JSON blobs
  if (/^https?:\/\/\S+$/i.test(stripped) || /^[\[{]/.test(stripped)) return null;
  return stripped.length > maxLen ? stripped.slice(0, maxLen - 3).trimEnd() + "..." : stripped;
}

function pickFirstText(obj: Record<string, unknown>, keys: string[], maxLen = 120): string | null {
  for (const key of keys) {
    if (SENSITIVE_KEY_RE.test(key)) continue;
    const v = obj[key];
    if (v === undefined || v === null) continue;
    if (typeof v === "string") {
      const cleaned = cleanEnrichedText(v, maxLen);
      if (cleaned) return cleaned;
    } else if (Array.isArray(v) && v.length > 0) {
      const names = v
        .slice(0, 4)
        .map((el) => {
          if (typeof el === "string") return cleanEnrichedText(el, 40);
          if (el && typeof el === "object") {
            const rec = el as Record<string, unknown>;
            const candidate = rec.name ?? rec.title ?? rec.label;
            return typeof candidate === "string" ? cleanEnrichedText(candidate, 40) : null;
          }
          return null;
        })
        .filter((x): x is string => Boolean(x));
      if (names.length > 0) {
        const joined = names.join(", ");
        return joined.length > maxLen ? joined.slice(0, maxLen - 3).trimEnd() + "..." : joined;
      }
    } else if (typeof v === "object") {
      const rec = v as Record<string, unknown>;
      const candidate = rec.name ?? rec.title ?? rec.label;
      if (typeof candidate === "string") {
        const cleaned = cleanEnrichedText(candidate, maxLen);
        if (cleaned) return cleaned;
      }
    }
  }
  return null;
}

/**
 * Zero-hardcoding generic enrichment:
 * Automatically preserves concise, high-signal semantic metadata (department, workplaceType,
 * summary, category, salary, available, tags, rating) already present in raw JSON/GraphQL/NEXT_DATA
 * payloads without overwriting explicitly mapped blueprint fields or leaking sensitive keys.
 */
export function autoEnrichFromRawObject(row: unknown, item: ExtractedItem): void {
  if (!row || typeof row !== "object" || Array.isArray(row)) return;
  const rec = row as Record<string, unknown>;

  const hasVal = (k: string) =>
    item[k] !== undefined && item[k] !== null && String(item[k]).trim() !== "";

  if (!hasVal("department")) {
    const dept = pickFirstText(rec, ["department", "departments", "team", "teams"], 80);
    if (dept) item.department = dept;
  }

  if (!hasVal("workplaceType")) {
    const wt = pickFirstText(
      rec,
      ["workplaceType", "workplace_type", "employmentType", "employment_type"],
      50,
    );
    if (wt) {
      item.workplaceType = wt;
    } else if (rec.isRemote === true || rec.remote === true) {
      item.workplaceType = "Remote";
    }
  }

  if (!hasVal("summary")) {
    const sum = pickFirstText(
      rec,
      ["summary", "descriptionPlain", "description", "excerpt", "snippet", "tagline", "body"],
      160,
    );
    if (sum) item.summary = sum;
  }

  if (!hasVal("category")) {
    const cat = pickFirstText(rec, ["category", "product_type", "productType"], 50);
    if (cat) item.category = cat;
  }

  if (!hasVal("salary")) {
    const sal = pickFirstText(
      rec,
      ["salary", "compensation", "compensationTierSummary"],
      80,
    );
    if (sal) item.salary = sal;
  }

  if (!hasVal("available") && !hasVal("inStock")) {
    const avail = rec.available ?? rec.inStock ?? rec.in_stock;
    if (typeof avail === "boolean") {
      item.available = avail;
    }
  }

  if (!hasVal("tags") && Array.isArray(rec.tags) && rec.tags.length > 0) {
    const tags = pickFirstText(rec, ["tags"], 80);
    if (tags) item.tags = tags;
  }

  if (!hasVal("rating")) {
    const rawRating = rec.rating ?? rec.averageScore ?? rec.stars;
    if (typeof rawRating === "number" && Number.isFinite(rawRating)) {
      item.rating = rawRating;
    }
  }
}

export function extractFromJson(
  body: string,
  itemsPath: string | undefined,
  fields: Record<string, FieldExtractRule>,
  baseOrigin?: string,
  limit?: number,
  dedupeBy?: string,
): ExtractedItem[] {
  const parsed = JSON.parse(body) as unknown;
  const rawItems = itemsPath ? getByPath(parsed, itemsPath) : parsed;
  const list = Array.isArray(rawItems) ? rawItems : rawItems ? [rawItems] : [];

  const results: ExtractedItem[] = [];
  const seen = new Set<string>();
  for (const row of list) {
    if (limit && results.length >= limit) break;
    const item: ExtractedItem = {};
    for (const [fieldName, rule] of Object.entries(fields)) {
      const paths = [
        ...(rule.path ? [rule.path] : []),
        ...(rule.fallbackPaths ?? []),
      ];
      let val: unknown = undefined;
      for (const p of paths) {
        val = getByPath(row, p);
        if (val !== undefined && val !== null && String(val).trim() !== "") {
          break;
        }
      }
      item[fieldName] = applyTransform(val, rule, baseOrigin);
    }
    autoEnrichFromRawObject(row, item);
    if (dedupeBy && item[dedupeBy] !== null && item[dedupeBy] !== undefined) {
      const key = String(item[dedupeBy]);
      if (seen.has(key)) continue;
      seen.add(key);
    }
    results.push(item);
  }
  return results;
}

export function extractFromHtml(
  html: string,
  itemSelector: string,
  fallbackItemSelectors: string[] | undefined,
  fields: Record<string, FieldExtractRule>,
  baseOrigin?: string,
  limit?: number,
  dedupeBy?: string,
): ExtractedItem[] {
  const isXmlDoc = /^<(?:rss|feed|\?xml)\b/i.test(html.trimStart());
  const $ = cheerio.load(html, isXmlDoc ? { xmlMode: true } : undefined);
  const candidateSelectors = [itemSelector, ...(fallbackItemSelectors ?? [])];
  for (const sel of candidateSelectors) {
    if (!isSafeCssSelector(sel)) {
      throw new Error("Rejected unsafe blueprint CSS itemSelector (DoS guard)");
    }
  }
  let matched = $(candidateSelectors[0]);
  for (const sel of candidateSelectors) {
    const found = $(sel);
    if (found.length > 0) {
      matched = found;
      break;
    }
  }

  const results: ExtractedItem[] = [];
  const seen = new Set<string>();
  matched.each((_idx, el) => {
    if (limit && results.length >= limit) return false;
    const $el = $(el);
    const item: ExtractedItem = {};
    let hasAnyValue = false;

    for (const [fieldName, rule] of Object.entries(fields)) {
      const selectors = [
        ...(rule.selector ? [rule.selector] : []),
        ...(rule.fallbackSelectors ?? []),
      ];
      let raw: string | undefined;
      for (const sel of selectors) {
        if (sel !== "@self" && !isSafeCssSelector(sel)) {
          throw new Error("Rejected unsafe blueprint CSS field selector (DoS guard)");
        }
        if (rule.joinAll && sel !== "@self") {
          const allTargets = $el.find(sel);
          if (allTargets.length === 0) continue;
          const parts: string[] = [];
          allTargets.each((_j, node) => {
            if (parts.length >= 12) return false;
            const txt = (rule.attr ? $(node).attr(rule.attr) : $(node).text())
              ?.replace(/\s+/g, " ")
              .trim();
            if (txt && txt.length > 1) parts.push(txt);
            return undefined;
          });
          raw = parts.join(" | ");
          if (raw) break;
          continue;
        }
        const target = sel === "@self" ? $el : $el.find(sel).first();
        if (target.length === 0) continue;
        raw = rule.attr ? target.attr(rule.attr) : target.text();
        if (raw && raw.trim() !== "") break;
      }
      const transformed = applyTransform(raw, rule, baseOrigin);
      item[fieldName] = transformed;
      if (transformed !== null) hasAnyValue = true;
    }

    if (hasAnyValue) {
      if (dedupeBy && item[dedupeBy] !== null && item[dedupeBy] !== undefined) {
        const key = String(item[dedupeBy]);
        if (seen.has(key)) return undefined;
        seen.add(key);
      }
      results.push(item);
    }
    return undefined;
  });

  return results;
}

export function extractFromJsonLd(
  html: string,
  jsonLdType: string | undefined,
  itemsPath: string | undefined,
  fields: Record<string, FieldExtractRule>,
  baseOrigin?: string,
  limit?: number,
  dedupeBy?: string,
): ExtractedItem[] {
  const isXmlDoc = /^<(?:rss|feed|\?xml)\b/i.test(html.trimStart());
  const $ = cheerio.load(html, isXmlDoc ? { xmlMode: true } : undefined);
  const candidates: unknown[] = [];
  $('script[type="application/ld+json"]').each((_i, el) => {
    const raw = $(el).text().trim();
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw) as unknown;
      const pushNode = (node: unknown) => {
        if (!node || typeof node !== "object") return;
        if (Array.isArray(node)) {
          for (const n of node) pushNode(n);
          return;
        }
        const rec = node as Record<string, unknown>;
        if (Array.isArray(rec["@graph"])) {
          for (const g of rec["@graph"]) pushNode(g);
        }
        if (itemsPath) {
          const nested = getByPath(rec, itemsPath);
          if (Array.isArray(nested)) {
            candidates.push(...nested);
            return;
          }
        }
        if (!jsonLdType) {
          candidates.push(rec);
          return;
        }
        const t = rec["@type"];
        const matches = Array.isArray(t)
          ? t.some((x) => String(x).toLowerCase() === jsonLdType.toLowerCase())
          : String(t ?? "").toLowerCase() === jsonLdType.toLowerCase();
        if (matches) {
          candidates.push(rec);
        }
      };
      pushNode(parsed);
    } catch {
      // Ignore invalid JSON-LD blocks
    }
  });
  return extractFromJson(
    JSON.stringify(candidates),
    "$",
    fields,
    baseOrigin,
    limit,
    dedupeBy,
  );
}

export function extractFromNextData(
  html: string,
  itemsPath: string | undefined,
  fields: Record<string, FieldExtractRule>,
  baseOrigin?: string,
  limit?: number,
  dedupeBy?: string,
): ExtractedItem[] {
  const isXmlDoc = /^<(?:rss|feed|\?xml)\b/i.test(html.trimStart());
  const $ = cheerio.load(html, isXmlDoc ? { xmlMode: true } : undefined);
  const raw = $("script#__NEXT_DATA__").first().text().trim();
  if (!raw) return [];
  return extractFromJson(raw, itemsPath, fields, baseOrigin, limit, dedupeBy);
}

export interface VerificationResult {
  valid: boolean;
  reason?: string;
  itemCount: number;
  coverage: number;
}

export function detectBlock(
  status: number,
  body: string,
  blockIndicators: string[],
): string | null {
  if (status === 401) {
    // HTTP 401 indicates missing authentication, not an anti-bot/CAPTCHA wall
    return null;
  }
  if (status === 403 || status === 429 || status === 503) {
    return `HTTP ${status} anti-bot/rate-limit block`;
  }
  if (status >= 400) {
    return `HTTP ${status} error`;
  }
  const head = body.slice(0, 25000);
  for (const indicator of blockIndicators) {
    if (indicator && head.includes(indicator)) {
      return `Blocked by page indicator: "${indicator}"`;
    }
  }
  return null;
}

export function verifyOutput(
  items: ExtractedItem[],
  contract: OutputContract,
  requestedLimit?: number,
): VerificationResult {
  const effectiveMin =
    requestedLimit && requestedLimit > 0
      ? Math.min(contract.minItems, requestedLimit)
      : contract.minItems;
  if (items.length < effectiveMin) {
    return {
      valid: false,
      reason: `Expected >= ${effectiveMin} items, got ${items.length}`,
      itemCount: items.length,
      coverage: 0,
    };
  }

  if (contract.requiredFields.length === 0) {
    return { valid: true, itemCount: items.length, coverage: 1 };
  }

  let complete = 0;
  for (const item of items) {
    const ok = contract.requiredFields.every((f) => {
      const v = item[f];
      return v !== null && v !== undefined && String(v).trim() !== "";
    });
    if (ok) complete++;
  }

  const coverage = items.length > 0 ? complete / items.length : 0;
  if (coverage < contract.minFieldCoverage) {
    return {
      valid: false,
      reason: `Required field coverage ${(coverage * 100).toFixed(0)}% < ${(contract.minFieldCoverage * 100).toFixed(0)}% (required: ${contract.requiredFields.join(", ")})`,
      itemCount: items.length,
      coverage,
    };
  }

  return { valid: true, itemCount: items.length, coverage };
}
