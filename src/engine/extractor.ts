import { underColumn, type NamesKnown } from "./table-columns.js";
import { listsByKind, readFrameworkData } from "./page-data.js";
import type * as cheerio from "cheerio";
import {
  findTemplatePlaceholders,
  isSafeCssSelector,
  matchSafeRegex,
  type FieldExtractRule,
  type InputParam,
  type OutputContract,
} from "../schema/blueprint.js";
import { loadPage } from "./bounded-dom.js";

export type ParamsMap = Record<string, string | number | boolean | undefined>;
export type ExtractedItem = Record<string, string | number | boolean | null>;

export function resolveParams(
  schema: Record<string, InputParam>,
  provided: ParamsMap,
  opts?: { disallowDefaultsForRequired?: boolean },
): Record<string, string | number | boolean> {
  const resolved: Record<string, string | number | boolean> = {};
  for (const [key, def] of Object.entries(schema)) {
    const rawProvided = provided[key];
    const hasProvided = rawProvided !== undefined && rawProvided !== "";
    if (def.required && opts?.disallowDefaultsForRequired && !hasProvided) {
      throw new Error(`Missing required input parameter: "${key}"`);
    }
    const val = hasProvided ? rawProvided : def.default;
    if (val === undefined) {
      if (def.required) {
        throw new Error(`Missing required input parameter: "${key}"`);
      }
      continue;
    }
    if (def.type === "number") {
      // Never allow JS coercion of null -> 0, whitespace " " -> 0, boolean -> 0/1, or objects -> 0
      if (
        val === null ||
        typeof val === "boolean" ||
        typeof val === "object" ||
        (typeof val === "string" && val.trim() === "")
      ) {
        throw new Error(`Parameter "${key}" must be a finite number, got "${String(val)}"`);
      }
      const n = Number(val);
      if (!Number.isFinite(n)) {
        throw new Error(`Parameter "${key}" must be a number, got "${String(val)}"`);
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
  // A part of a path that nobody knows makes another page of it: /c//notes can be the page of everybody. An action can
  // say itself that a part may be empty, such as the folder at the top.
  const path = encodeUri ? /^https?:\/\/[^/?#]*([^?#]*)/i.exec(template) : null;
  const pathEnd = path ? path[0].length : 0;
  return template.replace(/\{\{\s*(json:)?([a-zA-Z0-9_]+)\s*\}\}/g, (_match, isJson, key, at: number) => {
    const val = params[key];
    if (at < pathEnd && (val === undefined || val === null)) throw new Error(`MISSING_REQUIRED_PARAM: the address has no value for ${key}, so it was not opened.`);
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
  contentType?: string,
): string {
  const trimmed = template.trimStart();
  const looksJson =
    trimmed.startsWith("{") ||
    trimmed.startsWith("[") ||
    Boolean(contentType && /(?:application\/json|\+json)/i.test(contentType)) ||
    /^\s*\{\{\s*json:[a-zA-Z0-9_]+\s*\}\}\s*$/.test(trimmed);
  if (!looksJson) {
    const isFormUrlEncoded = Boolean(
      contentType && /application\/x-www-form-urlencoded/i.test(contentType),
    );
    return interpolateTemplate(template, params, isFormUrlEncoded);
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

function hasUnresolvedPlaceholder(value: string): boolean {
  return value.includes("{{}}") || findTemplatePlaceholders(value).length > 0;
}

export function buildRequestUrl(
  urlTemplate: string,
  queryParams: Record<string, string> | undefined,
  params: Record<string, string | number | boolean>,
): string {
  const baseUrl = interpolateTemplate(urlTemplate, params, true);
  if (hasUnresolvedPlaceholder(baseUrl)) {
    throw new Error("Rejected URL containing unresolved template placeholder");
  }
  if (!queryParams || Object.keys(queryParams).length === 0) {
    return baseUrl;
  }
  const url = new URL(baseUrl);
  for (const [k, tmpl] of Object.entries(queryParams)) {
    const value = interpolateTemplate(tmpl, params, false).trim();
    if (hasUnresolvedPlaceholder(value)) {
      throw new Error(`Rejected query param "${k}" containing unresolved template placeholder`);
    }
    if (value !== "") {
      url.searchParams.set(k, value);
    }
  }
  return url.toString();
}

/**
 * Escapes a single JSON object key segment for dot-delimited paths (`\` -> `\\`, `.` -> `\.`).
 */
export function encodeJsonKeySegment(key: string): string {
  return key.replace(/\\/g, "\\\\").replace(/\./g, "\\.");
}

export function splitEscapedPath(path: string): string[] {
  const parts: string[] = [];
  let cur = "";
  for (let i = 0; i < path.length; i++) {
    const ch = path[i];
    if (ch === "\\" && i + 1 < path.length && (path[i + 1] === "." || path[i + 1] === "\\")) {
      cur += path[i + 1];
      i++;
      continue;
    }
    if (ch === ".") {
      if (cur.length > 0) {
        parts.push(cur);
        cur = "";
      }
      continue;
    }
    cur += ch;
  }
  if (cur.length > 0) parts.push(cur);
  return parts;
}

export function getByPath(obj: unknown, path: string): unknown {
  if (!path || path === "$") return obj;
  const parts = splitEscapedPath(path);
  let cur: unknown = obj;
  let resolved = true;
  for (const part of parts) {
    if (cur === null || cur === undefined) {
      resolved = false;
      break;
    }
    if (Array.isArray(cur)) {
      if (part === "*") {
        cur = cur[0];
        continue;
      }
      const idx = Number(part);
      if (Number.isNaN(idx)) {
        resolved = false;
        break;
      }
      cur = cur[idx];
    } else if (typeof cur === "object") {
      if (part === "__proto__" || part === "constructor" || part === "prototype") {
        return undefined;
      }
      if (part === "*") {
        const vals = Object.values(cur as Record<string, unknown>);
        cur = vals.length === 1 ? vals[0] : vals;
        continue;
      }
      if (!Object.prototype.hasOwnProperty.call(cur, part)) {
        resolved = false;
        break;
      }
      cur = (cur as Record<string, unknown>)[part];
    } else {
      resolved = false;
      break;
    }
  }
  if (resolved) return cur;
  // Backwards-compatible fallback for legacy unescaped dotted top-level keys ONLY when nested traversal did not match
  if (
    !path.includes("\\") &&
    parts.length > 1 &&
    obj !== null &&
    typeof obj === "object" &&
    !Array.isArray(obj) &&
    path !== "__proto__" &&
    path !== "constructor" &&
    path !== "prototype" &&
    Object.prototype.hasOwnProperty.call(obj, path)
  ) {
    return (obj as Record<string, unknown>)[path];
  }
  return undefined;
}

/**
 * Formats a URL down to its validated HTTP(S) origin for safe human-facing login instructions
 * (never leaks paths, query parameters, fragments, or userinfo).
 */
export function formatSafeOriginUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin;
    }
  } catch {
    // ignore
  }
  return "this site";
}

/**
 * Shared diagnostic sanitizer applied before returning, printing, or storing human-readable failure messages.
 * Strips URL credentials, query strings, fragments, sensitive path tokens, and bearer/header secrets.
 */
export function sanitizeDiagnosticMessage(msg: string): string {
  if (!msg) return "";
  let out = msg.replace(/\bhttps?:\/\/[^\s"'<>()`]+/gi, (match) => {
    const trailingPunct = /(?<![.,;:!?])[.,;:!?]+$/.exec(match)?.[0] ?? "";
    const candidate = trailingPunct ? match.slice(0, -trailingPunct.length) : match;
    try {
      const u = new URL(candidate);
      if (u.protocol === "http:" || u.protocol === "https:") {
        const redactedPath =
          u.pathname && u.pathname !== "/"
            ? u.pathname.replace(
                /\/(token|key|secret|auth|session|reset|verify|invite|magic)\/[^/]+/gi,
                "/$1/[redacted]",
              )
            : "";
        return `${u.origin}${redactedPath}${trailingPunct}`;
      }
    } catch {
      // fall through
    }
    return `[redacted-url]${trailingPunct}`;
  });
  out = out
    .replace(/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 [redacted]")
    .replace(
      /\b(authorization|cookie|set-cookie|x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|password|passwd|secret)\s*[:=]\s*[^\s,;'"&}]+/gi,
      "$1=[redacted]",
    );
  return out;
}

const WRITE_STRICT_BOOL_ACK_KEYS = new Set([
  "ok",
  "success",
  "succeeded",
  "valid",
]);
const WRITE_OUTCOME_ACK_KEYS = new Set([
  "created",
  "updated",
  "saved",
  "accepted",
  "submitted",
  "completed",
]);
const WRITE_STATUS_ACK_KEYS = new Set(["status", "state", "result", "outcome", "code"]);
const WRITE_NEGATIVE_STATUS_VALUES = new Set([
  "error",
  "failed",
  "fail",
  "failure",
  "rejected",
  "denied",
  "invalid",
  "unauthorized",
  "forbidden",
  "aborted",
  "false",
]);
const WRITE_ERROR_KEYS = new Set([
  "error",
  "errors",
  "errormessage",
  "error_message",
  "errorcode",
  "error_code",
  "failurereason",
  "failure_reason",
]);

const WRITE_POSITIVE_STATUS_VALUES = new Set([
  "ok",
  "success",
  "succeeded",
  "created",
  "updated",
  "deleted",
  "saved",
  "accepted",
  "completed",
  "complete",
  "done",
  "submitted",
  "queued",
  "confirmed",
  "sent",
  "published",
  "approved",
]);

function recordHasPositiveWriteSignal(rec: Record<string, unknown>): boolean {
  for (const [rawKey, val] of Object.entries(rec)) {
    const k = rawKey.toLowerCase();
    if (WRITE_STRICT_BOOL_ACK_KEYS.has(k)) {
      if (
        val === true ||
        val === 1 ||
        (typeof val === "string" && (val.trim().toLowerCase() === "true" || val.trim() === "1"))
      ) {
        return true;
      }
    }
    if (WRITE_OUTCOME_ACK_KEYS.has(k)) {
      if (
        val === true ||
        (typeof val === "number" && Number.isFinite(val) && val > 0) ||
        (typeof val === "string" && (val.trim().toLowerCase() === "true" || (Number(val.trim()) > 0 && /^\d+(?:\.\d+)?$/.test(val.trim()))))
      ) {
        return true;
      }
    }
    if (WRITE_STATUS_ACK_KEYS.has(k)) {
      if (typeof val === "string" && WRITE_POSITIVE_STATUS_VALUES.has(val.trim().toLowerCase())) {
        return true;
      }
    }
  }
  return false;
}

function checkRecordForNegativeWriteAck(
  rec: Record<string, unknown>,
  inheritedPositiveSignal = false,
): string | null {
  const hasPositiveSignal = inheritedPositiveSignal || recordHasPositiveWriteSignal(rec);
  for (const [rawKey, val] of Object.entries(rec)) {
    const k = rawKey.toLowerCase();
    if (WRITE_STRICT_BOOL_ACK_KEYS.has(k)) {
      if (
        val === false ||
        val === 0 ||
        (typeof val === "string" && (val.trim().toLowerCase() === "false" || val.trim() === "0"))
      ) {
        return `Negative write acknowledgement (${rawKey}=${String(val).trim()})`;
      }
    }
    if (WRITE_OUTCOME_ACK_KEYS.has(k)) {
      if (val === false || (typeof val === "string" && val.trim().toLowerCase() === "false")) {
        return `Negative write acknowledgement (${rawKey}=false)`;
      }
      // Distinguish operation counters (e.g. `{success:1,created:1,updated:0}`) from standalone zero outcomes (`{created:0}`)
      if (
        !hasPositiveSignal &&
        (val === 0 || (typeof val === "string" && val.trim() === "0"))
      ) {
        return `Negative write acknowledgement (${rawKey}=0)`;
      }
    }
    if (WRITE_STATUS_ACK_KEYS.has(k)) {
      if (typeof val === "string") {
        const lowerVal = val.trim().toLowerCase();
        if (WRITE_NEGATIVE_STATUS_VALUES.has(lowerVal)) {
          return `Negative write acknowledgement (${rawKey}=${val.trim()})`;
        }
      } else if (val === false) {
        return `Negative write acknowledgement (${rawKey}=false)`;
      }
    }
    if (WRITE_ERROR_KEYS.has(k)) {
      if (val === null || val === undefined || val === false || val === 0) continue;
      if (typeof val === "string") {
        const trimmed = val.trim();
        if (trimmed && trimmed !== "0" && trimmed.toLowerCase() !== "none" && trimmed.toLowerCase() !== "null" && trimmed.toLowerCase() !== "false") {
          return `Negative write acknowledgement (${rawKey} present)`;
        }
      } else if (Array.isArray(val)) {
        if (val.length > 0) {
          return `Negative write acknowledgement (${rawKey} non-empty)`;
        }
      } else if (typeof val === "object") {
        if (Object.keys(val as Record<string, unknown>).length > 0) {
          return `Negative write acknowledgement (${rawKey} present)`;
        }
      } else if (val === true || typeof val === "number") {
        return `Negative write acknowledgement (${rawKey}=${String(val)})`;
      }
    }
  }
  return null;
}

const MAX_WRITE_ACK_JSON_DEPTH = 6;
const MAX_WRITE_ACK_JSON_NODES = 25_000;

function checkParsedJsonForNegativeWriteAck(
  parsed: unknown,
  depth = 0,
  inheritedPositive = false,
  budget = { nodes: 0, truncated: false, sawAnyPositive: false },
): { negative: string | null; sawPositive: boolean } {
  if (!parsed || typeof parsed !== "object") {
    return { negative: null, sawPositive: inheritedPositive };
  }
  if (depth > MAX_WRITE_ACK_JSON_DEPTH || budget.nodes >= MAX_WRITE_ACK_JSON_NODES) {
    budget.truncated = true;
    return { negative: null, sawPositive: inheritedPositive };
  }
  budget.nodes++;
  if (Array.isArray(parsed)) {
    // Evaluate every sibling element independently with ONLY the enclosing parent's positive flag
    // (never leak one sibling's positive counter into another sibling), and traverse
    // past index 2000 up to the global node budget.
    // Propagate positive context upward ONLY when EVERY object element in the array carried a
    // positive signal so valid projected batch records (`[{success:1,created:1,updated:0,id:5}]`)
    // retain positive context without ever excusing mixed-outcome sibling records.
    let objectElCount = 0;
    let positiveElCount = 0;
    for (let i = 0; i < parsed.length; i++) {
      if (budget.nodes >= MAX_WRITE_ACK_JSON_NODES) {
        budget.truncated = true;
        break;
      }
      const el = parsed[i];
      if (!el || typeof el !== "object") continue;
      objectElCount++;
      const sub = checkParsedJsonForNegativeWriteAck(el, depth + 1, inheritedPositive, budget);
      if (sub.negative) return sub;
      if (sub.sawPositive) positiveElCount++;
    }
    const allElementsPositive = objectElCount > 0 && positiveElCount === objectElCount;
    return { negative: null, sawPositive: inheritedPositive || allElementsPositive };
  }
  const topRec = parsed as Record<string, unknown>;
  const ownPos = recordHasPositiveWriteSignal(topRec);
  if (ownPos) budget.sawAnyPositive = true;
  const localPos = inheritedPositive || ownPos;
  const topNeg = checkRecordForNegativeWriteAck(topRec, localPos);
  if (topNeg) return { negative: topNeg, sawPositive: localPos };
  let objectWrapperPositive = localPos;
  // Traverse EVERY nested object/array property (including GraphQL mutation names like
  // `data.createTasks`) passing `localPos` so sibling properties never leak positives.
  for (const [, nested] of Object.entries(topRec)) {
    if (!nested || typeof nested !== "object") continue;
    const sub = checkParsedJsonForNegativeWriteAck(nested, depth + 1, localPos, budget);
    if (sub.negative) return sub;
    if (sub.sawPositive) {
      objectWrapperPositive = true;
    }
  }
  return { negative: null, sawPositive: objectWrapperPositive };
}

/**
 * Semantic verification for write action responses: rejects negative acknowledgements
 * (`ok: false|0`, `success: false|0`, `status: "error"|"failed"`, non-empty `error`/`errors`)
 * across recursively nested raw JSON objects/arrays (before field projection) or extracted items,
 * preserves positive raw-body operation context for projected counters, and rejects all-empty/false outcomes.
 */
export function detectNegativeWriteAck(items: ExtractedItem[], rawBody?: string): string | null {
  let rawHasPositiveSignal = false;
  let rawParsedJsonOk = false;
  let rawBudget = { nodes: 0, truncated: false, sawAnyPositive: false };
  if (rawBody) {
    let candidateJson = rawBody.trim();
    // Unwrap Chromium's `<pre>...</pre>` wrapper when a browser renders a raw JSON response
    if (!candidateJson.startsWith("{") && !candidateJson.startsWith("[")) {
      const preStart = candidateJson.search(/<pre\b/i);
      const preOpenEnd = preStart === -1 ? -1 : candidateJson.indexOf(">", preStart);
      const preBody = preOpenEnd === -1 ? "" : candidateJson.slice(preOpenEnd + 1);
      const preClose = preBody.search(/<\/pre>/i);
      if (preClose !== -1) {
        const inner = decodeHtmlEntities(preBody.slice(0, preClose)).trim();
        if (inner.startsWith("{") || inner.startsWith("[")) {
          candidateJson = inner;
        }
      }
    }
    if (candidateJson.startsWith("{") || candidateJson.startsWith("[")) {
      try {
        const parsed = JSON.parse(candidateJson) as unknown;
        rawBudget = { nodes: 0, truncated: false, sawAnyPositive: false };
        const rawCheck = checkParsedJsonForNegativeWriteAck(parsed, 0, false, rawBudget);
        if (rawCheck.negative) return rawCheck.negative;
        rawHasPositiveSignal = rawCheck.sawPositive;
        rawParsedJsonOk = true;
      } catch {
        // non-JSON body
      }
    }
  }
  // When raw JSON was completely validated (NEVER truncated) and carried a positive write signal,
  // any raw element with a bare zero outcome counter (`updated: 0`) was already rejected above;
  // avoid false-rejecting valid heterogeneous batch projections while ALWAYS enforcing
  // projected zero counters whenever raw JSON traversal was truncated by depth/node limits.
  const suppressProjectedZeroCounter =
    !rawBudget.truncated &&
    (rawHasPositiveSignal || (rawParsedJsonOk && rawBudget.sawAnyPositive));
  for (const item of items) {
    const neg = checkRecordForNegativeWriteAck(
      item as Record<string, unknown>,
      suppressProjectedZeroCounter,
    );
    if (neg) return neg;
  }
  if (
    items.length > 0 &&
    items.every((it) =>
      Object.values(it).every(
        (v) => v === null || v === undefined || v === false || String(v).trim() === "",
      ),
    )
  ) {
    return "Write response did not contain any positive confirmation value";
  }
  return null;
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
// Preserve U+200C (ZWNJ for Persian/Kurdish/Malayalam) and U+200D (ZWJ for joined emoji & Indic scripts)
const INVISIBLE_FORMAT_RE = /[\u200b\u200e\u200f\u202a-\u202e\u2060\ufeff]/g;

/**
 * Strips invisible BiDi / zero-width formatting marks (e.g. Amazon U+200E LTRM)
 * while preserving meaningful joiners (ZWNJ U+200C, ZWJ U+200D),
 * and normalizes non-breaking / Unicode spaces (e.g. SEC table U+00A0) to ASCII space.
 */
export function normalizeInvisibleText(input: string): string {
  return input.replace(INVISIBLE_FORMAT_RE, "").replace(UNICODE_SPACES_RE, " ");
}

/**
 * Strictly linear O(N) removal of `<tagName ...>...</tagName>` blocks (no regex backtracking
 * and no repeated suffix scanning when no closing tag exists).
 */
export function stripTagBlocksLinear(html: string, tagName: string, replacement = " "): string {
  // ASCII-only lowercasing preserves exact UTF-16 code-unit offsets for non-ASCII characters like Turkish İ (U+0130)
  const lower = html.replace(/[A-Z]+/g, (m) => m.toLowerCase());
  const openToken = `<${tagName.toLowerCase()}`;
  const closeToken = `</${tagName.toLowerCase()}`;
  const chunks: string[] = [];
  let pos = 0;
  let noMoreClose = false;
  while (pos < html.length) {
    const start = lower.indexOf(openToken, pos);
    if (start === -1) {
      chunks.push(html.slice(pos));
      break;
    }
    const nextCh = lower[start + openToken.length];
    if (nextCh && !/[\s/>]/.test(nextCh)) {
      chunks.push(html.slice(pos, start + openToken.length));
      pos = start + openToken.length;
      continue;
    }
    chunks.push(html.slice(pos, start));
    let closeIdx = -1;
    if (!noMoreClose) {
      let searchCloseFrom = start + openToken.length;
      while (searchCloseFrom < html.length) {
        const candClose = lower.indexOf(closeToken, searchCloseFrom);
        if (candClose === -1) {
          noMoreClose = true;
          break;
        }
        const closeNext = lower[candClose + closeToken.length];
        // HTML5 tokenizer closing-tag boundary: ASCII whitespace, `/`, or `>` (accepts `</script/>`, rejects `</scripture>`)
        if (!closeNext || /[ \t\r\n\f/>]/.test(closeNext)) {
          closeIdx = candClose;
          break;
        }
        // Partial tag-name prefix (e.g. `</scripture>` inside a script string); continue monotonically
        searchCloseFrom = candClose + closeToken.length;
      }
    }
    if (closeIdx === -1) {
      // Unclosed tag: skip just the opening tag bracket so we never drop the rest of the document
      const gtIdx = lower.indexOf(">", start + openToken.length);
      if (gtIdx === -1) {
        pos = html.length;
        break;
      }
      chunks.push(replacement);
      pos = gtIdx + 1;
      continue;
    }
    const closeGt = lower.indexOf(">", closeIdx + closeToken.length);
    chunks.push(replacement);
    pos = closeGt === -1 ? html.length : closeGt + 1;
  }
  return chunks.join("");
}

/**
 * Strictly linear O(N) removal of HTML comments `<!-- ... -->`.
 */
function stripHtmlCommentsLinear(html: string): string {
  const chunks: string[] = [];
  let pos = 0;
  while (pos < html.length) {
    const start = html.indexOf("<!--", pos);
    if (start === -1) {
      chunks.push(html.slice(pos));
      break;
    }
    chunks.push(html.slice(pos, start));
    const end = html.indexOf("-->", start + 4);
    if (end === -1) {
      break;
    }
    chunks.push(" ");
    pos = end + 3;
  }
  return chunks.join("");
}

/**
 * Replaces every tag whose opening matches `open` through its `>`. A regex such as `/<[^>]+>/g` rescans
 * to the end of the input from every unclosed `<`; this stops at the first one that never closes.
 */
function replaceTagsLinear(html: string, open: RegExp, replacement: string): string {
  const re = new RegExp(open.source, "gi");
  const chunks: string[] = [];
  let pos = 0;
  for (let m = re.exec(html); m; m = re.exec(html)) {
    const end = html.indexOf(">", re.lastIndex);
    if (end === -1) break;
    chunks.push(html.slice(pos, m.index), replacement);
    pos = end + 1;
    re.lastIndex = pos;
  }
  chunks.push(html.slice(pos));
  return chunks.join("");
}

/** Linear form of `html.replace(/<[^>]+>/g, " ")`. */
export function stripTagsLinear(html: string): string {
  return replaceTagsLinear(html, /<[^>]/, " ");
}

/** Bounds HTML that only feeds a short snippet, without leaving half a tag at the cut. */
export function clampHtml(html: string, maxChars = 65_536): string {
  if (html.length <= maxChars) return html;
  const cut = html.slice(0, maxChars);
  const open = cut.lastIndexOf("<");
  return open > cut.lastIndexOf(">") ? cut.slice(0, open) : cut;
}

/** Linear form of `/\{\{[^}]+\}\}|\$\{[^}]+\}/.test(text)`: unrendered client-side template markers. */
export function hasUnrenderedTemplate(text: string): boolean {
  if (findTemplatePlaceholders(text).length > 0) return true;
  const runs = text.split("}");
  runs.pop();
  return runs.some((run) => {
    const open = run.indexOf("${");
    return open !== -1 && open + 2 < run.length;
  });
}

/**
 * Strips HTML tags (including double-escaped HTML like Greenhouse `&lt;p&gt;`)
 * and decodes HTML entities into clean, human/LLM-readable plain text.
 */
export function stripHtmlToText(raw: string, maxLen = 16_000): string {
  // Pass 1: remove script/style before decoding (linear O(N), zero regex backtracking)
  let out = stripTagBlocksLinear(stripTagBlocksLinear(raw, "script", " "), "style", " ");
  // Decode entities first so double-encoded HTML (e.g. Greenhouse `&lt;p&gt;`) becomes tags
  out = decodeHtmlEntities(out);
  // Pass 2: remove scripts/styles and convert block boundaries to clean spacing
  out = stripTagBlocksLinear(stripTagBlocksLinear(out, "script", " "), "style", " ")
    .replace(/<(?:br|hr)\s*\/?>/gi, "\n")
    .replace(/<\/(?:p|div|li|tr|h[1-6]|section|article|blockquote)>/gi, "\n");
  out = stripTagsLinear(replaceTagsLinear(out, /<li/, "- "));
  // Pass 3: decode any remaining entities, normalize invisible Unicode/NBSP, collapse whitespace
  out = normalizeInvisibleText(decodeHtmlEntities(out))
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t\f\v]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  // Strip Yoast SEO / WordPress RSS trailing attribution ONLY when it matches the exact
  // boilerplate footer shape (`The post <Title> appeared first on <Site Name>.`) in a separate
  // trailing paragraph (or after a truncation ellipsis), preserving ordinary prose.
  const postIdx = out.lastIndexOf("The post ");
  if (postIdx > 0) {
    const precededByBreak =
      out[postIdx - 1] === "\n" ||
      /(?:\[\.\.\.\]|\[…\]|\.\.\.|…)\s*$/.test(out.slice(Math.max(0, postIdx - 12), postIdx));
    const appIdx = out.indexOf(" appeared first on ", postIdx + 9);
    const postTitle = appIdx > postIdx ? out.slice(postIdx + 9, appIdx).trim() : "";
    const tail = appIdx > postIdx ? out.slice(appIdx + 19).trim() : "";
    const hasTrailingPeriod = tail.endsWith(".");
    const siteName = hasTrailingPeriod ? tail.slice(0, -1).trim() : "";
    const siteWords = siteName ? siteName.split(/\s+/) : [];
    const looksLikeProseTail =
      /^(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|january|february|march|april|may|june|july|august|september|october|november|december|\d{1,2}\b|the\s+(?:day|morning|evening|week|month|year|first|second|same|following|web|internet|radio|news|press|paper|papers|blog|site|platform|forum|list|page|feed)|a\s+|an\s+|its\s+|their\s+|our\s+|my\s+|his\s+|her\s+|social\s+(?:media|networks?)|online|print|television|tv|radio)\b/i.test(
        siteName,
      ) ||
      /\b(?:when|while|before|after|because|although|since|during|where|which|that|was|were|had|have|has|will|would|could|should|published|released|announced)\b/i.test(
        siteName,
      );
    const looksLikeProseSubject =
      /^(?:about|regarding|explaining|covering|that|which|who|whom|whose|from|on|in|for|with)\s+\S/i.test(
        postTitle,
      ) ||
      /^(?:I|we|they|he|she|it|you|this|these|those)\s+[a-z]/.test(postTitle) ||
      /^(?:my|our|your|his|her|its|their|a|an|the)\s+[a-z][a-z'’-]*\s+[a-z]/.test(postTitle);
    const hasSiteBrandShape = /[\p{Lu}.]/u.test(siteName) || !/^[a-z\s]+$/.test(siteName);
    const isSingleTrailingAttribution =
      precededByBreak &&
      appIdx > postIdx &&
      hasTrailingPeriod &&
      postTitle.length >= 2 &&
      postTitle.length <= 160 &&
      !looksLikeProseSubject &&
      hasSiteBrandShape &&
      siteName.length >= 2 &&
      siteName.length <= 60 &&
      siteWords.length <= 6 &&
      !siteName.includes("\n") &&
      !/[?!,;]/.test(siteName) &&
      !/[.!?]\s+\S/.test(tail) &&
      !looksLikeProseTail;
    if (isSingleTrailingAttribution) {
      out = out.slice(0, postIdx).trimEnd();
    }
  }
  return out.length > maxLen ? out.slice(0, maxLen).trimEnd() : out;
}

function extractNestedDisplayLabel(val: unknown): string | null {
  if (typeof val === "string" && val.trim().length >= 2 && val.trim().length <= 80 && /\p{L}/u.test(val)) {
    return val.trim();
  }
  const obj = Array.isArray(val) ? val[0] : val;
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    const rec = obj as Record<string, unknown>;
    const preferred = rec.rendered ?? rec.name ?? rec.title ?? rec.shortName ?? rec.label ?? rec.text;
    if (typeof preferred === "string" && preferred.trim()) return preferred.trim();
    for (const [k, v] of Object.entries(rec)) {
      if (typeof v !== "string") continue;
      const t = v.trim();
      if (
        t.length >= 2 &&
        t.length <= 60 &&
        /\p{L}/u.test(t) &&
        !/^(?:id|uid|img|logo|icon|color|code|slug|url|href|abbr)$/i.test(k) &&
        !/^https?:\/\/|^[0-9a-f-]{12,}$|\.(?:png|jpe?g|svg|webp)$/i.test(t)
      ) {
        return t;
      }
    }
  }
  return null;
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
          continue;
        }
        // Generic fallback for structured paired-entity records (two nested labeled entities + optional paired counts/status)
        const nestedLabels: string[] = [];
        const pairedNums: string[] = [];
        let shortStatus = "";
        for (const [k, v] of Object.entries(rec)) {
          if (v && typeof v === "object") {
            const lbl = extractNestedDisplayLabel(v);
            if (lbl && !nestedLabels.includes(lbl) && nestedLabels.length < 2) {
              nestedLabels.push(lbl);
            }
          } else if (
            (typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 999) ||
            (typeof v === "string" && /^\d{1,3}$/.test(v.trim()))
          ) {
            if (!/^(?:id|uid|code|index|pos|order|rank|status)$/i.test(k) && pairedNums.length < 2) {
              pairedNums.push(String(v).trim());
            }
          } else if (
            !shortStatus &&
            typeof v === "string" &&
            v.trim().length >= 2 &&
            v.trim().length <= 8 &&
            !/^(?:id|uid|code|key|slug)$/i.test(k) &&
            /^(?:[A-Z]{2,5}|\d{1,3}(?:\+\d+)?['′]?)$/.test(v.trim())
          ) {
            shortStatus = ` (${v.trim()})`;
          }
        }
        if (nestedLabels.length === 2) {
          const mid = pairedNums.length === 2 ? ` ${pairedNums[0]}-${pairedNums[1]} ` : " vs ";
          parts.push(`${nestedLabels[0]}${mid}${nestedLabels[1]}${shortStatus}`);
          if (parts.length >= 5) break;
        } else if (nestedLabels.length === 1) {
          parts.push(nestedLabels[0]);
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
    const m = matchSafeRegex(rule.regex, str, 1_024);
    if (!m) return null;
    str = (m[rule.regexGroup ?? 1] ?? m[0] ?? "").trim();
    if (!str) return null;
  }

  switch (rule.transform) {
    case "price": {
      const parsed = parseLocalePriceNumber(str);
      return parsed;
    }
    case "price_cents": {
      const parsed = parseLocalePriceNumber(str);
      if (parsed === null) return null;
      const hasDecimalSep = /[.,]\d{1,2}(?!\d)/.test(str);
      return hasDecimalSep ? parsed : Number((parsed / 100).toFixed(2));
    }
    case "number": {
      if (typeof raw === "number" && Number.isFinite(raw) && !rule.regex) {
        return raw;
      }
      const cleaned = str.replace(/,/g, "");
      const m = cleaned.match(/-?\d+(?:\.\d+)?(?:e[+-]?\d+)?/i);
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
      if (
        safeUrl === "#" ||
        safeUrl === "/#" ||
        safeUrl.startsWith("#") ||
        /^(?:javascript|vbscript|data|file|about|blob):/i.test(safeUrl)
      ) {
        return null;
      }
      if (safeUrl.startsWith("http://") || safeUrl.startsWith("https://")) {
        try {
          const parsed = new URL(safeUrl);
          return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.toString() : null;
        } catch {
          return null;
        }
      }
      if (safeUrl.startsWith("//")) {
        try {
          const parsed = new URL(`https:${safeUrl}`);
          return parsed.protocol === "https:" ? parsed.toString() : null;
        } catch {
          return null;
        }
      }
      let prefix = rule.urlPrefix ?? baseOrigin ?? "";
      // Resolve document-relative links against the live runtime document URL (`baseOrigin`) whenever
      // `rule.urlPrefix` is on the same origin and is NOT a deliberate directory slug prefix (e.g. `/products/`),
      // or whenever the href is explicitly document-relative (`./` or `../`).
      if (rule.urlPrefix && baseOrigin && !safeUrl.startsWith("/")) {
        try {
          const pUrl = new URL(rule.urlPrefix);
          const bUrl = new URL(baseOrigin);
          if (pUrl.origin === bUrl.origin) {
            const isExplicitDocRelative = safeUrl.startsWith("./") || safeUrl.startsWith("../");
            const isRootOnlyPrefix = pUrl.pathname === "/" || pUrl.pathname === "";
            const isDocumentFilePrefix = !pUrl.pathname.endsWith("/");
            if (isExplicitDocRelative || ((isRootOnlyPrefix || isDocumentFilePrefix) && bUrl.pathname && bUrl.pathname !== "/")) {
              prefix = baseOrigin;
            }
          }
        } catch {
          // keep rule.urlPrefix
        }
      }
      if (!prefix) return safeUrl;
      try {
        const resolved = new URL(safeUrl, prefix);
        return resolved.protocol === "http:" || resolved.protocol === "https:"
          ? resolved.toString()
          : null;
      } catch {
        return null;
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
  const stripped = stripHtmlToText(clampHtml(raw), maxLen + 64).replace(/\s+/g, " ").trim();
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
      ["summary", "descriptionPlain", "description", "excerpt", "snippet", "tagline"],
      160,
    );
    if (sum) item.summary = sum;
  }

  if (!hasVal("category")) {
    const cat = pickFirstText(rec, ["category", "product_type", "productType"], 50);
    if (cat) item.category = cat;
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

export function parseLocalePriceNumber(raw: string): number | null {
  const tokenMatch = raw.match(/(\d[\d.,\s\u00A0']*\d|\d)/);
  if (!tokenMatch) return null;
  let token = tokenMatch[1].replace(/[\s\u00A0']/g, "");
  const lastComma = token.lastIndexOf(",");
  const lastDot = token.lastIndexOf(".");

  if (lastComma !== -1 && lastDot !== -1) {
    // Both separators present: whichever appears last is the decimal separator
    // e.g. "1.234,56" -> 1234.56 (EU), "1,234.56" -> 1234.56 (US)
    if (lastComma > lastDot) {
      token = token.replace(/\./g, "").replace(",", ".");
    } else {
      token = token.replace(/,/g, "");
    }
  } else if (lastComma !== -1) {
    const afterComma = token.slice(lastComma + 1);
    const commaCount = (token.match(/,/g) ?? []).length;
    if (commaCount === 1 && afterComma.length >= 1 && afterComma.length <= 2) {
      // European decimal comma (e.g. "12,99 €")
      token = token.replace(",", ".");
    } else {
      // Thousand separator commas (e.g. "1,200" or "1,200,000")
      token = token.replace(/,/g, "");
    }
  } else if (lastDot !== -1) {
    const afterDot = token.slice(lastDot + 1);
    const beforeDot = token.slice(0, lastDot);
    const dotCount = (token.match(/\./g) ?? []).length;
    const isEuroCurrency = /[€]|\bEUR\b/i.test(raw);
    // Treat `.ddd` as thousands separator ONLY for multi-dot numbers (1.234.567) OR
    // European-currency integer >= 1 (e.g. "1.234 €"), NEVER for "$0.125" or "0.125"!
    if (
      dotCount > 1 ||
      (isEuroCurrency &&
        afterDot.length === 3 &&
        /^[1-9]\d{0,2}$/.test(beforeDot))
    ) {
      token = token.replace(/\./g, "");
    }
  }

  const num = Number(token);
  return Number.isFinite(num) ? num : null;
}

const OPAQUE_CASE_SENSITIVE_FIELD_RE = /^(?:id|uid|uuid|sku|handle|slug|code|key|hash|asin|isbn|token|cursor)$/i;

/**
 * Type-aware deduplication key normalizer:
 * - URL fields: lowercases protocol & hostname, drops default ports, preserves pathname & query case.
 * - Opaque identifiers (id/sku/handle/code/slug): preserves exact case.
 * - Human text fields (title/summary/name): case-insensitive whitespace-normalized.
 */
export function normalizeDedupeKey(
  val: unknown,
  fieldName: string,
  rule?: FieldExtractRule,
): string {
  const raw = String(val).trim();
  if (!raw) return "";
  if (fieldName === "url" || rule?.transform === "url") {
    try {
      const u = new URL(raw);
      return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${u.pathname}${u.search}${u.hash}`;
    } catch {
      return raw;
    }
  }
  if (OPAQUE_CASE_SENSITIVE_FIELD_RE.test(fieldName)) {
    return raw;
  }
  return raw.replace(/\s+/g, " ").toLowerCase();
}

export function extractFromJson(
  body: string,
  itemsPath: string | undefined,
  fields: Record<string, FieldExtractRule>,
  baseOrigin?: string,
  limit?: number,
  dedupeBy?: string,
  opts?: { allowAutoEnrich?: boolean; maxRawRows?: number },
): ExtractedItem[] {
  const parsed = JSON.parse(body) as unknown;
  const rawItems = itemsPath ? getByPath(parsed, itemsPath) : parsed;
  const list = Array.isArray(rawItems) ? rawItems : rawItems ? [rawItems] : [];

  const results: ExtractedItem[] = [];
  const seen = new Set<string>();
  const allowAutoEnrich = opts?.allowAutoEnrich ?? true;
  const maxRawRows = opts?.maxRawRows;
  let rawInspected = 0;
  for (const row of list) {
    if (maxRawRows && rawInspected >= maxRawRows) break;
    rawInspected++;
    if (limit !== undefined && results.length >= limit) break;
    const item: ExtractedItem = {};
    for (const [fieldName, rule] of Object.entries(fields)) {
      if (fieldName === "__proto__" || fieldName === "constructor" || fieldName === "prototype") {
        continue;
      }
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
    if (allowAutoEnrich) {
      autoEnrichFromRawObject(row, item);
    }
    if (dedupeBy && item[dedupeBy] !== null && item[dedupeBy] !== undefined) {
      const key = normalizeDedupeKey(item[dedupeBy], dedupeBy, fields[dedupeBy]);
      if (key) {
        if (seen.has(key)) continue;
        seen.add(key);
      }
    }
    results.push(item);
  }
  return results;
}

function normalizeHtmlKvLabel(raw: string): string {
  return normalizeInvisibleText(raw)
    .replace(/\s+/g, " ")
    .trim()
    .replace(/(?<!:):+$/, "")
    .trim()
    .toLowerCase();
}

/** What stands right after the element that says this word and nothing else, in pages that write their facts without a table. */
function besideLabel($: cheerio.CheerioAPI, $root: cheerio.Cheerio<any>, label: string): string | undefined {
  const wanted = normalizeHtmlKvLabel(label);
  const textOf = (node: unknown) => normalizeInvisibleText($(node as never).text()).replace(/\s+/g, " ").trim();
  let scanned = 0;
  let places = 0;
  let found: string | undefined;
  $root.find("*").each((_i, node) => {
    if (found !== undefined || ++scanned > 20_000) return false;
    const own = $(node).children().length === 0 ? textOf(node) : "";
    if (!own || own.length > 90 || normalizeHtmlKvLabel(own) !== wanted) return undefined;
    // A word that stands there so often names no value.
    if (++places > 200) return false;
    // Up from the word, as long as it is all that the box around it says.
    let at: unknown = node;
    for (let level = 0; level < 4; level++) {
      const parent = $(at as never).parent();
      if (parent.length === 0) return undefined;
      const all = parent.contents().toArray() as unknown[];
      const place = all.indexOf(at);
      const after = all.slice(place + 1).find((one) => textOf(one));
      if (after !== undefined) {
        // In the middle of a sentence it is a word like any other.
        const before = all.slice(0, place).reverse().find((one) => textOf(one)) as { type?: string } | undefined;
        // Names under each other in one cell stay apart.
        const value = (after as { type?: string }).type === "text" ? textOf(after) : extractReadableElementText($, $(after as never)).replace(/\s+/g, " ").trim();
        if (before?.type === "text" || value.length > 1200) return undefined;
        found = value;
        return false;
      }
      if (all.slice(0, place).some((one) => textOf(one))) return undefined;
      at = parent.get(0);
    }
    return undefined;
  });
  return found;
}

function buildHtmlKeyValueMap(
  $: cheerio.CheerioAPI,
  $root: cheerio.Cheerio<any>,
): Map<string, string> {
  const map = new Map<string, string>();
  let scanned = 0;
  $root.find("th, dt").each((_i, node) => {
    if (++scanned > 600) return false;
    const $node = $(node);
    if ($node.find("table").length > 0) return undefined;
    const tag = (node as { tagName?: string }).tagName?.toLowerCase();
    const $val = tag === "th" ? $node.next("td") : $node.next("dd");
    if ($val.length === 0) return undefined;
    if ($val.find("table, form, input, select, textarea, button").length > 0) return undefined;
    const key = normalizeHtmlKvLabel($node.text());
    if (!key || key.length < 2 || key.length > 80) return undefined;
    const val = normalizeInvisibleText($val.text()).replace(/\s+/g, " ").trim();
    if (!val || val.length > 1200) return undefined;
    if (!map.has(key)) map.set(key, val);
    return undefined;
  });

  // Fallback for colon-labeled 2-col or 4-col <tr><td>Label:</td><td>Value</td></tr> tables
  let scannedRows = 0;
  $root.find("tr").each((_i, row) => {
    if (++scannedRows > 400) return false;
    const $cells = $(row).children("td");
    if ($cells.length !== 2 && $cells.length !== 4) return undefined;
    for (let c = 0; c < $cells.length; c += 2) {
      const $k = $cells.eq(c);
      const $v = $cells.eq(c + 1);
      if ($k.find("table").length > 0 || $v.find("table, form, input, select, textarea, button").length > 0) {
        continue;
      }
      const rawK = normalizeInvisibleText($k.text()).replace(/\s+/g, " ").trim();
      if (!rawK.endsWith(":")) continue;
      const key = normalizeHtmlKvLabel(rawK);
      if (!key || key.length < 2 || key.length > 80 || map.has(key)) continue;
      const val = normalizeInvisibleText($v.text()).replace(/\s+/g, " ").trim();
      if (val && val.length <= 1200) {
        map.set(key, val);
      }
    }
    return undefined;
  });

  return map;
}

const BLOCK_SPACE_TAGS = new Set([
  "p", "div", "li", "tr", "td", "th", "dt", "dd", "br", "hr",
  "h1", "h2", "h3", "h4", "h5", "h6", "section", "article",
  "header", "footer", "blockquote", "pre", "figcaption", "ul", "ol", "dl", "nav", "aside", "main",
]);

const INLINE_BOUNDARY_TAGS = new Set([
  "span", "a", "small", "label", "time", "button", "badge",
]);

const SKIP_TEXT_TAGS = new Set(["script", "style", "noscript", "svg", "template"]);
const MAX_READABLE_TEXT_NODES = 4000;
const MAX_READABLE_TEXT_DEPTH = 48;

/**
 * Space-preserving readable HTML text extractor:
 * Prevents adjacent block/inline UI badges (`<span>$5</span><span>Prize</span>`,
 * `<span>Sentence A.</span><span>Sentence B.</span>`, `<div>Q?</div><div>Answer</div>`)
 * from jamming together while preserving adjacent numbers (`<span>20</span><span>26</span>`),
 * decimals (`<span>10.</span><span>50</span>`), mid-word emphasis (`<strong>Web</strong>Rail`),
 * and CJK compounds (`<span>\u6771\u4EAC</span><span>\u99C5</span>`).
 */
export function extractReadableElementText(
  $: cheerio.CheerioAPI,
  $el: cheerio.Cheerio<any>,
): string {
  if ($el.length === 0) return "";
  const parts: string[] = [];
  let visitedNodes = 0;

  let pendingBoundary = false;

  const pushSpace = () => {
    if (parts.length > 0 && parts[parts.length - 1] !== " ") {
      parts.push(" ");
    }
    pendingBoundary = false;
  };

  const pushText = (raw: string, afterInlineBoundary: boolean) => {
    const norm = normalizeInvisibleText(raw);
    if (!norm) return;
    if ((afterInlineBoundary || pendingBoundary) && parts.length > 0 && parts[parts.length - 1] !== " ") {
      const prev = parts[parts.length - 1] ?? "";
      const prevTrimEnd = prev.trimEnd();
      const nextTrimStart = norm.trimStart();
      if (prevTrimEnd && nextTrimStart && prev === prevTrimEnd && norm === nextTrimStart) {
        const lastCh = prevTrimEnd[prevTrimEnd.length - 1] ?? "";
        const firstCh = nextTrimStart[0] ?? "";
        const startsPunct = /^[,.;:!?)\]}'"’]/.test(firstCh) || /^['’]s\b/i.test(nextTrimStart);
        // Never split split-digit numbers (`20`+`26`), decimals (`10.`+`50`), currency+amount (`$`+`5`),
        // or adjacent CJK/Hangul script characters (`\u6771\u4EAC`+`\u99C5`)
        const isSplitNumber =
          (/\d$/.test(prevTrimEnd) && /^\d/.test(nextTrimStart)) ||
          (/\d\.$/.test(prevTrimEnd) && /^\d/.test(nextTrimStart));
        const isCurrencyBeforeNumber =
          /^[€$£¥₩₹]$/.test(lastCh) && /^[\d.]/.test(nextTrimStart);
        const isAdjacentNoSpaceScript =
          /[\u3040-\u9FFF\uAC00-\uD7AF\u3130-\u318F\u1100-\u11FF]$/.test(lastCh) &&
          /^[\u3040-\u9FFF\uAC00-\uD7AF\u3130-\u318F\u1100-\u11FF]/.test(firstCh);
        if (!startsPunct && !isSplitNumber && !isCurrencyBeforeNumber && !isAdjacentNoSpaceScript) {
          const prevEndsSentenceOrPct = /[,;!?%)\]]$/.test(lastCh) || (/[^0-9]\.$/.test(prevTrimEnd));
          const nextStartsWordBoundary =
            /^[A-Z€$£¥₩₹(\uAC00-\uD7AF\u0400-\u04FF\u0600-\u06FF\u10A0-\u10FF]/.test(firstCh) ||
            (/^\d/.test(firstCh) && /\p{L}$/u.test(lastCh));
          const prevIsTokenOrDigit = prevTrimEnd.length >= 2 || /\d$/.test(lastCh);
          if (
            prevEndsSentenceOrPct ||
            (prevIsTokenOrDigit && nextStartsWordBoundary && /[\p{L}\p{N}]/u.test(lastCh))
          ) {
            parts.push(" ");
          }
        }
      }
    }
    pendingBoundary = false;
    parts.push(norm);
  };

  const walk = (node: any, depth: number, inlineBoundary: boolean) => {
    if (!node || depth > MAX_READABLE_TEXT_DEPTH || visitedNodes >= MAX_READABLE_TEXT_NODES) return;
    visitedNodes++;
    if (node.type === "text") {
      if (typeof node.data === "string" && node.data.length > 0) {
        pushText(node.data, inlineBoundary);
      }
      return;
    }
    if (node.type !== "tag" && node.type !== "root") return;
    const tag = String(node.name ?? "").toLowerCase();
    if (SKIP_TEXT_TAGS.has(tag)) return;
    if (tag === "br" || tag === "hr") {
      pushSpace();
      return;
    }
    // "$0.0" with a small 5 and "3214" is not 0.053214, and a mark for a footnote is no digit of the figure before it.
    if ((tag === "sub" || tag === "sup") && /\d$/.test(parts.at(-1) ?? "")) {
      const small = $(node).text().trim();
      if (/^\d{1,3}$/.test(small)) {
        const as = tag === "sub" ? "\u2080\u2081\u2082\u2083\u2084\u2085\u2086\u2087\u2088\u2089" : "\u2070\u00b9\u00b2\u00b3\u2074\u2075\u2076\u2077\u2078\u2079";
        parts.push(small.replace(/\d/g, (digit) => as[Number(digit)]!));
        return;
      }
    }
    const isBlock = BLOCK_SPACE_TAGS.has(tag);
    const isInlineBoundary = INLINE_BOUNDARY_TAGS.has(tag);
    if (isBlock) pushSpace();
    const children = node.children ?? [];
    for (let i = 0; i < children.length; i++) {
      if (visitedNodes >= MAX_READABLE_TEXT_NODES) break;
      walk(children[i], depth + 1, isInlineBoundary && i === 0);
    }
    if (isBlock) pushSpace();
    else if (isInlineBoundary) pendingBoundary = true;
  };

  walk($el.get(0), 0, false);
  return parts.join("").replace(/\s+/g, " ").trim();
}

const SECTION_CTA_BOILERPLATE_RE =
  /^(?:read more|learn more|view more|see more|see all(?:\s+\w+){0,2}|view all(?:\s+\w+){0,2}|details|view details|buy now|shop now|add to cart|quick view|quick add|sign in|log in|sign up|register|get started|start free trial|try free|get code|show code|copy code|get deal|view deal|claim now|watch now|play now|play(?: the)? video|watch(?: the)? video|download|download app|open app|get app|call us|contact us|chat now|talk to us|next|prev|previous|back|close|skip|skip(?: to| the)? carousel|passer le carrousel|skip to(?: main)? content|share|save|more|search|submit|subscribe|accept|accept all|reject all|manage cookies|cookie settings|privacy choices|loading\.{0,3}|loading…|\u8A73\u7D30\u3092\u898B\u308B|\u3082\u3063\u3068\u898B\u308B|\u8A73\u3057\u304F\u898B\u308B|\u4E00\u89A7\u3092\u898B\u308B)$/i;

const SECTION_SKIP_HREF_RE = /^(?:#|javascript:|vbscript:|mailto:|tel:|data:|file:|about:|blob:)|\/#$/i;
const SECTION_IMAGE_HREF_RE = /\.(?:jpg|jpeg|png|gif|webp|svg|ico|bmp|avif)(?:[?#]|$)/i;
const SECTION_LOW_PRIORITY_HREF_RE =
  /(?:^\/(?:user|users|author|authors|tag|tags|category|categories|login|signin|sign-in|register|signup|privacy|terms|cookie)|\/sharer(?:\.php)?|\/share(?:[/?]|$)|\/intent\/(?:tweet|post|share))/i;

const GENERIC_SECTION_SELECTOR_RE =
  /^(?:(?:main|article)\s+)?(?:h[1-6]|p)(?:\s*,\s*(?:(?:main|article)\s+)?(?:h[1-6]|p))*$/i;

const BOILERPLATE_ANCESTOR_CLASS_RE =
  /(?:^|[\s_-])(?:cookie|consent|onetrust|gdpr|ccpa|privacy-banner|cmp-|clause|seo-?text|site-?footer|site-?header|navbar|menubar|topbar|sidebar|breadcrumb|modal|popup|drawer)(?:$|[\s_-])/i;

function isInsideBoilerplateRegion($: cheerio.CheerioAPI, $el: cheerio.Cheerio<any>): boolean {
  if ($el.closest('footer, nav, aside, [role="dialog"], [aria-modal="true"], [role="navigation"], [role="banner"], [role="contentinfo"]').length > 0) {
    return true;
  }
  const $hdr = $el.closest("header");
  if ($hdr.length > 0 && $hdr.closest("main, article, section").length === 0) {
    const heroH1Len = $hdr.find("h1").first().text().replace(/\s+/g, " ").trim().length;
    if (heroH1Len < 8) {
      return true;
    }
  }
  const parents = $el.parents().slice(0, 6).toArray();
  for (const p of parents) {
    const tag = String((p as { tagName?: string }).tagName ?? "").toLowerCase();
    if (tag === "body" || tag === "html" || tag === "main") break;
    const ident = `${$(p).attr("class") ?? ""} ${$(p).attr("id") ?? ""}`;
    if (ident.trim() && BOILERPLATE_ANCESTOR_CLASS_RE.test(ident)) {
      return true;
    }
  }
  return false;
}

export function isInlineNavParagraph($: cheerio.CheerioAPI, $p: cheerio.Cheerio<any>): boolean {
  const anchors = $p.find("a[href]");
  if (anchors.length < 3) return false;
  const fullText = extractReadableElementText($, $p);
  if (!fullText) return true;
  const bulletSeps = (fullText.match(/[•|·]/g) ?? []).length;
  if (bulletSeps >= 3 && anchors.length >= 3) return true;
  if (anchors.length >= 4) {
    let linkLen = 0;
    anchors.each((_i, a) => {
      linkLen += $(a).text().replace(/\s+/g, " ").trim().length;
    });
    if (linkLen / Math.max(1, fullText.length) >= 0.65) return true;
  }
  return false;
}

const TRAILING_CTA_RE =
  /(?:(?<=[.!?·|•\u3002\uFF01\uFF1F])\s+|\s+)(?:explore|learn more|read more|read story|read article|read post|view story|view more|view details|get started|see more|see details|play(?:\s+the)?\s+video|watch(?:\s+the)?\s+video|\u8A73\u7D30\u3092\u898B\u308B|\u3082\u3063\u3068\u898B\u308B|\u8A73\u3057\u304F\u898B\u308B|\u4E00\u89A7\u3092\u898B\u308B)\s*$/i;

// The lookbehind starts the trailing match only where a run begins, so inner runs are scanned once.
const EDGE_ARROWS_RE = /^[↗↘→←➔➜➤▸►»\s]+|(?<![↗↘→←➔➜➤▸►»\s])[↗↘→←➔➜➤▸►»\s]+$/g;

function dedupeRepeatedSummaryText(txt: string, stripTrailingCta = true): string {
  // 1) Strip ONLY leading/trailing decorative UI icon arrows (never mid-prose arrows like "Apply heat → stir slowly"),
  // trailing "Last Verified/Updated" stamps, and trailing standalone CTA labels (bounded loop, zero backreferences).
  txt = txt
    .replace(EDGE_ARROWS_RE, "")
    .replace(/(?:\s+Verified)?\s+Last\s+(?:Verified|Updated|Checked)\s*:[^.!?]{0,60}$/i, "")
    .replace(/\s+/g, " ")
    .trim();
  if (stripTrailingCta) {
    for (let pass = 0; pass < 3; pass++) {
      const next = txt
        .replace(TRAILING_CTA_RE, "")
        .replace(EDGE_ARROWS_RE, "")
        .trim();
      if (next === txt) break;
      txt = next;
    }
  }
  // 2) Collapse verbatim duplicated text halves (e.g. Webflow/Framer hover-duplicate prose)
  const len = txt.length;
  if (len >= 40) {
    const mid = Math.floor(len / 2);
    for (let offset = -3; offset <= 3; offset++) {
      const split = mid + offset;
      if (split > 15 && split < len - 15) {
        const left = txt.slice(0, split).trim();
        const right = txt.slice(split).trim();
        if (left.length >= 16 && left.toLowerCase() === right.toLowerCase()) {
          txt = left;
          break;
        }
      }
    }
  }
  // 3) Deduplicate ALL repeated sentences (handles multi-sentence pair repetition [A, B, A, B])
  const sentences = txt.split(/(?<=[.!?])\s+/);
  if (sentences.length >= 2) {
    const deduped: string[] = [];
    const seenSent = new Set<string>();
    for (const s of sentences) {
      const k = s.trim().toLowerCase();
      if (!k || seenSent.has(k)) continue;
      seenSent.add(k);
      deduped.push(s.trim());
    }
    txt = deduped.join(" ");
  }
  return txt.trim();
}

function escapeRegExpLiteral(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isWordBoundaryChar(ch: string | undefined): boolean {
  if (!ch) return true;
  return !/[\p{L}\p{N}_]/u.test(ch);
}

const STRONG_META_DELIM_START_RE = /^(?:\s*[:|–—·•/]\s*|\s+-(?:\s+|$))/;
const STRONG_META_DELIM_END_RE = /(?:\s*[:|–—·•/]\s*|(?:^|\s+)-\s*)$/;
const DATE_LIKE_META_RE =
  /(?:\b\d{4}\b|\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}\b|\b\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b|\b\d+\s+(?:min|mins|minute|minutes|hr|hrs|hour|hours|day|days|week|weeks)\s+ago\b)/i;
const LEADING_PROSE_CONT_VERB_RE =
  /^(?:is|are|was|were|be|been|has|have|had|will|would|can|could|may|might|must|shall|should|announced|released|launched|reported|said|says|reveals|shows|offers|provides|introduces|unveils|promises|enables|helps|makes|brings|leads|led|wrote|published)\b/i;

/**
 * Removes a verbatim metadata value (author or publishedAt) from a summary ONLY when it is an
 * exact echo, preceded by an explicit attribution prefix (`by `), or bounded by explicit strong
 * metadata delimiters (`:`, `|`, `-`, en/em dash, middle dot, bullet, `/`), never stripping plain prose subjects.
 */
function stripBoundaryMetadataEcho(summary: string, metaValue: string): string {
  const mv = metaValue.trim();
  if (mv.length < 3 || summary.length < mv.length) return summary;
  const lowerSum = summary.toLowerCase();
  const lowerMv = mv.toLowerCase();
  const isDateLike = DATE_LIKE_META_RE.test(mv);
  // Leading exact match (at offset 0, or after "by " when mv itself does not already start with "by ")
  const candidateOffsets: Array<{ offset: number; hasExplicitBy: boolean }> = [{ offset: 0, hasExplicitBy: false }];
  const byPrefixMatch = /^(?:by|di|par|von|por|de)\s+/i.exec(summary);
  if (byPrefixMatch && !/^(?:by|di|par|von|por|de)\s+/i.test(mv)) {
    candidateOffsets.push({ offset: byPrefixMatch[0].length, hasExplicitBy: true });
  }
  for (const { offset: startOffset, hasExplicitBy } of candidateOffsets) {
    if (
      lowerSum.startsWith(lowerMv, startOffset) &&
      isWordBoundaryChar(summary[startOffset + mv.length])
    ) {
      const rest = summary.slice(startOffset + mv.length);
      if (!rest.trim()) return "";
      if (STRONG_META_DELIM_START_RE.test(rest)) {
        return rest.replace(STRONG_META_DELIM_START_RE, "").trim();
      }
      if (hasExplicitBy && /^\s+/.test(rest)) {
        return rest.trim();
      }
      if (
        isDateLike &&
        /^\s+[A-ZÀ-ÿ0-9"“'¿¡]/.test(rest) &&
        !LEADING_PROSE_CONT_VERB_RE.test(rest.trim())
      ) {
        return rest.trim();
      }
    }
  }
  // Trailing match bounded by strong delimiter, explicit attribution prefix, or trailing date
  if (
    lowerSum.endsWith(lowerMv) &&
    isWordBoundaryChar(summary[summary.length - mv.length - 1])
  ) {
    const before = summary.slice(0, summary.length - mv.length);
    if (!before.trim()) return "";
    if (STRONG_META_DELIM_END_RE.test(before)) {
      return before.replace(STRONG_META_DELIM_END_RE, "").trim();
    }
    if (/\b(?:by|di|par|von|por|de)\s+$/i.test(before)) {
      return before.replace(/(?<![\s:|\-–—·•/])[\s:|\-–—·•/]*\b(?:by|di|par|von|por|de)\s+$/i, "").trim();
    }
    if (isDateLike && /[.!?]\s+$/.test(before)) {
      return before.trim();
    }
  }
  // Explicitly delimiter-wrapped interior metadata (e.g. "Headline | Jan 12, 2026 | Summary")
  const delimRe = new RegExp(
    `(?<![|·•—/])[|·•—/]+\\s*${escapeRegExpLiteral(mv)}\\s*[|·•—/]+`,
    "i",
  );
  if (delimRe.test(summary)) {
    return summary.replace(delimRe, " · ").replace(/\s+/g, " ").trim();
  }
  return summary;
}

function isLinkListClone($: cheerio.CheerioAPI, $clone: cheerio.Cheerio<any>, cloneText: string): boolean {
  const cloneAnchors = $clone.find("a[href]");
  if (cloneAnchors.length < 2 || !cloneText) return false;
  let anchorChars = 0;
  cloneAnchors.each((_i, a) => {
    anchorChars += extractReadableElementText($, $(a)).length;
  });
  return anchorChars / cloneText.length >= 0.75;
}

function cleanSectionSummaryCandidate(raw: string, titleText?: string): string | null {
  let txt = normalizeInvisibleText(raw).replace(/\s+/g, " ").trim();
  if (!txt || findTemplatePlaceholders(txt).length > 0) return null;
  txt = dedupeRepeatedSummaryText(txt);
  if (titleText) {
    const normTitle = titleText.replace(/\s+/g, " ").trim();
    const lowerTitle = normTitle.toLowerCase();
    const lowerTxt = txt.toLowerCase();
    if (lowerTxt === lowerTitle) {
      return null;
    }
    if (
      normTitle.length >= 4 &&
      lowerTxt.startsWith(lowerTitle) &&
      isWordBoundaryChar(txt[normTitle.length])
    ) {
      const rest = txt.slice(normTitle.length);
      const restTrim = rest.trim();
      const hasStrongDelim = STRONG_META_DELIM_START_RE.test(rest);
      const isPureNonProseRemainder = !/\p{L}{2,}/u.test(restTrim);
      const isFullHeadlineConcat =
        normTitle.length >= 24 &&
        normTitle.split(/\s+/).length >= 4 &&
        /^\s+/.test(rest) &&
        /^[A-ZÀ-ÿ0-9"“'¿¡\u3040-\u9FFF\uAC00-\uD7AF\u0400-\u04FF\u0600-\u06FF\u10A0-\u10FF]/.test(restTrim) &&
        !LEADING_PROSE_CONT_VERB_RE.test(restTrim);
      if (isPureNonProseRemainder) {
        return null;
      } else if (hasStrongDelim) {
        txt = rest.replace(STRONG_META_DELIM_START_RE, "").trim();
      } else if (isFullHeadlineConcat) {
        txt = restTrim;
      }
    } else if (
      normTitle.length >= 4 &&
      lowerTxt.includes(lowerTitle)
    ) {
      const idx = lowerTxt.indexOf(lowerTitle);
      if (isWordBoundaryChar(txt[idx - 1]) && isWordBoundaryChar(txt[idx + normTitle.length])) {
        const beforeRaw = txt.slice(0, idx);
        const afterRaw = txt.slice(idx + normTitle.length);
        const beforeTrim = beforeRaw.trim();
        const afterTrim = afterRaw.trim();
        const hasStrongBoundary =
          (beforeTrim === "" || STRONG_META_DELIM_END_RE.test(beforeRaw)) &&
          (afterTrim === "" || STRONG_META_DELIM_START_RE.test(afterRaw));
        const singleRemainder = beforeTrim === "" ? afterTrim : afterTrim === "" ? beforeTrim : null;
        const isShortCountBadgeStamp =
          singleRemainder !== null &&
          singleRemainder.length <= 20 &&
          !/[.!?。！？]/.test(txt) &&
          (!/\p{L}/u.test(singleRemainder) ||
            /^(?:[\d,.]+\+?\s*(?:coupons?|deals?|offers?|items?|results?|reviews?|comments?|posts?|articles?|stories|products?|views?|likes?|votes?|stars?|photos?|videos?|min|mins|hr|hrs|days?|%)|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{4})$/i.test(
              singleRemainder,
            ));
        if (hasStrongBoundary || isShortCountBadgeStamp) {
          const before = beforeRaw.replace(STRONG_META_DELIM_END_RE, "").trim();
          const after = afterRaw.replace(STRONG_META_DELIM_START_RE, "").trim();
          txt = [before, after].filter(Boolean).join(" · ").trim();
        }
      }
    }
    const trimmedLower = txt.toLowerCase();
    if (!trimmedLower || trimmedLower === lowerTitle || (trimmedLower.length < 80 && lowerTitle.includes(trimmedLower))) {
      return null;
    }
  }
  if (!txt || txt.length < 12) return null;
  if (SECTION_CTA_BOILERPLATE_RE.test(txt)) return null;
  if (/^(?:loading(?:\.{2,3}|…)|\.\.\.|unknown|none,?\s*yet\.{0,3})$/i.test(txt)) return null;
  if (/video player is loading|current time \d+:\d+|stream type live/i.test(txt)) return null;
  // Reject raw social-feed / Twitter testimonial dumps containing multiple @handles
  if ((txt.match(/(?:^|\s)@[a-zA-Z0-9_]{2,}/g) ?? []).length >= 2) return null;
  // Reject broken quote-carousel widgets (e.g. "“““““““ 01 / 11 ...") and bare partner-domain logo marquees
  if (/[“”"«»]{3,}/.test(txt)) return null;
  const domainMatches = txt.match(/(?<![\w-])[a-z0-9-]{2,}\.(?:com|net|org|io|tv|co|de|fr|uk|tr|ru|jp|br|au)(?:\.[a-z]{2})?\b/gi) ?? [];
  if (domainMatches.length >= 3 && !/[.!?。！？]\s+\p{Lu}/u.test(txt)) return null;
  // Reject standalone author bylines ("By Jane Doe") or date+byline/domain-only metadata chrome
  // (e.g. "7 Dec 2026 By Alex 14", "18:33 / 15-12-2026 NEWS.EXAMPLE", "PRESS & MEDIA 02 Oct 2022")
  if (
    txt.length <= 70 &&
    !/[.!?。！？](?:\s|$)/.test(txt) &&
    (/^(?:by|di|par|von|por|de)\s+\S+(?:\s+\S+){0,4}$/i.test(txt) ||
      /^(?:\d{1,2}:\d{2}\s*\/\s*)?\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}(?:\s+\S+){0,3}$/i.test(txt) ||
      /^(?:\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{4}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2},?\s+\d{4})(?:\s+(?:by\s+)?\S+){0,4}$/i.test(
        txt,
      ) ||
      /^(?:[A-Z0-9&/\-\s]{2,32}\s+)?(?:\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{4}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2},?\s+\d{4}|\d{4}-\d{2}-\d{2})$/i.test(
        txt,
      ))
  ) {
    return null;
  }
  // Trim trailing incomplete list introducer (":") or dangling single-item semicolon (";") back to last clean sentence
  if (/[;:]$/.test(txt) && txt.length >= 60) {
    const lastPeriod = txt.lastIndexOf(".");
    if (lastPeriod >= 50) {
      txt = txt.slice(0, lastPeriod + 1).trim();
    } else {
      txt = txt.replace(/(?<![;:\s])[;:\s]+$/, "").trim();
    }
  }
  if (txt.length > 340) {
    const cut = txt.slice(0, 337);
    const lastSpace = cut.lastIndexOf(" ");
    const base = (lastSpace > 200 ? cut.slice(0, lastSpace) : cut).replace(/[;:,.\-–—\s]+$/, "");
    txt = base + "...";
  }
  return txt;
}

const SECTION_SUMMARY_STRIP_SELECTOR =
  'script, style, noscript, svg, template, button, form, nav, table, thead, [role="table"], [role="button"], .btn, [class*="carousel"], [class*="owl-"], [class*="testimonial"]';

function extractCleanBulletOrProse($: cheerio.CheerioAPI, $clone: cheerio.Cheerio<any>): string {
  $clone.find(SECTION_SUMMARY_STRIP_SELECTOR).remove();
  $clone.find("a").each((_i, a) => {
    const at = $(a).text().replace(/\s+/g, " ").trim();
    if (SECTION_CTA_BOILERPLATE_RE.test(at)) $(a).remove();
  });
  // Join distinct concise <li> bullet items with " · " instead of mashing them together with spaces
  const listItems = $clone.is("ul, ol") ? $clone.children("li") : $clone.find("ul > li, ol > li");
  if (listItems.length >= 2 && listItems.length <= 8) {
    const bullets: string[] = [];
    listItems.each((_i, li) => {
      const t = extractReadableElementText($, $(li));
      if (t.length >= 4 && t.length <= 120 && !SECTION_CTA_BOILERPLATE_RE.test(t)) {
        bullets.push(t);
      }
    });
    const fullText = extractReadableElementText($, $clone);
    if (bullets.length >= 2 && bullets.join(" ").length >= fullText.length * 0.7) {
      return bullets.join(" · ");
    }
  }
  // Join grid-column value/feature cards (e.g. <div class="row"><div class="col-*"><span>...</span></div></div>)
  // when there are no <p> tags and 2-8 concise column spans make up the block text.
  if ($clone.find("p").length === 0) {
    const colSpans = $clone.find('div[class*="col-"] > span, div[class*="col-"] > div');
    if (colSpans.length >= 2 && colSpans.length <= 8) {
      const gridBullets: string[] = [];
      colSpans.each((_i, sp) => {
        if ($(sp).find("a[href]").length > 0) return;
        const t = extractReadableElementText($, $(sp));
        if (t.length >= 8 && t.length <= 110 && !SECTION_CTA_BOILERPLATE_RE.test(t)) {
          gridBullets.push(t);
        }
      });
      const fullText = extractReadableElementText($, $clone);
      if (gridBullets.length >= 2 && gridBullets.join(" ").length >= fullText.length * 0.7) {
        return gridBullets.join(" · ");
      }
    }
  }
  return extractReadableElementText($, $clone);
}

function headingLevel(tag: string): number {
  const m = /^h([1-6])$/i.exec(tag);
  return m ? Number(m[1]) : 99;
}

function headingSelectorUpTo(maxLevel: number): string {
  const clamped = Math.max(1, Math.min(6, maxLevel));
  return Array.from({ length: clamped }, (_, i) => `h${i + 1}`).join(", ");
}

/**
 * Shared heading-boundary helper checking BOTH `$node` itself and its descendants
 * up through `maxLevel` (H1..H6) so sibling/wrapper fallbacks never cross into another section.
 */
function containsHeadingAtOrAbove(
  $node: cheerio.Cheerio<any>,
  maxLevel: number,
): boolean {
  const tag = String($node.prop("tagName") ?? "").toLowerCase();
  if (headingLevel(tag) <= maxLevel) return true;
  return $node.find(headingSelectorUpTo(maxLevel)).length > 0;
}

function countHeadingsAtOrAbove(
  $node: cheerio.Cheerio<any>,
  maxLevel: number,
): number {
  const tag = String($node.prop("tagName") ?? "").toLowerCase();
  const selfCount = headingLevel(tag) <= maxLevel ? 1 : 0;
  return selfCount + $node.find(headingSelectorUpTo(maxLevel)).length;
}

/**
 * Deterministic zero-eval `@section_summary` extractor:
 * Extracts the nearest clean description/lead text associated with a heading or card container
 * without bleeding across sibling cards or repeating the heading title.
 */
export function extractSectionSummary(
  $: cheerio.CheerioAPI,
  $el: cheerio.Cheerio<any>,
  titleText?: string,
): string | null {
  if ($el.length === 0) return null;
  const tag = String($el.prop("tagName") ?? "").toLowerCase();
  const hLvl = headingLevel(tag);

  if (hLvl <= 6) {
    // 1) Immediate following siblings up to the next heading of same/higher level
    const siblingParts: string[] = [];
    let sib = $el.next();
    let steps = 0;
    let nonEmptySteps = 0;
    while (sib.length > 0 && steps < 10 && nonEmptySteps < 4 && siblingParts.length < 2) {
      steps++;
      const sTag = String(sib.prop("tagName") ?? "").toLowerCase();
      // Skip invisible Emotion/CSS-in-JS <style>/<script>/<template> siblings without burning content steps
      if (sTag === "style" || sTag === "script" || sTag === "noscript" || sTag === "template" || sTag === "svg") {
        sib = sib.next();
        continue;
      }
      nonEmptySteps++;
      if (
        containsHeadingAtOrAbove(sib, hLvl) ||
        sTag === "header" ||
        sTag === "footer" ||
        sTag === "nav" ||
        sTag === "form"
      ) {
        break;
      }
      // Stop if this sibling container begins a multi-card grid of 2+ h2/h3 headings
      // (prevents a parent <h2> from swallowing a multi-step <h3> grid while keeping single-card subsections intact).
      if (sib.find("h2, h3").length >= 2) {
        break;
      }
      if (sTag === "p" || sTag === "div" || sTag === "ul" || sTag === "ol" || sTag === "blockquote" || sTag === "span") {
        const $clone = sib.clone();
        // When a sibling <div> wraps a clean sentence-ended lead <p> plus an interactive table/widget
        // below it, prefer the clean lead <p> so widget column headers never leak into the summary.
        let sibText: string;
        if (sTag === "div") {
          $clone.find(SECTION_SUMMARY_STRIP_SELECTOR).remove();
          const firstP = $clone.find("p").first();
          const firstPText = firstP.length > 0 ? extractReadableElementText($, firstP) : "";
          const fullCloneText = extractCleanBulletOrProse($, $clone.clone());
          if (
            firstPText.length >= 30 &&
            $clone.find("h3, h4").length === 0 &&
            !/^[a-z]/.test(firstPText) &&
            /[.!?。！？]$/.test(firstPText) &&
            ($clone.find("p").length === 1 || fullCloneText.length > firstPText.length * 1.4)
          ) {
            sibText = firstPText;
          } else {
            sibText = fullCloneText;
          }
        } else {
          sibText = extractCleanBulletOrProse($, $clone);
        }
        // Skip tiny standalone lowercase badge siblings (e.g. "commercial or free") when a full sentence follows
        const isTinyLowercaseBadge =
          siblingParts.length === 0 &&
          sibText.length < 24 &&
          /^[a-z]/.test(sibText) &&
          !/[.!?。！？]/.test(sibText) &&
          sibText.split(/\s+/).length <= 3 &&
          sib.next().length > 0;
        if (!isTinyLowercaseBadge && !isLinkListClone($, $clone, sibText)) {
          const cleaned = cleanSectionSummaryCandidate(sibText, titleText);
          if (cleaned && !siblingParts.some((p) => p.toLowerCase() === cleaned.toLowerCase())) {
            siblingParts.push(cleaned);
            // Once an immediate <p> lead paragraph (>=25 chars), a sentence-ended lead, or a full
            // >=90-char description is found, stop before trailing grids, KPI boxes, or list fragments.
            if (cleaned.length >= 90 || (cleaned.length >= 25 && (sTag === "p" || /[.!?。！？]$/.test(cleaned)))) {
              break;
            }
          }
        }
      }
      sib = sib.next();
    }
    if (siblingParts.length > 0) {
      return cleanSectionSummaryCandidate(siblingParts.join(" "), titleText);
    }

    // 1b) Single-heading wrapper sibling: e.g. <div class="title-wrap"><h2>...</h2></div><div class="body">...</div>
    // Check wrapper's immediate next sibling BEFORE walking up to a multi-heading grandparent that aborts.
    const boundaryLevel = Math.max(4, hLvl);
    const $parent = $el.parent();
    if ($parent.length > 0) {
      const pTag = String($parent.prop("tagName") ?? "").toLowerCase();
      if (
        pTag &&
        pTag !== "body" &&
        pTag !== "html" &&
        pTag !== "main" &&
        countHeadingsAtOrAbove($parent, boundaryLevel) === 1
      ) {
        let pSib = $parent.next();
        let pSteps = 0;
        while (pSib.length > 0 && pSteps < 3) {
          pSteps++;
          const psTag = String(pSib.prop("tagName") ?? "").toLowerCase();
          if (psTag === "style" || psTag === "script" || psTag === "noscript" || psTag === "template" || psTag === "svg") {
            pSib = pSib.next();
            continue;
          }
          if (containsHeadingAtOrAbove(pSib, boundaryLevel)) {
            break;
          }
          if (psTag === "p" || psTag === "div" || psTag === "ul" || psTag === "ol" || psTag === "section" || psTag === "span") {
            const $clone = pSib.clone();
            const psText = extractCleanBulletOrProse($, $clone);
            if (!isLinkListClone($, $clone, psText)) {
              const cleaned = cleanSectionSummaryCandidate(psText, titleText);
              if (cleaned) return cleaned;
            } else if (psTag === "div" && $clone.find("ul, nav").length === 0) {
              // Compact non-nav pillar/principle strip (2-4 concise anchor cards in a single div, e.g. "Benefit All · People First · More Open")
              const anchors = $clone.find("a[href]");
              if (anchors.length >= 2 && anchors.length <= 4) {
                const labels: string[] = [];
                anchors.each((_i, a) => {
                  const t = extractReadableElementText($, $(a));
                  if (t.length >= 5 && t.length <= 40 && !SECTION_CTA_BOILERPLATE_RE.test(t)) {
                    labels.push(t);
                  }
                });
                if (labels.length >= 2) {
                  const joined = cleanSectionSummaryCandidate(labels.join(" · "), titleText);
                  if (joined) return joined;
                }
              }
            }
          }
          break;
        }
      }
    }

    // 2) Walk up at most 5 bounded ancestor card/section containers, stopping immediately if an
    // ancestor holds ANY other heading (h1..boundaryLevel) so parent/child and sibling headings never share or
    // duplicate each other's summaries.
    let $anc = $el.parent();
    for (let up = 0; up < 5 && $anc.length > 0; up++) {
      const aTag = String($anc.prop("tagName") ?? "").toLowerCase();
      if (!aTag || aTag === "body" || aTag === "html" || aTag === "main") break;
      if (countHeadingsAtOrAbove($anc, boundaryLevel) > 1) break;
      const ancTextLen = $anc.text().replace(/\s+/g, " ").trim().length;
      if (ancTextLen > 1400) break;

      const $ancClean = $anc.clone();
      $ancClean.find(SECTION_SUMMARY_STRIP_SELECTOR).remove();
      // Collect multiple concise <p> bullets inside a feature card (e.g. 3-5 short feature lines) cleanly with " · "
      const directPs = $ancClean.find("p").toArray();
      if (directPs.length >= 2 && directPs.length <= 6) {
        const pTexts = directPs
          .map((p) => extractReadableElementText($, $(p)))
          .filter((t) => t.length >= 10 && t.length <= 75 && !SECTION_CTA_BOILERPLATE_RE.test(t));
        const hasStatPair = pTexts.some((t) => /^\d[\d.,]*[kKmMbB+%+]?$/.test(t));
        if (
          pTexts.length >= 3 &&
          !hasStatPair &&
          pTexts.every((t) => t.length <= 65 && !/[.!?]\s+[A-Z]/.test(t))
        ) {
          const joinedBullets = cleanSectionSummaryCandidate(pTexts.join(" · "), titleText);
          if (joinedBullets) return joinedBullets;
        }
      }

      for (const probe of ["p", '[class*="desc"]', '[class*="summary"]', '[class*="excerpt"]', '[class*="text"]', "ul li"]) {
        const $hit = $ancClean.find(probe).first();
        if ($hit.length > 0) {
          const hitText = extractReadableElementText($, $hit);
          const singleLink = $hit.find("a[href]");
          const isSingleNavLink =
            singleLink.length === 1 &&
            hitText.length > 0 &&
            extractReadableElementText($, singleLink.first()).length >= hitText.length * 0.85;
          if (!isSingleNavLink && !isLinkListClone($, $hit, hitText)) {
            const cleaned = cleanSectionSummaryCandidate(hitText, titleText);
            if (cleaned) return cleaned;
          }
        }
      }
      const $clone = $ancClean.clone();
      $clone.find("h1, h2, h3, h4, h5, h6, footer, header").remove();
      const ancCloneText = extractCleanBulletOrProse($, $clone);
      if (!isLinkListClone($, $clone, ancCloneText)) {
        const cleaned = cleanSectionSummaryCandidate(ancCloneText, titleText);
        if (cleaned) return cleaned;
      }
      $anc = $anc.parent();
    }
    return null;
  }

  // Non-heading card/container element: extract remaining descriptive text excluding title heading, metadata & CTA buttons
  const $clone = $el.clone();
  $clone
    .find(
      'h1, h2, h3, h4, footer, header, time, [rel="author"], [class*="author"], [class*="date"], [class*="meta"], [class*="comment"], [role="dialog"], [aria-modal="true"]',
    )
    .remove();
  // Reject multi-card / link-list containers (e.g. a tab panel holding 3 separate <a> creator cards)
  // so sibling cards inside a wrapper are never concatenated into the first card's summary.
  const cloneText = extractCleanBulletOrProse($, $clone);
  if (isLinkListClone($, $clone, cloneText)) {
    return null;
  }
  return cleanSectionSummaryCandidate(cloneText, titleText);
}

function pickBestAnchorHref($: cheerio.CheerioAPI, $scope: cheerio.Cheerio<any>): string | null {
  const anchors = $scope.find("a[href]").slice(0, 15).toArray();
  let fallback: string | null = null;
  for (const a of anchors) {
    const href = $(a).attr("href")?.trim();
    if (!href || SECTION_SKIP_HREF_RE.test(href) || SECTION_IMAGE_HREF_RE.test(href)) continue;
    if (!SECTION_LOW_PRIORITY_HREF_RE.test(href)) {
      return href;
    }
    if (!fallback) fallback = href;
  }
  return fallback;
}

/**
 * Deterministic zero-eval `@section_url` extractor:
 * Resolves the primary link inside `$el`, wrapping `$el.closest("a[href]")`,
 * or within `$el`'s immediate sibling / single-heading card container.
 */
export function extractSectionUrl(
  $: cheerio.CheerioAPI,
  $el: cheerio.Cheerio<any>,
): string | null {
  if ($el.length === 0) return null;
  // 1) Self anchor or descendant anchor
  if ($el.is("a[href]")) {
    const selfHref = $el.attr("href")?.trim();
    if (selfHref && !SECTION_SKIP_HREF_RE.test(selfHref)) return selfHref;
  }
  const inner = pickBestAnchorHref($, $el);
  if (inner) return inner;

  // 2) Enclosing anchor wrapping the heading/card (e.g. <a href="..."><h2>Title</h2></a>)
  const wrappingHref = $el.closest("a[href]").attr("href")?.trim();
  if (wrappingHref && !SECTION_SKIP_HREF_RE.test(wrappingHref)) return wrappingHref;

  // 3) For headings ONLY (never <p>, so standalone paragraphs never steal an unrelated ancestor link),
  // inspect bounded following siblings or single-heading ancestor container
  const tag = String($el.prop("tagName") ?? "").toLowerCase();
  const hLvl = headingLevel(tag);
  if (hLvl <= 6) {
    const boundaryLevel = Math.max(4, hLvl);
    let sib = $el.next();
    let steps = 0;
    while (sib.length > 0 && steps < 6) {
      steps++;
      const sTag = String(sib.prop("tagName") ?? "").toLowerCase();
      if (sTag === "style" || sTag === "script" || sTag === "noscript" || sTag === "template" || sTag === "svg") {
        sib = sib.next();
        continue;
      }
      if (
        containsHeadingAtOrAbove(sib, hLvl) ||
        sib.find("h2, h3").length >= 2
      ) {
        break;
      }
      if (sTag === "a") {
        const sh = sib.attr("href")?.trim();
        if (sh && !SECTION_SKIP_HREF_RE.test(sh) && !SECTION_IMAGE_HREF_RE.test(sh)) return sh;
      }
      const sibHref = pickBestAnchorHref($, sib);
      if (sibHref) return sibHref;
      sib = sib.next();
    }

    // Single-heading wrapper sibling link (e.g. <div><h2>Our Products</h2></div><div><a href="/products">...</a></div>)
    const $parent = $el.parent();
    if ($parent.length > 0) {
      const pTag = String($parent.prop("tagName") ?? "").toLowerCase();
      if (
        pTag &&
        pTag !== "body" &&
        pTag !== "html" &&
        pTag !== "main" &&
        countHeadingsAtOrAbove($parent, boundaryLevel) === 1
      ) {
        const $pSib = $parent.next();
        if ($pSib.length > 0 && !containsHeadingAtOrAbove($pSib, boundaryLevel)) {
          if ($pSib.is("a[href]")) {
            const directHref = $pSib.attr("href")?.trim();
            if (directHref && !SECTION_SKIP_HREF_RE.test(directHref) && !SECTION_IMAGE_HREF_RE.test(directHref)) {
              return directHref;
            }
          }
          const pSibHref = pickBestAnchorHref($, $pSib);
          if (pSibHref) return pSibHref;
        }
      }
    }

    let $anc = $el.parent();
    for (let up = 0; up < 5 && $anc.length > 0; up++) {
      const aTag = String($anc.prop("tagName") ?? "").toLowerCase();
      if (!aTag || aTag === "body" || aTag === "html" || aTag === "main") break;
      if (countHeadingsAtOrAbove($anc, boundaryLevel) > 1) break;
      if ($anc.text().replace(/\s+/g, " ").trim().length > 1400) break;
      const ancWrap = $anc.closest("a[href]").attr("href")?.trim();
      if (ancWrap && !SECTION_SKIP_HREF_RE.test(ancWrap)) return ancWrap;
      const ancHref = pickBestAnchorHref($, $anc);
      if (ancHref) return ancHref;
      $anc = $anc.parent();
    }
  }
  return null;
}

export function extractFromHtml(
  html: string,
  itemSelector: string,
  fallbackItemSelectors: string[] | undefined,
  fields: Record<string, FieldExtractRule>,
  baseOrigin?: string,
  limit?: number,
  dedupeBy?: string,
  extractOpts?: { editorialFilter?: boolean; pageUrl?: string },
): ExtractedItem[] {
  const isXmlDoc = /^<(?:rss|feed|\?xml)\b/i.test(html.trimStart());
  const $ = loadPage(html, { xml: isXmlDoc });
  const candidateSelectors = [itemSelector, ...(fallbackItemSelectors ?? [])];
  for (const sel of candidateSelectors) {
    if (!isSafeCssSelector(sel)) {
      throw new Error("Rejected unsafe blueprint CSS itemSelector (DoS guard)");
    }
  }
  // Strip non-visible inline <style>/<script>/<noscript>/<svg>/<template> elements in HTML mode
  // (e.g. Emotion/MUI SSR <style data-emotion> inside cards) unless a blueprint selector explicitly targets them.
  if (!isXmlDoc) {
    const allSelText = [
      ...candidateSelectors,
      ...Object.values(fields).flatMap((r) => [
        ...(r.selector ? [r.selector] : []),
        ...(r.fallbackSelectors ?? []),
      ]),
    ]
      .join(" ")
      .toLowerCase();
    const stripTags = ["script", "style", "noscript", "svg", "template"].filter(
      (tag) => !new RegExp(`\\b${tag}\\b`).test(allSelText),
    );
    if (stripTags.length > 0) {
      $(stripTags.join(", ")).remove();
    }
  }
  let activeSelector = candidateSelectors[0];
  let matched = $(candidateSelectors[0]);
  for (const sel of candidateSelectors) {
    const found = $(sel);
    if (found.length > 0) {
      matched = found;
      activeSelector = sel;
      break;
    }
  }

  const isGenericSectionSel = !isXmlDoc && GENERIC_SECTION_SELECTOR_RE.test(activeSelector.trim());
  const hasSectionPseudoSel = Object.values(fields).some(
    (r) =>
      r.selector === "@section_summary" ||
      r.selector === "@section_url" ||
      (r.fallbackSelectors ?? []).some((s) => s === "@section_summary" || s === "@section_url"),
  );
  // Apply inferred editorial filtering ONLY when explicitly opted-in via `editorialFilter: true`
  // or when the blueprint uses inferred `@section_summary` / `@section_url` pseudo-selectors.
  // Manually authored selectors (e.g. `main p` with `@self`) preserve exact selector semantics.
  const useEditorialFilter = extractOpts?.editorialFilter ?? hasSectionPseudoSel;
  const needsKvMap = Object.values(fields).some((r) => Boolean(r.labelMatch));
  // Evaluate `title` FIRST and `summary` LAST so summary hygiene can strip verbatim echoes of title, author, and publishedAt
  const orderedFieldEntries = Object.entries(fields).sort(([a], [b]) => {
    const rank = (k: string) => (k === "title" ? 0 : k === "summary" ? 2 : 1);
    return rank(a) - rank(b);
  });
  const results: ExtractedItem[] = [];
  const namesKnown: NamesKnown = new Map();
  const seen = new Set<string>();
  const seenUnlinkedTitles = new Set<string>();
  const seenEditorialSummaries = new Map<string, Set<string>>();
  const isMultiLevelHeadingSel = isGenericSectionSel && activeSelector.includes(",");
  const expectsRichSection = isGenericSectionSel && useEditorialFilter && Boolean(fields.summary || fields.url);
  const effectivePageUrl = extractOpts?.pageUrl ?? baseOrigin;
  matched.each((_idx, el) => {
    if (limit && results.length >= limit) return false;
    const $el = $(el);
    if (isGenericSectionSel && useEditorialFilter) {
      if (isInsideBoilerplateRegion($, $el)) return undefined;
      const rawNodeTxt = extractReadableElementText($, $el);
      if (hasUnrenderedTemplate(rawNodeTxt)) return undefined;
      const tag = String($el.prop("tagName") ?? "").toLowerCase();
      if (tag === "p") {
        if ($el.closest("form").length > 0 || isInlineNavParagraph($, $el)) return undefined;
        if (rawNodeTxt.length < 24) return undefined;
      } else if (/^h[1-6]$/.test(tag)) {
        // Skip broken lowercase continuation fragments (e.g. "on in-house..." split across display typography)
        if (rawNodeTxt.length <= 45 && /^(?:on|for|in|to|of|with|by|at|from|and|or)\s+[a-z]/.test(rawNodeTxt)) {
          return undefined;
        }
        // Skip dedicated testimonial / social-proof section dividers
        if (/^(?:testimonials?|what\s+(?:our\s+)?(?:customers?|users?|clients?)\s+say)\b/i.test(rawNodeTxt)) {
          return undefined;
        }
      }
    }
    const kvMap = needsKvMap ? buildHtmlKeyValueMap($, $el) : null;
    const item: ExtractedItem = {};
    let hasAnyValue = false;

    for (const [fieldName, rule] of orderedFieldEntries) {
      if (fieldName === "__proto__" || fieldName === "constructor" || fieldName === "prototype") {
        continue;
      }
      const selectors = [
        ...(rule.selector ? [rule.selector] : []),
        ...(rule.fallbackSelectors ?? []),
      ];
      let raw: string | undefined;
      let usedSectionSummary = false;
      for (const sel of selectors) {
        if (!isSafeCssSelector(sel)) {
          throw new Error("Rejected unsafe blueprint CSS field selector (DoS guard)");
        }
        if (sel === "@section_summary") {
          const titleVal = typeof item.title === "string" ? item.title : undefined;
          const sum = extractSectionSummary($, $el, titleVal);
          if (sum) {
            raw = sum;
            usedSectionSummary = true;
            break;
          }
          continue;
        }
        if (sel === "@section_url") {
          const href = extractSectionUrl($, $el);
          if (href) {
            raw = href;
            break;
          }
          continue;
        }
        if (sel === "@page_url") {
          if (effectivePageUrl) {
            try {
              raw = new URL(effectivePageUrl).toString();
            } catch {
              raw = effectivePageUrl.endsWith("/") ? effectivePageUrl : `${effectivePageUrl}/`;
            }
            break;
          }
          continue;
        }
        if (rule.joinAll && sel !== "@self") {
          const allTargets = $el.find(sel);
          if (allTargets.length === 0) continue;
          const parts: string[] = [];
          const seenParts = new Set<string>();
          const minPartLen = rule.attr ? 1 : 2;
          allTargets.each((_j, node) => {
            if (parts.length >= 12) return false;
            const nodeTag = String((node as { tagName?: string }).tagName ?? "").toLowerCase();
            const txt = (
              rule.attr
                ? $(node).attr(rule.attr)
                : isXmlDoc || SKIP_TEXT_TAGS.has(nodeTag)
                  ? $(node).text()
                  : extractReadableElementText($, $(node))
            )
              ?.replace(/\s+/g, " ")
              .trim();
            if (txt && txt.length >= minPartLen) {
              const key = rule.attr ? txt : txt.toLowerCase();
              if (!seenParts.has(key)) {
                seenParts.add(key);
                parts.push(txt);
              }
            }
            return undefined;
          });
          raw = parts.join(" | ");
          if (raw) break;
          continue;
        }
        const named = rule.column && sel === rule.selector ? underColumn($ as never, $el as never, sel, rule.column, namesKnown) : undefined;
        // This table has no such column. Something else stands at the counted place.
        if (named === null) break;
        const target = (named as typeof $el | undefined) ?? (sel === "@self" ? $el : $el.find(sel).first());
        if (target.length === 0) continue;
        const targetTag = String(target.prop("tagName") ?? "").toLowerCase();
        raw = rule.attr
          ? target.attr(rule.attr)
          : isXmlDoc || SKIP_TEXT_TAGS.has(targetTag)
            ? target.text()
            : extractReadableElementText($, target);
        if (raw && raw.trim() !== "") break;
      }
      if ((!raw || raw.trim() === "") && rule.labelMatch && kvMap) {
        raw = (rule.isLabelAnywhere ? besideLabel($, $el, rule.labelMatch) : undefined) ?? kvMap.get(normalizeHtmlKvLabel(rule.labelMatch));
      }
      let transformed = applyTransform(raw, rule, effectivePageUrl);
      if (fieldName === "summary" && typeof transformed === "string") {
        let sumClean = transformed.trim();
        const allowAggressiveCleanup = usedSectionSummary || useEditorialFilter;
        if (sumClean.length >= 30) {
          sumClean = dedupeRepeatedSummaryText(sumClean, allowAggressiveCleanup);
        }
        // Strip verbatim boundary-delimited duplicates of already-extracted `publishedAt` and `author` metadata
        for (const metaField of ["publishedAt", "author"] as const) {
          const mv = typeof item[metaField] === "string" ? String(item[metaField]).trim() : "";
          if (mv.length >= 3) {
            sumClean = stripBoundaryMetadataEcho(sumClean, mv);
          }
        }
        if (allowAggressiveCleanup) {
          // Strip standalone "By <Author>" prefix on inferred section summaries (excluding temporal phrases like "By January 2026")
          const byMatch = /^by\s+([A-ZÀ-ÿ][a-zà-ÿ]+)(?:\s+[A-ZÀ-ÿ][a-zà-ÿ]+){1,2}(?:\s*[:|\-–—·•/]\s*|\s+(?=[A-ZÀ-ÿ0-9"“']))/.exec(
            sumClean,
          );
          if (
            byMatch &&
            !/^(?:January|February|March|April|May|June|July|August|September|October|November|December|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|Spring|Summer|Autumn|Fall|Winter)$/i.test(
              byMatch[1],
            )
          ) {
            sumClean = sumClean.slice(byMatch[0].length).trim();
          }
        }
        const rawTitleStr = typeof item.title === "string" ? item.title.trim() : "";
        const titleStr = rawTitleStr.toLowerCase();
        // Strip leading single-letter avatar monogram or step index + repeated title (e.g. "F Brand ..." or "01 Section Title ...")
        const leadBadgeMatch = /^(?:[A-Za-z0-9]|\d{1,2}[.)]?)\s+/.exec(sumClean);
        if (
          titleStr.length >= 3 &&
          leadBadgeMatch &&
          sumClean.slice(leadBadgeMatch[0].length).toLowerCase().startsWith(titleStr) &&
          isWordBoundaryChar(sumClean[leadBadgeMatch[0].length + rawTitleStr.length])
        ) {
          const afterBadgeTitle = sumClean.slice(leadBadgeMatch[0].length + rawTitleStr.length);
          if (!afterBadgeTitle.trim() || STRONG_META_DELIM_START_RE.test(afterBadgeTitle) || /^\s+[A-ZÀ-ÿ0-9"“']/.test(afterBadgeTitle)) {
            sumClean = afterBadgeTitle.replace(/^[\s:|\-–—·•/]+/, "").trim();
          }
        }
        const lowerSum = sumClean.toLowerCase();
        if (titleStr && lowerSum === titleStr) {
          sumClean = "";
        } else if (
          titleStr.length >= 4 &&
          lowerSum.startsWith(titleStr) &&
          isWordBoundaryChar(sumClean[rawTitleStr.length])
        ) {
          const rest = sumClean.slice(rawTitleStr.length);
          const restTrim = rest.trim();
          const hasStrongDelim = STRONG_META_DELIM_START_RE.test(rest);
          const isPureNonProseRemainder = !/\p{L}{2,}/u.test(restTrim);
          const isFullHeadlineConcat =
            rawTitleStr.length >= 24 &&
            rawTitleStr.split(/\s+/).length >= 4 &&
            /^\s+/.test(rest) &&
            /^[A-ZÀ-ÿ0-9"“'¿¡\u3040-\u9FFF\uAC00-\uD7AF\u0400-\u04FF\u0600-\u06FF\u10A0-\u10FF]/.test(restTrim) &&
            !LEADING_PROSE_CONT_VERB_RE.test(restTrim);
          if (isPureNonProseRemainder) {
            sumClean = "";
          } else if (hasStrongDelim) {
            sumClean = rest.replace(STRONG_META_DELIM_START_RE, "").trim();
          } else if (isFullHeadlineConcat) {
            sumClean = restTrim;
          }
        } else if (
          titleStr.length >= 4 &&
          lowerSum.includes(titleStr)
        ) {
          const idx = lowerSum.indexOf(titleStr);
          if (isWordBoundaryChar(sumClean[idx - 1]) && isWordBoundaryChar(sumClean[idx + rawTitleStr.length])) {
            const beforeRaw = sumClean.slice(0, idx);
            const afterRaw = sumClean.slice(idx + rawTitleStr.length);
            const beforeTrim = beforeRaw.trim();
            const afterTrim = afterRaw.trim();
            const hasStrongBoundary =
              (beforeTrim === "" || STRONG_META_DELIM_END_RE.test(beforeRaw)) &&
              (afterTrim === "" || STRONG_META_DELIM_START_RE.test(afterRaw));
            const singleRemainder = beforeTrim === "" ? afterTrim : afterTrim === "" ? beforeTrim : null;
            const isShortCountBadgeStamp =
              singleRemainder !== null &&
              singleRemainder.length <= 20 &&
              !/[.!?。！？]/.test(sumClean) &&
              (!/\p{L}/u.test(singleRemainder) ||
                /^(?:[\d,.]+\+?\s*(?:coupons?|deals?|offers?|items?|results?|reviews?|comments?|posts?|articles?|stories|products?|views?|likes?|votes?|stars?|photos?|videos?|min|mins|hr|hrs|days?|%)|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{4})$/i.test(
                  singleRemainder,
                ));
            if (hasStrongBoundary || isShortCountBadgeStamp) {
              const before = beforeRaw.replace(STRONG_META_DELIM_END_RE, "").trim();
              const after = afterRaw.replace(STRONG_META_DELIM_START_RE, "").trim();
              sumClean = [before, after].filter(Boolean).join(" · ").trim();
            }
          }
        }
        const isPureMetadataRemainder =
          sumClean.length < (allowAggressiveCleanup ? 10 : 1) ||
          SECTION_CTA_BOILERPLATE_RE.test(sumClean) ||
          /^[\d\s.,:/\-|·•()]+$/.test(sumClean) ||
          /^[A-Z0-9._-]+\.[A-Z]{2,6}$/i.test(sumClean) ||
          (/^(?:by|di|par|von|por|de)\s+\S+(?:\s+\S+){0,3}$/i.test(sumClean) && !/[.!?]/.test(sumClean));
        transformed = isPureMetadataRemainder ? null : sumClean;
      }
      item[fieldName] = transformed;
      if (transformed !== null) hasAnyValue = true;
    }

    if (hasAnyValue) {
      if (useEditorialFilter && (isGenericSectionSel || activeSelector.startsWith("section."))) {
        const sumVal = typeof item.summary === "string" ? item.summary.trim() : "";
        const urlVal = typeof item.url === "string" ? item.url.trim() : "";
        const titleVal = typeof item.title === "string" ? item.title.trim() : "";
        const isParagraphNode = String($el.prop("tagName") ?? "").toLowerCase() === "p";
        // In heading / section-band blueprints that expect rich context, skip bare empty divider headings (null/null)
        // when sibling items exist, and skip bare media-embed stubs ("Feature Video" with no description)
        if (
          (expectsRichSection || (activeSelector.startsWith("section.") && Boolean(fields.summary && fields.url))) &&
          !isParagraphNode &&
          (isMultiLevelHeadingSel || matched.length >= 4) &&
          !sumVal &&
          !urlVal
        ) {
          return undefined;
        }
        if (expectsRichSection && !isParagraphNode && !sumVal && /^(?:feature(?:d)?\s+video|watch\s+(?:the\s+)?video|video)$/i.test(titleVal)) {
          return undefined;
        }
        // Suppress exact duplicate summaries ONLY when they share the exact same URL or have no distinct URL
        // (never discard distinct products/articles with distinct URLs even inside the same section container).
        if (sumVal.length >= 24) {
          const sumKey = sumVal.toLowerCase();
          const urlKey = urlVal ? normalizeDedupeKey(urlVal, "url", fields.url) : "";
          const prevUrls = seenEditorialSummaries.get(sumKey);
          if (prevUrls) {
            if (!urlKey || prevUrls.has(urlKey)) {
              return undefined;
            }
            prevUrls.add(urlKey);
          } else {
            seenEditorialSummaries.set(sumKey, new Set(urlKey ? [urlKey] : [""]));
          }
        }
      }
      if (dedupeBy) {
        // On inferred structured card/feed lists (dedupeBy="url" or "title"), drop stray/spacer DOM nodes
        // that matched the card selector without any title when the blueprint defines a `title` field.
        if (
          "title" in fields &&
          (item.title === null || item.title === undefined || String(item.title).trim() === "")
        ) {
          return undefined;
        }
        const dedupeVal = item[dedupeBy];
        if (dedupeVal === null || dedupeVal === undefined || String(dedupeVal).trim() === "") {
          if (dedupeBy === "title" && "title" in fields) {
            return undefined;
          }
          // When deduping by `url` on mixed-coverage sections, still dedupe unlinked rows by normalized title
          if (dedupeBy === "url" && "title" in fields && item.title !== null && item.title !== undefined) {
            const titleKey = normalizeDedupeKey(item.title, "title", fields.title);
            if (titleKey) {
              if (seenUnlinkedTitles.has(titleKey)) return undefined;
              seenUnlinkedTitles.add(titleKey);
            }
          }
        } else {
          const key = normalizeDedupeKey(dedupeVal, dedupeBy, fields[dedupeBy]);
          if (key) {
            if (seen.has(key)) return undefined;
            seen.add(key);
          }
        }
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
  extractOpts?: { allowAutoEnrich?: boolean },
): ExtractedItem[] {
  const isXmlDoc = /^<(?:rss|feed|\?xml)\b/i.test(html.trimStart());
  const $ = loadPage(html, { xml: isXmlDoc });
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
        // Check parent `@type` BEFORE expanding `itemsPath` so unrelated structures sharing a property name
        // (e.g. `BreadcrumbList.itemListElement` alongside `ItemList.itemListElement`) never contaminate results.
        const matchesType = !jsonLdType
          ? true
          : (() => {
              const t = rec["@type"];
              return Array.isArray(t)
                ? t.some((x) => String(x).toLowerCase() === jsonLdType.toLowerCase())
                : String(t ?? "").toLowerCase() === jsonLdType.toLowerCase();
            })();
        if (!matchesType) {
          return;
        }
        if (itemsPath) {
          const nested = getByPath(rec, itemsPath);
          if (Array.isArray(nested)) {
            candidates.push(...nested);
            return;
          }
          return;
        }
        candidates.push(rec);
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
    extractOpts,
  );
}

const EMBEDDED_AD_LABEL_RE =
  /(?:^|[^a-z])(?:ad|ads|advert|banner|logo|meta|config|tracking|analytics|cookie|consent|ssp|waterfall)(?:[^a-z]|$)/i;

/**
 * Zero-eval, strictly linear-time O(N) extractor for embedded SSR JSON hydration objects
 * (`<script type="application/json">` and `window.__INITIAL_STATE__` / `window[...]= {...}`).
 * Uses pure balanced brace scanning + `JSON.parse` (never eval/Function).
 */
export interface EmbeddedStateEntry {
  sourceId: string;
  label: string;
  data: unknown;
}

function fnv1aHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

function compactSourceKey(prefix: string, raw: string): string {
  // Preserve 100% compatibility with existing <=100-char source pins; hash only >100-char IDs
  if (raw.length <= 100) return `${prefix}:${raw}`;
  return `${prefix}:${raw.slice(0, 86)}#${fnv1aHex(raw)}`;
}

function normalizeAssignmentSourceId(label: string, fallbackIndex: number): string {
  const m = /([A-Za-z_$][\w$.[\]"'-]{0,240})\s*$/.exec(label.trim());
  const ident = m ? m[1].replace(/\s+/g, "") : "";
  if (ident && ident.length >= 2) {
    return compactSourceKey("assign", ident);
  }
  return `assign#${fallbackIndex}`;
}

/**
 * Zero-eval, strictly linear-time O(N) extractor for embedded SSR JSON hydration objects
 * (`<script type="application/json">` and `window.__INITIAL_STATE__` / `window[...]= {...}`).
 * Uses pure balanced brace scanning + `JSON.parse` (never eval/Function).
 */
export function extractEmbeddedStateObjects(
  html: string,
): EmbeddedStateEntry[] {
  const results: EmbeddedStateEntry[] = [];
  const bounded = html.length > 1_800_000 ? html.slice(0, 1_800_000) : html;
  const $ = loadPage(bounded, { maxChildren: 3_000 });
  let scannedScripts = 0;
  let jsonScriptOrdinal = 0;
  let assignOrdinal = 0;
  const usedSourceIds = new Set<string>();
  const registerUniqueSourceId = (baseId: string): string => {
    let candidate = baseId;
    if (usedSourceIds.has(candidate)) {
      let n = 2;
      while (usedSourceIds.has(`${baseId}#${n}`)) n++;
      candidate = `${baseId}#${n}`;
    }
    usedSourceIds.add(candidate);
    return candidate;
  };

  $("script").each((_i, el) => {
    if (results.length >= 24 || scannedScripts >= 20) return false;
    const type = ($(el).attr("type") ?? "").toLowerCase().trim();
    const id = ($(el).attr("id") ?? "").trim();
    if (type === "application/ld+json" || id === "__NEXT_DATA__") return undefined;
    // Assign anonymous application/json ordinals strictly by document order BEFORE length filtering
    // so content-size changes on earlier scripts never shift `json#N` identity.
    const isJsonScript = type === "application/json";
    let currentJsonOrdinal = 0;
    if (isJsonScript) {
      jsonScriptOrdinal++;
      currentJsonOrdinal = jsonScriptOrdinal;
    }
    const raw = $(el).html() ?? "";
    if (raw.length < 200 || raw.length > 600_000) return undefined;
    scannedScripts++;

    // Case 1: Pure JSON script tag (<script type="application/json">)
    if (isJsonScript) {
      const trimmed = raw.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        try {
          const baseSourceId = id ? compactSourceKey("id", id) : `json#${currentJsonOrdinal}`;
          results.push({
            sourceId: registerUniqueSourceId(baseSourceId),
            label: id || `application/json#${currentJsonOrdinal}`,
            data: JSON.parse(trimmed) as unknown,
          });
        } catch {
          // ignore malformed JSON
        }
      }
      return undefined;
    }

    // Case 2: Balanced JSON object literals assigned to window/global SSR state (`= { ... }`)
    if (!raw.includes("= {") && !raw.includes("={")) return undefined;
    let pos = 0;
    let assignments = 0;
    while (pos < raw.length && assignments < 16 && results.length < 24) {
      const eqIdx = raw.indexOf("=", pos);
      if (eqIdx === -1) break;
      let start = eqIdx + 1;
      while (start < raw.length && (raw[start] === " " || raw[start] === "\t" || raw[start] === "\n" || raw[start] === "\r")) {
        start++;
      }
      if (raw[start] !== "{") {
        pos = eqIdx + 1;
        continue;
      }
      const label = raw.slice(Math.max(0, eqIdx - 240), eqIdx).replace(/\s+/g, " ").trim();
      let depth = 0;
      let inStr = false;
      let esc = false;
      let end = -1;
      const scanCap = Math.min(raw.length, start + 580_000);
      for (let j = start; j < scanCap; j++) {
        const ch = raw[j];
        if (esc) {
          esc = false;
          continue;
        }
        if (ch === "\\" && inStr) {
          esc = true;
          continue;
        }
        if (ch === '"') {
          inStr = !inStr;
          continue;
        }
        if (inStr) continue;
        if (ch === "{") depth++;
        else if (ch === "}") {
          depth--;
          if (depth === 0) {
            end = j + 1;
            break;
          }
        }
      }
      if (end <= start) {
        pos = start + 1;
        continue;
      }
      assignments++;
      pos = end;
      if (end - start < 150) continue;
      if (EMBEDDED_AD_LABEL_RE.test(label)) continue;
      const slice = raw.slice(start, end);
      try {
        const parsed = JSON.parse(slice) as unknown;
        if (parsed && typeof parsed === "object") {
          assignOrdinal++;
          const baseSourceId = normalizeAssignmentSourceId(label, assignOrdinal);
          results.push({
            sourceId: registerUniqueSourceId(baseSourceId),
            label,
            data: parsed,
          });
        }
      } catch {
        // Not strict JSON (e.g. JS object literal with unquoted keys); skip safely
      }
    }
    return undefined;
  });

  // After the others, so that the names of those stay what saved actions know them by.
  const scripts = $("script")
    .toArray()
    .slice(0, 400)
    .map((el) => ({ text: $(el).html() ?? "", type: ($(el).attr("type") ?? "").toLowerCase().trim(), id: ($(el).attr("id") ?? "").trim(), ...($(el).attr("data-sveltekit-fetched") !== undefined ? { fetchedFrom: $(el).attr("data-url") ?? "" } : {}) }))
    .filter(({ text }) => text.length >= 100 && text.length <= 1_500_000);
  for (const { name, data } of readFrameworkData(scripts)) results.push({ sourceId: registerUniqueSourceId(compactSourceKey("app", name)), label: name, data });
  for (const entry of [...results]) {
    const lists = listsByKind(entry.data);
    if (lists) results.push({ sourceId: registerUniqueSourceId(compactSourceKey("kinds", entry.sourceId)), label: `${entry.label} by kind`, data: lists });
  }

  return results;
}

function findArraysByRotatingIndexPath(
  root: unknown,
  parts: string[],
  depth = 0,
  budget = { steps: 0 },
): unknown[][] {
  if (budget.steps > 80 || depth > parts.length || root === null || root === undefined) return [];
  budget.steps++;
  if (depth === parts.length) {
    return Array.isArray(root) && root.length > 0 ? [root] : [];
  }
  const seg = parts[depth];
  if (Array.isArray(root)) {
    const out: unknown[][] = [];
    const cap = /^\d+$/.test(seg) ? Math.min(root.length, 12) : Math.min(root.length, 4);
    for (let i = 0; i < cap; i++) {
      if (out.length >= 8) break;
      out.push(...findArraysByRotatingIndexPath(root[i], parts, depth + 1, budget));
    }
    return out;
  }
  if (typeof root === "object") {
    if (seg === "__proto__" || seg === "constructor" || seg === "prototype") return [];
    const rec = root as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(rec, seg)) return [];
    return findArraysByRotatingIndexPath(rec[seg], parts, depth + 1, budget);
  }
  return [];
}

const NEXTDATA_EVAL_SAMPLE_LIMIT = 20;
const NEXTDATA_RAW_EVAL_CAP = 120;

function isNonEmptyExtractedItem(it: ExtractedItem): boolean {
  return Object.values(it).some((v) => v !== null && v !== undefined && String(v).trim() !== "");
}

function scoreNextDataCandidate(
  items: ExtractedItem[],
  fields: Record<string, FieldExtractRule>,
): { valid: boolean; score: number; items: ExtractedItem[] } {
  if (items.length === 0) return { valid: false, score: -1, items: [] };
  const fieldNames = Object.keys(fields);
  const expectsTitle = "title" in fields;
  const nonEmpty = items.filter(isNonEmptyExtractedItem);
  if (nonEmpty.length === 0) return { valid: false, score: -1, items: [] };

  // Score strictly over a fixed bounded sample independent of caller `limit`
  const sample = nonEmpty.slice(0, NEXTDATA_EVAL_SAMPLE_LIMIT);
  let titleCount = 0;
  let richFieldHits = 0;
  let totalFieldHits = 0;
  const uniqueTitles = new Set<string>();
  for (const it of sample) {
    const t = typeof it.title === "string" ? it.title.trim() : "";
    if (t.length >= 2) {
      titleCount++;
      uniqueTitles.add(t.toLowerCase());
    }
    for (const fn of fieldNames) {
      const v = it[fn];
      if (v !== null && v !== undefined && String(v).trim() !== "") {
        totalFieldHits++;
        if (fn === "url" || fn === "price" || fn === "summary") {
          richFieldHits++;
        }
      }
    }
  }
  // Align with blueprint output contract: require >= 70% title coverage and >= 50% overall field coverage
  if (expectsTitle && (titleCount === 0 || titleCount / sample.length < 0.7)) {
    return { valid: false, score: -1, items: [] };
  }
  const avgFieldCoverage =
    fieldNames.length > 0 ? totalFieldHits / (sample.length * fieldNames.length) : 1;
  if (avgFieldCoverage < 0.5) {
    return { valid: false, score: -1, items: [] };
  }
  const score =
    sample.length * 6 +
    uniqueTitles.size * 10 +
    richFieldHits * 5 +
    Math.round(avgFieldCoverage * 40);
  return { valid: true, score, items: nonEmpty };
}

interface NextDataWinner {
  score: number;
  rawJson: string;
  targetPath: string | undefined;
  rawTotalLen: number;
  sampledNonEmpty: ExtractedItem[];
  isExactSingleObject?: boolean;
}

export function extractFromNextData(
  html: string,
  itemsPath: string | undefined,
  fields: Record<string, FieldExtractRule>,
  baseOrigin?: string,
  limit?: number,
  dedupeBy?: string,
  extractOpts?: { allowAutoEnrich?: boolean; embeddedSource?: string; isExactPath?: boolean },
): ExtractedItem[] {
  const isXmlDoc = /^<(?:rss|feed|\?xml)\b/i.test(html.trimStart());
  const $ = loadPage(html, { xml: isXmlDoc });
  const preferredSource = extractOpts?.embeddedSource;

  const finalizeWinner = (winner: NextDataWinner | null): ExtractedItem[] => {
    if (!winner) return [];
    const needsFullExtract =
      winner.rawTotalLen > NEXTDATA_RAW_EVAL_CAP &&
      (!limit || winner.sampledNonEmpty.length < limit);
    if (!needsFullExtract) {
      return limit && limit > 0 ? winner.sampledNonEmpty.slice(0, limit) : winner.sampledNonEmpty;
    }
    try {
      const fullItems = extractFromJson(
        winner.rawJson,
        winner.targetPath,
        fields,
        baseOrigin,
        undefined,
        dedupeBy,
        extractOpts,
      ).filter(isNonEmptyExtractedItem);
      return limit && limit > 0 ? fullItems.slice(0, limit) : fullItems;
    } catch {
      return limit && limit > 0 ? winner.sampledNonEmpty.slice(0, limit) : winner.sampledNonEmpty;
    }
  };

  const parseNextDataRoot = (): unknown | null => {
    const raw = $("script#__NEXT_DATA__").first().text().trim();
    if (!raw) return null;
    try {
      return JSON.parse(raw) as unknown;
    } catch {
      return null;
    }
  };

  const evaluateRootCandidates = (
    root: unknown,
    serializedRoot?: string,
  ): NextDataWinner | null => {
    let best: NextDataWinner | null = null;
    let lockedExactDetailObject = false;
    const rawJson = serializedRoot ?? JSON.stringify(root);

    // 1) Exact path candidate: supports BOTH arrays AND single plain objects (detail-page blueprints).
    // Evaluated strictly with fixed pre-deduplication `maxRawRows: NEXTDATA_RAW_EVAL_CAP` so ranking is 100% invariant to caller `limit`.
    const exactTarget = itemsPath ? getByPath(root, itemsPath) : root;
    const isExactObjectTarget =
      exactTarget !== null && exactTarget !== undefined && typeof exactTarget === "object";
    const exactRawLen = Array.isArray(exactTarget) ? exactTarget.length : exactTarget ? 1 : 0;
    if (!itemsPath || isExactObjectTarget) {
      try {
        const items = extractFromJson(
          rawJson,
          itemsPath,
          fields,
          baseOrigin,
          undefined,
          dedupeBy,
          { ...extractOpts, maxRawRows: NEXTDATA_RAW_EVAL_CAP },
        );
        const scored = scoreNextDataCandidate(items, fields);
        if (scored.valid) {
          const isExactSingle = Boolean(exactTarget && !Array.isArray(exactTarget));
          best = {
            score: scored.score + 15,
            rawJson,
            targetPath: itemsPath,
            rawTotalLen: exactRawLen,
            sampledNonEmpty: scored.items,
            ...(isExactSingle ? { isExactSingleObject: true } : {}),
          };
          if (isExactSingle) {
            lockedExactDetailObject = true;
          }
        } else if (exactTarget && !Array.isArray(exactTarget)) {
          // Preserve single-object detail-page blueprints even when optional detail fields have <50% coverage
          const nonEmpty = items.filter(isNonEmptyExtractedItem);
          const expectsTitle = "title" in fields;
          const hasTitle = !expectsTitle || nonEmpty.some((it) => typeof it.title === "string" && it.title.trim().length >= 1);
          if (nonEmpty.length > 0 && hasTitle) {
            best = {
              score: 10,
              rawJson,
              targetPath: itemsPath,
              rawTotalLen: 1,
              sampledNonEmpty: nonEmpty,
              isExactSingleObject: true,
            };
            lockedExactDetailObject = true;
          }
        }
      } catch {
        // continue to rotating candidates
      }
    }

    // 2) Rotating-index candidates within this SAME root (only when exact path was NOT a valid single detail object,
    // so an exact detail blueprint never loses to an unrelated rotating sibling array!)
    if (itemsPath && !lockedExactDetailObject && !extractOpts?.isExactPath) {
      const parts = splitEscapedPath(itemsPath);
      if (parts.some((p) => /^\d+$/.test(p))) {
        const candidateArrays = findArraysByRotatingIndexPath(root, parts);
        for (const arr of candidateArrays) {
          try {
            const arrJson = JSON.stringify(arr);
            const items = extractFromJson(
              arrJson,
              undefined,
              fields,
              baseOrigin,
              undefined,
              dedupeBy,
              { ...extractOpts, maxRawRows: NEXTDATA_RAW_EVAL_CAP },
            );
            const scored = scoreNextDataCandidate(items, fields);
            if (scored.valid && (!best || scored.score > best.score)) {
              best = {
                score: scored.score,
                rawJson: arrJson,
                targetPath: undefined,
                rawTotalLen: arr.length,
                sampledNonEmpty: scored.items,
              };
            }
          } catch {
            // skip
          }
        }
      }
    }
    return best;
  };

  // STRICT PINNED SOURCE IDENTITY: when `embeddedSource` is pinned, evaluate exact AND rotating paths
  // strictly inside that pinned source and FAIL CLOSED (`[]`) if the pinned source is absent or invalid.
  if (preferredSource) {
    if (preferredSource === "__NEXT_DATA__") {
      const nextRoot = parseNextDataRoot();
      if (!nextRoot) return [];
      return finalizeWinner(evaluateRootCandidates(nextRoot));
    }
    if (isXmlDoc || !itemsPath) return [];
    const embedded = extractEmbeddedStateObjects(html);
    const pinned = embedded.find((e) => e.sourceId === preferredSource);
    if (!pinned) return [];
    return finalizeWinner(evaluateRootCandidates(pinned.data));
  }

  // Legacy/unpinned blueprint: rank all eligible candidates across __NEXT_DATA__ and embedded state scripts.
  // An exact single-object detail match in __NEXT_DATA__ (or an embedded script) is NEVER overwritten by
  // an unrelated list/rotating array from a competing embedded script.
  let globalBest: NextDataWinner | null = null;
  const nextRoot = parseNextDataRoot();
  if (nextRoot) {
    const nextBest = evaluateRootCandidates(nextRoot);
    if (nextBest) {
      globalBest = nextBest;
      if (nextBest.isExactSingleObject) {
        return finalizeWinner(nextBest);
      }
    }
  }
  if (!isXmlDoc && itemsPath) {
    const embedded = extractEmbeddedStateObjects(html);
    for (const entry of embedded) {
      const entryBest = evaluateRootCandidates(entry.data);
      if (!entryBest) continue;
      if (globalBest?.isExactSingleObject && !entryBest.isExactSingleObject) {
        continue;
      }
      if (
        !globalBest ||
        (entryBest.isExactSingleObject && !globalBest.isExactSingleObject) ||
        entryBest.score > globalBest.score
      ) {
        globalBest = entryBest;
      }
    }
  }
  return finalizeWinner(globalBest);
}

export interface VerificationResult {
  valid: boolean;
  reason?: string;
  itemCount: number;
  coverage: number;
}

export type PageFailureKind =
  | "auth_required"
  | "bot_blocked"
  | "rate_limited"
  | "geo_restricted"
  | "service_unavailable";

export interface HttpFailureClassification {
  kind: PageFailureKind;
  reason: string;
  isTransient?: boolean;
  /** Refused without a word about signing in, so it can be a missing sign-in or a site that wants no programs. */
  isUnexplained?: boolean;
  /** The site says that it wants no programs. Then nothing else is tried. */
  saysNo?: boolean;
}

const SOFT_WAF_TITLE_RE =
  /^(?:just a moment\.{0,3}|attention required!?|access denied|request rejected|client challenge|verify you are human|are you a robot\??|403 forbidden|403 error|ddos-guard|checking your browser|security check|bot verification|human verification|one more step|please wait\.{0,3}|pardon our interruption|blocked|robot check|access to .+ is forbidden)$/i;

// Unambiguous full-page technical challenge markup tokens (scanned after stripping HTML comments & templates).
// Note: `cf-turnstile` is handled contextually below because public sites often embed Turnstile widgets in newsletter/comment footers.
const TECHNICAL_WAF_MARKUP_RE =
  /(?:cf-browser-verification|cdn-cgi\/challenge-platform|cf_chl_opt|captcha-delivery|px-captcha|incapsula\s+incident\s+id|ddos-guard|edgesuite[\s\S]{0,120}reference\s*#)/i;

// Visible interstitial text markers (scanned ONLY against visible stripped text on short interstitials)
const VISIBLE_WAF_INTERSTITIAL_RE =
  /(?:your\s+support\s+id\s+is:\s*\d|you\s+don['’]t\s+have\s+permission\s+to\s+access\b[\s\S]{0,160}reference\s*#|access\s+to\s+[a-z0-9.-]+\s+is\s+forbidden|please\s+enable\s+js\s+and\s+disable\s+any\s+ad\s+blocker|complete\s+the\s+security\s+check\s+to\s+access|checking\s+if\s+the\s+site\s+connection\s+is\s+secure|access\s+to\s+this\s+page\s+has\s+been\s+denied|we\s+need\s+to\s+verify\s+that\s+you(?:['’]|\s+a)re\s+not\s+a\s+robot)/i;

/** A page that says in so many words that programs are not wanted, however long it explains itself. */
const REFUSES_PROGRAMS_RE = /due\s+to\s+aggressive\s+automated\s+scraping|your\s+request\s+has\s+been\s+(?:flagged|identified)\s+as\s+(?:potentially\s+|part\s+of\s+)?(?:a\s+network\s+of\s+)?automated/i;

// On HTTP 403/503, match unambiguous WAF/bot-challenge signals WITHOUT misclassifying ordinary CDN 503 maintenance/origin outages
const CONFIRMED_WAF_503_RE =
  /(?:just\s+a\s+moment|cf-challenge|cf-browser-verification|cdn-cgi\/challenge-platform|cf-turnstile|captcha-delivery|px-captcha|datadome|incapsula\s+incident\s+id|ddos-guard|checking\s+your\s+browser|human\s+verification|bot\s+detection|verify\s+you\s+are\s+human|enable\s+js\s+and\s+disable\s+any\s+ad\s+blocker)/i;

const CONFIRMED_WAF_403_RE =
  /(?:just\s+a\s+moment|cf-challenge|cf-browser-verification|cdn-cgi\/challenge-platform|cf-turnstile|captcha|robot\s+check|enable\s+js\s+and\s+disable\s+any\s+ad\s+blocker|datadome|captcha-delivery|incapsula|imperva|attention\s+required|human\s+verification|bot\s+detection|verify\s+you\s+are\s+human|ddos-guard|px-captcha|edgesuite|reference\s*#[0-9a-f.]+|your\s+support\s+id\s+is:\s*\d|you\s+don['’]t\s+have\s+permission\s+to\s+access\s+on\s+this\s+server|request\s+blocked|access\s+to\s+this\s+page\s+has\s+been\s+denied)/i;

export function isHtmlLikeDocument(body: string, contentType?: string): boolean {
  const ct = (contentType ?? "").toLowerCase();
  if (ct) {
    // Recognize HTML and XHTML BEFORE generic XML so `application/xhtml+xml` is classified as HTML
    if (ct.includes("html") || ct.includes("xhtml")) {
      return true;
    }
    if (ct.includes("json") || ct.includes("xml") || ct.includes("rss") || ct.includes("atom") || ct.includes("javascript") || ct.includes("text/plain")) {
      return false;
    }
  }
  const trimmed = body.trimStart();
  if (!trimmed) return false;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return false;
  if (/^<(?:rss|feed)\b/i.test(trimmed)) return false;
  if (/^<\?xml\b/i.test(trimmed) && !/<(?:!doctype\s+html|html\b[^>]*xhtml|html\b)/i.test(trimmed.slice(0, 1024))) {
    return false;
  }
  return /<(?:!doctype\s+html|html|head|title|body|form|main|div|p|h1|section)\b/i.test(trimmed.slice(0, 4096));
}

interface HtmlClassificationSummary {
  title: string;
  visibleText: string;
  hasVisiblePasswordInput: boolean;
  /** True only when a visible password input sits in primary page chrome (not solely an optional sidebar/footer/header widget alongside public content). */
  hasPrimaryPasswordInput: boolean;
  /** True when a Cloudflare Turnstile widget appears outside newsletter/comment/footer widgets on a sparse interstitial. */
  hasStandaloneTurnstileInterstitial: boolean;
  hasVisibleForm: boolean;
  hasVisibleInputOrButton: boolean;
  hasChallengeControl: boolean;
  hasArticleOrMultiHeading: boolean;
  publicLinkCount: number;
}

/**
 * Strictly linear-time Cheerio DOM inspector for WAF/login/geo page classification.
 * Removes comments, non-visible script/style/noscript/svg/template blocks, closed dialogs,
 * `[inert]`, `[hidden]`, `[aria-hidden="true"]`, and `display:none`/`visibility:hidden` elements
 * so hidden modals never trigger false login walls.
 */
function inspectHtmlForClassification(body: string): HtmlClassificationSummary {
  // Strip comments and heavy inline scripts/styles/svgs/templates in O(N) BEFORE slicing
  let cleaned = stripHtmlCommentsLinear(body.slice(0, 800_000));
  cleaned = stripTagBlocksLinear(cleaned, "script", " ");
  cleaned = stripTagBlocksLinear(cleaned, "style", " ");
  cleaned = stripTagBlocksLinear(cleaned, "svg", " ");
  cleaned = stripTagBlocksLinear(cleaned, "noscript", " ");
  cleaned = stripTagBlocksLinear(cleaned, "template", " ");
  const bounded = cleaned.length > 400_000 ? cleaned.slice(0, 400_000) : cleaned;
  const $ = loadPage(bounded, { maxChildren: 3_000 });
  const title = $("title").first().text().replace(/\s+/g, " ").trim();

  // Remove closed dialogs and inert subtrees BEFORE measuring raw fallback text so closed login modals never leak
  $("dialog:not([open]), [inert], script, style, noscript, svg, template").remove();

  const $scope: cheerio.Cheerio<any> = $("body").length > 0 ? $("body") : $.root();
  const rawBodyText = extractReadableElementText($, $scope);
  const rawHasPassword = $scope.find('input[type="password"]').length > 0;
  const rawLinkCount = (() => {
    let c = 0;
    $scope.find("a[href]").each((_i, el) => {
      if (/^(?:https?:\/\/|\/[^#])/.test(($(el).attr("href") ?? "").trim())) {
        c++;
        if (c >= 20) return false;
      }
      return undefined;
    });
    return c;
  })();

  // Remove hidden / non-rendered DOM subtrees cleanly
  $('[hidden], [aria-hidden="true"]').remove();
  $("[style]").each((_i, el) => {
    const st = ($(el).attr("style") ?? "").toLowerCase();
    if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(st)) {
      $(el).remove();
    }
  });

  const $visibleScope: cheerio.Cheerio<any> = $("body").length > 0 ? $("body") : $.root();
  let visibleText = extractReadableElementText($, $visibleScope);
  let hasVisiblePasswordInput = $visibleScope.find('input[type="password"]').length > 0;
  const hasVisibleForm = $visibleScope.find("form").length > 0;
  const hasVisibleInputOrButton = $visibleScope.find("input, button").length > 0;
  // Distinguish an optional member sign-in sidebar/header/footer widget from a primary login gate.
  // Treat `<header>` / `[role="banner"]` as optional chrome ONLY when substantive public content also exists outside `<header>`
  // so standalone login pages wrapping their only form in `<header>` still classify as `auth_required`.
  const OPTIONAL_CHROME_ANCESTOR_SEL =
    'aside, footer, nav, [role="complementary"], [class*="sidebar"], [id*="sidebar"], [class*="member-login"], [class*="widget"]';
  const CHROME_LINK_RE =
    /\b(?:log\s*in|sign\s*in|register|sign\s*up|forgot\s+password|privacy|terms|cookie|cloudflare|help|support|logout|switch\s+account)\b/i;
  const isNavigableHref = (href: string): boolean =>
    href.length > 0 && !/^(?:#|(?:javascript|mailto|tel|data|blob):)/i.test(href);
  const hasPublicContentOutsideHeader = (() => {
    let nonHeaderLinks = 0;
    $visibleScope.find("a[href]").each((_j, aEl) => {
      const $a = $(aEl);
      if ($a.closest("header, nav, footer, aside, form").length > 0) return undefined;
      const href = ($a.attr("href") ?? "").trim();
      const txt = $a.text().replace(/\s+/g, " ").trim();
      if (
        isNavigableHref(href) &&
        txt.length >= 6 &&
        !CHROME_LINK_RE.test(txt) &&
        !LOGIN_URL_PATH_RE.test(href)
      ) {
        nonHeaderLinks++;
        if (nonHeaderLinks >= 2) return false;
      }
      return undefined;
    });
    if (nonHeaderLinks >= 2) return true;
    let nonHeaderHeadings = 0;
    $visibleScope.find("h1, h2, h3, h4").each((_j, hEl) => {
      const $h = $(hEl);
      if ($h.closest("header, nav, footer, aside, form").length > 0) return undefined;
      const txt = $h.text().replace(/\s+/g, " ").trim();
      if (txt.length >= 4 && !LOGIN_TITLE_RE.test(txt)) {
        nonHeaderHeadings++;
        if (nonHeaderHeadings >= 2) return false;
      }
      return undefined;
    });
    if (nonHeaderHeadings >= 2) return true;
    let nonHeaderTextLen = 0;
    $visibleScope.find("main, article, section, ul, ol, p").each((_i, el) => {
      const $el = $(el);
      if ($el.closest("header, nav, footer, aside, form").length > 0) return undefined;
      nonHeaderTextLen += extractReadableElementText($, $el).length;
      if (nonHeaderTextLen >= 120) return false;
      return undefined;
    });
    return nonHeaderTextLen >= 120;
  })();
  const effectiveOptionalChromeSel = hasPublicContentOutsideHeader
    ? `${OPTIONAL_CHROME_ANCESTOR_SEL}, header, [role="banner"]`
    : OPTIONAL_CHROME_ANCESTOR_SEL;
  const hasPrimaryPasswordInput = (() => {
    if (!hasVisiblePasswordInput) return false;
    let foundPrimary = false;
    $visibleScope.find('input[type="password"]').each((_i, el) => {
      if ($(el).closest(effectiveOptionalChromeSel).length === 0) {
        foundPrimary = true;
        return false;
      }
      return undefined;
    });
    return foundPrimary;
  })();
  // Distinguish a full-page Cloudflare Turnstile interstitial from an embedded newsletter/contact/comment anti-spam widget
  const hasStandaloneTurnstileInterstitial = (() => {
    const turnstiles = $visibleScope.find('[class*="cf-turnstile"], [id*="cf-turnstile"]');
    if (turnstiles.length === 0) return false;
    // Treat underscores & hyphens as separators so `id="newsletter_form"` matches just like `newsletter-form`
    const EMBEDDED_WIDGET_FORM_RE =
      /(?:^|[^a-z0-9])(?:newsletter|subscribe|subscription|mailing[\s_-]*list|signup|sign[\s_-]*up|contact|comment|reply|feedback|support|waitlist|register|join)(?:$|[^a-z0-9])/i;
    let standalone = false;
    turnstiles.each((_i, el) => {
      const $t = $(el);
      if ($t.closest('footer, aside, [role="complementary"]').length > 0) {
        return undefined;
      }
      const $form = $t.closest("form");
      if ($form.length > 0) {
        const formMeta = [
          $form.attr("id") ?? "",
          $form.attr("class") ?? "",
          $form.attr("action") ?? "",
          $form.attr("aria-label") ?? "",
          extractReadableElementText($, $form).slice(0, 200),
        ].join(" ");
        const isEmailOnlySignupForm =
          $form.find('input[type="email"]').length > 0 &&
          $form.find('input[type="password"]').length === 0;
        if (EMBEDDED_WIDGET_FORM_RE.test(formMeta) || isEmailOnlySignupForm) {
          return undefined;
        }
      }
      standalone = true;
      return false;
    });
    return standalone;
  })();
  const CHALLENGE_CONTROL_RE =
    /\b(?:captcha|turnstile|challenge|verify|human|robot|cloudflare|arkose|recaptcha|hcaptcha|geetest|datadome|px-captcha|continue\s+to\s+(?:the\s+)?site|proceed|confirm\s+you\s+are)\b/i;
  let hasChallengeControl = false;
  $visibleScope.find("form, input, button, iframe").each((_i, el) => {
    const tag = String((el as { tagName?: string }).tagName ?? "").toLowerCase();
    const $c = $(el);
    // Ignore non-visible `<input type="hidden">` controls
    if (tag === "input" && ($c.attr("type") ?? "").trim().toLowerCase() === "hidden") {
      return undefined;
    }
    // Check own control attributes on form/input/button/iframe; only read `.text()` on `<button>`
    // so wrapping an informational article paragraph inside a `<form>` never self-corroborates.
    const meta = [
      $c.attr("id") ?? "",
      $c.attr("name") ?? "",
      $c.attr("class") ?? "",
      $c.attr("action") ?? "",
      $c.attr("src") ?? "",
      $c.attr("title") ?? "",
      $c.attr("aria-label") ?? "",
      $c.attr("value") ?? "",
      tag === "button" ? $c.text().slice(0, 120) : "",
    ].join(" ");
    if (CHALLENGE_CONTROL_RE.test(meta)) {
      hasChallengeControl = true;
      return false;
    }
    return undefined;
  });
  let publicLinkCount = 0;
  $visibleScope.find("a[href]").each((_i, el) => {
    const href = ($(el).attr("href") ?? "").trim();
    if (/^(?:https?:\/\/|\/[^#])/.test(href)) {
      publicLinkCount++;
      if (publicLinkCount >= 20) return false;
    }
    return undefined;
  });
  // Narrow JS-unhidden app-root fallback: ONLY when the entire document body was hidden (`visibleText.length === 0`),
  // contains an explicit login prompt opening (Username/Email + Password + Login/Remember me), and has minimal public links (< 10).
  let usedHiddenRootLoginFallback = false;
  if (visibleText.length === 0 && rawBodyText.length > 0 && rawHasPassword && rawLinkCount < 10) {
    const rawOpening = rawBodyText.slice(0, 320);
    const isHiddenRootLoginApp =
      /\b(?:username|email|user\s*id|login)\b[\s\S]{0,60}\b(?:password|passcode)\b/i.test(rawOpening) &&
      /\b(?:remember\s+me|forgot\s+password|log\s*in|sign\s*in)\b/i.test(rawOpening);
    if (isHiddenRootLoginApp) {
      visibleText = rawBodyText;
      hasVisiblePasswordInput = true;
      usedHiddenRootLoginFallback = true;
      publicLinkCount = rawLinkCount;
    }
  }
  // Detect substantive public content lists/articles (not just >=3 h2/h3!) so public HTML lists
  // using <ul><li>, <article>, or <h4> cards are NEVER misclassified as WAF/login/geo blocks.
  let mainContentLinks = 0;
  $visibleScope.find("main a[href], article a[href], section a[href], ul a[href], ol a[href]").each((_i, el) => {
    const $a = $(el);
    if ($a.closest("nav, footer, aside").length > 0) return undefined;
    const href = ($a.attr("href") ?? "").trim();
    const txt = $a.text().replace(/\s+/g, " ").trim();
    if (isNavigableHref(href) && txt.length >= 6 && !CHROME_LINK_RE.test(txt)) {
      mainContentLinks++;
      if (mainContentLinks >= 4) return false;
    }
    return undefined;
  });
  const hasArticleOrMultiHeading =
    $visibleScope.find("h2, h3, h4").length >= 3 ||
    $visibleScope.find("article").length >= 3 ||
    ($visibleScope.find("article").length > 0 && visibleText.length >= 600) ||
    (mainContentLinks >= 4 && visibleText.length >= 160);

  return {
    title,
    visibleText,
    hasVisiblePasswordInput,
    // NEVER let normal visible pages with sidebar-only passwords flip `hasPrimaryPasswordInput` to true
    hasPrimaryPasswordInput: hasPrimaryPasswordInput || usedHiddenRootLoginFallback,
    hasStandaloneTurnstileInterstitial,
    hasVisibleForm,
    hasVisibleInputOrButton,
    hasChallengeControl,
    hasArticleOrMultiHeading,
    publicLinkCount,
  };
}

function matchesContextualBlockIndicator(
  info: HtmlClassificationSummary,
  indicator: string,
): boolean {
  const ind = indicator.trim();
  if (!ind) return false;
  const lowerInd = ind.toLowerCase();
  const lowerTitle = info.title.toLowerCase();
  if (
    lowerTitle &&
    lowerTitle.includes(lowerInd) &&
    lowerTitle.length <= ind.length + 30 &&
    info.visibleText.length < 1800 &&
    !info.hasArticleOrMultiHeading
  ) {
    return true;
  }
  if (
    info.visibleText.length < 1200 &&
    !info.hasArticleOrMultiHeading &&
    info.publicLinkCount <= 10 &&
    info.visibleText.toLowerCase().includes(lowerInd)
  ) {
    return true;
  }
  return false;
}

/**
 * A check that looks for a person and not only for a browser. A browser without a window never passes one, and to ask
 * once more only makes the site more careful.
 */
export const looksForPerson = (body: string): boolean => body.length < 60_000 && /px-captcha|"blockScript"\s*:\s*"[^"]*captcha|captcha-delivery\.com|geo\.captcha|hcaptcha|g-recaptcha|funcaptcha|arkoselabs|press (?:&amp;|&|and) hold|robot or human|let(?:'|&#39;|’)s confirm you are human/i.test(body);

/** The title is the site's word. The same sentence further down can be somebody's comment. */
function saysNoPrograms(info: { title: string; visibleText: string }): HttpFailureClassification | null {
  const said = /\b(?:request access|access denied|blocked|automated|robots?)\b/i.test(info.title) ? REFUSES_PROGRAMS_RE.exec(info.visibleText) : null;
  return said && { kind: "bot_blocked", saysNo: true, reason: `The site says it does not want programs ("${said[0].slice(0, 60)}")` };
}

/**
 * Shared typed HTTP & HTML response failure classifier used identically by direct-HTTP discovery,
 * local browser recording, and saved workflow replay (`WebRailRunner`).
 * Distinguishes authentication walls, confirmed WAF/bot challenges, rate limits, geo-restrictions,
 * and transient upstream outages (`502`/`503`/`504`) without false positives on public articles or JSON feeds.
 */
export function classifyHttpResponseFailure(opts: {
  status: number;
  body: string;
  finalUrl?: string;
  contentType?: string;
  blockIndicators?: string[];
  checkLoginAndGeo?: boolean;
}): HttpFailureClassification | null {
  const { status, body, finalUrl, contentType, blockIndicators = [], checkLoginAndGeo = true } = opts;

  if (status === 401) {
    return { kind: "auth_required", reason: "HTTP 401 authentication required" };
  }
  if (status === 429) {
    // Some sites answer so to every program, on its first visit as well, and say it in the title.
    if (/<title[^>]*>[^<]{0,80}\brobots?\b/i.test(body.slice(0, 16_000))) return { kind: "bot_blocked", reason: "HTTP 429 with a page that asks for a person" };
    return { kind: "rate_limited", reason: "HTTP 429 rate-limited", isTransient: true };
  }
  if (status === 502 || status === 504) {
    return {
      kind: "service_unavailable",
      reason: `HTTP ${status} upstream gateway error`,
      isTransient: true,
    };
  }
  if (status === 503) {
    const activeHead = stripTagBlocksLinear(stripHtmlCommentsLinear(body.slice(0, 16_000)), "template", " ");
    const visibleSample = isHtmlLikeDocument(body, contentType)
      ? (() => {
          const info = inspectHtmlForClassification(body);
          return `${info.title} ${info.visibleText.slice(0, 4000)}`;
        })()
      : activeHead;
    if (TECHNICAL_WAF_MARKUP_RE.test(activeHead) || CONFIRMED_WAF_503_RE.test(visibleSample)) {
      return { kind: "bot_blocked", reason: "HTTP 503 anti-bot/WAF challenge" };
    }
    return {
      kind: "service_unavailable",
      reason: "HTTP 503 service temporarily unavailable",
      isTransient: true,
    };
  }
  if (status === 403) {
    const activeHead = stripTagBlocksLinear(stripHtmlCommentsLinear(body.slice(0, 16_000)), "template", " ");
    const htmlDoc = isHtmlLikeDocument(body, contentType);
    const info = htmlDoc ? inspectHtmlForClassification(body) : null;
    const visibleSample = info ? `${info.title} ${info.visibleText.slice(0, 4000)}` : activeHead;
    const hasConfirmedWaf =
      TECHNICAL_WAF_MARKUP_RE.test(activeHead) || CONFIRMED_WAF_403_RE.test(visibleSample);
    const hasAuthCue = /\b(?:sign\s*in|log\s*in|authenticate|authorization|invalid\s+token|api\s*key|credentials?)\b/i.test(
      visibleSample,
    );
    const refusal = info ? saysNoPrograms(info) : null;
    if (refusal) return refusal;
    if (body.length < 500 && /\b(?:crawlers?|bots?|robots?|scrap(?:ers?|ing))\b.{0,40}\bnot (?:allowed|permitted|welcome)\b/i.test(visibleSample)) {
      return { kind: "bot_blocked", saysNo: true, reason: `The site says it does not want programs ("${visibleSample.trim().slice(0, 60)}")` };
    }
    // Such a title is no page of an app that asks for a sign-in, whatever its menu says.
    if ((hasConfirmedWaf && !hasAuthCue) || /^(?:blocked|just a moment|attention required)\b/i.test(info?.title ?? "")) {
      return { kind: "bot_blocked", reason: "HTTP 403 anti-bot/WAF block" };
    }
    if (
      !hasAuthCue &&
      info &&
      /^(?:access denied|attention required|just a moment|403 forbidden|blocked)$/i.test(info.title) &&
      /reference\s*#|cloudflare|akamai|imperva|incapsula|datadome|fastly|varnish|request blocked|errors\.edgesuite|generated by cloudfront/i.test(
        visibleSample,
      )
    ) {
      return { kind: "bot_blocked", reason: "HTTP 403 anti-bot/WAF block" };
    }
    return { kind: "auth_required", reason: "HTTP 403 authentication or permission required", ...(info && !hasAuthCue ? { isUnexplained: true } : {}) };
  }
  if (status >= 400) {
    return null;
  }

  // HTTP 2xx/3xx content checks apply ONLY to HTML documents (never JSON/XML feeds)
  if (!isHtmlLikeDocument(body, contentType)) {
    return null;
  }

  const activeHead = stripTagBlocksLinear(stripHtmlCommentsLinear(body.slice(0, 25_000)), "template", " ");
  const info = inspectHtmlForClassification(body);

  // Explicit blueprint blockIndicators (checked only with interstitial/title context on visible content)
  for (const indicator of blockIndicators) {
    if (matchesContextualBlockIndicator(info, indicator)) {
      return { kind: "bot_blocked", reason: `Blocked by page indicator: "${indicator}"` };
    }
  }

  if (info.visibleText.length < 4000 && info.publicLinkCount <= 8) {
    const refusal = saysNoPrograms(info);
    if (refusal) return refusal;
  }

  // Soft-WAF / JS-challenge detection on HTTP 200 HTML interstitials
  if (info.visibleText.length < 1800) {
    if (info.title && SOFT_WAF_TITLE_RE.test(info.title) && !info.hasArticleOrMultiHeading) {
      return { kind: "bot_blocked", reason: `Soft WAF/challenge page ("${info.title}")` };
    }
    if (!info.hasArticleOrMultiHeading && info.visibleText.length < 1200) {
      const techMarker = TECHNICAL_WAF_MARKUP_RE.exec(activeHead);
      if (techMarker) {
        return { kind: "bot_blocked", reason: `Soft WAF/challenge page ("${techMarker[0].slice(0, 60)}")` };
      }
      if (info.hasStandaloneTurnstileInterstitial && info.publicLinkCount <= 6) {
        return { kind: "bot_blocked", reason: `Soft WAF/challenge page ("cf-turnstile")` };
      }
      if (info.visibleText.length < 700 && info.publicLinkCount <= 8) {
        const visMarker = VISIBLE_WAF_INTERSTITIAL_RE.exec(info.visibleText);
        if (visMarker) {
          return { kind: "bot_blocked", reason: `Soft WAF/challenge page ("${visMarker[0].slice(0, 60)}")` };
        }
        // Corroborated human-verification interstitial (never triggers on short public articles/FAQs with unrelated buttons like Print/Share)
        const humanVerifyMatch = /\b(?:verify\s+you\s+are\s+human|human\s+verification)\b/i.exec(info.visibleText);
        if (
          humanVerifyMatch &&
          info.visibleText.length < 600 &&
          info.publicLinkCount <= 6 &&
          (info.hasChallengeControl ||
            /\b(?:checking\s+your\s+browser|security\s+check\s+to\s+access|ray\s+id\s*:|cf-turnstile|complete\s+(?:the\s+|this\s+)?(?:security\s+check|captcha|verification)|continue\s+to\s+(?:the\s+)?site|performing\s+security\s+verification|verify\s+that\s+you\s+are\s+not\s+a\s+robot)\b/i.test(
              info.visibleText,
            )) &&
          !/\b(?:article|blog|guide|documentation|tutorial|faq|overview|what\s+is|explains?|why\s+websites|how\s+captcha|learn\s+more\s+about|for\s+example|such\s+as)\b/i.test(
            `${info.title} ${info.visibleText}`,
          )
        ) {
          return { kind: "bot_blocked", reason: `Soft WAF/challenge page ("${humanVerifyMatch[0]}")` };
        }
      }
    }
  }

  if (checkLoginAndGeo) {
    const geo = detectGeoRestrictionFromSummary(info, finalUrl);
    if (geo) return { kind: "geo_restricted", reason: geo };
    const login = detectLoginWallFromSummary(info, finalUrl);
    if (login) return { kind: "auth_required", reason: login };
  }

  return null;
}

/**
 * Detects ONLY genuine anti-bot / CAPTCHA / rate-limit / WAF blocks:
 * - HTTP 429 or confirmed WAF HTTP 403/503 challenges
 * - Explicit blueprint `blockIndicators` (with interstitial/title context)
 * - Unmistakable HTTP 200 soft-WAF / challenge interstitials
 * Unlike `detectBlock`, plain HTTP 404/500, scheduled-maintenance 503, and normal auth 403 return `null`.
 */
export function detectBotBlockOnly(
  status: number,
  body: string,
  blockIndicators: string[],
  contentType?: string,
): string | null {
  if (status === 401) return null;
  if (status === 429) {
    return "HTTP 429 rate-limited";
  }
  if (status >= 400 && status !== 403 && status !== 503) return null;
  const cls = classifyHttpResponseFailure({
    status,
    body,
    contentType,
    blockIndicators,
    checkLoginAndGeo: false,
  });
  return cls?.kind === "bot_blocked" ? cls.reason : null;
}

const LOGIN_URL_PATH_RE =
  /(?:^|\/)(?:login|log-in|signin|sign-in|sign_in|logowanie|anmelden|connexion|auth\/login|sso\/login|account\/login)(?:\/|$|\.)/i;

const INSTRUCTIONAL_TITLE_RE =
  /\b(?:how\s+to|guide\s+to|tutorial|help\s+center|faq|troubleshoot|support|docs?|documentation|steps?\s+to|unable\s+to|can['’]t\s+log\s*in)\b/i;

const LOGIN_TITLE_RE =
  /(?:^|[\s|–—:-])(?:log\s*in|sign\s*in|login|logowanie|anmelden|connexion|iniciar\s+sesi[oó]n|accedi|\u0432\u0445\u043E\u0434|\uB85C\uADF8\uC778|\u30ED\u30B0\u30A4\u30F3|authenticate)(?:$|[\s|–—:-])/i;

const LOGIN_FORM_CTA_RE =
  /\b(?:log\s*in|sign\s*in|password|username|enter\s+otp|one-time\s+password|logowanie|hasło|mot\s+de\s+passe|passwort|contraseña|continue\s+with|dalej|zaloguj)\b/i;

function detectLoginWallFromSummary(
  info: HtmlClassificationSummary,
  finalUrl?: string,
): string | null {
  const { title, visibleText, hasVisiblePasswordInput, hasVisibleForm, hasVisibleInputOrButton, publicLinkCount } = info;
  const urlPath = (() => {
    if (!finalUrl) return "";
    try {
      return new URL(finalUrl).pathname;
    } catch {
      return "";
    }
  })();

  const isInstructional = Boolean(title && INSTRUCTIONAL_TITLE_RE.test(title));
  const hasLoginPath = Boolean(urlPath && LOGIN_URL_PATH_RE.test(urlPath) && !/\/(?:help|docs?|support|faq|guide|blog)\//i.test(urlPath));
  const hasLoginTitle = Boolean(title && !isInstructional && LOGIN_TITLE_RE.test(title));
  const hasOtpOrLoginForm =
    hasVisibleForm &&
    LOGIN_FORM_CTA_RE.test(visibleText.slice(0, 1000)) &&
    visibleText.length < 900;

  if (hasLoginPath && (hasVisiblePasswordInput || hasVisibleForm || (hasLoginTitle && hasVisibleInputOrButton) || (visibleText.length < 1500 && hasVisibleInputOrButton))) {
    return `Login page detected (${urlPath}${title ? `: "${title}"` : ""})`;
  }
  if (hasLoginTitle && (hasVisiblePasswordInput || hasOtpOrLoginForm || (hasVisibleForm && visibleText.length < 1500))) {
    return `Login wall detected ("${title}")`;
  }
  if (
    info.hasPrimaryPasswordInput &&
    !info.hasArticleOrMultiHeading &&
    visibleText.length < 1000 &&
    (hasVisibleForm || LOGIN_FORM_CTA_RE.test(visibleText))
  ) {
    return `Login form detected${title ? ` ("${title}")` : ""}`;
  }
  // Single-page interactive/canvas app whose opening screen is a primary visible login prompt
  // (NEVER triggered by an optional sidebar/aside login widget placed before public stories)
  if (info.hasPrimaryPasswordInput && !info.hasArticleOrMultiHeading) {
    const opening = visibleText.slice(0, 320);
    const startsWithLoginPrompt =
      /\b(?:username|email|user\s*id|login)\b[\s\S]{0,60}\b(?:password|passcode)\b/i.test(opening) &&
      /\b(?:remember\s+me|forgot\s+password|log\s*in|sign\s*in|register|create\s+account)\b/i.test(opening);
    if (startsWithLoginPrompt) {
      const hasSessionControls = /\blogged\s+in\s+as\b|\bswitch\s+account\b/i.test(visibleText.slice(0, 600));
      if (publicLinkCount < 18 || hasSessionControls) {
        return `Login-gated web application detected${title ? ` ("${title}")` : ""}`;
      }
    }
  }
  // Access-code / invitation-code gated registration portal (short form-only gate)
  if (
    visibleText.length > 0 &&
    visibleText.length < 1200 &&
    hasVisibleForm &&
    /\b(?:enter your (?:program|access|invite|invitation|registration|event|pass)\s*code|registration portal|access code required|invitation code required)\b/i.test(
      visibleText,
    )
  ) {
    return `Access-code registration portal detected${title ? ` ("${title}")` : ""}`;
  }
  return null;
}

/**
 * Detects genuine dedicated login / authentication walls (English & multilingual, password OR OTP/email login).
 * Uses DOM-aware visibility checks so hidden modals, instructional help pages, and non-HTML responses never false-positive.
 */
export function detectLoginWall(html: string, finalUrl?: string, contentType?: string): string | null {
  if (!html || !html.trim() || !isHtmlLikeDocument(html, contentType)) return null;
  const info = inspectHtmlForClassification(html);
  return detectLoginWallFromSummary(info, finalUrl);
}

const GEO_BLOCK_URL_RE =
  /^\/(?:restrict|restricted|geo-?block(?:ed)?|unavailable-region)(?:\.html|\/)?$/i;

// Unified site-level regional unavailability expression shared between commerce disclaimer
// override AND final geo-block classifier so `this|the|our` + `site|website|page|app|content|platform|online service|streaming service`
// match consistently across both paths.
const EXPLICIT_SITE_REGIONAL_GEO_RE =
  /\b(?:(?:this|the|our)\s+(?:site|website|page|app|content|platform|online\s+service|streaming\s+service)\s+(?:is\s+)?(?:currently\s+)?(?:not\s+available|unavailable|no\s+longer\s+available|not\s+accessible|geo-?restricted)\s+(?:in|from)\s+your\s+(?:country|region|area|location)|geo-?restricted\s+in\s+your\s+(?:country|region|area)|(?:discontinuation|termination)\s+of\s+service\s+in\s+(?:your|the)\s+(?:country|region|area|[a-z]{2,20}(?:\s+[a-z]{2,20}){0,2})|access\s+from\s+your\s+(?:country|region|location)\s+is\s+(?:restricted|blocked|denied)|(?:^|[.!?\n]\s*)service\s+is\s+no\s+longer\s+available\s+in\s+(?:your|the)\s+(?:country|region|area|[a-z]{2,20}(?:\s+[a-z]{2,20}){0,2}))/i;

const GEO_BLOCK_BODY_RE =
  /(?:(?:discontinuation|termination)\s+of\s+service\s+in\s+(?:your|the)\s+(?:country|region|area|[a-z]{2,20}(?:\s+[a-z]{2,20}){0,2})|(?:(?:this|the|our)\s+(?:site|website|service|page|app|content|platform|online\s+service|streaming\s+service)|(?:^|[.!?\n]\s*)(?:access|service|we\s+are))\s+(?:is\s+)?(?:currently\s+)?(?:not\s+available|unavailable|no\s+longer\s+available|not\s+accessible)\s+(?:in|from)\s+your\s+(?:country|region|area|location)|access\s+from\s+your\s+(?:country|region|location)\s+is\s+(?:restricted|blocked|denied)|(?:(?:this|the|our)\s+(?:site|website|service|page|app|content|video|platform)\s+is\s+)?geo-?restricted\s+in\s+your\s+(?:country|region|area)|(?:^|[.!?\n]\s*)service\s+is\s+no\s+longer\s+available\s+in\s+(?:your|the)\s+(?:country|region|area|[a-z]{2,20}(?:\s+[a-z]{2,20}){0,2}))/i;

function detectGeoRestrictionFromSummary(
  info: HtmlClassificationSummary,
  finalUrl?: string,
): string | null {
  const urlPath = (() => {
    if (!finalUrl) return "";
    try {
      return new URL(finalUrl).pathname;
    } catch {
      return "";
    }
  })();
  const { visibleText, hasArticleOrMultiHeading } = info;
  if (urlPath && GEO_BLOCK_URL_RE.test(urlPath) && visibleText.length < 2200 && !hasArticleOrMultiHeading) {
    return `Geo-restricted page (${urlPath})`;
  }
  if (visibleText.length > 0 && visibleText.length < 2200 && !hasArticleOrMultiHeading) {
    // Do not misclassify shipping/delivery/local-service-area notices (e.g. "This service is not available
    // in your area yet. You can still order tables and chairs.") as site-wide regional geo-blocks.
    const explicitSiteGeoBlock = EXPLICIT_SITE_REGIONAL_GEO_RE.test(visibleText);
    const localServiceOrCommerceContext =
      /\b(?:same-day\s+delivery|shipping\s+(?:policy|faq|rates)|delivery\s+(?:area|faq|zones?)|you\s+can\s+still\s+(?:order|shop|buy|purchase|browse)|in\s+your\s+area\s+yet\b|(?:assembly|installation|repair|pickup|curbside|in-home|home\s+service|technician|appointment)\b)/i.test(
        visibleText,
      );
    if (localServiceOrCommerceContext && !explicitSiteGeoBlock) {
      return null;
    }
    const m = GEO_BLOCK_BODY_RE.exec(visibleText);
    if (m) {
      return `Regional service restriction ("${m[0].slice(0, 80)}")`;
    }
  }
  return null;
}

/**
 * Detects explicit geo-restriction or regional service discontinuation notices (short HTML interstitials only).
 */
export function detectGeoRestriction(html: string, finalUrl?: string, contentType?: string): string | null {
  // Allow path-only pre-body check (e.g. immediately after redirect before body read) ONLY on exact interstitial path
  if (!html || !html.trim()) {
    if (!finalUrl) return null;
    try {
      const p = new URL(finalUrl).pathname;
      if (GEO_BLOCK_URL_RE.test(p)) return `Geo-restricted page (${p})`;
    } catch {
      // ignore
    }
    return null;
  }
  if (!isHtmlLikeDocument(html, contentType)) return null;
  const info = inspectHtmlForClassification(html);
  return detectGeoRestrictionFromSummary(info, finalUrl);
}

function isStructuredDataBody(body: string, contentType?: string): boolean {
  const ct = (contentType ?? "").toLowerCase();
  if (ct && (ct.includes("html") || ct.includes("xhtml"))) {
    return false;
  }
  if (ct && (ct.includes("json") || ct.includes("xml") || ct.includes("rss") || ct.includes("atom"))) {
    return true;
  }
  const trimmed = body.trimStart();
  if (!trimmed) return false;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return true;
  if (/^<(?:rss|feed)\b/i.test(trimmed)) return true;
  if (/^<\?xml\b/i.test(trimmed) && !/<(?:!doctype\s+html|html\b)/i.test(trimmed.slice(0, 1024))) {
    return true;
  }
  return false;
}

export function detectBlock(
  status: number,
  body: string,
  blockIndicators: string[],
  contentType?: string,
): string | null {
  if (status === 401) {
    // HTTP 401 indicates missing authentication, not an anti-bot/CAPTCHA wall
    return null;
  }
  if (status === 429) {
    return "HTTP 429 rate-limited";
  }
  if (status === 403 || status === 503) {
    const cls = classifyHttpResponseFailure({
      status,
      body,
      contentType,
      blockIndicators,
      checkLoginAndGeo: false,
    });
    if (cls?.kind === "bot_blocked") return cls.reason;
    if (status === 503) return "HTTP 503 service temporarily unavailable";
    return "HTTP 403 forbidden";
  }
  if (status >= 400) {
    return `HTTP ${status} error`;
  }
  // Skip structured JSON/XML data feeds, but DO inspect both HTML markup and plain page innerText
  if (isStructuredDataBody(body, contentType)) {
    return null;
  }
  if (isHtmlLikeDocument(body, contentType)) {
    const info = inspectHtmlForClassification(body);
    for (const indicator of blockIndicators) {
      if (matchesContextualBlockIndicator(info, indicator)) {
        return `Blocked by page indicator: "${indicator}"`;
      }
    }
    return null;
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
  opts?: { preserveContractMinItems?: boolean },
): VerificationResult {
  // For write actions (`preserveContractMinItems: true`), display `requestedLimit` MUST NEVER
  // lower `contract.minItems`: a write requiring 2 confirmations cannot pass on 1 row just because
  // caller asked for display limit 1.
  const effectiveMin = opts?.preserveContractMinItems
    ? contract.minItems
    : requestedLimit && requestedLimit > 0
      ? Math.min(contract.minItems, requestedLimit)
      : contract.minItems;
  const effectiveSliceLimit = opts?.preserveContractMinItems
    ? requestedLimit && requestedLimit > 0
      ? Math.max(requestedLimit, contract.minItems)
      : undefined
    : requestedLimit;
  // Bound coverage verification strictly to the requested sample slice so custom verifiers
  // returning extra rows cannot dilute poor coverage within the first `requestedLimit` records.
  const evalItems =
    effectiveSliceLimit && effectiveSliceLimit > 0 && items.length > effectiveSliceLimit
      ? items.slice(0, effectiveSliceLimit)
      : items;
  if (evalItems.length < effectiveMin) {
    return {
      valid: false,
      reason: `Expected >= ${effectiveMin} items, got ${evalItems.length}`,
      itemCount: evalItems.length,
      coverage: 0,
    };
  }

  if (contract.requiredFields.length === 0) {
    return { valid: true, itemCount: evalItems.length, coverage: 1 };
  }

  let complete = 0;
  for (const item of evalItems) {
    const ok = contract.requiredFields.every((f) => {
      const v = item[f];
      return v !== null && v !== undefined && String(v).trim() !== "";
    });
    if (ok) complete++;
  }

  const coverage = evalItems.length > 0 ? complete / evalItems.length : 0;
  if (coverage < contract.minFieldCoverage) {
    return {
      valid: false,
      reason: `Required field coverage ${(coverage * 100).toFixed(0)}% < ${(contract.minFieldCoverage * 100).toFixed(0)}% (required: ${contract.requiredFields.join(", ")})`,
      itemCount: evalItems.length,
      coverage,
    };
  }

  return { valid: true, itemCount: evalItems.length, coverage };
}
