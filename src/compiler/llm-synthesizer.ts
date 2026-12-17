import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as cheerio from "cheerio";
import {
  BlueprintSchema,
  detectPlaintextSecretOrCard,
  FORBIDDEN_HEADERS,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSafeCssSelector,
  isSafeRegex,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  scrubUrlPathTokens,
  type Blueprint,
  type FieldExtractRule,
} from "../schema/blueprint.js";
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { assertSafePublicUrl, assertSafePublicUrlSync } from "../engine/net-guard.js";
import { executeHttp } from "../engine/http-client.js";
import {
  buildRequestUrl,
  detectBlock,
  detectNegativeWriteAck,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  interpolateBodyTemplate,
  interpolateTemplate,
  resolveParams,
  verifyOutput,
  type ExtractedItem,
} from "../engine/extractor.js";
import { isLikelyPaymentCard, LocalBlindVault } from "../vault/local-vault.js";
import { WebRailRunner } from "../engine/runner.js";
import { ExecutionLedger } from "../engine/write-guard.js";
import {
  assertZeroPciParams,
  assertZeroPciRenderedRequest,
  isEffectiveWriteBlueprint,
  isLikelyReadOnlySearchPost,
  isOfflineMode,
  isReplaySafeHttpRequest,
  isWriteIntentName,
} from "../engine/safety-policy.js";

export type LlmProvider = "anthropic" | "openai" | "gemini";

export interface LlmCallInput {
  systemPrompt: string;
  userPrompt: string;
  attempt: number;
  provider?: LlmProvider;
  model?: string;
}

export interface LlmCallOutput {
  text: string;
  tokensUsed: number;
}

export type LlmTransportFn = (input: LlmCallInput) => Promise<LlmCallOutput>;

export interface SynthesisExchangeInput {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  url: string;
  pathname?: string;
  postData?: string;
  requestHeaders?: Record<string, string>;
  hadAuthHeader?: boolean;
  authKind?: "authorization" | "cookie";
  status: number;
  responseJson: unknown;
}

export interface SynthesisHtmlPageInput {
  url: string;
  pathname?: string;
  status: number;
  html: string;
  method?: "GET" | "POST";
  postData?: string;
  requestContentType?: string;
}

export interface SanitizedExchangeSummary {
  method: string;
  url: string;
  queryKeys: string[];
  bodySchema?: string;
  status: number;
  responsePreview: string;
}

export interface SanitizedHtmlSummary {
  method: "GET" | "POST";
  url: string;
  postBodyPreview?: string;
  forms: Array<{
    action: string;
    method: string;
    inputs: Array<{ name: string; type: string; hasValue: boolean }>;
  }>;
  kvPairsPreview: string[];
  structuredDataPreview?: string;
  mainHtmlSkeleton: string;
}

export interface SanitizedSynthesisContext {
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  finalUrl: string;
  origin: string;
  exchanges: SanitizedExchangeSummary[];
  htmlPages: SanitizedHtmlSummary[];
  actionSummary: string[];
  typedInputPlaceholders: string[];
  requiredFields: string[];
}

export interface LiveVerifyProbeResult {
  ok: boolean;
  items: ExtractedItem[];
  latencyMs: number;
  error?: string;
  errorCode?: string;
  httpStatus?: number;
  /** Compact scrubbed body excerpt for LLM repair feedback (strictly non-auth/non-secret). */
  sanitizedResponseSnippet?: string;
}

export interface LlmSynthesisOptions {
  domain: string;
  intent: string;
  actionKind?: "read" | "write";
  visibility?: "public" | "private";
  orgId?: string;
  finalUrl?: string;
  exchanges?: SynthesisExchangeInput[];
  htmlPages?: SynthesisHtmlPageInput[];
  actionSummary?: string[];
  typedInputs?: string[];
  sampleQuery?: string;
  requiredFields?: string[];
  /** Opt-in gate: must be true OR process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true". */
  allowLlmAssist?: boolean;
  allowLocalhost?: boolean;
  /** Max repair retries after Attempt 1 (default 2 -> max 3 total attempts). */
  maxRetries?: number;
  /** Set true when captured from an authenticated/CDP/profile session. */
  isAuthenticatedSession?: boolean;
  /** Runtime verification values when numeric/ID defaults are scrubbed from blueprint inputs. */
  runtimeVerifyParams?: Record<string, string>;
  /** Injectable deterministic offline LLM transport for CI/tests (0 network spend). */
  llmCall?: LlmTransportFn;
  /** Optional custom live verification hook. */
  verifyLive?: (
    candidate: Blueprint,
    runtimeVerifyParams?: Record<string, string>,
  ) => Promise<LiveVerifyProbeResult>;
  /** When true, verify strictly against captured session payloads without making live HTTP calls. */
  skipLiveVerify?: boolean;
  /** Explicit offline mode override (blocks all LLM and HTTP network egress). */
  offline?: boolean;
}

export interface LlmSynthesisResult {
  ok: boolean;
  skipped?: boolean;
  reason?: string;
  blueprint?: Blueprint;
  items: ExtractedItem[];
  verifiedDirect: boolean;
  attempts: number;
  llmTokensUsed: number;
  provider?: LlmProvider | "custom";
  model?: string;
  lastError?: string;
  summary: string;
}

const MAX_BLUEPRINT_SERIALIZED_BYTES = 32_768;

const DANGEROUS_PATTERNS = [
  /javascript\s*:/i,
  /<\s*script\b/i,
  /\beval\s*\(/i,
  /\bFunction\s*\(/i,
];

const DOMAIN_SCOPED_API_HOSTS: Record<string, string[]> = {
  "github.com": ["api.github.com"],
  "npmjs.com": ["api.npmjs.org", "registry.npmjs.org"],
  "news.ycombinator.com": ["hn.algolia.com", "hacker-news.firebaseio.com"],
  "reddit.com": ["www.reddit.com", "old.reddit.com"],
  "stackoverflow.com": ["api.stackexchange.com"],
};

const ATS_JOB_API_HOSTS = new Set([
  "boards-api.greenhouse.io",
  "api.ashbyhq.com",
  "api.lever.co",
]);

const ANALYTICS_HOST_SUFFIXES = [
  "google-analytics.com",
  "googletagmanager.com",
  "doubleclick.net",
  "segment.io",
  "segment.com",
  "sentry.io",
  "datadoghq.com",
  "hotjar.com",
  "intercom.io",
  "facebook.net",
  "clarity.ms",
  "amplitude.com",
  "mixpanel.com",
  "fullstory.com",
  "onetrust.com",
  "cookielaw.org",
  "posthog.com",
];

const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const URL_ENCODED_EMAIL_RE = /\b[a-zA-Z0-9._%+-]+%40[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/gi;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const PHONE_RE = /(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\b\d{3}[-.\s])\d{3}[-.\s]\d{4}\b/g;
const JWT_RE = /\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{6,}\b/g;
const SECRET_PREFIX_RE =
  /\b(?:sk-[a-zA-Z0-9_-]{12,}|sk_(?:live|test)_[a-zA-Z0-9]{12,}|pk_(?:live|test)_[a-zA-Z0-9]{12,}|gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|glpat-[a-zA-Z0-9_-]{16,}|xox[baprs]-[a-zA-Z0-9-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|wr_(?:live|test)_[a-zA-Z0-9_-]{12,})\b/g;
const AUTH_SCHEME_RE = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const HEADER_SECRET_LINE_RE =
  /(?:^|[\r\n])\s*(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|x-cvv2?|x-cvc2?|x-card-security-code|x-security-code)\s*:[^\r\n]*/gi;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SENSITIVE_FIELD_START_RE =
  /(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|session[_-]?token|csrf[_-]?token|auth[_-]?token|auth[_-]?code|verification[_-]?code|otp|pin|code|token|cookie|authorization|customer[_-]?(?:number|num|id)|account[_-]?(?:number|num|id)|member[_-]?(?:number|id)|ssn|tax[_-]?id|cvv2?|cvc2?|csc|cid|card[_-]?security[_-]?code|security[_-]?code|card[_-]?num(?:ber)?|cc[_-]?num(?:ber)?|pan|iban|routing[_-]?num(?:ber)?|bank[_-]?account|street[_-]?address|mailing[_-]?address|billing[_-]?address|shipping[_-]?address|home[_-]?address|address)(?:\]?)(?:\\*["'])?\s*[:=]\s*(\\*)(["'])/gi;
const INLINE_SECRET_KV_RE =
  /((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|session[_-]?token|csrf[_-]?token|auth[_-]?token|auth[_-]?code|verification[_-]?code|otp|pin|code|token|cookie|authorization|customer[_-]?(?:number|num|id)|account[_-]?(?:number|num|id)|member[_-]?(?:number|id)|ssn|tax[_-]?id|cvv2?|cvc2?|csc|cid|card[_-]?security[_-]?code|security[_-]?code|card[_-]?num(?:ber)?|cc[_-]?num(?:ber)?|pan|iban|routing[_-]?num(?:ber)?|bank[_-]?account|street[_-]?address|mailing[_-]?address|billing[_-]?address|shipping[_-]?address|home[_-]?address|address)(?:\]?)(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?)([^"'\\&\s,;}]{2,})((?:\\*["'])?)/gi;
const PERCENT_TOKEN_RE = /[^\s"'<>]*%[0-9a-fA-F]{2}[^\s"'<>]*/g;
const FULL_PATH_LIKE_RE = /\/[^\s"'<>?#&;,()[\]{}]+/g;

function decodeMultiForLlm(raw: string, maxPasses = 5): string {
  let cur = raw;
  for (let i = 0; i < maxPasses && cur.includes("%"); i++) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch {
      // Partial decode fallback when a token contains an unrelated literal '%'
      const partial = cur.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
        try {
          return decodeURIComponent(seq);
        } catch {
          return seq;
        }
      });
      if (partial === cur) break;
      cur = partial;
    }
  }
  return cur;
}

function scrubPciPathPairsInText(input: string): string {
  return input.replace(FULL_PATH_LIKE_RE, (pathChunk) => {
    const segs = pathChunk.split("/");
    let changed = false;
    const next = segs.map((seg, idx) => {
      if (!seg || seg === "[REDACTED_PCI]" || seg === "[REDACTED_CARD]") return seg;
      const decSeg = decodeMultiForLlm(seg, 5);
      const prevSeg = idx > 0 ? decodeMultiForLlm(segs[idx - 1] ?? "", 3) : "";
      if (isPaymentPciParamKey(prevSeg) && decSeg.length >= 2) {
        changed = true;
        return "[REDACTED_PCI]";
      }
      if (isPaymentCardText(decSeg)) {
        changed = true;
        return "[REDACTED_CARD]";
      }
      return seg;
    });
    return changed ? next.join("/") : pathChunk;
  });
}

/**
 * Quote- and escape-aware lexical scanner for sensitive field values in raw text, JSON,
 * and multi-serialized JSON strings (handles apostrophes like "O'Neil", escaped quotes \"DEF\",
 * tabs \t, and unicode escapes \u0020 cleanly).
 */
function scrubSensitiveQuotedFields(input: string): string {
  SENSITIVE_FIELD_START_RE.lastIndex = 0;
  let result = "";
  let cursor = 0;
  let m: RegExpExecArray | null;
  while ((m = SENSITIVE_FIELD_START_RE.exec(input)) !== null) {
    const matchStart = m.index;
    if (matchStart < cursor) continue;
    const valStart = SENSITIVE_FIELD_START_RE.lastIndex;
    const bsCount = (m[1] ?? "").length;
    const quoteChar = m[2]!;
    const maxScan = Math.min(input.length, valStart + 512);
    let closeStart = -1;
    let closeEnd = -1;

    if (bsCount === 0) {
      let i = valStart;
      while (i < maxScan) {
        const ch = input[i];
        if (ch === "\r" || ch === "\n") break;
        if (ch === "\\") {
          i += 2;
          continue;
        }
        if (ch === quoteChar) {
          closeStart = i;
          closeEnd = i + 1;
          break;
        }
        i++;
      }
    } else {
      let i = valStart;
      while (i < maxScan) {
        const ch = input[i];
        if (ch === "\r" || ch === "\n") break;
        if (ch === "\\") {
          let runEnd = i;
          while (runEnd < maxScan && input[runEnd] === "\\") runEnd++;
          const runLen = runEnd - i;
          if (runEnd < maxScan && input[runEnd] === quoteChar) {
            if (runLen === bsCount) {
              closeStart = i;
              closeEnd = runEnd + 1;
              break;
            }
            // Escaped inner quote at deeper serialization level: skip over it
            i = runEnd + 1;
            continue;
          }
          // Backslash escape sequence like \t, \u0020, \\t: advance past the run + 1 char
          i = Math.min(maxScan, runEnd + 1);
          continue;
        }
        if (ch === quoteChar) {
          // Outer unescaped quote terminated enclosing JSON string
          closeStart = i;
          closeEnd = i + 1;
          break;
        }
        i++;
      }
    }

    if (closeStart > valStart) {
      const innerVal = input.slice(valStart, closeStart);
      if (innerVal.length >= 3 && innerVal !== "[REDACTED_SECRET]") {
        result += input.slice(cursor, valStart);
        result += "[REDACTED_SECRET]";
        result += input.slice(closeStart, closeEnd);
        cursor = closeEnd;
        SENSITIVE_FIELD_START_RE.lastIndex = closeEnd;
      }
    }
  }
  result += input.slice(cursor);
  return result;
}
const STREET_ADDRESS_RE =
  /\b\d{1,6}\s+(?:[A-Za-z0-9.'-]+\s+){1,4}(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|Lane|Ln\.?|Way|Court|Ct\.?|Circle|Cir\.?|Place|Pl\.?|Parkway|Pkwy\.?|Terrace|Ter\.?|Highway|Hwy\.?)(?:[,\s]+(?:Apt|Suite|Ste|Unit|#)\s*[A-Za-z0-9-]+)?\b/gi;
const SENSITIVE_PII_KEY_RE =
  /(?:customer[_-]?(?:number|num|id)|account[_-]?(?:number|num|id)|member[_-]?(?:number|id)|address|street|city|postal|zip|ssn|dob|birth|phone|mobile|email|otp|pin|auth[_-]?code|verification[_-]?code)/i;

function isAnalyticsHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return ANALYTICS_HOST_SUFFIXES.some((s) => h === s || h.endsWith(`.${s}`));
}

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildTypedMarkerMap(
  typedInputs?: string[],
  sampleQuery?: string,
): Array<{ raw: string; marker: string }> {
  const ordered: string[] = [];
  const pushUnique = (v?: string) => {
    if (!v) return;
    const trimmed = v.trim();
    if (!trimmed) return;
    if (!ordered.includes(trimmed)) ordered.push(trimmed);
  };
  pushUnique(sampleQuery);
  for (const t of typedInputs ?? []) pushUnique(t);
  return ordered
    .slice(0, 32)
    .map((raw, idx) => ({ raw, marker: `<TYPED_INPUT_${idx + 1}>` }));
}

function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (Buffer.byteLength(input, "utf-8") <= maxBytes) return input;
  let lo = 0;
  let hi = Math.min(input.length, maxBytes);
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (Buffer.byteLength(input.slice(0, mid), "utf-8") <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return input.slice(0, lo);
}

function replaceTypedMarkersInText(
  text: string,
  markers: Array<{ raw: string; marker: string }>,
): string {
  let out = text;
  // Longest first so substring collisions do not partially mangle longer inputs
  const sorted = [...markers]
    .filter((m) => m.raw.length >= 3)
    .sort((a, b) => b.raw.length - a.raw.length);
  for (const { raw, marker } of sorted) {
    const encoded = encodeURIComponent(raw);
    const plusEncoded = encoded.replace(/%20/g, "+");
    for (const variant of new Set([raw, encoded, plusEncoded])) {
      if (variant.length < 3) continue;
      const re = new RegExp(escapeRegExp(variant), "gi");
      out = out.replace(re, marker);
    }
  }
  return out;
}

/**
 * Strictly scrubs cookies, auth headers, API keys, JWTs, emails, phone numbers,
 * SSNs, Luhn credit cards, and sensitive key=value pairs BEFORE any text is included
 * in an LLM synthesis prompt or repair feedback snippet.
 */
const PAYMENT_CONTAINER_KEY_RE =
  /^(?:payment|card|credit_?card|debit_?card|billing_?card|payment_?method|payment_?details|card_?details)$/i;
const SENSITIVE_ARRAY_FIELD_RE =
  /((?:cvv2?|cvc2?|csc|cid|card[_-]?security[_-]?code|security[_-]?code|card[_-]?num(?:ber)?|cc[_-]?num(?:ber)?|pan|iban|routing[_-]?num(?:ber)?|bank[_-]?account|ssn|tax[_-]?id|password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)(?:\]?)(?:\\*["'])?\s*[:=]\s*\[)([^\]\r\n]{1,128})(\]?)/gi;

function scrubJsonNodePreservingShape(
  node: unknown,
  markers: Array<{ raw: string; marker: string }>,
  depth = 0,
  inPayment = false,
): { value: unknown; changed: boolean } {
  if (depth > 12 || node === null || node === undefined) {
    return { value: node, changed: false };
  }
  if (typeof node === "string") {
    if (isPaymentCardText(node)) return { value: "[REDACTED_CARD]", changed: true };
    if (inPayment && /\d{2,}/.test(node)) return { value: "[REDACTED_PCI]", changed: true };
    if (isPiiOrSecretValue(node)) return { value: "[REDACTED]", changed: true };
    const dec = decodeMultiForLlm(node, 5).trim();
    if ((dec.startsWith("{") && dec.endsWith("}")) || (dec.startsWith("[") && dec.endsWith("]"))) {
      try {
        const inner = JSON.parse(dec) as unknown;
        const innerRes = scrubJsonNodePreservingShape(inner, markers, depth + 1, inPayment);
        if (innerRes.changed) {
          return { value: JSON.stringify(innerRes.value), changed: true };
        }
      } catch {
        // fall through
      }
    }
    return { value: node, changed: false };
  }
  if (typeof node === "number") {
    if (isLikelyPaymentCard(String(node))) return { value: "[REDACTED_CARD]", changed: true };
    if (inPayment) return { value: "[REDACTED_PCI]", changed: true };
    return { value: node, changed: false };
  }
  if (Array.isArray(node)) {
    let changed = false;
    const out = node.map((item) => {
      const r = scrubJsonNodePreservingShape(item, markers, depth + 1, inPayment);
      if (r.changed) changed = true;
      return r.value;
    });
    return { value: changed ? out : node, changed };
  }
  if (typeof node === "object") {
    let changed = false;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (
        FORBIDDEN_HEADERS.has(k.toLowerCase()) ||
        isSensitiveParamKey(k) ||
        isPaymentPciParamKey(k) ||
        SENSITIVE_PII_KEY_RE.test(k)
      ) {
        if (v !== "[REDACTED]" && v !== "[REDACTED_PCI]") changed = true;
        out[k] = "[REDACTED]";
      } else {
        const nextInPay = inPayment || PAYMENT_CONTAINER_KEY_RE.test(k.trim());
        const r = scrubJsonNodePreservingShape(v, markers, depth + 1, nextInPay);
        if (r.changed) changed = true;
        out[k] = r.value;
      }
    }
    return { value: changed ? out : node, changed };
  }
  return { value: node, changed: false };
}

/**
 * Scans balanced `{...}` JSON substrings inside arbitrary text (verification errors, exceptions,
 * response snippets, action summaries) and redacts sensitive/PCI fields including array values
 * like `HTTP 400 {"payment":{"cvv":["781"]}}` without truncating benign JSON.
 */
function scrubEmbeddedJsonBlocksInText(
  input: string,
  markers: Array<{ raw: string; marker: string }>,
): string {
  if (!input.includes("{")) return input;
  let result = "";
  let cursor = 0;
  let i = 0;
  while (i < input.length) {
    if (input[i] !== "{") {
      i++;
      continue;
    }
    let depth = 0;
    let inStr = false;
    let escaped = false;
    let end = -1;
    const limit = Math.min(input.length, i + 16_384);
    for (let j = i; j < limit; j++) {
      const ch = input[j]!;
      if (inStr) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inStr = false;
        }
        continue;
      }
      if (ch === '"') {
        inStr = true;
      } else if (ch === "{") {
        depth++;
      } else if (ch === "}") {
        depth--;
        if (depth === 0) {
          end = j + 1;
          break;
        }
      }
    }
    if (end !== -1) {
      const slice = input.slice(i, end);
      try {
        const parsed = JSON.parse(slice) as unknown;
        if (parsed && typeof parsed === "object") {
          const scrubbed = scrubJsonNodePreservingShape(parsed, markers, 0, false);
          if (scrubbed.changed) {
            result += input.slice(cursor, i) + JSON.stringify(scrubbed.value);
            cursor = end;
            i = end;
            continue;
          }
          // Benign JSON block verified valid: skip over it cleanly
          i = end;
          continue;
        }
      } catch {
        // Not valid JSON starting at i: advance by 1 to check inner '{'
      }
    }
    i++;
  }
  return cursor === 0 ? input : result + input.slice(cursor);
}

/**
 * Streaming/truncated JSON payment-context scrubber for incomplete, nested, or multiline JSON
 * fragments (e.g. `HTTP 400 {"payment":{"cvv":[["test"],["781"`, `{"payment":[{"value":"781"}`,
 * `{"payment":{"data":["781"`, or multiline `{"payment":{"cvv":[\n "781"`). Tracks container
 * nesting & payment/sensitive key provenance without requiring closing brackets or quotes.
 */
function scrubIncompleteJsonPaymentBlocks(input: string): string {
  if (!input.includes("{")) return input;
  type Frame = {
    kind: "obj" | "arr";
    inPay: boolean;
    inSens: boolean;
    expectKey: boolean;
    pendingKey: string | null;
    afterColon: boolean;
  };

  let out = "";
  let cursor = 0;
  let i = 0;
  const n = input.length;

  while (i < n) {
    if (input[i] !== "{") {
      i++;
      continue;
    }
    const stack: Frame[] = [
      { kind: "obj", inPay: false, inSens: false, expectKey: true, pendingKey: null, afterColon: false },
    ];
    let j = i + 1;
    let mutated = false;
    let chunkOut = "{";
    let chunkCursor = i + 1;
    const limit = Math.min(n, i + 16_384);

    const flushUpTo = (pos: number) => {
      if (pos > chunkCursor) {
        chunkOut += input.slice(chunkCursor, pos);
        chunkCursor = pos;
      }
    };

    while (j < limit && stack.length > 0) {
      const ch = input[j]!;
      const top = stack[stack.length - 1]!;

      if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
        j++;
        continue;
      }

      if (ch === '"') {
        const strStart = j;
        let k = j + 1;
        let esc = false;
        let closed = false;
        while (k < limit) {
          const c = input[k]!;
          if (esc) {
            esc = false;
            k++;
            continue;
          }
          if (c === "\\") {
            esc = true;
            k++;
            continue;
          }
          if (c === '"') {
            closed = true;
            k++;
            break;
          }
          k++;
        }
        const rawInner = input.slice(strStart + 1, closed ? k - 1 : k);
        const isObjKey = top.kind === "obj" && top.expectKey && !top.afterColon;
        if (isObjKey) {
          top.pendingKey = rawInner;
          top.expectKey = false;
        } else {
          const keyName = top.kind === "obj" && top.afterColon ? top.pendingKey : null;
          const keyIsSens =
            keyName !== null &&
            (FORBIDDEN_HEADERS.has(keyName.toLowerCase()) ||
              isSensitiveParamKey(keyName) ||
              isPaymentPciParamKey(keyName) ||
              SENSITIVE_PII_KEY_RE.test(keyName));
          const effSens = top.inSens || keyIsSens;
          const effPay =
            top.inPay || (keyName !== null && PAYMENT_CONTAINER_KEY_RE.test(keyName.trim()));
          const shouldRedact =
            effSens ||
            (effPay && /\d{2,}/.test(rawInner)) ||
            isPaymentCardText(rawInner);
          if (shouldRedact && rawInner !== "[REDACTED]" && rawInner !== "[REDACTED_PCI]" && rawInner !== "[REDACTED_CARD]") {
            flushUpTo(strStart);
            chunkOut += closed ? '"[REDACTED_PCI]"' : '"[REDACTED_PCI]';
            chunkCursor = k;
            mutated = true;
          }
          if (top.kind === "obj" && top.afterColon) {
            top.pendingKey = null;
            top.afterColon = false;
          }
        }
        j = k;
        continue;
      }

      if (ch === ":") {
        if (top.kind === "obj") {
          top.afterColon = true;
        }
        j++;
        continue;
      }

      if (ch === ",") {
        if (top.kind === "obj") {
          top.expectKey = true;
          top.pendingKey = null;
          top.afterColon = false;
        }
        j++;
        continue;
      }

      if (ch === "{" || ch === "[") {
        const keyName = top.kind === "obj" && top.afterColon ? top.pendingKey : null;
        const keyIsSens =
          keyName !== null &&
          (FORBIDDEN_HEADERS.has(keyName.toLowerCase()) ||
            isSensitiveParamKey(keyName) ||
            isPaymentPciParamKey(keyName) ||
            SENSITIVE_PII_KEY_RE.test(keyName));
        const keyIsPay =
          keyName !== null && PAYMENT_CONTAINER_KEY_RE.test(keyName.trim());
        if (top.kind === "obj" && top.afterColon) {
          top.pendingKey = null;
          top.afterColon = false;
        }
        stack.push({
          kind: ch === "{" ? "obj" : "arr",
          inPay: top.inPay || keyIsPay,
          inSens: top.inSens || keyIsSens,
          expectKey: ch === "{",
          pendingKey: null,
          afterColon: false,
        });
        j++;
        continue;
      }

      if (ch === "}" || ch === "]") {
        const expected = top.kind === "obj" ? "}" : "]";
        if (ch === expected) {
          stack.pop();
          j++;
          continue;
        }
        // Mismatched bracket in non-JSON prose: abort this block cleanly
        break;
      }

      // Unquoted number/boolean/null value token
      if (/[-0-9a-zA-Z]/.test(ch)) {
        const tokStart = j;
        while (j < limit && /[-0-9a-zA-Z.+]/.test(input[j]!)) j++;
        const tok = input.slice(tokStart, j);
        const keyName = top.kind === "obj" && top.afterColon ? top.pendingKey : null;
        const keyIsSens =
          keyName !== null &&
          (FORBIDDEN_HEADERS.has(keyName.toLowerCase()) ||
            isSensitiveParamKey(keyName) ||
            isPaymentPciParamKey(keyName) ||
            SENSITIVE_PII_KEY_RE.test(keyName));
        const effSens = top.inSens || keyIsSens;
        const effPay =
          top.inPay || (keyName !== null && PAYMENT_CONTAINER_KEY_RE.test(keyName.trim()));
        const isNumLike = /^-?\d+(?:\.\d+)?$/.test(tok);
        if ((effSens && tok !== "null") || (effPay && isNumLike) || isPaymentCardText(tok)) {
          flushUpTo(tokStart);
          chunkOut += '"[REDACTED_PCI]"';
          chunkCursor = j;
          mutated = true;
        }
        if (top.kind === "obj" && top.afterColon) {
          top.pendingKey = null;
          top.afterColon = false;
        }
        continue;
      }

      // Non-JSON character inside suspected block -> abort scan from i and advance
      break;
    }

    if (mutated) {
      flushUpTo(j);
      out += input.slice(cursor, i) + chunkOut;
      cursor = j;
      i = j;
    } else if (stack.length === 0) {
      i = j;
    } else {
      i++;
    }
  }

  return cursor === 0 ? input : out + input.slice(cursor);
}

/**
 * Sliding-window digit-token PAN scrubber so leading numeric prefixes like
 * `HTTP 400 4111 1111 1111 1111`, `74111 1111 1111 1111`, or `HTTP 4004111 1111 1111 1111`
 * NEVER gobble into the card candidate and defeat Luhn redaction.
 */
function scrubCardNumbersInText(input: string): string {
  const tokenRe = /\d+/g;
  const tokens: Array<{ digits: string; start: number; end: number }> = [];
  let tm: RegExpExecArray | null;
  while ((tm = tokenRe.exec(input)) !== null) {
    tokens.push({ digits: tm[0], start: tm.index, end: tm.index + tm[0].length });
  }
  if (tokens.length === 0) return input;
  const spans: Array<{ start: number; end: number }> = [];
  let i = 0;
  while (i < tokens.length) {
    const tokI = tokens[i]!;
    let matchedStart = -1;
    let matchedEnd = -1;
    let matchedJ = i;

    if (tokI.digits.length >= 13 && tokI.digits.length <= 19 && isPaymentCardText(tokI.digits)) {
      matchedStart = tokI.start;
      matchedEnd = tokI.end;
      matchedJ = i;
    } else {
      const minStartOff = tokI.digits.length > 6 ? tokI.digits.length - 6 : 0;
      for (let startOff = minStartOff; startOff < tokI.digits.length && matchedEnd === -1; startOff++) {
        let acc = tokI.digits.slice(startOff);
        if (acc.length > 19) continue;
        for (let j = i + 1; j < tokens.length; j++) {
          const gap = input.slice(tokens[j - 1]!.end, tokens[j]!.start);
          if (!/^[\s.\-/_]{1,2}$/.test(gap)) break;
          const tokJ = tokens[j]!;
          if (acc.length + tokJ.digits.length <= 19) {
            acc += tokJ.digits;
            if (acc.length >= 13 && isPaymentCardText(acc)) {
              matchedStart = tokI.start + startOff;
              matchedEnd = tokJ.end;
              matchedJ = j;
            }
          } else {
            const maxPre = Math.min(tokJ.digits.length, 19 - acc.length);
            for (let preLen = 1; preLen <= maxPre; preLen++) {
              const cand = acc + tokJ.digits.slice(0, preLen);
              if (cand.length >= 13 && isPaymentCardText(cand)) {
                matchedStart = tokI.start + startOff;
                matchedEnd = tokJ.start + preLen;
                matchedJ = j;
              }
            }
            break;
          }
        }
      }
    }
    if (matchedEnd !== -1) {
      spans.push({ start: matchedStart, end: matchedEnd });
      i = matchedJ + 1;
    } else {
      i++;
    }
  }
  if (spans.length === 0) return input;
  let out = "";
  let cursor = 0;
  for (const sp of spans) {
    out += input.slice(cursor, sp.start) + "[REDACTED_CARD]";
    cursor = sp.end;
  }
  return out + input.slice(cursor);
}

export function scrubTextForLlm(
  input: string,
  markers: Array<{ raw: string; marker: string }> = [],
  depth = 0,
): string {
  if (!input) return "";
  let out = input;
  // Decode and inspect any percent-encoded / multi-encoded tokens (e.g. %2Fcvv%2F781,
  // /%63%76%76/%37%38%31, double-encoded payment JSON %257B%2522payment%2522...) BEFORE inline scrubbing
  if (depth < 2 && out.includes("%")) {
    out = out.replace(PERCENT_TOKEN_RE, (tok) => {
      const dec = decodeMultiForLlm(tok, 5);
      if (dec === tok) return tok;
      if (isPaymentCardText(dec)) return "[REDACTED_CARD]";
      const eqIdx = dec.indexOf("=");
      if (eqIdx > 0) {
        const rhs = dec.slice(eqIdx + 1).trim();
        const emb = scrubMaybeEmbeddedJsonForLlm(rhs, markers, 0);
        if (emb !== null && emb !== rhs) {
          return `${dec.slice(0, eqIdx + 1)}${emb}`;
        }
      } else {
        const emb = scrubMaybeEmbeddedJsonForLlm(dec, markers, 0);
        if (emb !== null && emb !== dec.trim()) {
          return emb;
        }
      }
      const scrubbedDec = scrubTextForLlm(dec, markers, depth + 1);
      if (scrubbedDec !== dec) {
        return scrubbedDec;
      }
      return tok;
    });
  }
  out = scrubEmbeddedJsonBlocksInText(out, markers);
  out = scrubIncompleteJsonPaymentBlocks(out);
  out = out.replace(HEADER_SECRET_LINE_RE, "");
  out = out.replace(JWT_RE, "[REDACTED_JWT]");
  out = out.replace(SECRET_PREFIX_RE, "[REDACTED_SECRET]");
  out = out.replace(AUTH_SCHEME_RE, "[REDACTED_AUTH]");
  out = scrubPciPathPairsInText(out);
  out = out.replace(SENSITIVE_ARRAY_FIELD_RE, '$1"[REDACTED_PCI]"$3');
  out = scrubSensitiveQuotedFields(out);
  out = out.replace(INLINE_SECRET_KV_RE, "$1[REDACTED_SECRET]$3");
  out = out.replace(/(%22(?:cvv2?|cvc2?|csc|cid|card[_-]?security[_-]?code|security[_-]?code|card[_-]?num(?:ber)?|pan)%22%3A(?:%22)?)([^%"&\s]+)((?:%22)?)/gi, "$1[REDACTED_PCI]$3");
  out = out.replace(URL_ENCODED_EMAIL_RE, "[REDACTED_EMAIL]");
  out = out.replace(EMAIL_RE, "[REDACTED_EMAIL]");
  out = out.replace(SSN_RE, "[REDACTED_SSN]");
  out = out.replace(PHONE_RE, "[REDACTED_PHONE]");
  out = out.replace(STREET_ADDRESS_RE, "[REDACTED_ADDRESS]");
  out = out.replace(/(?:%3[0-9]){13,19}/gi, (match) =>
    isPaymentCardText(match) ? "[REDACTED_CARD]" : match,
  );
  out = scrubCardNumbersInText(out);
  out = out.replace(CARD_CANDIDATE_RE, (match) =>
    isLikelyPaymentCard(match) ? "[REDACTED_CARD]" : match,
  );
  if (markers.length > 0) {
    out = replaceTypedMarkersInText(out, markers);
  }
  return out;
}

function isPiiOrSecretValue(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed) return false;
  if (isSensitiveSecretValue(trimmed)) return true;
  if (isLikelyPaymentCard(trimmed)) return true;
  if (EMAIL_RE.test(trimmed)) {
    EMAIL_RE.lastIndex = 0;
    return true;
  }
  EMAIL_RE.lastIndex = 0;
  if (SSN_RE.test(trimmed)) {
    SSN_RE.lastIndex = 0;
    return true;
  }
  SSN_RE.lastIndex = 0;
  if (PHONE_RE.test(trimmed)) {
    PHONE_RE.lastIndex = 0;
    return true;
  }
  PHONE_RE.lastIndex = 0;
  if (UUID_RE.test(trimmed)) return true;
  return false;
}

function scrubUrlForLlm(
  rawUrl: string,
  markers: Array<{ raw: string; marker: string }>,
): { url: string; queryKeys: string[] } {
  const pathClean = scrubUrlPathTokens(rawUrl).urlTemplate;
  try {
    const u = new URL(pathClean);
    // Scrub URL path segments against typed inputs, PII, PCI, and secrets
    const rawSegs = u.pathname.split("/");
    const scrubbedSegments = rawSegs.map((seg, idx) => {
      if (!seg) return seg;
      let decoded = seg;
      try {
        decoded = decodeURIComponent(seg);
      } catch {
        // keep raw
      }
      const prevSeg = idx > 0 ? (() => {
        try { return decodeURIComponent(rawSegs[idx - 1] ?? ""); } catch { return rawSegs[idx - 1] ?? ""; }
      })() : "";
      if (isPaymentPciParamKey(prevSeg) && decoded.length >= 2) return "[REDACTED_PCI]";
      if (isPaymentCardText(decoded)) return "[REDACTED_CARD]";
      const exactMarker = markers.find(
        (m) => m.raw.toLowerCase() === decoded.trim().toLowerCase(),
      );
      if (exactMarker) return exactMarker.marker;
      if (isPiiOrSecretValue(decoded)) return "[REDACTED_PATH]";
      return scrubTextForLlm(decoded, markers);
    });
    const scrubbedPath = scrubbedSegments.join("/");

    const queryKeys: string[] = [];
    const keptParts: string[] = [];
    for (const [k, v] of u.searchParams.entries()) {
      const cleanKey = isSensitiveParamKey(k) ? "[REDACTED_KEY]" : scrubTextForLlm(k, markers);
      queryKeys.push(cleanKey);
      const exactMarker = markers.find(
        (m) => m.raw.toLowerCase() === v.trim().toLowerCase(),
      );
      if (isSensitiveParamKey(k) || isPaymentPciParamKey(k) || isPiiOrSecretValue(v) || isPaymentCardText(v)) {
        keptParts.push(`${encodeURIComponent(cleanKey)}=[REDACTED_PARAM]`);
      } else if (exactMarker) {
        keptParts.push(`${encodeURIComponent(cleanKey)}=${exactMarker.marker}`);
      } else {
        const embedded = scrubMaybeEmbeddedJsonForLlm(v, markers, 0);
        const cleanVal = embedded !== null ? embedded : scrubTextForLlm(v, markers);
        keptParts.push(`${encodeURIComponent(cleanKey)}=${cleanVal.slice(0, 120)}`);
      }
    }
    const base = `${u.origin}${scrubbedPath}`;
    return {
      url: keptParts.length > 0 ? `${base}?${keptParts.join("&")}` : base,
      queryKeys: Array.from(new Set(queryKeys)).slice(0, 20),
    };
  } catch {
    return { url: scrubTextForLlm(pathClean, markers).slice(0, 300), queryKeys: [] };
  }
}

function scrubMaybeEmbeddedJsonForLlm(
  val: string,
  markers: Array<{ raw: string; marker: string }>,
  depth = 0,
): string | null {
  if (depth > 4) return null;
  let dec = decodeMultiForLlm(val, 5);
  const trimmed = dec.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      return JSON.stringify(compactAndScrubJsonNode(parsed, markers, depth + 1));
    } catch {
      return null;
    }
  }
  return null;
}

function scrubPostBodyForLlm(
  postData: string | undefined,
  markers: Array<{ raw: string; marker: string }>,
): string | undefined {
  if (!postData || !postData.trim()) return undefined;
  const trimmed = postData.trim();
  // Try JSON body first
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const clean = compactAndScrubJsonNode(parsed, markers, 0);
      return JSON.stringify(clean).slice(0, 1200);
    } catch {
      // fall through
    }
  }
  // Try application/x-www-form-urlencoded
  if (trimmed.includes("=")) {
    try {
      const sp = new URLSearchParams(trimmed);
      const parts: string[] = [];
      for (const [k, v] of sp.entries()) {
        const exactMarker = markers.find(
          (m) => m.raw.toLowerCase() === v.trim().toLowerCase(),
        );
        if (isSensitiveParamKey(k) || isPaymentPciParamKey(k) || isPiiOrSecretValue(v) || isPaymentCardText(v)) {
          parts.push(`${k}=[REDACTED_PARAM]`);
        } else if (exactMarker) {
          parts.push(`${k}=${exactMarker.marker}`);
        } else {
          const embedded = scrubMaybeEmbeddedJsonForLlm(v, markers, 0);
          if (embedded !== null) {
            parts.push(`${k}=${embedded.slice(0, 120)}`);
          } else {
            parts.push(`${k}=${scrubTextForLlm(v, markers).slice(0, 80)}`);
          }
        }
      }
      if (parts.length > 0) return parts.join("&").slice(0, 1200);
    } catch {
      // fall through
    }
  }
  return scrubTextForLlm(trimmed, markers).slice(0, 800);
}

function compactAndScrubJsonNode(
  node: unknown,
  markers: Array<{ raw: string; marker: string }>,
  depth = 0,
): unknown {
  if (depth > 6) return "[MAX_DEPTH]";
  if (node === null || node === undefined) return node;
  if (typeof node === "string") {
    const exactMarker = markers.find(
      (m) => m.raw.toLowerCase() === node.trim().toLowerCase(),
    );
    if (exactMarker && !isPiiOrSecretValue(node)) {
      return exactMarker.marker;
    }
    if (isPiiOrSecretValue(node)) {
      return "[REDACTED]";
    }
    const embedded = scrubMaybeEmbeddedJsonForLlm(node, markers, depth + 1);
    if (embedded !== null) {
      return embedded.length > 180 ? `${embedded.slice(0, 177)}...` : embedded;
    }
    const clean = scrubTextForLlm(node, markers);
    return clean.length > 180 ? `${clean.slice(0, 177)}...` : clean;
  }
  if (typeof node === "number") {
    const numStr = String(node);
    const exactMarker = markers.find((m) => m.raw === numStr);
    if (exactMarker) return exactMarker.marker;
    if (isLikelyPaymentCard(numStr)) return "[REDACTED_CARD]";
    return node;
  }
  if (typeof node === "boolean") {
    return node;
  }
  if (Array.isArray(node)) {
    const preview = node
      .slice(0, 2)
      .map((item) => compactAndScrubJsonNode(item, markers, depth + 1));
    if (node.length > 2) {
      preview.push(`...(${node.length - 2} more items)`);
    }
    return preview;
  }
  if (typeof node === "object") {
    const entries = Object.entries(node as Record<string, unknown>);
    const out: Record<string, unknown> = {};
    for (const [k, v] of entries.slice(0, 20)) {
      if (
        FORBIDDEN_HEADERS.has(k.toLowerCase()) ||
        isSensitiveParamKey(k) ||
        isPaymentPciParamKey(k) ||
        SENSITIVE_PII_KEY_RE.test(k)
      ) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = compactAndScrubJsonNode(v, markers, depth + 1);
      }
    }
    if (entries.length > 20) {
      out.__moreKeys = entries.length - 20;
    }
    return out;
  }
  return undefined;
}

function serializeBoundedJson(value: unknown, maxBytes: number): string {
  try {
    const raw = JSON.stringify(value);
    if (Buffer.byteLength(raw, "utf-8") <= maxBytes) return raw;
    return `${truncateUtf8Bytes(raw, Math.max(0, maxBytes - 3))}...`;
  } catch {
    return "{}";
  }
}

function extractCompactHtmlSummary(
  page: SynthesisHtmlPageInput,
  markers: Array<{ raw: string; marker: string }>,
  skeletonBudget: number,
): SanitizedHtmlSummary {
  const { url: cleanUrl } = scrubUrlForLlm(page.url, markers);
  const boundedRaw = page.html.length > 400_000 ? page.html.slice(0, 400_000) : page.html;
  const $ = cheerio.load(boundedRaw);

  // Preserve compact preview of JSON-LD or __NEXT_DATA__ before stripping scripts
  let structuredDataPreview: string | undefined;
  const nextRaw = $("script#__NEXT_DATA__").first().html()?.trim();
  if (nextRaw && nextRaw.length < 400_000) {
    try {
      const parsed = JSON.parse(nextRaw) as unknown;
      structuredDataPreview = `NEXT_DATA: ${serializeBoundedJson(compactAndScrubJsonNode(parsed, markers, 0), 1400)}`;
    } catch {
      // ignore invalid json
    }
  }
  if (!structuredDataPreview) {
    const ldRaw = $('script[type="application/ld+json"]').first().html()?.trim();
    if (ldRaw && ldRaw.length < 200_000) {
      try {
        const parsed = JSON.parse(ldRaw) as unknown;
        structuredDataPreview = `JSON_LD: ${serializeBoundedJson(compactAndScrubJsonNode(parsed, markers, 0), 1400)}`;
      } catch {
        // ignore invalid json
      }
    }
  }

  // Extract forms before removing chrome
  const forms: SanitizedHtmlSummary["forms"] = [];
  $("form").each((_idx, el) => {
    if (forms.length >= 4) return false;
    const $f = $(el);
    const rawAction = ($f.attr("action") || "").trim();
    const action = rawAction
      ? scrubUrlForLlm(
          rawAction.startsWith("http")
            ? rawAction
            : new URL(rawAction, page.url).toString(),
          markers,
        ).url
      : cleanUrl;
    const method = ($f.attr("method") || "GET").toUpperCase();
    const inputs: Array<{ name: string; type: string; hasValue: boolean }> = [];
    $f.find("input, select, textarea").each((_i, inp) => {
      if (inputs.length >= 20) return false;
      const $inp = $(inp);
      const name = ($inp.attr("name") || "").trim();
      if (!name) return;
      const tag = (inp as { tagName?: string }).tagName?.toLowerCase() ?? "input";
      const type = tag === "input" ? ($inp.attr("type") || "text").toLowerCase() : tag;
      if (type === "password" || isSensitiveParamKey(name)) {
        inputs.push({ name: "[REDACTED_FIELD]", type, hasValue: false });
        return;
      }
      const val = ($inp.attr("value") || "").trim();
      inputs.push({ name, type, hasValue: val.length > 0 });
    });
    if (inputs.length > 0) {
      forms.push({ action, method, inputs });
    }
  });

  // Strip noisy/non-content blocks (keep only main body signals, never raw <head> CSS noise)
  $("head, script, style, noscript, svg, nav, footer, iframe, template, canvas").remove();

  // Remove HTML comments
  $("*")
    .contents()
    .filter((_, node) => node.type === "comment")
    .remove();

  // Extract compact <TH>/<TD> and <DT>/<DD> pairs preview
  const kvPairsPreview: string[] = [];
  $("tr").each((_i, tr) => {
    if (kvPairsPreview.length >= 16) return false;
    const $tr = $(tr);
    const ths = $tr.children("th");
    const tds = $tr.children("td");
    if (ths.length === 1 && tds.length >= 1) {
      const k = scrubTextForLlm(ths.first().text().replace(/\s+/g, " ").trim(), markers);
      const v = scrubTextForLlm(tds.first().text().replace(/\s+/g, " ").trim(), markers);
      if (k && v && k.length <= 60 && v.length <= 120) {
        kvPairsPreview.push(`${k}: ${v}`);
      }
    }
  });
  $("dt").each((_i, dt) => {
    if (kvPairsPreview.length >= 20) return false;
    const $dt = $(dt);
    const $dd = $dt.next("dd");
    if ($dd.length > 0) {
      const k = scrubTextForLlm($dt.text().replace(/\s+/g, " ").trim(), markers);
      const v = scrubTextForLlm($dd.text().replace(/\s+/g, " ").trim(), markers);
      if (k && v && k.length <= 60 && v.length <= 120) {
        kvPairsPreview.push(`${k}: ${v}`);
      }
    }
  });

  // Strip verbose attributes from remaining nodes to create an ultra-dense DOM skeleton
  const KEEP_ATTRS = new Set([
    "id",
    "class",
    "href",
    "name",
    "type",
    "role",
    "data-testid",
    "data-component-type",
    "data-id",
    "itemtype",
    "itemprop",
  ]);
  $("*").each((_i, el) => {
    const attribs = (el as { attribs?: Record<string, string> }).attribs;
    if (!attribs) return;
    for (const attrName of Object.keys(attribs)) {
      const lower = attrName.toLowerCase();
      if (!KEEP_ATTRS.has(lower)) {
        $(el).removeAttr(attrName);
      } else {
        const rawVal = attribs[attrName] ?? "";
        if (lower === "href") {
          const cleanHref = scrubTextForLlm(rawVal, markers).slice(0, 120);
          $(el).attr(attrName, cleanHref);
        } else if (rawVal.length > 100) {
          $(el).attr(attrName, rawVal.slice(0, 100));
        }
      }
    }
  });

  // Prefer <main> or [role="main"] when present and substantive; otherwise <body>
  const mainNode = $("main, [role='main']").first();
  const rootHtml =
    mainNode.length > 0 && mainNode.text().trim().length >= 80
      ? mainNode.html() ?? ""
      : $("body").html() ?? $.root().html() ?? "";

  const compactSkeleton = truncateUtf8Bytes(
    scrubTextForLlm(
      rootHtml
        .replace(/>\s+</g, "><")
        .replace(/\s{2,}/g, " ")
        .trim(),
      markers,
    ),
    skeletonBudget,
  );

  return {
    method: page.method ?? "GET",
    url: cleanUrl,
    ...(page.method === "POST" && page.postData
      ? { postBodyPreview: scrubPostBodyForLlm(page.postData, markers) }
      : {}),
    forms,
    kvPairsPreview,
    ...(structuredDataPreview ? { structuredDataPreview } : {}),
    mainHtmlSkeleton: compactSkeleton,
  };
}

/**
 * Builds a compact, pre-scrubbed structural context for opt-in LLM Blueprint synthesis.
 * Strips cookies, auth headers, common secret/token patterns, emails, phones, SSNs, cards,
 * and replaces captured typed inputs with `<TYPED_INPUT_N>` markers before external LLM transport.
 */
export function buildSanitizedSynthesisContext(opts: {
  domain: string;
  intent: string;
  actionKind?: "read" | "write";
  finalUrl?: string;
  exchanges?: SynthesisExchangeInput[];
  htmlPages?: SynthesisHtmlPageInput[];
  actionSummary?: string[];
  typedInputs?: string[];
  sampleQuery?: string;
  requiredFields?: string[];
}): SanitizedSynthesisContext {
  const domain = normalizeDomain(opts.domain);
  const actionKind: "read" | "write" = opts.actionKind ?? "read";
  const markers = buildTypedMarkerMap(opts.typedInputs, opts.sampleQuery);

  const rawFinalUrl =
    opts.finalUrl ??
    opts.htmlPages?.[opts.htmlPages.length - 1]?.url ??
    opts.exchanges?.[opts.exchanges.length - 1]?.url ??
    `https://${domain}/`;
  const { url: finalUrl } = scrubUrlForLlm(rawFinalUrl, markers);
  const origin = (() => {
    try {
      return new URL(rawFinalUrl).origin;
    } catch {
      return `https://${domain}`;
    }
  })();

  // Select top 6 non-analytics JSON/GraphQL exchanges
  const nonAnalyticsExchanges = (opts.exchanges ?? []).filter((ex) => {
    try {
      return !isAnalyticsHostname(new URL(ex.url).hostname);
    } catch {
      return true;
    }
  });
  const selectedExchanges = nonAnalyticsExchanges.slice(-6).map((ex) => {
    const { url, queryKeys } = scrubUrlForLlm(ex.url, markers);
    const bodySchema = scrubPostBodyForLlm(ex.postData, markers);
    const compacted = compactAndScrubJsonNode(ex.responseJson, markers, 0);
    const responsePreview = serializeBoundedJson(compacted, 3000);
    return {
      method: ex.method,
      url,
      queryKeys,
      ...(bodySchema ? { bodySchema } : {}),
      status: ex.status,
      responsePreview,
    };
  });

  // Select top 2 HTML pages, prioritizing POST result pages & final page (<= 8KB skeleton total)
  const rawPages = opts.htmlPages ?? [];
  const chosenPages: SynthesisHtmlPageInput[] = [];
  const postPages = rawPages.filter((p) => p.method === "POST");
  if (postPages.length > 0) {
    chosenPages.push(postPages[postPages.length - 1]!);
  }
  const latestPage = rawPages[rawPages.length - 1];
  if (latestPage && !chosenPages.includes(latestPage)) {
    chosenPages.push(latestPage);
  }
  if (chosenPages.length < 2 && rawPages.length >= 2) {
    const firstPage = rawPages[0]!;
    if (!chosenPages.includes(firstPage)) {
      chosenPages.unshift(firstPage);
    }
  }
  const perPageBudget = chosenPages.length <= 1 ? 7500 : 3800;
  const htmlSummaries = chosenPages
    .slice(0, 2)
    .map((p) => extractCompactHtmlSummary(p, markers, perPageBudget));

  const actionSummary = (opts.actionSummary ?? [])
    .slice(0, 12)
    .map((line) => scrubTextForLlm(line, markers).slice(0, 200))
    .filter(Boolean);

  return {
    domain,
    intent: opts.intent,
    actionKind,
    finalUrl,
    origin,
    exchanges: selectedExchanges,
    htmlPages: htmlSummaries,
    actionSummary,
    typedInputPlaceholders: markers.map((m) => m.marker),
    requiredFields: opts.requiredFields ?? ["title"],
  };
}

function findForbiddenHeader(headers: unknown): string | null {
  if (!headers || typeof headers !== "object") return null;
  for (const key of Object.keys(headers as Record<string, unknown>)) {
    if (FORBIDDEN_HEADERS.has(key.toLowerCase().trim())) {
      return key;
    }
  }
  return null;
}

function isHostBoundToDomain(
  urlHost: string,
  blueprintDomain: string,
  intent?: string,
  allowLocalhost = false,
): boolean {
  const lowerHost = urlHost.toLowerCase();
  const cleanHost = lowerHost.replace(/^www\./, "");
  const cleanDomain = normalizeDomain(blueprintDomain).replace(/^www\./, "");
  if (!cleanHost || !cleanDomain) return false;
  if (cleanHost === cleanDomain || cleanHost.endsWith(`.${cleanDomain}`)) {
    return true;
  }
  const allowedForDomain = DOMAIN_SCOPED_API_HOSTS[cleanDomain];
  if (allowedForDomain && allowedForDomain.includes(lowerHost)) {
    return true;
  }
  if (intent && /(^|_)jobs?($|_)/i.test(intent) && ATS_JOB_API_HOSTS.has(lowerHost)) {
    return true;
  }
  if (
    allowLocalhost &&
    (cleanHost === "127.0.0.1" || cleanHost === "localhost") &&
    (cleanDomain === "127.0.0.1" || cleanDomain === "localhost")
  ) {
    return true;
  }
  return false;
}

/**
 * Pure, open-core static safety gate for untrusted/LLM-synthesized Blueprints.
 * Enforces zero-eval, zero forbidden headers, zero plaintext secrets/cards,
 * safe CSS selectors & regexes, strict SSRF protection, and domain binding.
 */
export async function validateBlueprintSafety(
  rawBlueprint: unknown,
  opts: { expectedDomain?: string; allowLocalhost?: boolean } = {},
): Promise<{ ok: boolean; reason?: string; blueprint?: Blueprint }> {
  const serialized = JSON.stringify(rawBlueprint ?? {});
  if (Buffer.byteLength(serialized, "utf-8") > MAX_BLUEPRINT_SERIALIZED_BYTES) {
    return {
      ok: false,
      reason: `Blueprint exceeds maximum size limit (${MAX_BLUEPRINT_SERIALIZED_BYTES} bytes)`,
    };
  }

  if (rawBlueprint && typeof rawBlueprint === "object" && "tier1_http" in rawBlueprint) {
    const t1 = (rawBlueprint as Record<string, unknown>).tier1_http;
    if (t1 && typeof t1 === "object") {
      const t1Obj = t1 as Record<string, unknown>;
      const badTop = findForbiddenHeader(t1Obj.headers);
      if (badTop) {
        return { ok: false, reason: `Rejected forbidden credential header: "${badTop}"` };
      }
      if (Array.isArray(t1Obj.preFlight)) {
        for (const step of t1Obj.preFlight) {
          if (step && typeof step === "object") {
            const badPf = findForbiddenHeader((step as Record<string, unknown>).headers);
            if (badPf) {
              return {
                ok: false,
                reason: `Rejected forbidden credential header in preFlight: "${badPf}"`,
              };
            }
          }
        }
      }
      if (t1Obj.postActionVerify && typeof t1Obj.postActionVerify === "object") {
        const badPost = findForbiddenHeader(
          (t1Obj.postActionVerify as Record<string, unknown>).headers,
        );
        if (badPost) {
          return {
            ok: false,
            reason: `Rejected forbidden credential header in postActionVerify: "${badPost}"`,
          };
        }
      }
    }
  }

  const secretOrCard = detectPlaintextSecretOrCard(rawBlueprint);
  if (secretOrCard) {
    return { ok: false, reason: secretOrCard };
  }

  for (const pat of DANGEROUS_PATTERNS) {
    if (pat.test(serialized)) {
      return {
        ok: false,
        reason: `Rejected unsafe executable pattern matching ${pat}`,
      };
    }
  }

  const parsed = BlueprintSchema.safeParse(rawBlueprint);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    const pathStr = firstIssue?.path?.join(".") || "root";
    return {
      ok: false,
      reason: `Invalid blueprint schema at ${pathStr}: ${firstIssue?.message ?? "parse error"}`,
    };
  }

  const bp = parsed.data;
  if (
    opts.expectedDomain &&
    normalizeDomain(bp.domain) !== normalizeDomain(opts.expectedDomain)
  ) {
    return {
      ok: false,
      reason: `Rejected wrong domain "${bp.domain}" (expected "${opts.expectedDomain}")`,
    };
  }

  // Explicit belt-and-suspenders check on every CSS selector and regex across HTTP and browser extraction rules
  const checkFields = (fields: Record<string, FieldExtractRule>): string | null => {
    for (const [fname, rule] of Object.entries(fields)) {
      if (rule.selector && !isSafeCssSelector(rule.selector)) {
        return `Rejected unsafe CSS selector in field "${fname}": ${rule.selector}`;
      }
      for (const fb of rule.fallbackSelectors ?? []) {
        if (!isSafeCssSelector(fb)) {
          return `Rejected unsafe fallback CSS selector in field "${fname}": ${fb}`;
        }
      }
      if (rule.regex && !isSafeRegex(rule.regex)) {
        return `Rejected unsafe regex in field "${fname}" (ReDoS guard)`;
      }
    }
    return null;
  };

  if (bp.tier1_http) {
    if (bp.tier1_http.itemSelector && !isSafeCssSelector(bp.tier1_http.itemSelector)) {
      return { ok: false, reason: `Rejected unsafe itemSelector: ${bp.tier1_http.itemSelector}` };
    }
    for (const fb of bp.tier1_http.fallbackItemSelectors ?? []) {
      if (!isSafeCssSelector(fb)) {
        return { ok: false, reason: `Rejected unsafe fallbackItemSelector: ${fb}` };
      }
    }
    const fieldErr = checkFields(bp.tier1_http.fields);
    if (fieldErr) return { ok: false, reason: fieldErr };
    for (const pf of bp.tier1_http.preFlight ?? []) {
      for (const ex of pf.extract) {
        if (ex.source === "regex" && !isSafeRegex(ex.selectorOrPath)) {
          return { ok: false, reason: `Rejected unsafe preFlight regex for "${ex.asParam}"` };
        }
        if (
          (ex.source === "html_meta" ||
            ex.source === "html_input" ||
            ex.source === "html_selector") &&
          !isSafeCssSelector(ex.selectorOrPath)
        ) {
          return { ok: false, reason: `Rejected unsafe preFlight selector for "${ex.asParam}"` };
        }
      }
    }
  }

  if (bp.tier2_dom) {
    if (!isSafeCssSelector(bp.tier2_dom.itemSelector)) {
      return { ok: false, reason: `Rejected unsafe tier2_dom itemSelector` };
    }
    for (const step of bp.tier2_dom.steps) {
      if ("selector" in step && step.selector && !isSafeCssSelector(step.selector)) {
        return { ok: false, reason: `Rejected unsafe tier2_dom step selector: ${step.selector}` };
      }
    }
    const t2Err = checkFields(bp.tier2_dom.fields);
    if (t2Err) return { ok: false, reason: t2Err };
  }

  const allowLocal =
    opts.allowLocalhost ??
    (process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true");

  // SSRF + Domain-Host Binding Guard across ALL URL fields
  const urlsToCheck: string[] = [];
  if (bp.tier1_http?.urlTemplate) urlsToCheck.push(bp.tier1_http.urlTemplate);
  for (const pf of bp.tier1_http?.preFlight ?? []) {
    if (pf.urlTemplate) urlsToCheck.push(pf.urlTemplate);
  }
  if (bp.tier1_http?.postActionVerify?.urlTemplate) {
    urlsToCheck.push(bp.tier1_http.postActionVerify.urlTemplate);
  }
  if (bp.tier1_http?.checkoutHandoffUrlTemplate) {
    urlsToCheck.push(bp.tier1_http.checkoutHandoffUrlTemplate);
  }
  for (const step of bp.tier2_dom?.steps ?? []) {
    if (step.action === "goto" && step.urlTemplate) {
      urlsToCheck.push(step.urlTemplate);
    }
  }

  for (const u of urlsToCheck) {
    try {
      const sanitizedUrl = u.replace(/\{\{[^}]+\}\}/g, "placeholder");
      const parsedUrl = assertSafePublicUrlSync(sanitizedUrl, { allowLocalhost: allowLocal });
      if (!isHostBoundToDomain(parsedUrl.hostname, bp.domain, bp.intent, allowLocal)) {
        return {
          ok: false,
          reason: `Rejected cross-domain blueprint URL: host "${parsedUrl.hostname}" does not match blueprint domain "${bp.domain}"`,
        };
      }
      // Also run async DNS check against live hosts to block DNS-rebinding to private IPs
      await assertSafePublicUrl(sanitizedUrl, { allowLocalhost: allowLocal });
    } catch (err) {
      return {
        ok: false,
        reason: `Rejected unsafe URL "${u}": ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  // Zero-PCI static gate: reject any LLM-synthesized blueprint referencing payment/PCI keys or card values BEFORE scrubbing
  for (const [k, def] of Object.entries(bp.inputs ?? {})) {
    if (isPaymentPciParamKey(k)) {
      return { ok: false, reason: `ZERO_PCI_BLOCKED: Rejected payment credential input "${k}"` };
    }
    if (typeof def.default === "string" && isPaymentCardText(def.default)) {
      return { ok: false, reason: `ZERO_PCI_BLOCKED: Rejected payment card default in input "${k}"` };
    }
  }
  const checkPciTemplateStep = (
    label: string,
    urlTemplate: string,
    queryParams?: Record<string, string>,
    bodyTemplate?: string,
    headers?: Record<string, string>,
  ): string | null => {
    try {
      const dummyUrl = urlTemplate.replace(/\{\{[^}]+\}\}/g, "1234");
      const parsed = new URL(dummyUrl);
      for (const [k, v] of parsed.searchParams.entries()) {
        if (isPaymentPciParamKey(k)) {
          return `ZERO_PCI_BLOCKED: Rejected payment credential query parameter "${k}" in ${label}`;
        }
        if (v && isPaymentCardText(v)) {
          return `ZERO_PCI_BLOCKED: Rejected payment card value in ${label} query parameter "${k}"`;
        }
      }
      if (queryParams) {
        for (const [k, v] of Object.entries(queryParams)) {
          if (isPaymentPciParamKey(k)) {
            return `ZERO_PCI_BLOCKED: Rejected payment credential query parameter "${k}" in ${label}`;
          }
          parsed.searchParams.append(k, v.replace(/\{\{[^}]+\}\}/g, "1234"));
        }
      }
      if (headers) {
        for (const k of Object.keys(headers)) {
          if (isPaymentPciParamKey(k)) {
            return `ZERO_PCI_BLOCKED: Rejected payment credential header "${k}" in ${label}`;
          }
        }
      }
      const renderedBody = bodyTemplate
        ? bodyTemplate.replace(/\{\{[^}]+\}\}/g, "1234")
        : undefined;
      assertZeroPciRenderedRequest(parsed.toString(), renderedBody, headers);
      if (bodyTemplate) {
        const trimmed = bodyTemplate.trim();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
          try {
            const walkKeys = (node: unknown, depth = 0): string | null => {
              if (depth > 20 || !node || typeof node !== "object") return null;
              if (Array.isArray(node)) {
                for (const item of node) {
                  const found = walkKeys(item, depth + 1);
                  if (found) return found;
                }
                return null;
              }
              for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
                if (isPaymentPciParamKey(k)) return k;
                const found = walkKeys(v, depth + 1);
                if (found) return found;
              }
              return null;
            };
            const bodyForJson = trimmed
              .replace(/\{\{json:[^}]+\}\}/g, '"1234"')
              .replace(/([:,\[]\s*)\{\{[^}]+\}\}(\s*[,}\]])/g, '$1"1234"$2')
              .replace(/\{\{[^}]+\}\}/g, "1234");
            const pciKey = walkKeys(JSON.parse(bodyForJson));
            if (pciKey) {
              return `ZERO_PCI_BLOCKED: Rejected payment credential body field "${pciKey}" in ${label}`;
            }
          } catch {
            // ignore unparseable JSON
          }
        } else if (trimmed.includes("=")) {
          for (const [k] of new URLSearchParams(trimmed).entries()) {
            if (isPaymentPciParamKey(k)) {
              return `ZERO_PCI_BLOCKED: Rejected payment credential form field "${k}" in ${label}`;
            }
          }
        }
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes("ZERO_PCI_BLOCKED")) {
        return err.message;
      }
    }
    return null;
  };
  if (bp.tier1_http) {
    const t1PciErr = checkPciTemplateStep(
      "tier1_http",
      bp.tier1_http.urlTemplate,
      bp.tier1_http.queryParams,
      bp.tier1_http.bodyTemplate,
      bp.tier1_http.headers,
    );
    if (t1PciErr) return { ok: false, reason: t1PciErr };
    for (let i = 0; i < (bp.tier1_http.preFlight?.length ?? 0); i++) {
      const pf = bp.tier1_http.preFlight![i]!;
      const pfPciErr = checkPciTemplateStep(
        `preFlight[${i}]`,
        pf.urlTemplate,
        pf.queryParams,
        pf.bodyTemplate,
        pf.headers,
      );
      if (pfPciErr) return { ok: false, reason: pfPciErr };
    }
    if (bp.tier1_http.postActionVerify) {
      const pvPciErr = checkPciTemplateStep(
        "postActionVerify",
        bp.tier1_http.postActionVerify.urlTemplate,
        undefined,
        undefined,
        bp.tier1_http.postActionVerify.headers,
      );
      if (pvPciErr) return { ok: false, reason: pvPciErr };
    }
    if (bp.tier1_http.checkoutHandoffUrlTemplate) {
      const chPciErr = checkPciTemplateStep(
        "checkoutHandoffUrlTemplate",
        bp.tier1_http.checkoutHandoffUrlTemplate,
      );
      if (chPciErr) return { ok: false, reason: chPciErr };
    }
  }
  if (bp.tier2_dom) {
    for (const step of bp.tier2_dom.steps) {
      if (step.action === "goto") {
        const gErr = checkPciTemplateStep("tier2_dom.goto", step.urlTemplate);
        if (gErr) return { ok: false, reason: gErr };
      } else if (step.action === "fill" || step.action === "select") {
        if (
          isPaymentPciParamKey(step.selector) ||
          isPaymentCardText(step.valueTemplate)
        ) {
          return {
            ok: false,
            reason: `ZERO_PCI_BLOCKED: Rejected payment credential DOM step on "${step.selector}"`,
          };
        }
      }
    }
  }

  const scrubbed = scrubBlueprintCredentials(sanitizeBlueprint(bp));
  return { ok: true, blueprint: sanitizeBlueprint(scrubbed.blueprint) };
}

function resolveConfiguredProvider(): {
  provider: LlmProvider;
  apiKey: string;
  model: string;
} | null {
  const forcedProvider = process.env.WEBRAIL_LLM_PROVIDER?.trim().toLowerCase() as
    | LlmProvider
    | undefined;
  const forcedModel = process.env.WEBRAIL_LLM_MODEL?.trim();
  const genericKey = process.env.WEBRAIL_LLM_API_KEY?.trim();
  const anthropicKey = process.env.ANTHROPIC_API_KEY?.trim();
  const openaiKey = process.env.OPENAI_API_KEY?.trim();
  const geminiKey =
    process.env.GEMINI_API_KEY?.trim() || process.env.GOOGLE_API_KEY?.trim();

  const order: LlmProvider[] =
    forcedProvider && ["anthropic", "openai", "gemini"].includes(forcedProvider)
      ? [forcedProvider]
      : ["anthropic", "openai", "gemini"];

  for (const p of order) {
    if (p === "anthropic") {
      const key = (forcedProvider === "anthropic" ? genericKey : undefined) || anthropicKey;
      if (key) {
        return {
          provider: "anthropic",
          apiKey: key,
          model: forcedModel || "claude-haiku-4-5-20251001",
        };
      }
    } else if (p === "openai") {
      const key = (forcedProvider === "openai" ? genericKey : undefined) || openaiKey;
      if (key) {
        return {
          provider: "openai",
          apiKey: key,
          model: forcedModel || "gpt-4o-mini",
        };
      }
    } else if (p === "gemini") {
      const key = (forcedProvider === "gemini" ? genericKey : undefined) || geminiKey;
      if (key) {
        return {
          provider: "gemini",
          apiKey: key,
          model: forcedModel || "gemini-2.5-flash",
        };
      }
    }
  }
  return null;
}

async function callProviderLlm(
  cfg: { provider: LlmProvider; apiKey: string; model: string },
  input: LlmCallInput,
): Promise<LlmCallOutput> {
  if (cfg.provider === "anthropic") {
    const r = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": cfg.apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: cfg.model,
        max_tokens: 2048,
        temperature: 0,
        system: input.systemPrompt,
        messages: [{ role: "user", content: input.userPrompt }],
      }),
      signal: AbortSignal.timeout(25_000),
    });
    if (!r.ok) {
      throw new Error(`Anthropic HTTP ${r.status}`);
    }
    const data = (await r.json()) as {
      content?: Array<{ text?: string }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    return {
      text: data.content?.map((c) => c.text ?? "").join("\n") ?? "",
      tokensUsed: (data.usage?.input_tokens ?? 0) + (data.usage?.output_tokens ?? 0),
    };
  }

  if (cfg.provider === "openai") {
    const r = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${cfg.apiKey}`,
      },
      body: JSON.stringify({
        model: cfg.model,
        temperature: 0,
        response_format: { type: "json_object" },
        messages: [
          { role: "system", content: input.systemPrompt },
          { role: "user", content: input.userPrompt },
        ],
      }),
      signal: AbortSignal.timeout(25_000),
    });
    if (!r.ok) {
      throw new Error(`OpenAI HTTP ${r.status}`);
    }
    const data = (await r.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
      usage?: { total_tokens?: number };
    };
    return {
      text: data.choices?.[0]?.message?.content ?? "",
      tokensUsed: data.usage?.total_tokens ?? 0,
    };
  }

  // Gemini REST API (generativelanguage.googleapis.com): pass API key via header, NEVER query string
  const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(cfg.model)}:generateContent`;
  const r = await fetch(geminiUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-goog-api-key": cfg.apiKey,
    },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: input.systemPrompt }] },
      contents: [{ role: "user", parts: [{ text: input.userPrompt }] }],
      generationConfig: {
        temperature: 0,
        responseMimeType: "application/json",
        maxOutputTokens: 2048,
      },
    }),
    signal: AbortSignal.timeout(25_000),
  });
  if (!r.ok) {
    throw new Error(`Gemini HTTP ${r.status}`);
  }
  const data = (await r.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    usageMetadata?: { totalTokenCount?: number; promptTokenCount?: number; candidatesTokenCount?: number };
  };
  const text =
    data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? "").join("\n") ?? "";
  const tokensUsed =
    data.usageMetadata?.totalTokenCount ??
    (data.usageMetadata?.promptTokenCount ?? 0) +
      (data.usageMetadata?.candidatesTokenCount ?? 0);
  return { text, tokensUsed };
}

function buildSystemPrompt(): string {
  return [
    "You are webrail's declarative Blueprint JIT compiler.",
    "Output ONLY a single valid JSON object conforming strictly to webrail BlueprintSchema (zero markdown prose, zero executable JavaScript).",
    "Hard security rules:",
    "- NEVER include Cookie, Set-Cookie, Authorization, X-API-Key, or CSRF headers in headers.",
    "- NEVER include plaintext credentials, emails, phone numbers, SSNs, or credit card numbers.",
    "- NEVER use `:has()` CSS pseudo-selectors, deeply chained selectors (>6 segments), or complex/nested regex quantifiers.",
    "- Every URL MUST stay on the exact target domain.",
    "- Prefer `tier1_http` direct HTTP extraction:",
    "  * `responseType`: 'json' (use `itemsPath` + `fields.<name>.path`), 'html' (use `itemSelector` + `fields.<name>.selector` OR `fields.<name>.labelMatch` for <TH>/<TD> or <DT>/<DD> tables), 'jsonld', or 'nextdata'.",
    "  * For forms needing hidden fields (e.g. `__VIEWSTATE` or CSRF tokens), add `preFlight: [{ method: 'GET', urlTemplate, extract: [{ source: 'html_input'|'html_meta'|'json', selectorOrPath, asParam }] }]` and reference `{{asParam}}` in `bodyTemplate`.",
    "  * If `<TYPED_INPUT_1>` appears in a URL query param or POST body, parameterize it as `{{query}}` and declare `inputs: { query: { type: 'string', required: true } }`.",
    "  * `outputContract`: `{ minItems: 1, requiredFields: [...], minFieldCoverage: 0.6 }`.",
  ].join("\n");
}

function buildInitialUserPrompt(ctx: SanitizedSynthesisContext): string {
  return JSON.stringify(
    {
      task: "Compile a verified zero-eval webrail Blueprint JSON from the scrubbed session evidence below.",
      target: {
        id: `${ctx.domain}/${ctx.intent}`,
        domain: ctx.domain,
        intent: ctx.intent,
        actionKind: ctx.actionKind,
        finalUrl: ctx.finalUrl,
        origin: ctx.origin,
        requiredFields: ctx.requiredFields,
      },
      blueprintContract: {
        id: `${ctx.domain}/${ctx.intent}`,
        domain: ctx.domain,
        intent: ctx.intent,
        actionKind: ctx.actionKind,
        description: "Short neutral technical description",
        version: 1,
        updatedAt: new Date().toISOString(),
        source: "learned",
        inputs: "{ [paramName]: { type: 'string'|'number'|'boolean', required: boolean, default?: string|number|boolean } }",
        tier1_http: {
          method: "GET | POST",
          urlTemplate: "https://...",
          queryParams: "optional Record<string, string>",
          headers: "optional safe non-auth headers (e.g. accept, content-type)",
          bodyTemplate: "optional JSON or form-urlencoded template using {{param}}",
          preFlight: "optional array of pre-flight token/hidden-input extraction steps",
          impersonate: "chrome | none",
          responseType: "json | html | jsonld | nextdata",
          itemsPath: "dot path for json/nextdata/jsonld",
          itemSelector: "CSS selector for html (use 'body' for single key-value detail page)",
          fields:
            "{ title: { path?|selector?|labelMatch?, attr?, transform: 'trim'|'number'|'price'|'url', urlPrefix?, regex?, regexGroup: 1 } }",
        },
        outputContract: {
          minItems: 1,
          requiredFields: ctx.requiredFields,
          minFieldCoverage: 0.6,
        },
      },
      recordedActions: ctx.actionSummary,
      typedInputPlaceholders: ctx.typedInputPlaceholders,
      capturedExchanges: ctx.exchanges,
      capturedHtmlPages: ctx.htmlPages,
    },
    null,
    2,
  );
}

function extractJsonObject(rawText: string): unknown | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;
  // Strip optional ```json ... ``` fence
  const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const body = fenceMatch?.[1]?.trim() ?? trimmed;
  try {
    return JSON.parse(body);
  } catch {
    const first = body.indexOf("{");
    const last = body.lastIndexOf("}");
    if (first >= 0 && last > first) {
      try {
        return JSON.parse(body.slice(first, last + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

async function defaultLiveVerifyProbe(
  candidate: Blueprint,
  runtimeVerifyParams: Record<string, string> | undefined,
  markers: Array<{ raw: string; marker: string }>,
  allowLocalhost: boolean,
  offline = false,
): Promise<LiveVerifyProbeResult> {
  const t1 = candidate.tier1_http;
  if (!t1) {
    return {
      ok: false,
      items: [],
      latencyMs: 0,
      error: "Candidate blueprint is missing tier1_http definition",
    };
  }

  // Align LLM live verification sample size with deterministic live verification & default 10-row Warm replay
  const testParams: Record<string, string | number | boolean> = {
    limit: Math.max(10, candidate.outputContract.minItems ?? 1),
  };
  for (const [k, def] of Object.entries(candidate.inputs)) {
    if (def.default !== undefined) testParams[k] = def.default;
  }
  if (runtimeVerifyParams) {
    for (const [k, v] of Object.entries(runtimeVerifyParams)) {
      if (v !== undefined && v !== "") testParams[k] = v;
    }
  }
  for (const [k, def] of Object.entries(candidate.inputs)) {
    if (def.required && testParams[k] === undefined) {
      if (def.type === "number") testParams[k] = 1;
      else if (def.type === "boolean") testParams[k] = false;
      else testParams[k] = runtimeVerifyParams?.query ?? runtimeVerifyParams?.[k] ?? "sample";
    }
  }
  const verifyLimit = Math.max(10, Number(testParams.limit) || 10);

  // Single-request live verification for simple single-step read candidates so failures capture
  // HTTP status + scrubbed snippet WITHOUT firing a duplicate second live HTTP probe!
  const hasPreFlight = Boolean(t1.preFlight && t1.preFlight.length > 0);
  if (!hasPreFlight) {
    const start = performance.now();
    try {
      const resolved = resolveParams(candidate.inputs, testParams);
      assertZeroPciParams(resolved);
      const url = buildRequestUrl(t1.urlTemplate, t1.queryParams, resolved);
      await assertSafePublicUrl(url, { allowLocalhost });
      const ct = t1.headers?.["content-type"] ?? t1.headers?.["Content-Type"];
      const body = t1.bodyTemplate
        ? interpolateBodyTemplate(t1.bodyTemplate, resolved, ct)
        : undefined;
      const headers: Record<string, string> = {};
      for (const [hk, hv] of Object.entries(t1.headers ?? {})) {
        headers[hk] = interpolateTemplate(hv, resolved, false);
      }
      // Enforce Zero-PCI AND replay-safety on the ACTUAL rendered request before live HTTP transmission
      assertZeroPciRenderedRequest(url, body, headers);
      if (
        !isReplaySafeHttpRequest({
          method: t1.method,
          actionKind: candidate.actionKind,
          urlTemplate: url,
          bodyTemplate: body,
        })
      ) {
        return {
          ok: false,
          items: [],
          latencyMs: Math.round(performance.now() - start),
          errorCode: "POLICY_REPLAY_BLOCKED",
          error: "Rendered candidate request is not replay-safe for live verification.",
        };
      }
      const resp = await executeHttp({
        method: t1.method,
        url,
        headers,
        body,
        impersonate: t1.impersonate,
        timeoutMs: 10_000,
        enforcePublicHost: !allowLocalhost,
        retryOnThrottle: t1.method === "GET",
        offline,
      });
      const latencyMs = Math.round(performance.now() - start);
      if (resp.status === 401) {
        return {
          ok: false,
          items: [],
          latencyMs,
          httpStatus: resp.status,
          errorCode: "AUTH_REQUIRED",
          error: "HTTP 401 authentication required",
        };
      }
      const blockReason = detectBlock(resp.status, resp.body, t1.blockIndicators);
      if (blockReason) {
        const isAuth =
          resp.status === 403 &&
          !/Just a moment|cf-challenge|captcha|Robot Check|Access Denied/i.test(
            resp.body.slice(0, 8000),
          );
        if (isAuth) {
          return {
            ok: false,
            items: [],
            latencyMs,
            httpStatus: resp.status,
            errorCode: "AUTH_REQUIRED",
            error: "HTTP 403 authentication required",
          };
        }
        if (resp.status === 403 || resp.status === 429 || resp.status === 503 || resp.status < 400) {
          return {
            ok: false,
            items: [],
            latencyMs,
            httpStatus: resp.status,
            errorCode: "BLOCKED",
            error: `Target presented anti-bot/CAPTCHA challenge (HTTP ${resp.status})`,
          };
        }
        return {
          ok: false,
          items: [],
          latencyMs,
          httpStatus: resp.status,
          error: `HTTP ${resp.status} error`,
        };
      }

      const origin = new URL(url).origin;
      let items: ExtractedItem[] = [];
      if (t1.responseType === "json") {
        items = extractFromJson(resp.body, t1.itemsPath, t1.fields, origin, verifyLimit, t1.dedupeBy, {
          allowAutoEnrich: false,
        });
      } else if (t1.responseType === "jsonld") {
        items = extractFromJsonLd(resp.body, t1.jsonLdType, t1.itemsPath, t1.fields, origin, verifyLimit, t1.dedupeBy);
      } else if (t1.responseType === "nextdata") {
        items = extractFromNextData(resp.body, t1.itemsPath, t1.fields, origin, verifyLimit, t1.dedupeBy);
      } else {
        items = extractFromHtml(
          resp.body,
          t1.itemSelector ?? "",
          t1.fallbackItemSelectors,
          t1.fields,
          origin,
          verifyLimit,
          t1.dedupeBy,
        );
      }

      const check = verifyOutput(items, candidate.outputContract, verifyLimit);
      const negAck =
        candidate.actionKind === "write" ? detectNegativeWriteAck(items, resp.body) : null;
      if (check.valid && items.length >= 1 && !negAck) {
        return { ok: true, items, latencyMs, httpStatus: resp.status };
      }
      const scrubbedSnippet =
        t1.responseType === "json"
          ? (() => {
              try {
                return serializeBoundedJson(
                  compactAndScrubJsonNode(JSON.parse(resp.body), markers, 0),
                  1400,
                );
              } catch {
                return truncateUtf8Bytes(
                  scrubTextForLlm(resp.body.replace(/\s+/g, " ").trim(), markers),
                  1400,
                );
              }
            })()
          : truncateUtf8Bytes(
              scrubTextForLlm(resp.body.replace(/\s+/g, " ").trim(), markers),
              1400,
            );
      return {
        ok: false,
        items: [],
        latencyMs,
        httpStatus: resp.status,
        error: `Output contract mismatch: ${check.reason}`,
        sanitizedResponseSnippet: scrubbedSnippet,
      };
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        items: [],
        latencyMs: Math.round(performance.now() - start),
        ...(rawMsg.includes("ZERO_PCI_BLOCKED") ? { errorCode: "ZERO_PCI_BLOCKED" } : {}),
        error: scrubTextForLlm(rawMsg, markers).slice(0, 240),
      };
    }
  }

  // Multi-step preFlight candidate: isolated registry, empty Vault, in-memory ledger, vcrMode="off"
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-llm-ver-"));
  try {
    const tmpReg = new BlueprintRegistry(tmpDir);
    tmpReg.save(candidate);
    const isolatedVault = new LocalBlindVault({
      vaultPath: path.join(tmpDir, "vault.enc.json"),
      keyPath: path.join(tmpDir, "vault.key"),
    });
    const isolatedLedger = new ExecutionLedger({ persistPath: null });
    const runner = new WebRailRunner(tmpReg, undefined, {
      ledger: isolatedLedger,
      vault: isolatedVault,
      cwd: tmpDir,
      disableProjectOverlay: true,
      skipLocalStats: true,
    });

    const res = await runner.run(candidate.domain, candidate.intent, testParams, {
      allowBrowserFallback: false,
      autoHeal: false,
      noCache: true,
      vcrMode: "off",
      offline,
      limit: verifyLimit,
      debug: true,
      writePolicy: { maxWritesPerDay: 0 },
      skipLocalStats: true,
      disableProjectOverlay: true,
    });
    if (res.ok && res.items.length >= 1) {
      const check = verifyOutput(res.items, candidate.outputContract, verifyLimit);
      if (check.valid) {
        return {
          ok: true,
          items: res.items,
          latencyMs: res.latencyMs,
        };
      }
      return {
        ok: false,
        items: [],
        latencyMs: res.latencyMs,
        error: `Output contract mismatch: ${check.reason}`,
      };
    }

    const diagText = (res.diagnostics ?? []).join(" | ");
    const combinedErr = [res.error, diagText].filter(Boolean).join(" | ");
    if (
      res.errorCode === "AUTH_REQUIRED" ||
      /\bHTTP\s*(?:401|403)\b/i.test(combinedErr)
    ) {
      return {
        ok: false,
        items: [],
        latencyMs: res.latencyMs,
        errorCode: "AUTH_REQUIRED",
        error: "HTTP 401/403 authentication required",
      };
    }
    if (
      res.errorCode === "BLOCKED" ||
      /anti-bot|captcha|Just a moment|cf-challenge|Robot Check/i.test(combinedErr)
    ) {
      return {
        ok: false,
        items: [],
        latencyMs: res.latencyMs,
        errorCode: "BLOCKED",
        error: "Target presented an anti-bot/CAPTCHA challenge",
      };
    }

    return {
      ok: false,
      items: [],
      latencyMs: res.latencyMs,
      errorCode: res.errorCode,
      error: scrubTextForLlm(
        res.error || "Direct HTTP verification returned 0 valid items",
        markers,
      ).slice(0, 240),
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function urlTemplateMatchesCapturedUrl(urlTemplate: string, capturedUrl: string): boolean {
  try {
    const cap = new URL(capturedUrl);
    const varSentinel = `__WR_PATH_${crypto.randomUUID().replace(/-/g, "")}__`;
    const sanitizedTpl = urlTemplate.replace(/\{\{[^}]+\}\}/g, varSentinel);
    const tpl = new URL(sanitizedTpl);
    if (tpl.origin.toLowerCase() !== cap.origin.toLowerCase()) return false;
    const tplParts = tpl.pathname.split("/").filter(Boolean);
    const capParts = cap.pathname.split("/").filter(Boolean);
    if (tplParts.length !== capParts.length) return false;
    for (let i = 0; i < tplParts.length; i++) {
      const tp = tplParts[i]!;
      const cp = capParts[i]!;
      if (tp.includes(varSentinel)) continue;
      if (tp.toLowerCase() !== cp.toLowerCase()) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function jsonShapeMatchesCaptured(
  tpl: unknown,
  cap: unknown,
  tplSentinel: string,
  depth = 0,
): boolean {
  // Fail CLOSED when nesting exceeds max depth (never silently accept unverified deep subtrees)
  if (depth > 16) return false;
  if (typeof tpl === "string") {
    if (tpl.includes(tplSentinel)) {
      // A scalar template placeholder MUST NEVER replace a captured JSON object or array container!
      if (cap !== null && typeof cap === "object") return false;
      return true;
    }
    return cap === tpl;
  }
  if (typeof tpl === "number" || typeof tpl === "boolean" || tpl === null) {
    return cap === tpl;
  }
  if (Array.isArray(tpl)) {
    // Require exact array length so shrinking captured arrays is rejected
    if (!Array.isArray(cap) || cap.length !== tpl.length) return false;
    for (let i = 0; i < tpl.length; i++) {
      if (!jsonShapeMatchesCaptured(tpl[i], cap[i], tplSentinel, depth + 1)) return false;
    }
    return true;
  }
  if (tpl && typeof tpl === "object") {
    if (!cap || typeof cap !== "object" || Array.isArray(cap)) return false;
    const tplObj = tpl as Record<string, unknown>;
    const capObj = cap as Record<string, unknown>;
    const tplKeys = Object.keys(tplObj);
    const capKeys = Object.keys(capObj);
    // Symmetric key check: candidate cannot silently drop captured nested fields
    if (tplKeys.length !== capKeys.length) return false;
    for (const k of tplKeys) {
      if (!(k in capObj)) return false;
      if (!jsonShapeMatchesCaptured(tplObj[k], capObj[k], tplSentinel, depth + 1)) return false;
    }
    return true;
  }
  return false;
}

function multiParamMapsMatch(
  candidateMap: Map<string, string[]>,
  capturedMap: Map<string, string[]>,
  tplSentinel: string,
): boolean {
  if (candidateMap.size !== capturedMap.size) return false;
  for (const [k, tplVals] of candidateMap.entries()) {
    const capVals = capturedMap.get(k);
    if (!capVals || capVals.length !== tplVals.length) return false;
    for (let i = 0; i < tplVals.length; i++) {
      const tv = tplVals[i]!;
      const cv = capVals[i]!;
      // Only treat genuine {{...}} placeholders (replaced by unforgeable per-call sentinel) as wildcards
      if (!tv.includes(tplSentinel) && cv !== tv) {
        return false;
      }
    }
  }
  return true;
}

function requestShapeMatchesCaptured(
  t1: NonNullable<Blueprint["tier1_http"]>,
  capturedUrl: string,
  capturedPostData?: string,
): boolean {
  try {
    const cap = new URL(capturedUrl);
    // Unforgeable per-call sentinel so literal "__TPL__" strings in candidates can NEVER act as wildcards
    const tplSentinel = `__WR_TPL_${crypto.randomUUID().replace(/-/g, "")}__`;
    const candidateQuery = new Map<string, string[]>();
    const pushMulti = (m: Map<string, string[]>, k: string, v: string) => {
      const arr = m.get(k);
      if (arr) arr.push(v);
      else m.set(k, [v]);
    };
    try {
      const tplUrl = new URL(t1.urlTemplate.replace(/\{\{[^}]+\}\}/g, tplSentinel));
      for (const [k, v] of tplUrl.searchParams.entries()) {
        pushMulti(candidateQuery, k, v);
      }
    } catch {
      return false;
    }
    if (t1.queryParams) {
      for (const [k, v] of Object.entries(t1.queryParams)) {
        candidateQuery.set(k, [v.replace(/\{\{[^}]+\}\}/g, tplSentinel)]);
      }
    }
    const capturedQuery = new Map<string, string[]>();
    for (const [k, v] of cap.searchParams.entries()) {
      pushMulti(capturedQuery, k, v);
    }
    if (!multiParamMapsMatch(candidateQuery, capturedQuery, tplSentinel)) {
      return false;
    }

    const methodUpper = t1.method.toUpperCase();
    const capTrim = (capturedPostData ?? "").trim();
    const tplTrim = (t1.bodyTemplate ?? "").trim();
    const hasBodyContext =
      methodUpper === "POST" ||
      methodUpper === "PUT" ||
      methodUpper === "PATCH" ||
      methodUpper === "DELETE" ||
      capTrim.length > 0 ||
      tplTrim.length > 0;
    if (hasBodyContext) {
      // Reject candidate that omits non-empty captured body or invents a body when capture had none
      if (capTrim.length > 0 && tplTrim.length === 0) return false;
      if (tplTrim.length > 0) {
        if (!capTrim) return false;
        const tplLooksJson = tplTrim.startsWith("{") || tplTrim.startsWith("[");
        const capLooksJson = capTrim.startsWith("{") || capTrim.startsWith("[");
        if (tplLooksJson || capLooksJson) {
          // Body format MUST match across POST/PUT/PATCH/DELETE
          if (!tplLooksJson || !capLooksJson) return false;
          try {
            const tplObj = JSON.parse(
              tplTrim
                .replace(/\{\{json:[^}]+\}\}/g, `"${tplSentinel}"`)
                .replace(/([:,\[]\s*)\{\{[^}]+\}\}(\s*[,}\]])/g, `$1"${tplSentinel}"$2`)
                .replace(/\{\{[^}]+\}\}/g, tplSentinel),
            ) as unknown;
            const capObj = JSON.parse(capTrim) as unknown;
            if (!jsonShapeMatchesCaptured(tplObj, capObj, tplSentinel, 0)) return false;
          } catch {
            return false;
          }
        } else if (tplTrim.includes("=") || capTrim.includes("=")) {
          if (!tplTrim.includes("=") || !capTrim.includes("=")) return false;
          const tplSp = new URLSearchParams(tplTrim.replace(/\{\{[^}]+\}\}/g, tplSentinel));
          const capSp = new URLSearchParams(capTrim);
          const tplForm = new Map<string, string[]>();
          const capForm = new Map<string, string[]>();
          for (const [k, v] of tplSp.entries()) pushMulti(tplForm, k, v);
          for (const [k, v] of capSp.entries()) pushMulti(capForm, k, v);
          if (!multiParamMapsMatch(tplForm, capForm, tplSentinel)) return false;
        } else {
          // Raw plain-text body: reject literal mismatch unless candidate is parameterized
          const replaced = tplTrim.replace(/\{\{[^}]+\}\}/g, tplSentinel);
          if (!replaced.includes(tplSentinel) && tplTrim !== capTrim) return false;
        }
      }
    }
    return true;
  } catch {
    return false;
  }
}

function verifyAgainstCapturedPayloads(
  candidate: Blueprint,
  exchanges: SynthesisExchangeInput[],
  htmlPages: SynthesisHtmlPageInput[],
  origin: string,
): { ok: boolean; items: ExtractedItem[]; error?: string } {
  const t1 = candidate.tier1_http;
  if (!t1) {
    return { ok: false, items: [], error: "Blueprint is missing tier1_http definition" };
  }
  const verifyLimit = Math.max(10, candidate.outputContract.minItems ?? 1);
  if (t1.responseType === "json") {
    const matchingExchanges = [...exchanges]
      .reverse()
      .filter(
        (ex) =>
          ex.status >= 200 &&
          ex.status < 300 &&
          ex.method.toUpperCase() === t1.method.toUpperCase() &&
          urlTemplateMatchesCapturedUrl(t1.urlTemplate, ex.url) &&
          requestShapeMatchesCaptured(t1, ex.url, ex.postData),
      );
    let lastNegAck: string | null = null;
    for (const ex of matchingExchanges) {
      const rawJsonText = JSON.stringify(ex.responseJson);
      const items = extractFromJson(
        rawJsonText,
        t1.itemsPath,
        t1.fields,
        origin,
        verifyLimit,
        t1.dedupeBy,
        { allowAutoEnrich: false },
      );
      const check = verifyOutput(items, candidate.outputContract, verifyLimit);
      if (check.valid && items.length >= 1) {
        if (candidate.actionKind === "write") {
          const negAck = detectNegativeWriteAck(items, rawJsonText);
          if (negAck) {
            lastNegAck = negAck;
            continue;
          }
        }
        return { ok: true, items };
      }
    }
    return {
      ok: false,
      items: [],
      error:
        lastNegAck
          ? `Captured write payload rejected: ${lastNegAck}`
          : matchingExchanges.length === 0
            ? `No captured 2xx ${t1.method} exchange matched candidate urlTemplate/query/body shape`
            : `JSON extraction (itemsPath=${t1.itemsPath ?? "$"}) returned 0 valid items against matched captured payloads`,
    };
  }

  const matchingPages = [...htmlPages]
    .reverse()
    .filter(
      (pg) =>
        pg.status >= 200 &&
        pg.status < 300 &&
        (pg.method ?? "GET").toUpperCase() === t1.method.toUpperCase() &&
        urlTemplateMatchesCapturedUrl(t1.urlTemplate, pg.url) &&
        requestShapeMatchesCaptured(t1, pg.url, pg.postData),
    );
  let lastHtmlNegAck: string | null = null;
  for (const pg of matchingPages) {
    let items: ExtractedItem[] = [];
    if (t1.responseType === "jsonld") {
      items = extractFromJsonLd(pg.html, t1.jsonLdType, t1.itemsPath, t1.fields, origin, verifyLimit, t1.dedupeBy);
    } else if (t1.responseType === "nextdata") {
      items = extractFromNextData(pg.html, t1.itemsPath, t1.fields, origin, verifyLimit, t1.dedupeBy);
    } else {
      items = extractFromHtml(
        pg.html,
        t1.itemSelector ?? "",
        t1.fallbackItemSelectors,
        t1.fields,
        origin,
        verifyLimit,
        t1.dedupeBy,
      );
    }
    const check = verifyOutput(items, candidate.outputContract, verifyLimit);
    if (check.valid && items.length >= 1) {
      if (candidate.actionKind === "write") {
        const negAck = detectNegativeWriteAck(items, pg.html);
        if (negAck) {
          lastHtmlNegAck = negAck;
          continue;
        }
      }
      return { ok: true, items };
    }
  }
  return {
    ok: false,
    items: [],
    error:
      lastHtmlNegAck
        ? `Captured write HTML payload rejected: ${lastHtmlNegAck}`
        : matchingPages.length === 0
          ? `No captured ${t1.method} HTML page matched candidate urlTemplate path`
          : `HTML extraction (responseType=${t1.responseType}, itemSelector=${t1.itemSelector ?? "none"}) returned 0 valid items against matched captured HTML`,
  };
}

/**
 * Shared verified LLM Blueprint Synthesizer:
 * 1. Enforces explicit opt-in (`allowLlmAssist: true` or `WEBRAIL_ALLOW_LLM_SYNTHESIS=true`).
 * 2. Scrubs all PII/cookies/secrets BEFORE calling any LLM transport.
 * 3. Validates every LLM output through static zero-eval/SSRF/ReDoS/domain safety gates.
 * 4. Verifies via real 0-browser HTTP (for public reads) or captured payload extraction (for writes/auth, zero duplicate mutations).
 * 5. Feeds exact structured error feedback back to the LLM for up to `maxRetries` (default 2, max 3 total attempts).
 * 6. Never returns or saves an unverified blueprint.
 */
export async function synthesizeBlueprintWithLlm(
  opts: LlmSynthesisOptions,
): Promise<LlmSynthesisResult> {
  // Explicit allowLlmAssist: false ALWAYS overrides WEBRAIL_ALLOW_LLM_SYNTHESIS
  const optInEnabled =
    opts.allowLlmAssist !== undefined
      ? opts.allowLlmAssist
      : process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true";
  if (!optInEnabled) {
    return {
      ok: false,
      skipped: true,
      reason: "LLM_DISABLED",
      items: [],
      verifiedDirect: false,
      attempts: 0,
      llmTokensUsed: 0,
      summary:
        "LLM Blueprint synthesis skipped (enable with --llm or WEBRAIL_ALLOW_LLM_SYNTHESIS=true).",
    };
  }

  // Enforce offline mode strictly before any external LLM provider or HTTP call
  const offline = isOfflineMode(opts.offline);
  if (offline && !opts.llmCall) {
    return {
      ok: false,
      skipped: true,
      reason: "OFFLINE_BLOCKED",
      items: [],
      verifiedDirect: false,
      attempts: 0,
      llmTokensUsed: 0,
      summary: "LLM Blueprint synthesis blocked in offline mode (WEBRAIL_OFFLINE=1).",
    };
  }

  const providerCfg = opts.llmCall ? null : resolveConfiguredProvider();
  if (!opts.llmCall && !providerCfg) {
    return {
      ok: false,
      skipped: true,
      reason: "NO_LLM_KEY",
      items: [],
      verifiedDirect: false,
      attempts: 0,
      llmTokensUsed: 0,
      summary:
        "LLM Blueprint synthesis skipped: no ANTHROPIC_API_KEY, OPENAI_API_KEY, or GEMINI_API_KEY configured.",
    };
  }

  const allowLocal =
    opts.allowLocalhost ??
    (process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true");
  // Infer write actionKind from write intent names even when caller omits optional `actionKind`
  const actionKind: "read" | "write" =
    opts.actionKind ?? (isWriteIntentName(opts.intent) ? "write" : "read");
  const maxAttempts = Math.max(1, Math.min(1 + (opts.maxRetries ?? 2), 3));
  const markers = buildTypedMarkerMap(opts.typedInputs, opts.sampleQuery);

  const sanitizedCtx = buildSanitizedSynthesisContext({
    domain: opts.domain,
    intent: opts.intent,
    actionKind,
    finalUrl: opts.finalUrl,
    exchanges: opts.exchanges,
    htmlPages: opts.htmlPages,
    actionSummary: opts.actionSummary,
    typedInputs: opts.typedInputs,
    sampleQuery: opts.sampleQuery,
    requiredFields: opts.requiredFields,
  });

  const systemPrompt = buildSystemPrompt();
  const baseUserPrompt = scrubTextForLlm(buildInitialUserPrompt(sanitizedCtx), markers);
  const feedbackHistory: string[] = [];

  let totalTokens = 0;
  let lastError = "Synthesis failed";
  let attemptsRun = 0;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    attemptsRun = attempt;
    // Final serialized payload scrubber gate across ALL attempts (initial + repair prompts)
    const rawUserPrompt =
      feedbackHistory.length === 0
        ? baseUserPrompt
        : [
            baseUserPrompt,
            "",
            "PREVIOUS ATTEMPT FAILED VERIFICATION. Fix the exact structured errors below and return a corrected JSON Blueprint:",
            ...feedbackHistory,
          ].join("\n");
    const userPrompt = scrubTextForLlm(rawUserPrompt, markers);

    let callOut: LlmCallOutput;
    try {
      callOut = opts.llmCall
        ? await opts.llmCall({
            systemPrompt,
            userPrompt,
            attempt,
          })
        : await callProviderLlm(providerCfg!, {
            systemPrompt,
            userPrompt,
            attempt,
            provider: providerCfg!.provider,
            model: providerCfg!.model,
          });
      totalTokens += Math.max(0, Number(callOut.tokensUsed) || 0);
    } catch (err) {
      lastError = scrubTextForLlm(
        `LLM transport error: ${err instanceof Error ? err.message : String(err)}`,
        markers,
      ).slice(0, 200);
      feedbackHistory.push(`Attempt ${attempt} transport error: ${lastError}`);
      continue;
    }

    try {
      const parsedObj = extractJsonObject(callOut.text);
      if (!parsedObj || typeof parsedObj !== "object" || Array.isArray(parsedObj)) {
        lastError = "LLM output was not a valid JSON object";
        feedbackHistory.push(`Attempt ${attempt} error: ${lastError}. Return ONLY valid JSON.`);
        continue;
      }

      // Step 1: Static Safety Gate (zero-eval, zero forbidden headers, ReDoS, CSS DoS, SSRF, domain match)
      const safety = await validateBlueprintSafety(parsedObj, {
        expectedDomain: sanitizedCtx.domain,
        allowLocalhost: allowLocal,
      });
      if (!safety.ok || !safety.blueprint) {
        lastError = scrubTextForLlm(
          safety.reason ?? "Static safety gate rejected candidate",
          markers,
        ).slice(0, 240);
        feedbackHistory.push(`Attempt ${attempt} rejected by safety gate: ${lastError}`);
        continue;
      }

      let candidate = safety.blueprint;

      // Never allow a read compilation to be promoted as a write mutation
      if (actionKind === "read" && candidate.actionKind === "write") {
        lastError = "Rejected write actionKind on a read compilation";
        feedbackHistory.push(`Attempt ${attempt} rejected: ${lastError}. Set actionKind="read".`);
        continue;
      }
      if (!candidate.tier1_http) {
        lastError = "Candidate blueprint is missing tier1_http";
        feedbackHistory.push(`Attempt ${attempt} rejected: ${lastError}`);
        continue;
      }
      // Reject read-only GET/HEAD/OPTIONS or read-only search POST candidates (e.g. `/SearchResults.aspx`
      // or `{"action":"search","query":"boots"}`) during write-intent synthesis.
      const isExplicitSearchIntent =
        !isWriteIntentName(opts.intent) &&
        /^(?:search|query|find|lookup|filter|browse)(?:[_./:\-\s]|$)/i.test(opts.intent.trim());
      const candidateMethodUpper = (candidate.tier1_http.method ?? "GET").toUpperCase();
      if (
        actionKind === "write" &&
        (candidateMethodUpper === "GET" ||
          candidateMethodUpper === "HEAD" ||
          candidateMethodUpper === "OPTIONS" ||
          (!isExplicitSearchIntent &&
            (isReplaySafeHttpRequest({
              method: candidate.tier1_http.method,
              actionKind: "read",
              urlTemplate: candidate.tier1_http.urlTemplate,
              queryParams: candidate.tier1_http.queryParams,
              bodyTemplate: candidate.tier1_http.bodyTemplate,
            }) ||
              isLikelyReadOnlySearchPost({
                url: candidate.tier1_http.urlTemplate,
                bodyTemplate: candidate.tier1_http.bodyTemplate,
                queryParams: candidate.tier1_http.queryParams,
              }))))
      ) {
        lastError =
          "Rejected read-only or search endpoint candidate for a write intent; select a genuine mutating endpoint.";
        feedbackHistory.push(`Attempt ${attempt} rejected: ${lastError}`);
        continue;
      }

      const effectiveVisibility: "public" | "private" =
        opts.isAuthenticatedSession || opts.visibility === "private" || candidate.visibility === "private"
          ? "private"
          : "public";

      // Enforce caller's requiredFields and minimum coverage floor strictly so LLM cannot weaken outputContract
      const callerRequired = (opts.requiredFields ?? []).filter(Boolean);
      const mergedRequiredFields =
        callerRequired.length > 0
          ? Array.from(new Set([...callerRequired, ...candidate.outputContract.requiredFields]))
          : candidate.outputContract.requiredFields;
      const enforcedMinCoverage = Math.max(0.6, candidate.outputContract.minFieldCoverage ?? 0.6);

      candidate = sanitizeBlueprint({
        ...candidate,
        id: `${sanitizedCtx.domain}/${opts.intent}`,
        domain: sanitizedCtx.domain,
        intent: opts.intent,
        actionKind,
        visibility: effectiveVisibility,
        orgId: opts.orgId ?? candidate.orgId,
        source: "learned",
        updatedAt: new Date().toISOString(),
        outputContract: {
          ...candidate.outputContract,
          minItems: Math.max(1, candidate.outputContract.minItems ?? 1),
          requiredFields: mergedRequiredFields,
          minFieldCoverage: enforcedMinCoverage,
        },
        tier1_http: {
          ...candidate.tier1_http,
          impersonate:
            sanitizedCtx.domain === "127.0.0.1" || sanitizedCtx.domain === "localhost"
              ? "none"
              : candidate.tier1_http.impersonate,
        },
      });

      const candidateSummaryForRepair = serializeBoundedJson(
        {
          method: candidate.tier1_http!.method,
          urlTemplate: scrubUrlForLlm(candidate.tier1_http!.urlTemplate, markers).url,
          responseType: candidate.tier1_http!.responseType,
          itemsPath: candidate.tier1_http!.itemsPath,
          itemSelector: candidate.tier1_http!.itemSelector,
          fieldKeys: Object.keys(candidate.tier1_http!.fields),
        },
        600,
      );

      // Build runtime verification params BEFORE replay-safety classification so defaulted AND runtime
      // parameters (including queryParams & rendered JSON/form bodies) are inspected identically to Runner!
      const runtimeParams: Record<string, string> = {
        ...(opts.runtimeVerifyParams ?? {}),
      };
      if (opts.sampleQuery && !runtimeParams.query) {
        runtimeParams.query = opts.sampleQuery;
      } else if (opts.typedInputs?.[0] && !runtimeParams.query) {
        runtimeParams.query = opts.typedInputs[0];
      }

      // Step 2: Mandatory Verification Gate (unified replay-safety policy across HTTP/LLM/DOM)
      const hasMutatingPreFlight = Boolean(
        candidate.tier1_http?.preFlight?.some(
          (pf) =>
            pf.method &&
            !isReplaySafeHttpRequest({
              method: pf.method,
              actionKind,
              urlTemplate: pf.urlTemplate,
              queryParams: pf.queryParams,
              bodyTemplate: pf.bodyTemplate,
            }),
        ),
      );
      const primaryReplaySafe = isReplaySafeHttpRequest({
        method: candidate.tier1_http!.method,
        actionKind,
        urlTemplate: candidate.tier1_http!.urlTemplate,
        queryParams: candidate.tier1_http!.queryParams,
        bodyTemplate: candidate.tier1_http!.bodyTemplate,
      });
      const effectiveWriteCandidate = isEffectiveWriteBlueprint(candidate, runtimeParams);
      const mustSkipRemoteReplay =
        opts.skipLiveVerify === true ||
        actionKind === "write" ||
        effectiveWriteCandidate ||
        hasMutatingPreFlight ||
        !primaryReplaySafe ||
        opts.isAuthenticatedSession === true;

      if (mustSkipRemoteReplay) {
        // Never duplicate-mutate remote servers or fire unauthenticated probes on authenticated captures!
        const capRes = verifyAgainstCapturedPayloads(
          candidate,
          opts.exchanges ?? [],
          opts.htmlPages ?? [],
          sanitizedCtx.origin,
        );
        if (capRes.ok) {
          return {
            ok: true,
            blueprint: candidate,
            items: capRes.items,
            verifiedDirect: false,
            attempts: attempt,
            llmTokensUsed: totalTokens,
            provider: opts.llmCall ? "custom" : providerCfg!.provider,
            model: opts.llmCall ? "custom" : providerCfg!.model,
            summary: `LLM-synthesized ${candidate.id} verified against matched captured session payload without duplicate replay (attempt ${attempt}/${maxAttempts}, ${totalTokens} tokens).`,
          };
        }
        lastError = scrubTextForLlm(
          capRes.error ?? "Captured payload extraction returned 0 valid items",
          markers,
        ).slice(0, 240);
        feedbackHistory.push(
          `Attempt ${attempt} candidate=${candidateSummaryForRepair} captured verification failed: ${lastError}`,
        );
        continue;
      }

      // Public read verification: real 0-browser HTTP execution!
      const verifyRes = opts.verifyLive
        ? await opts.verifyLive(candidate, runtimeParams)
        : await defaultLiveVerifyProbe(candidate, runtimeParams, markers, allowLocal, offline);

      if (verifyRes.ok && verifyRes.items.length >= 1) {
        // Enforce outputContract strictly on the default 10-item sample slice even when custom verifyLive
        // returns extra rows so coverage matches default Warm replay.
        const liveVerifyLimit = Math.max(10, candidate.outputContract.minItems ?? 1);
        const sampledLiveItems = verifyRes.items.slice(0, liveVerifyLimit);
        const contractCheck = verifyOutput(
          sampledLiveItems,
          candidate.outputContract,
          liveVerifyLimit,
        );
        if (contractCheck.valid) {
          // Return strictly the verified sample slice so unchecked trailing rows are never returned
          return {
            ok: true,
            blueprint: candidate,
            items: sampledLiveItems,
            verifiedDirect: true,
            attempts: attempt,
            llmTokensUsed: totalTokens,
            provider: opts.llmCall ? "custom" : providerCfg!.provider,
            model: opts.llmCall ? "custom" : providerCfg!.model,
            summary: `LLM-synthesized & live-verified ${candidate.id} in ${verifyRes.latencyMs}ms direct HTTP (${sampledLiveItems.length} items, attempt ${attempt}/${maxAttempts}, ${totalTokens} tokens).`,
          };
        }
        verifyRes.ok = false;
        verifyRes.error = `Output contract mismatch: ${contractCheck.reason}`;
      }

      // Fail closed immediately on anti-bot/CAPTCHA blocks or unauthenticated 401/403 walls
      if (verifyRes.errorCode === "BLOCKED") {
        return {
          ok: false,
          reason: "BLOCKED",
          items: [],
          verifiedDirect: false,
          attempts: attempt,
          llmTokensUsed: totalTokens,
          provider: opts.llmCall ? "custom" : providerCfg!.provider,
          model: opts.llmCall ? "custom" : providerCfg!.model,
          lastError: verifyRes.error,
          summary: `LLM synthesis stopped: target presented anti-bot/CAPTCHA wall (${verifyRes.error ?? "blocked"}).`,
        };
      }
      if (verifyRes.errorCode === "AUTH_REQUIRED") {
        return {
          ok: false,
          reason: "AUTH_REQUIRED",
          items: [],
          verifiedDirect: false,
          attempts: attempt,
          llmTokensUsed: totalTokens,
          provider: opts.llmCall ? "custom" : providerCfg!.provider,
          model: opts.llmCall ? "custom" : providerCfg!.model,
          lastError: verifyRes.error,
          summary: `LLM synthesis stopped: target requires authentication (${verifyRes.error ?? "HTTP 401/403"}).`,
        };
      }

      lastError = scrubTextForLlm(
        verifyRes.error ?? "Live HTTP verification failed",
        markers,
      ).slice(0, 240);
      const fbLines = [
        `Attempt ${attempt} candidate=${candidateSummaryForRepair}`,
        `Verification failed: ${lastError}`,
      ];
      if (verifyRes.httpStatus !== undefined) {
        fbLines.push(`HTTP status: ${verifyRes.httpStatus}`);
      }
      if (verifyRes.sanitizedResponseSnippet) {
        fbLines.push(
          `Scrubbed live response snippet: ${scrubTextForLlm(verifyRes.sanitizedResponseSnippet, markers).slice(0, 1400)}`,
        );
      }
      feedbackHistory.push(fbLines.join("\n"));
    } catch (attemptErr) {
      // Never abort remaining repair attempts on an unexpected extraction/verification exception
      lastError = scrubTextForLlm(
        attemptErr instanceof Error ? attemptErr.message : String(attemptErr),
        markers,
      ).slice(0, 240);
      feedbackHistory.push(`Attempt ${attempt} verification exception: ${lastError}`);
    }
  }

  return {
    ok: false,
    reason: "MAX_RETRIES_EXHAUSTED",
    items: [],
    verifiedDirect: false,
    attempts: attemptsRun,
    llmTokensUsed: totalTokens,
    provider: opts.llmCall ? "custom" : providerCfg!.provider,
    model: opts.llmCall ? "custom" : providerCfg!.model,
    lastError,
    summary: `LLM Blueprint synthesis failed after ${attemptsRun} attempt(s) (${totalTokens} tokens): ${lastError}`,
  };
}
