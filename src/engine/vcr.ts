import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type { ExtractedItem, ParamsMap } from "./extractor.js";
import { normalizeDomain } from "../registry/store.js";
import {
  isPaymentCardText,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  SENSITIVE_PATH_PREFIX_RE,
  scrubUrlPathTokens,
} from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import { redactUrlForLog, sanitizeHandoffUrl } from "./handoff-store.js";

const VCR_EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const VCR_INLINE_TOKEN_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|wr_(?:live|test)_[A-Za-z0-9_-]{6,}|wrs_[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._~+/-]{12,})\b/gi;
const VCR_TOKEN_SPAN_RE = /[^\s"'<>]+/g;
const VCR_BENIGN_NUMERIC_PCT_RE = /^[(\[{]*\d+(?:\.\d+)?%[.,!?:;)\]}]*$/;
const VCR_MAX_NESTING_DEPTH = 4;
const VCR_MAX_EXTRA_DECODE_PASSES = 4;

const WEBRAIL_TRACE_ID_RE = /^wr_tr_[a-f0-9]{16}$/;
const BENIGN_BUSINESS_CODE_RE =
  /^(?!AKIA|ASIA|AIZA|AUTH|BEARER|SECRET|TOKEN|PASS|PWD|KEY|CRED|APIKEY|CVV|CVC|PAN|SSN|SK|PK|GH|XOX|JWT)[A-Z]{2,6}[0-9]{0,4}(?:-[0-9]{1,6}){1,2}$/;
const BENIGN_DEMO_KEY_RE =
  /^(?:ap402|inv|ord|rcpt|demo)_[a-z0-9]{2,12}_[0-9]{1,6}$/i;
const REDACTION_SENTINEL_RE = /^\[(?:REDACTED(?:_[A-Z0-9]+)?|TRUNCATED)\]$/;
const PURE_TEMPLATE_PLACEHOLDER_RE = /^\{\{[a-zA-Z0-9_.-]+\}\}$/;

/**
 * Exempts Webrail's own non-secret Flight Trace IDs (`wr_tr_<16hex>`) and benign structured
 * business/invoice/demo identifiers (`INV-2026-0402`, `AP402-0001`, `ap402_demo_001`)
 * without ever exempting real secrets, API keys, or payment card numbers.
 */
export function isBenignNonSecretIdentifier(raw: string): boolean {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) return false;
  if (REDACTION_SENTINEL_RE.test(trimmed)) return true;
  if (isPaymentCardText(trimmed) || isLikelyPaymentCard(trimmed)) return false;
  if (WEBRAIL_TRACE_ID_RE.test(trimmed)) return true;
  if (BENIGN_BUSINESS_CODE_RE.test(trimmed)) return true;
  if (BENIGN_DEMO_KEY_RE.test(trimmed)) return true;
  return false;
}

/**
 * Detects 13-19 digit numeric PANs (15- and 16-digit card numbers are exact IEEE-754 safe integers).
 */
export function isNumericPaymentCard(val: number): boolean {
  if (!Number.isFinite(val) || !Number.isInteger(val)) return false;
  const abs = Math.abs(val);
  if (abs < 1_000_000_000_000) return false;
  const digits = String(Math.trunc(abs));
  return isPaymentCardText(digits) || isLikelyPaymentCard(digits);
}

/**
 * Hardened secret/PAN detector that:
 * - Unconditionally detects payment cards EVEN when `{{` appears in the same string.
 * - Strips only pure `{{param}}` placeholders when checking strings containing `{{`, never bypassing adjacent secrets.
 * - Preserves Webrail `wr_tr_...` trace IDs and benign invoice/document codes like `INV-2026-0402`.
 */
export function isSensitiveSecretValueStrict(rawVal: string): boolean {
  const val = String(rawVal ?? "").trim();
  if (!val) return false;
  if (isPaymentCardText(val) || isLikelyPaymentCard(val)) return true;
  if (isBenignNonSecretIdentifier(val)) return false;
  if (val.includes("{{")) {
    if (PURE_TEMPLATE_PLACEHOLDER_RE.test(val)) return false;
    // Strip valid `{{param}}` placeholders AND any stray/unclosed `{{` or `}}`
    // so unclosed `{{sk_...` or `{{<high-entropy-token>` never bypasses isSensitiveSecretValue!
    const remainder = val
      .replace(/\{\{[a-zA-Z0-9_.-]+\}\}/g, " ")
      .replace(/\{\{|\}\}/g, " ")
      .trim();
    if (!remainder) return false;
    if (isPaymentCardText(remainder) || isLikelyPaymentCard(remainder)) return true;
    const hasTok = VCR_INLINE_TOKEN_RE.test(remainder);
    VCR_INLINE_TOKEN_RE.lastIndex = 0;
    if (hasTok) return true;
    const hasEmail = VCR_EMAIL_RE.test(remainder);
    VCR_EMAIL_RE.lastIndex = 0;
    if (hasEmail) return true;
    for (const part of remainder.split(/\s+/)) {
      if (!part || isBenignNonSecretIdentifier(part)) continue;
      if (isPaymentCardText(part) || isLikelyPaymentCard(part)) return true;
      if (isSensitiveSecretValue(part)) return true;
    }
    return false;
  }
  return isSensitiveSecretValue(val);
}

function hasInlineSecretOrEmail(val: string): boolean {
  if (isPaymentCardText(val) || isLikelyPaymentCard(val)) return true;
  if (isBenignNonSecretIdentifier(val)) return false;
  const hasEmail = VCR_EMAIL_RE.test(val);
  VCR_EMAIL_RE.lastIndex = 0;
  const hasToken = VCR_INLINE_TOKEN_RE.test(val);
  VCR_INLINE_TOKEN_RE.lastIndex = 0;
  return hasEmail || hasToken || isSensitiveSecretValueStrict(val);
}

function hasInspectablePercent(val: string, strictUrlComponent: boolean): boolean {
  if (!val.includes("%")) return false;
  if (strictUrlComponent) return true;
  // Detect valid or malformed percent sequences (%3F, %25, %ZZ, %2, %E0, or trailing '%' after non-digit)
  // while leaving benign prose like "20% off" or "100%" untouched.
  if (/%[0-9a-z]/i.test(val)) return true;
  if (/(?:^|[^0-9])%$/.test(val)) return true;
  return false;
}

function decodeFormComponentStrict(raw: string): string | null {
  try {
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return null;
  }
}

/**
 * Peel percent-encoding one pass at a time until top-level URL/query structure appears,
 * stopping immediately so inner nested layer boundaries (e.g. `%26` inside nested query values)
 * remain intact for recursive inspection. Fails closed on malformed percent-escapes or
 * remaining percent-encoding once the pass budget is exhausted.
 */
function peelPercentUntilStructural(
  raw: string,
  opts: {
    maxPasses?: number;
    stopOnEquals?: boolean;
    strictInitial?: boolean;
  } = {},
): {
  value: string;
  passes: number;
  failed: boolean;
  stillEncoded: boolean;
  hasUrlStructure: boolean;
  hasEquals: boolean;
} {
  const maxPasses = opts.maxPasses ?? VCR_MAX_EXTRA_DECODE_PASSES;
  const stopOnEquals = opts.stopOnEquals ?? false;
  let candidate = raw;
  let passes = 0;

  const isUrlStructured = (s: string): boolean =>
    s.includes("?") || s.includes("#") || /^https?:\/\//i.test(s);

  while (passes < maxPasses) {
    if (isUrlStructured(candidate)) break;
    if (stopOnEquals && candidate.includes("=")) break;
    const strictNow = passes === 0 && Boolean(opts.strictInitial);
    if (!hasInspectablePercent(candidate, strictNow)) break;
    try {
      const next = decodeURIComponent(candidate);
      passes++;
      if (next === candidate) break;
      candidate = next;
    } catch {
      return {
        value: candidate,
        passes,
        failed: true,
        stillEncoded: false,
        hasUrlStructure: false,
        hasEquals: false,
      };
    }
  }

  const hasUrlStructure = isUrlStructured(candidate);
  const hasEquals = candidate.includes("=");
  const stillEncoded =
    !hasUrlStructure &&
    !(stopOnEquals && hasEquals) &&
    passes >= maxPasses &&
    hasInspectablePercent(candidate, false);

  return {
    value: candidate,
    passes,
    failed: false,
    stillEncoded,
    hasUrlStructure,
    hasEquals,
  };
}

function looksLikeQueryKeyValue(val: string): boolean {
  // Distinguish real nested `k=v` pairs (including `a=1&b=`) from trailing base64 padding (`def==`, `=`).
  if (/[A-Za-z0-9_.-]+=[^=]/.test(val)) return true;
  if (val.includes("&") && val.includes("=")) return true;
  return false;
}

function decodeValidPercentLoose(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw.replace(/(?:%[0-9a-f]{2})+/gi, (m) => {
      try {
        return decodeURIComponent(m);
      } catch {
        return m.replace(/%[0-7][0-9a-f]/gi, (ascii) => {
          try {
            return decodeURIComponent(ascii);
          } catch {
            return ascii;
          }
        });
      }
    });
  }
}

interface NormPathFrame {
  seg: string;
  droppedBefore: string[];
}

function applyPathSegmentsToNormStack(
  stack: NormPathFrame[],
  parts: string[],
  trailingDropped: string[],
): string[] {
  let dropped = trailingDropped;
  for (const part of parts) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (stack.length > 0 && stack[stack.length - 1]!.seg !== "..") {
        const popped = stack.pop()!;
        dropped = [...popped.droppedBefore, ...dropped];
      } else {
        stack.push({ seg: "..", droppedBefore: dropped });
        dropped = [];
      }
      continue;
    }
    stack.push({ seg: part, droppedBefore: dropped });
    dropped = [];
  }
  return dropped;
}

function extractNormalizedPathSegmentsForSensitiveCheck(rawSeg: string): string[] {
  let s = rawSeg;
  for (let p = 0; p < 64 && /%[0-9a-f]{2}/i.test(s); p++) {
    const collapsed = /%25/i.test(s) ? s.replace(/%25/gi, "%") : s;
    const next = decodeValidPercentLoose(collapsed);
    if (next === s) break;
    s = next;
  }
  const stack: NormPathFrame[] = [];
  applyPathSegmentsToNormStack(stack, s.split(/[/?#]/), []);
  return stack.map((f) => f.seg);
}

function extractTailSegmentForSensitiveCheck(rawPrev: string): string {
  const segs = extractNormalizedPathSegmentsForSensitiveCheck(rawPrev);
  return segs.length > 0 ? segs[segs.length - 1]! : "";
}

function encodeQueryEntryForVcr(k: string, v: string, hasEq: boolean): string {
  if (!hasEq) {
    return new URLSearchParams([[k, ""]]).toString().replace(/=$/, "");
  }
  return new URLSearchParams([[k, v]]).toString();
}

function redactQueryStringRecursiveWithMeta(
  queryStr: string,
  depth = 0,
): { query: string; changed: boolean } {
  if (!queryStr) return { query: "", changed: false };
  try {
    const outParts: string[] = [];
    let changed = false;
    for (const rawPair of queryStr.split("&")) {
      if (!rawPair) continue;
      const eqIdx = rawPair.indexOf("=");
      const hasEq = eqIdx >= 0;
      const rawK = hasEq ? rawPair.slice(0, eqIdx) : rawPair;
      const rawV = hasEq ? rawPair.slice(eqIdx + 1) : "";

      // Strictly decode 1 URL query layer so malformed percent-escapes (%ZZ, %2, %E0%A4%A, %) fail closed
      const k = decodeFormComponentStrict(rawK);
      const v = decodeFormComponentStrict(rawV);
      if (k === null || v === null) {
        changed = true;
        continue;
      }

      const decKey = peelPercentUntilStructural(k, { stopOnEquals: true });
      if (
        decKey.failed ||
        decKey.stillEncoded ||
        decKey.hasUrlStructure ||
        decKey.hasEquals ||
        decKey.value.includes("/") ||
        isSensitiveParamKey(k) ||
        isSensitiveParamKey(decKey.value) ||
        hasInlineSecretOrEmail(k) ||
        hasInlineSecretOrEmail(decKey.value) ||
        isSensitiveSecretValueStrict(v) ||
        v.length > 128
      ) {
        changed = true;
        continue;
      }

      // Preserve benign numeric percentages inside query values (e.g. `leaf?a=20%25%3F&b=2`, `shop?cb=%2850%25%3F%29`)
      // before URL-structure peeling treats trailing `?` after `%` as a malformed callback.
      if (VCR_BENIGN_NUMERIC_PCT_RE.test(v)) {
        outParts.push(encodeQueryEntryForVcr(k, v, hasEq));
        continue;
      }

      // Peel only until structural delimiters appear, preserving inner nested layer boundaries
      const decVal = peelPercentUntilStructural(v, { stopOnEquals: true });
      if (decVal.failed || decVal.stillEncoded) {
        changed = true;
        continue;
      }
      const candidate = decVal.value;
      if (decVal.passes > 0) changed = true;
      if (hasInlineSecretOrEmail(candidate)) {
        changed = true;
        continue;
      }

      if (decVal.hasUrlStructure) {
        // Fail closed at recursion limit: NEVER persist uninspected deeply nested callback URLs!
        if (depth >= VCR_MAX_NESTING_DEPTH) {
          changed = true;
          continue;
        }
        const scrubbedNested = redactUrlLikeTokenForVcr(candidate, depth + 1);
        if (scrubbedNested && scrubbedNested !== "[REDACTED]") {
          if (scrubbedNested !== candidate) changed = true;
          outParts.push(encodeQueryEntryForVcr(k, scrubbedNested, hasEq));
        } else {
          changed = true;
        }
        continue;
      }

      if (decVal.hasEquals && looksLikeQueryKeyValue(candidate)) {
        if (depth >= VCR_MAX_NESTING_DEPTH) {
          changed = true;
          continue;
        }
        if (candidate.includes("/")) {
          const scrubbedPath = redactPathPartForVcr(candidate, depth + 1);
          if (!scrubbedPath.redacted && scrubbedPath.value) {
            if (scrubbedPath.value !== candidate) changed = true;
            outParts.push(encodeQueryEntryForVcr(k, scrubbedPath.value, hasEq));
          } else {
            changed = true;
          }
          continue;
        }
        const subQ = redactQueryStringRecursiveWithMeta(candidate, depth + 1);
        if (subQ.query) {
          if (subQ.changed) changed = true;
          outParts.push(encodeQueryEntryForVcr(k, subQ.changed ? subQ.query : candidate, hasEq));
        } else {
          changed = true;
        }
        continue;
      }

      if (candidate.includes("/")) {
        if (depth >= VCR_MAX_NESTING_DEPTH) {
          changed = true;
          continue;
        }
        const scrubbedPath = redactPathPartForVcr(candidate, depth + 1);
        if (!scrubbedPath.redacted && scrubbedPath.value) {
          if (scrubbedPath.value !== candidate) changed = true;
          outParts.push(encodeQueryEntryForVcr(k, scrubbedPath.value, hasEq));
        } else {
          changed = true;
        }
        continue;
      }

      outParts.push(encodeQueryEntryForVcr(k, candidate, hasEq));
    }
    return { query: outParts.join("&"), changed };
  } catch {
    return { query: "", changed: true };
  }
}

function redactQueryStringRecursive(queryStr: string, depth = 0): string {
  return redactQueryStringRecursiveWithMeta(queryStr, depth).query;
}

function redactFragmentForVcr(hashPart: string, depth = 0): string {
  if (!hashPart || hashPart === "#") return "";
  const rawFrag = hashPart.startsWith("#") ? hashPart.slice(1) : hashPart;
  if (!rawFrag) return "";
  if (hasInlineSecretOrEmail(rawFrag)) return "#[REDACTED]";
  if (VCR_BENIGN_NUMERIC_PCT_RE.test(rawFrag)) return `#${rawFrag}`;

  // Inspect unencoded top-level fragment structure BEFORE peeling percent-encoding so
  // `#token=SECRET&next=shop%3Fa%3D1%26b%3D2` parses as query params first.
  if (/^https?:\/\//i.test(rawFrag)) {
    if (depth >= VCR_MAX_NESTING_DEPTH) return "";
    const scrubbed = redactUrlLikeTokenForVcr(rawFrag, depth + 1);
    return scrubbed && scrubbed !== "[REDACTED]" ? `#${scrubbed}` : "";
  }

  const qIdx = rawFrag.indexOf("?");
  const hIdx = rawFrag.indexOf("#");
  const eqIdx = rawFrag.indexOf("=");
  const urlDelimIdx =
    qIdx >= 0 && hIdx >= 0 ? Math.min(qIdx, hIdx) : qIdx >= 0 ? qIdx : hIdx;

  if (urlDelimIdx >= 0 && (eqIdx < 0 || urlDelimIdx < eqIdx)) {
    if (depth >= VCR_MAX_NESTING_DEPTH) return "";
    const scrubbed = redactUrlLikeTokenForVcr(rawFrag, depth + 1);
    return scrubbed && scrubbed !== "[REDACTED]" ? `#${scrubbed}` : "";
  }

  if (eqIdx >= 0) {
    const scrubbedQ = redactQueryStringRecursive(rawFrag, depth);
    return scrubbedQ ? `#${scrubbedQ}` : "";
  }

  // No unencoded '?' / '#' / '=': strictly peel percent-encoding and fail closed on malformed or deep encoding
  const dec = peelPercentUntilStructural(rawFrag, {
    strictInitial: true,
    stopOnEquals: true,
  });
  if (dec.failed || dec.stillEncoded) return "";
  const frag = dec.value;
  if (hasInlineSecretOrEmail(frag)) return "#[REDACTED]";

  if (dec.hasUrlStructure) {
    if (depth >= VCR_MAX_NESTING_DEPTH) return "";
    const scrubbed = redactUrlLikeTokenForVcr(frag, depth + 1);
    return scrubbed && scrubbed !== "[REDACTED]" ? `#${scrubbed}` : "";
  }
  if (dec.hasEquals) {
    if (depth >= VCR_MAX_NESTING_DEPTH) return "";
    if (frag.includes("/")) {
      const scrubbedP = redactPathPartForVcr(frag, depth + 1);
      return !scrubbedP.redacted && scrubbedP.value ? `#${scrubbedP.value}` : "";
    }
    const scrubbedQ = redactQueryStringRecursive(frag, depth + 1);
    return scrubbedQ ? `#${scrubbedQ}` : "";
  }

  // Always inspect decoded path segments (e.g. `#%2Ftoken%2FSAMPLE_TRACE` -> `#/token/{{token_token}}`)
  if (frag.includes("/")) {
    if (depth >= VCR_MAX_NESTING_DEPTH) return "";
    const scrubbedP = redactPathPartForVcr(frag, depth + 1);
    return !scrubbedP.redacted && scrubbedP.value ? `#${scrubbedP.value}` : "";
  }

  const pathClean = scrubUrlPathTokens(`https://rel.invalid/${frag}`).urlTemplate.replace(
    /^https:\/\/rel\.invalid\//,
    "",
  );
  if (pathClean !== frag) {
    return pathClean ? `#${pathClean}` : "";
  }
  return `#${rawFrag}`;
}

function redactPathPartForVcr(
  rawPath: string,
  depth: number,
  inheritedContext?: { stack: NormPathFrame[]; droppedHints: string[] },
): { redacted: boolean; value: string } {
  if (!rawPath) return { redacted: false, value: "" };
  const leadingSlash = rawPath.startsWith("/");
  const rawSegs = rawPath.split("/");
  const outSegs: string[] = [];
  const decodedSegsForPathCheck: string[] = [];
  const droppedPrevHints: string[][] = [];
  const delegatedSubPaths: boolean[] = [];
  let pendingDropped: string[] = [];
  const liveStack: NormPathFrame[] = (inheritedContext?.stack ?? []).map((f) => ({
    seg: f.seg,
    droppedBefore: [...f.droppedBefore],
  }));
  let liveDropped: string[] = [...(inheritedContext?.droppedHints ?? [])];
  let modified = false;

  const pushKeptSeg = (outSeg: string, decodedRaw: string, delegated = false): void => {
    outSegs.push(outSeg);
    decodedSegsForPathCheck.push(decodedRaw);
    droppedPrevHints.push(pendingDropped);
    delegatedSubPaths.push(delegated);
    pendingDropped = [];
    const normParts = extractNormalizedPathSegmentsForSensitiveCheck(decodedRaw);
    if (normParts.length > 0) {
      liveDropped = applyPathSegmentsToNormStack(liveStack, normParts, liveDropped);
    }
  };

  for (let i = 0; i < rawSegs.length; i++) {
    const seg = rawSegs[i] ?? "";
    if (!seg) {
      pushKeptSeg("", "");
      continue;
    }

    // Case 1: Segment has an unencoded '=' (e.g. `p=1`, `token=SECRET`, `p=order%3Ftoken%3DSECRET`, `p=bad%ZZ`)
    // Inspect this segment independently so `p=1` NEVER skips later encoded/malformed segments!
    if (seg.includes("=")) {
      const cleanedEq = redactQueryStringRecursive(seg, depth + 1);
      if (cleanedEq !== seg) modified = true;
      if (cleanedEq) {
        pushKeptSeg(cleanedEq, seg);
      } else {
        pendingDropped.push(seg);
        liveDropped.push(seg);
        modified = true;
      }
      continue;
    }

    // Case 2: Segment contains '%' (encoded callback, encoded `/token/...` path, encoded `=`, or malformed `%ZZ`)
    if (seg.includes("%")) {
      const dec = peelPercentUntilStructural(seg, {
        strictInitial: true,
        stopOnEquals: true,
      });
      if (dec.failed || dec.stillEncoded || hasInlineSecretOrEmail(dec.value)) {
        return { redacted: true, value: "[REDACTED]" };
      }
      if (dec.hasUrlStructure) {
        if (depth >= VCR_MAX_NESTING_DEPTH) return { redacted: true, value: "[REDACTED]" };
        const isAbs = /^https?:\/\//i.test(dec.value);
        const scrubbed = redactUrlLikeTokenForVcr(
          dec.value,
          depth + 1,
          isAbs
            ? undefined
            : {
                stack: [...liveStack],
                droppedHints: [...liveDropped],
              },
        );
        if (scrubbed === "[REDACTED]") return { redacted: true, value: "[REDACTED]" };
        modified = true;
        const normalized = i > 0 ? scrubbed.replace(/^\/+/, "") : scrubbed;
        // Preserve raw decoded `dec.value` (before URLSearchParams re-encodes `/token` into `%2Ftoken`)
        // so the following path segment still sees the true sensitive prefix!
        pushKeptSeg(normalized, dec.value, !isAbs);
        continue;
      }
      if (dec.hasEquals) {
        if (depth >= VCR_MAX_NESTING_DEPTH) return { redacted: true, value: "[REDACTED]" };
        if (dec.value.includes("/")) {
          const sub = redactPathPartForVcr(dec.value, depth + 1, {
            stack: [...liveStack],
            droppedHints: [...liveDropped],
          });
          if (sub.redacted) return { redacted: true, value: "[REDACTED]" };
          modified = true;
          const normalized = i > 0 ? sub.value.replace(/^\/+/, "") : sub.value;
          pushKeptSeg(normalized, dec.value, true);
          continue;
        }
        const cleanedEq = redactQueryStringRecursive(dec.value, depth + 1);
        modified = true;
        if (cleanedEq) {
          pushKeptSeg(cleanedEq, dec.value);
        } else {
          pendingDropped.push(dec.value);
          liveDropped.push(dec.value);
        }
        continue;
      }
      if (dec.value.includes("/")) {
        // Decoded segment introduces path separators (e.g. `%2Ftoken%2FSAMPLE_TRACE`, `..%2Fsample_trace`):
        // pass the running normalized parent path stack so mixed parent navigation retains full context!
        if (depth >= VCR_MAX_NESTING_DEPTH) return { redacted: true, value: "[REDACTED]" };
        const sub = redactPathPartForVcr(dec.value, depth + 1, {
          stack: [...liveStack],
          droppedHints: [...liveDropped],
        });
        if (sub.redacted) return { redacted: true, value: "[REDACTED]" };
        modified = true;
        const normalized = i > 0 ? sub.value.replace(/^\/+/, "") : sub.value;
        // Keep raw `dec.value` (NOT scrubbed `normalized`) so chained sensitive prefixes like
        // `/%2Ftoken%2Fcallback/SAMPLE_TRACE` still expose `callback` to the following segment!
        pushKeptSeg(normalized, dec.value, true);
        continue;
      }
      // Benign percent-encoded segment (e.g. `coffee%20mug` or `%74oken`): preserve display encoding
      // unless sensitive path-prefix scrubbing triggers on the decoded segments below.
      pushKeptSeg(seg, dec.value);
      continue;
    }

    // Case 3: Plain segment without '=' or '%'
    if (hasInlineSecretOrEmail(seg)) {
      return { redacted: true, value: "[REDACTED]" };
    }
    pushKeptSeg(seg, seg);
  }

  // Inspect EVERY adjacent decoded path segment pair independently against immutable `decodedSegsForPathCheck`
  // plus `inheritedContext` (for multi-component encoded segments like `/token/foo/..%2Fsample_trace`),
  // looking back past empty/encoded-empty segments (`//`, `/%2F/`, `/%252F/`), dot-navigation segments (`.`, `..`),
  // and collecting `droppedPrevHints` across skipped empty segments!
  const VCR_OWN_PLACEHOLDER_RE = /^\{\{[a-z0-9_]+_token\}\}$/;
  for (let i = 0; i < outSegs.length; i++) {
    if (delegatedSubPaths[i]) continue;
    const curDecoded = decodedSegsForPathCheck[i] ?? "";
    if (!curDecoded || VCR_OWN_PLACEHOLDER_RE.test(outSegs[i] ?? "")) continue;
    const prevCandidates: string[] = [];
    let skipParents = 0;
    let foundEffectivePrev = false;

    const collectDroppedHints = (hints: string[] | undefined): void => {
      if (!hints || hints.length === 0 || skipParents > 0) return;
      for (const d of hints) {
        const tail = extractTailSegmentForSensitiveCheck(d);
        if (tail && tail !== "..") prevCandidates.push(tail);
      }
    };

    collectDroppedHints(droppedPrevHints[i]);
    for (let j = i - 1; j >= 0; j--) {
      const segs = extractNormalizedPathSegmentsForSensitiveCheck(decodedSegsForPathCheck[j] ?? "");
      for (let s = segs.length - 1; s >= 0; s--) {
        const part = segs[s]!;
        if (part === "..") {
          skipParents++;
          continue;
        }
        if (skipParents > 0) {
          skipParents--;
          continue;
        }
        prevCandidates.push(part);
        foundEffectivePrev = true;
        break;
      }
      if (foundEffectivePrev) break;
      collectDroppedHints(droppedPrevHints[j]);
    }
    if (!foundEffectivePrev && inheritedContext) {
      collectDroppedHints(inheritedContext.droppedHints);
      for (let k = inheritedContext.stack.length - 1; k >= 0; k--) {
        const frame = inheritedContext.stack[k]!;
        if (frame.seg === "..") {
          skipParents++;
          continue;
        }
        if (skipParents > 0) {
          skipParents--;
          if (skipParents === 0) {
            collectDroppedHints(frame.droppedBefore);
          }
          continue;
        }
        prevCandidates.push(frame.seg);
        break;
      }
    }
    const matchedPrefix =
      curDecoded.length >= 8
        ? prevCandidates.find((t) => SENSITIVE_PATH_PREFIX_RE.test(t))
        : undefined;
    const precededBySensitive = Boolean(matchedPrefix);
    if (precededBySensitive || isSensitiveSecretValueStrict(curDecoded)) {
      const safePrefix = (matchedPrefix ?? "")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "_")
        .replace(/^_+|(?<!_)_+$/g, "");
      const placeholder = precededBySensitive && safePrefix ? `{{${safePrefix}_token}}` : "{{path_token}}";
      outSegs[i] = placeholder;
      modified = true;
    }
  }

  const joinedOut = outSegs.join("/");
  if (!joinedOut && leadingSlash) return { redacted: false, value: "/" };
  if (!joinedOut) return { redacted: true, value: "[REDACTED]" };
  return { redacted: false, value: modified ? joinedOut : rawPath };
}

function redactUrlLikeTokenForVcr(
  token: string,
  depth = 0,
  inheritedContext?: { stack: NormPathFrame[]; droppedHints: string[] },
): string {
  if (depth > VCR_MAX_NESTING_DEPTH) return "[REDACTED]";
  if (VCR_BENIGN_NUMERIC_PCT_RE.test(token)) return token;
  if (/^https?:\/\//i.test(token)) {
    try {
      const u = new URL(token);
      const cleanedPath = redactPathPartForVcr(u.pathname, depth);
      if (cleanedPath.redacted) return "[REDACTED]";
      const cleanQ = u.search ? redactQueryStringRecursive(u.search.slice(1), depth) : "";
      const cleanH = u.hash ? redactFragmentForVcr(u.hash, depth) : "";
      const pathPart = cleanedPath.value.startsWith("/") ? cleanedPath.value : `/${cleanedPath.value}`;
      return `${u.origin}${pathPart}${cleanQ ? `?${cleanQ}` : ""}${cleanH}`;
    } catch {
      return "[REDACTED]";
    }
  }
  const hashIdx = token.indexOf("#");
  const beforeHash = hashIdx >= 0 ? token.slice(0, hashIdx) : token;
  const rawHash = hashIdx >= 0 ? token.slice(hashIdx) : "";
  const cleanHash = rawHash ? redactFragmentForVcr(rawHash, depth) : "";

  const qIdx = beforeHash.indexOf("?");
  if (qIdx < 0) {
    const cleanedPath = redactPathPartForVcr(beforeHash, depth, inheritedContext);
    if (cleanedPath.redacted) return "[REDACTED]";
    return cleanedPath.value || cleanHash ? `${cleanedPath.value}${cleanHash}` : "[REDACTED]";
  }
  const prefix = beforeHash.slice(0, qIdx);
  const queryStr = beforeHash.slice(qIdx + 1);
  const cleanQuery = redactQueryStringRecursive(queryStr, depth);
  const cleanedPrefix = redactPathPartForVcr(prefix, depth, inheritedContext);
  if (cleanedPrefix.redacted) return "[REDACTED]";
  if (cleanQuery) return `${cleanedPrefix.value}?${cleanQuery}${cleanHash}`;
  return cleanedPrefix.value || cleanHash ? `${cleanedPrefix.value}${cleanHash}` : "[REDACTED]";
}

function scrubTokenForVcr(tok: string): string {
  if (isPaymentCardText(tok) || isLikelyPaymentCard(tok)) return "[REDACTED_PCI]";
  if (isBenignNonSecretIdentifier(tok)) return tok;
  if (isSensitiveSecretValueStrict(tok)) return "[REDACTED]";

  // Preserve benign numeric percentages including trailing punctuation like `20%?`, `(50%?)`, `100%!`
  // BEFORE the `?`/`#` URL branch so `20%?` is never treated as a malformed callback.
  if (VCR_BENIGN_NUMERIC_PCT_RE.test(tok)) {
    return tok;
  }

  // 1. Absolute or rooted URLs
  if (/^https?:\/\//i.test(tok) || tok.startsWith("/")) {
    return redactUrlLikeTokenForVcr(tok, 0);
  }

  // 2. Relative URLs / callbacks with '?' or '#' (including `%` BEFORE `#` like `order%3Ftoken%3DSECRET#note`)
  if (tok.includes("?") || tok.includes("#")) {
    const trimmedTrailingQ = tok.replace(/\?+$/, "");
    const hasUrlOrEncodedSignal =
      tok.includes("%") ||
      tok.includes("=") ||
      tok.includes("/") ||
      /https?:\/\//i.test(tok) ||
      (trimmedTrailingQ.match(/[?#]/g)?.length ?? 0) > 1;
    if (hasUrlOrEncodedSignal) {
      return redactUrlLikeTokenForVcr(tok, 0);
    }
    return tok;
  }

  // 3. Standalone percent-encoded or malformed percent tokens (e.g. `%2Ftoken%2FSAMPLE_TRACE`, `SAMPLE_TRACE%`, `bad%ZZ`)
  if (tok.includes("%")) {
    if (VCR_BENIGN_NUMERIC_PCT_RE.test(tok)) {
      return tok;
    }
    const dec = peelPercentUntilStructural(tok, {
      strictInitial: true,
      stopOnEquals: true,
    });
    if (dec.failed || dec.stillEncoded || hasInlineSecretOrEmail(dec.value)) {
      return "[REDACTED]";
    }
    if (dec.hasUrlStructure) {
      return redactUrlLikeTokenForVcr(dec.value, 0);
    }
    if (dec.hasEquals) {
      if (dec.value.includes("/")) {
        const cleanedP = redactPathPartForVcr(dec.value, 0);
        return cleanedP.redacted ? "[REDACTED]" : cleanedP.value;
      }
      const cleanQ = redactQueryStringRecursive(dec.value, 0);
      return cleanQ || "[REDACTED]";
    }
    if (dec.value.includes("/")) {
      const cleanedP = redactPathPartForVcr(dec.value, 0);
      return cleanedP.redacted ? "[REDACTED]" : cleanedP.value;
    }
    return tok;
  }

  // 4. Relative multi-segment paths (e.g. `token/SAMPLE_TRACE`, `a/token/SAMPLE_TRACE`) without affecting benign `yes/no`
  if (tok.includes("/")) {
    const cleanedP = redactPathPartForVcr(tok, 0);
    return cleanedP.redacted ? "[REDACTED]" : cleanedP.value;
  }

  // 5. Standalone `key=value` tokens containing a sensitive param key (e.g. `token=SECRET`, `a=1&token=SECRET`)
  if (tok.includes("=")) {
    const hasSensitiveKey = tok
      .split("&")
      .some((part) => isSensitiveParamKey((part.split("=")[0] ?? "").trim()));
    if (hasSensitiveKey) {
      const cleanQ = redactQueryStringRecursive(tok, 0);
      return cleanQ || "[REDACTED]";
    }
  }

  return tok;
}

export function scrubStringForVcr(raw: string): string {
  // Unconditionally redact payment cards even if string contains `{{` placeholders
  if (isPaymentCardText(raw) || isLikelyPaymentCard(raw)) return "[REDACTED_PCI]";
  if (isBenignNonSecretIdentifier(raw)) return raw;
  if (isSensitiveSecretValueStrict(raw)) return "[REDACTED]";
  let out = raw.replace(VCR_TOKEN_SPAN_RE, (tok) => scrubTokenForVcr(tok));
  out = out.replace(VCR_EMAIL_RE, "[REDACTED_EMAIL]");
  out = out.replace(VCR_INLINE_TOKEN_RE, "[REDACTED]");
  if (isPaymentCardText(out) || isLikelyPaymentCard(out)) return "[REDACTED_PCI]";
  return out;
}

export function scrubValueForVcr(val: unknown, objDepth = 0): unknown {
  if (objDepth > 10) return "[REDACTED]";
  if (typeof val === "number") {
    return isNumericPaymentCard(val) ? "[REDACTED_PCI]" : val;
  }
  if (typeof val === "string") return scrubStringForVcr(val);
  if (Array.isArray(val)) return val.map((entry) => scrubValueForVcr(entry, objDepth + 1));
  if (val && typeof val === "object") {
    const cleanObj: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (isSensitiveParamKey(k)) continue;
      cleanObj[k] = scrubValueForVcr(v, objDepth + 1);
    }
    return cleanObj;
  }
  return val;
}

export function scrubSensitiveParamsForVcr(params: ParamsMap): ParamsMap {
  const clean: ParamsMap = {};
  for (const [k, v] of Object.entries(params)) {
    if (isSensitiveParamKey(k)) continue;
    if (typeof v === "number") {
      if (isNumericPaymentCard(v)) continue;
      clean[k] = v;
    } else if (typeof v === "string") {
      if (isSensitiveSecretValueStrict(v) || VCR_EMAIL_RE.test(v)) {
        VCR_EMAIL_RE.lastIndex = 0;
        continue;
      }
      VCR_EMAIL_RE.lastIndex = 0;
      clean[k] = scrubStringForVcr(v);
    } else {
      clean[k] = scrubValueForVcr(v, 0) as ParamsMap[string];
    }
  }
  return clean;
}

export function scrubItemsForVcr(items: ExtractedItem[]): ExtractedItem[] {
  return items.map((item) => {
    const clean: ExtractedItem = {};
    for (const [k, v] of Object.entries(item)) {
      if (isSensitiveParamKey(k)) continue;
      if (typeof v === "string") {
        clean[k] = scrubStringForVcr(v);
      } else {
        clean[k] = scrubValueForVcr(v, 0) as ExtractedItem[string];
      }
    }
    return clean;
  });
}

function stableParamsHash(
  params: ParamsMap,
  limit: number,
  actorScope?: string,
): string {
  // Hash FULL parameter map (including sensitive values via one-way SHA-256) so requests
  // differing only in tokens NEVER collide on the same VCR fixture, without ever persisting secrets!
  const sorted = Object.keys(params)
    .sort()
    .map((k) => [k, params[k]]);
  return crypto
    .createHash("sha256")
    .update(JSON.stringify({ params: sorted, limit, actorScope: actorScope ?? "" }))
    .digest("hex")
    .slice(0, 16);
}

export type VcrMode = "off" | "record" | "replay";

export interface VcrFixture {
  recordedAt: string;
  blueprintId: string;
  version: number;
  actionKind: "read" | "write";
  paramsHash: string;
  params?: ParamsMap;
  limit: number;
  managedBy?: "promote" | "snapshot";
  postActionVerified?: boolean;
  checkoutHandoffUrl?: string;
  items: ExtractedItem[];
}

export function resolveVcrMode(override?: VcrMode): VcrMode {
  if (override) return override;
  const env = (process.env.WEBRAIL_MODE ?? "off").toLowerCase().trim();
  if (env === "record" || env === "replay") return env;
  return "off";
}

export class VcrFixtureStore {
  private readonly dir: string;

  constructor(dir?: string) {
    this.dir =
      dir ??
      process.env.WEBRAIL_FIXTURES_DIR ??
      path.resolve(process.cwd(), ".webrail/fixtures");
  }

  /** The default folder lives in the project, so it must not be a link that leads out of it. */
  private assertFixtureDirInsideProject(): void {
    if (this.dir !== path.resolve(process.cwd(), ".webrail/fixtures")) return;
    for (const dir of [path.dirname(this.dir), this.dir]) {
      if (fs.lstatSync(dir, { throwIfNoEntry: false })?.isSymbolicLink()) {
        throw new Error(`SYMLINK_ESCAPE_BLOCKED: Refusing to write fixtures through link "${dir}".`);
      }
    }
  }

  private safeActionId(domain: string, intent: string): string {
    const normDom = normalizeDomain(domain);
    const cleaned = `${normDom}__${intent}`.replace(/[^a-zA-Z0-9._-]/g, "_");
    // Disambiguate non-grammar intents (e.g. whitespace) so "list items" never collides with "list_items"
    if (/[^a-zA-Z0-9._-]/.test(intent)) {
      const intentHash = crypto.createHash("sha256").update(intent).digest("hex").slice(0, 6);
      return `${cleaned}_${intentHash}`;
    }
    return cleaned;
  }

  private filePath(
    domain: string,
    intent: string,
    params: ParamsMap,
    limit: number,
    actorScope?: string,
  ): { fullPath: string; hash: string } {
    const safeId = this.safeActionId(domain, intent);
    const hash = stableParamsHash(params, limit, actorScope);
    return {
      fullPath: path.join(this.dir, `${safeId}__${hash}.json`),
      hash,
    };
  }

  load(
    domain: string,
    intent: string,
    params: ParamsMap,
    limit: number,
    actorScope?: string,
  ): VcrFixture | null {
    const { fullPath } = this.filePath(domain, intent, params, limit, actorScope);
    if (!fs.existsSync(fullPath)) return null;
    try {
      return JSON.parse(fs.readFileSync(fullPath, "utf-8")) as VcrFixture;
    } catch {
      return null;
    }
  }

  listForAction(domain: string, intent: string): VcrFixture[] {
    if (!fs.existsSync(this.dir)) return [];
    const normDom = normalizeDomain(domain);
    const targetBlueprintId = `${normDom}/${intent}`;
    const safePrefix = `${this.safeActionId(domain, intent)}__`;
    const fixtures: VcrFixture[] = [];
    for (const file of fs.readdirSync(this.dir)) {
      if (!file.startsWith(safePrefix) || !file.endsWith(".json")) continue;
      try {
        const parsed = JSON.parse(
          fs.readFileSync(path.join(this.dir, file), "utf-8"),
        ) as VcrFixture;
        if (
          parsed &&
          Array.isArray(parsed.items) &&
          (!parsed.blueprintId || parsed.blueprintId === targetBlueprintId)
        ) {
          fixtures.push(parsed);
        }
      } catch {
        // skip corrupted fixture file
      }
    }
    return fixtures;
  }

  /**
   * Removes obsolete promotion-owned fixtures for `(domain, intent)` (preserving any independently
   * captured `webrail snapshot` fixtures and optionally keeping `keepFilePath`).
   * Strictly verifies `parsed.blueprintId === "${domain}/${intent}"` so prefix-similar
   * actions like `list` and `list__details` NEVER delete each other's fixtures!
   */
  removeManagedForAction(domain: string, intent: string, keepFilePath?: string): number {
    if (!fs.existsSync(this.dir)) return 0;
    const normDom = normalizeDomain(domain);
    const targetBlueprintId = `${normDom}/${intent}`;
    const safePrefix = `${this.safeActionId(domain, intent)}__`;
    const resolvedKeep = keepFilePath ? path.resolve(keepFilePath) : null;
    let removed = 0;
    for (const file of fs.readdirSync(this.dir)) {
      if (!file.startsWith(safePrefix) || !file.endsWith(".json")) continue;
      const fullPath = path.resolve(this.dir, file);
      if (resolvedKeep && fullPath === resolvedKeep) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(fullPath, "utf-8")) as Partial<VcrFixture>;
        if (
          parsed?.managedBy === "promote" &&
          typeof parsed.blueprintId === "string" &&
          parsed.blueprintId === targetBlueprintId
        ) {
          fs.rmSync(fullPath, { force: true });
          removed++;
        }
      } catch {
        // leave unparseable/non-managed fixtures untouched
      }
    }
    return removed;
  }

  save(
    domain: string,
    intent: string,
    params: ParamsMap,
    limit: number,
    fixture: Omit<VcrFixture, "recordedAt" | "paramsHash" | "limit" | "params">,
    actorScope?: string,
  ): string {
    const safeParams = scrubSensitiveParamsForVcr(params);
    const { fullPath, hash } = this.filePath(domain, intent, params, limit, actorScope);
    this.assertFixtureDirInsideProject();
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    // Never steal ownership of a user's manual `webrail snapshot` fixture when saving a promote-managed fixture!
    let effectiveManagedBy = fixture.managedBy;
    if (fixture.managedBy === "promote" && fs.existsSync(fullPath)) {
      try {
        const existing = JSON.parse(fs.readFileSync(fullPath, "utf-8")) as Partial<VcrFixture>;
        if (
          existing &&
          typeof existing === "object" &&
          Array.isArray(existing.items) &&
          existing.managedBy !== "promote"
        ) {
          if (
            existing.items.length > 0 &&
            (existing.version === undefined || existing.version === fixture.version)
          ) {
            return fullPath;
          }
          effectiveManagedBy = existing.managedBy ?? "snapshot";
        }
      } catch {
        // Existing file is unreadable/corrupt; safe to replace
      }
    }
    let cleanCheckoutUrl = fixture.checkoutHandoffUrl;
    if (cleanCheckoutUrl) {
      try {
        cleanCheckoutUrl = sanitizeHandoffUrl(cleanCheckoutUrl);
      } catch {
        cleanCheckoutUrl = undefined;
      }
    }
    const record: VcrFixture = {
      ...fixture,
      ...(effectiveManagedBy !== undefined ? { managedBy: effectiveManagedBy } : {}),
      items: scrubItemsForVcr(fixture.items),
      ...(cleanCheckoutUrl ? { checkoutHandoffUrl: cleanCheckoutUrl } : { checkoutHandoffUrl: undefined }),
      recordedAt: new Date().toISOString(),
      paramsHash: hash,
      params: safeParams,
      limit,
    };
    // Write beside the target and rename: a link planted at the fixture path (for example in a
    // cloned repository) is replaced instead of being followed to a file elsewhere.
    const tmpPath = `${fullPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    try {
      fs.writeFileSync(tmpPath, JSON.stringify(record, null, 2) + "\n", {
        encoding: "utf-8",
        mode: 0o600,
        flag: "wx",
      });
      fs.renameSync(tmpPath, fullPath);
    } catch (err) {
      fs.rmSync(tmpPath, { force: true });
      throw err;
    }
    return fullPath;
  }
}
