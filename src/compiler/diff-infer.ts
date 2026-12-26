import { subjectWords } from "./intent-subject.js";
import crypto from "node:crypto";
import { loadPage } from "../engine/bounded-dom.js";
import { encodeJsonKeySegment, parseLocalePriceNumber } from "../engine/extractor.js";
import {
  detectPlaintextSecretOrCard,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  scrubUrlPathTokens,
  scrubUrlPaymentPci,
  type FieldExtractRule,
  type InputParam,
  type PreFlightStep,
  type SecretParts,
} from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";
import type { DomTextCue, RecordedInferenceContext } from "./learn-types.js";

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
  inferredParamTypes?: Record<string, "string" | "number" | "boolean">;
  /** Exact JSON Pointer paths replaced by 2-sample diff (provenance tracking). */
  inferredBodyJsonPaths?: string[];
  /** Exact per-occurrence form positions (`key\0ordinal`) replaced by 2-sample diff. */
  inferredBodyFormKeys?: string[];
}

export const SAFE_RECORDED_DEFAULT_KEY_RE =
  /^(?:q|query|search|search_?query|search_?term|search_?text|keyword|keywords|term|terms|s|k|kw|category|sort|filter|resource_types|lang|locale)$/i;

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
  const inferredParamTypes: Record<string, "string" | "number" | "boolean"> = {};

  const allocateUniqueParam = (preferred: string, fallbackIndex: number): string => {
    const clean = preferred.replace(/[^a-zA-Z0-9_]/g, "_") || `param${fallbackIndex + 1}`;
    if (!inferredParams.has(clean)) {
      inferredParams.add(clean);
      return clean;
    }
    let n = 2;
    while (inferredParams.has(`${clean}_${n}`)) n++;
    const unique = `${clean}_${n}`;
    inferredParams.add(unique);
    return unique;
  };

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

  // 2) Diff query parameters (mirrored search params carrying the exact same diff pair `(vA, vB)` reuse one parameter!)
  const MIRRORED_SEARCH_DIFF_KEY_RE =
    /^(?:q|query|search|search_?query|search_?term|search_?text|keyword|keywords|term|terms|s|k|kw)$/i;
  const mirroredDiffPairToParam = new Map<string, string>();
  const queryParams: Record<string, string> = {};
  let queryParamIndex = inferredParams.size;
  for (const [k, vA] of urlA.searchParams.entries()) {
    const vB = urlB.searchParams.get(k);
    if (vB !== null && vA !== vB) {
      // Exact case-sensitive diff pair preserves distinct case-sensitive values like `q=US&k=us`
      const pairKey = `${vA.trim()}\0${vB.trim()}`;
      const existingMirrored = MIRRORED_SEARCH_DIFF_KEY_RE.test(k)
        ? mirroredDiffPairToParam.get(pairKey)
        : undefined;
      if (existingMirrored) {
        queryParams[k] = `{{${existingMirrored}}}`;
        continue;
      }
      const rawBase =
        queryParamIndex === 0 ? primaryParamName : k.replace(/[^a-zA-Z0-9_]/g, "_") || `param${queryParamIndex + 1}`;
      const paramName = allocateUniqueParam(rawBase, queryParamIndex);
      queryParamIndex++;
      inferredSampleValues[paramName] = vA;
      inferredOriginalKeys[paramName] = k;
      queryParams[k] = `{{${paramName}}}`;
      if (MIRRORED_SEARCH_DIFF_KEY_RE.test(k)) {
        mirroredDiffPairToParam.set(pairKey, paramName);
      }
    } else {
      queryParams[k] = vA;
    }
  }

  // 3) Diff JSON POST body recursively (if both samples carry JSON)
  let bodyTemplate = sampleA.body;
  const inferredBodyJsonPaths: string[] = [];
  const inferredBodyFormKeys: string[] = [];
  if (sampleA.body && sampleB.body) {
    try {
      const objA = JSON.parse(sampleA.body) as unknown;
      const objB = JSON.parse(sampleB.body) as unknown;
      let bodyDiffIdx = inferredParams.size;
      const rawJsonNonce = crypto.randomBytes(10).toString("hex");
      const rawJsonPrefix = `__WR_RAW_JSON_${rawJsonNonce}__`;
      const rawJsonSuffix = "__END__";
      const escapeJsonPtrSeg = (seg: string): string => seg.replace(/~/g, "~0").replace(/\//g, "~1");

      // Reuse the unified `mirroredDiffPairToParam` map across URL query AND JSON body so
      // cross-location mirrors (`POST /s?q=boots` + `{"q":"boots","search_text":"boots"}`)
      // bind to ONE unified parameter.
      const diffNode = (a: unknown, b: unknown, keyHint: string, jsonPath: string): unknown => {
        if (
          (typeof a === "string" || typeof a === "number" || typeof a === "boolean") &&
          typeof b === typeof a &&
          a !== b
        ) {
          inferredBodyJsonPaths.push(jsonPath);
          if (typeof a === "string" && typeof b === "string" && MIRRORED_SEARCH_DIFF_KEY_RE.test(keyHint)) {
            const pairKey = `${a.trim()}\0${b.trim()}`;
            const existingMirrored = mirroredDiffPairToParam.get(pairKey);
            if (existingMirrored) {
              return `{{${existingMirrored}}}`;
            }
            const rawBase =
              bodyDiffIdx === 0
                ? primaryParamName
                : keyHint.replace(/[^a-zA-Z0-9_]/g, "_") || `param${bodyDiffIdx + 1}`;
            const pName = allocateUniqueParam(rawBase, bodyDiffIdx);
            bodyDiffIdx++;
            inferredSampleValues[pName] = a;
            inferredOriginalKeys[pName] = keyHint || "body";
            inferredParamTypes[pName] = "string";
            mirroredDiffPairToParam.set(pairKey, pName);
            return `{{${pName}}}`;
          }
          const rawBase =
            bodyDiffIdx === 0
              ? primaryParamName
              : keyHint.replace(/[^a-zA-Z0-9_]/g, "_") || `param${bodyDiffIdx + 1}`;
          const pName = allocateUniqueParam(rawBase, bodyDiffIdx);
          bodyDiffIdx++;
          inferredSampleValues[pName] = String(a);
          inferredOriginalKeys[pName] = keyHint || "body";
          inferredParamTypes[pName] =
            typeof a === "number" ? "number" : typeof a === "boolean" ? "boolean" : "string";
          if (typeof a === "number" || typeof a === "boolean") {
            return `${rawJsonPrefix}${pName}${rawJsonSuffix}`;
          }
          return `{{${pName}}}`;
        }
        if (Array.isArray(a) && Array.isArray(b)) {
          return a.map((item, idx) =>
            idx < b.length ? diffNode(item, b[idx], keyHint, `${jsonPath}/${idx}`) : item,
          );
        }
        if (a && b && typeof a === "object" && typeof b === "object") {
          const out: Record<string, unknown> = {};
          const recA = a as Record<string, unknown>;
          const recB = b as Record<string, unknown>;
          for (const [k, val] of Object.entries(recA)) {
            out[k] = k in recB ? diffNode(val, recB[k], k, `${jsonPath}/${escapeJsonPtrSeg(k)}`) : val;
          }
          return out;
        }
        return a;
      };

      const templated = diffNode(objA, objB, "", "");
      bodyTemplate = JSON.stringify(templated).replace(
        new RegExp(`"${rawJsonPrefix}([a-zA-Z0-9_]+)${rawJsonSuffix}"`, "g"),
        "{{json:$1}}",
      );
    } catch {
      // Fallback: diff application/x-www-form-urlencoded POST bodies (e.g. legacy ASP.NET/PHP/JSP forms)
      const looksFormA = sampleA.body.includes("=") && !sampleA.body.trimStart().startsWith("<");
      const looksFormB = sampleB.body.includes("=") && !sampleB.body.trimStart().startsWith("<");
      if (looksFormA && looksFormB) {
        try {
          const spA = new URLSearchParams(sampleA.body);
          const spB = new URLSearchParams(sampleB.body);
          const entriesA = Array.from(spA.entries());
          const entriesB = Array.from(spB.entries());
          // Index sampleB values by key occurrence ordinal so repeated keys (`tags=R%26D&tags=Second`)
          // compare occurrence-for-occurrence and record exact `(key, ordinal)` provenance.
          const bByKey = new Map<string, string[]>();
          for (const [bk, bv] of entriesB) {
            const list = bByKey.get(bk);
            if (list) list.push(bv);
            else bByKey.set(bk, [bv]);
          }
          if (entriesA.length > 0) {
            let formDiffIdx = inferredParams.size;
            const outParts: string[] = [];
            const keyOccCount = new Map<string, number>();
            for (const [k, vA] of entriesA) {
              const occ = keyOccCount.get(k) ?? 0;
              keyOccCount.set(k, occ + 1);
              const bVals = bByKey.get(k);
              const vB = bVals && occ < bVals.length ? bVals[occ]! : null;
              if (vB !== null && vA !== vB) {
                inferredBodyFormKeys.push(`${k}\0${occ}`);
                const pairKey = `${vA.trim()}\0${vB.trim()}`;
                const existingMirrored = MIRRORED_SEARCH_DIFF_KEY_RE.test(k)
                  ? mirroredDiffPairToParam.get(pairKey)
                  : undefined;
                if (existingMirrored) {
                  outParts.push(`${encodeURIComponent(k)}={{${existingMirrored}}}`);
                  continue;
                }
                const rawBase =
                  formDiffIdx === 0
                    ? primaryParamName
                    : k.replace(/[^a-zA-Z0-9_]/g, "_") || `param${formDiffIdx + 1}`;
                const pName = allocateUniqueParam(rawBase, formDiffIdx);
                formDiffIdx++;
                inferredSampleValues[pName] = vA;
                inferredOriginalKeys[pName] = k;
                outParts.push(`${encodeURIComponent(k)}={{${pName}}}`);
                if (MIRRORED_SEARCH_DIFF_KEY_RE.test(k)) {
                  mirroredDiffPairToParam.set(pairKey, pName);
                }
              } else {
                outParts.push(`${encodeURIComponent(k)}=${encodeURIComponent(vA)}`);
              }
            }
            if (inferredParams.size > 0) {
              bodyTemplate = outParts.join("&");
            }
          }
        } catch {
          // Keep sampleA verbatim
        }
      }
    }
  }

  return {
    urlTemplate,
    queryParams,
    ...(bodyTemplate !== undefined ? { bodyTemplate } : {}),
    inferredParams: Array.from(inferredParams),
    inferredSampleValues,
    inferredOriginalKeys,
    ...(Object.keys(inferredParamTypes).length > 0 ? { inferredParamTypes } : {}),
    ...(inferredBodyJsonPaths.length > 0 ? { inferredBodyJsonPaths } : {}),
    ...(inferredBodyFormKeys.length > 0 ? { inferredBodyFormKeys } : {}),
  };
}

const SINGLE_POST_WRITE_CONTENT_KEY_RE =
  /^(?:names?|titles?|texts?|bod(?:y|ies)|notes?|contents?|descriptions?|messages?|summar(?:y|ies)|comments?|labels?|subjects?|values?|inputs?|items?|entries|tags?|lines?|paragraphs?|reasons?|details?|feedback|prompts?|captions?|memos?|remarks?|emails?|phones?|addresses?|urls?|links?|slugs?|handles?|bio|about|headlines?|subtitles?|answers?|questions?|repl(?:y|ies)|reviews?|posts?|articles?|tasks?|todos?|goals?|issues?|tickets?|reply_?text|comment_?text|note_?text|body_?text)$/i;

const WRITE_SCALAR_CONTENT_KEY_RE =
  /^(?:val|value|values|amount|qty|quantity|count|score|rating|price|budget|total|percent|percentage|weight|height|width|age|duration|limit|size|priority|rank|order|index|page|offset|enabled|disabled|active|public|private|published|draft|checked|done|completed|approved|archived|pinned|starred|subscribed|muted|locked|hidden|visible|flag|status|opt_?in|accepted|agreed|confirmed)$/i;

const WRITE_ENTITY_ID_KEY_RE = /^(?:id|[a-z0-9_]+_id|[a-z][a-zA-Z0-9]*Id|uuid|guid|sku)$/;

const MIRRORED_SEARCH_FIELD_KEY_RE =
  /^(?:q|query|search|search_?query|search_?term|search_?text|keyword|keywords|term|terms|s|k|kw)$/i;

function looksLikeSinglePostPiiValue(val: string): boolean {
  const t = val.trim();
  return (
    t.includes("@") ||
    /^\d{4,}$/.test(t) ||
    /\d{3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}/.test(t) ||
    /^\+?\d[\d\s().-]{6,}\d$/.test(t) ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(t)
  );
}

/**
 * Tells whether a value of a request is what somebody entered. A short one, such as "1", also stands for other
 * things, so it counts only where it stands once.
 */
export function enteredIn(entered: ReadonlySet<string>, request: string): (value: string | number) => boolean {
  const flat = (v: string | number) => String(v).replace(/\s+/g, " ").trim();
  const known = new Set([...entered].map(flat).filter(Boolean));
  const standsOnce = new Map<string, boolean>();
  return (value) => {
    const v = flat(value);
    if (!known.has(v)) return false;
    if (v.length > 2) return true;
    if (!standsOnce.has(v)) {
      const word = new RegExp(`(?<![\\w.])${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w.])`);
      standsOnce.set(v, request.split(word).length === 2);
    }
    return standsOnce.get(v)!;
  };
}

export interface GeneralizeRecordedBodyOptions {
  bodyTemplate: string;
  isWriteCandidate: boolean;
  requestContentType?: string;
  inputs: Record<string, InputParam>;
  /** Exact JSON Pointer paths generated by 2-sample diff (provenance). */
  compilerTemplatedJsonPaths?: ReadonlySet<string>;
  /** Exact parameter names whose `{{json:param}}` placeholders came from 2-sample diff. */
  compilerTypedJsonParamNames?: ReadonlySet<string>;
  /** Exact whole-string placeholders generated by chain-compiler or CSRF preflight. */
  compilerExactBodyPlaceholders?: ReadonlySet<string>;
  /** Exact form keys already substituted by 2-sample diff or chain-compiler. */
  compilerTemplatedFormKeys?: ReadonlySet<string>;
  /** Shared case-sensitive exact-value mirror map across URL + body. */
  sharedSearchValToParam?: Map<string, string>;
  /** Allow parameterizing single-sample entity ID fields (`articleId`, `productId`) when no sibling proved them constant. */
  allowWriteIdParams?: boolean;
  /** Optional typed search values from interactive HTML capture. */
  typedSearchValues?: readonly string[];
  /** Everything that was typed or chosen on the page. It is what the next run gives anew, whatever the field is called. */
  enteredValues?: ReadonlySet<string>;
  /** What went into password fields. It is left as it is here, and `scrubBlueprintCredentials` makes the input. */
  secrets?: SecretParts;
  /** Optional runtime verify param map populated for HTML read forms. */
  runtimeVerifyParams?: Record<string, string>;
}

export interface GeneralizeRecordedBodyResult {
  bodyTemplate: string;
  detectedEncoding: "json" | "form" | "unknown";
  inlineScrubbedCount: number;
  writeFailed: boolean;
  failureReason?: string;
}

/**
 * Shared provenance-safe request body generalizer used by BOTH JSON API recording (`recorder.ts`)
 * and HTML-response POST inference (`html-infer.ts`).
 */
export function generalizeRecordedRequestBody(
  opts: GeneralizeRecordedBodyOptions,
): GeneralizeRecordedBodyResult {
  const {
    bodyTemplate,
    isWriteCandidate,
    inputs,
    compilerTemplatedJsonPaths = new Set<string>(),
    compilerTypedJsonParamNames = new Set<string>(),
    compilerExactBodyPlaceholders = new Set<string>(),
    compilerTemplatedFormKeys = new Set<string>(),
    sharedSearchValToParam = new Map<string, string>(),
    typedSearchValues = [],
    enteredValues = new Set<string>(),
    secrets,
    runtimeVerifyParams,
    allowWriteIdParams = false,
  } = opts;
  const isEntered = enteredIn(enteredValues, bodyTemplate);
  const rawCt = (opts.requestContentType ?? "").trim().toLowerCase();
  const explicitJsonCt = rawCt.includes("application/json") || rawCt.includes("+json");
  const explicitFormCt = rawCt.includes("application/x-www-form-urlencoded");
  const explicitUnsupportedCt =
    Boolean(rawCt) && !explicitJsonCt && !explicitFormCt;
  if (explicitUnsupportedCt) {
    return {
      bodyTemplate,
      detectedEncoding: "unknown",
      inlineScrubbedCount: 0,
      writeFailed: isWriteCandidate,
      ...(isWriteCandidate
        ? { failureReason: `Unsupported write request content-type (${rawCt}).` }
        : {}),
    };
  }

  let inlineScrubbedCount = 0;
  const phNonce = crypto.randomBytes(12).toString("hex");
  const typedSentinelPrefix = `__WR_TJSON_${phNonce}__`;
  const rawPhSentinelPrefix = `__WR_RPH_${phNonce}__`;
  const typedSentinelSuffix = "__END__";
  const escapeJsonPtrSeg = (seg: string): string => seg.replace(/~/g, "~0").replace(/\//g, "~1");

  const allocateParamName = (rawKey: string, preferQuery = false): string => {
    if (preferQuery && !inputs.query) return "query";
    const base = rawKey.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "param";
    if (!inputs[base]) return base;
    let n = 2;
    while (inputs[`${base}_${n}`]) n++;
    return `${base}_${n}`;
  };

  // Try JSON path unless caller explicitly declared form-urlencoded
  if (!explicitFormCt) {
    // Only quote unquoted `{{json:param}}` / `{{stepN_...}}` placeholders OUTSIDE JSON strings whose
    // provenance came from compiler diff/chain synthesis (never user literal prose).
    const parseableJsonBody =
      compilerTypedJsonParamNames.size > 0 || compilerExactBodyPlaceholders.size > 0
        ? bodyTemplate.replace(
            /"(?:\\.|[^"\\])*"|\{\{(json:)?([a-zA-Z0-9_]+)\}\}/g,
            (m, isJsonPrefix, pName) => {
              if (!pName) return m;
              if (isJsonPrefix && compilerTypedJsonParamNames.has(pName)) {
                return `"${typedSentinelPrefix}${pName}${typedSentinelSuffix}"`;
              }
              if (!isJsonPrefix && compilerExactBodyPlaceholders.has(m)) {
                return `"${rawPhSentinelPrefix}${pName}${typedSentinelSuffix}"`;
              }
              return m;
            },
          )
        : bodyTemplate;
    let parsedOk = false;
    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(parseableJsonBody) as unknown;
      parsedOk = true;
    } catch {
      parsedOk = false;
    }

    if (parsedOk) {
      const MAX_WRITE_GENERALIZE_DEPTH = 20;
      const MAX_WRITE_GENERALIZE_NODES = 10_000;
      let generalizeNodeCount = 0;
      let writeGeneralizationFailed = false;
      let writeFailReason =
        "Recorded write JSON payload exceeded safe nesting/node generalization budget (depth > 20); refused to compile literal write body.";

      const isCompilerGeneratedLeaf = (val: unknown, jsonPath: string): boolean => {
        if (compilerTemplatedJsonPaths.has(jsonPath)) return true;
        if (typeof val === "string") {
          if (
            (val.startsWith(typedSentinelPrefix) || val.startsWith(rawPhSentinelPrefix)) &&
            val.endsWith(typedSentinelSuffix)
          ) {
            return true;
          }
          if (compilerExactBodyPlaceholders.has(val)) return true;
        }
        return false;
      };

      const generalizeJsonNode = (
        node: unknown,
        depth: number,
        parentKey: string | undefined,
        jsonPath: string,
      ): unknown => {
        if (depth > MAX_WRITE_GENERALIZE_DEPTH || generalizeNodeCount >= MAX_WRITE_GENERALIZE_NODES) {
          if (isWriteCandidate) {
            writeGeneralizationFailed = true;
          }
          return node;
        }
        if (isCompilerGeneratedLeaf(node, jsonPath)) {
          return node;
        }

        // Handle root JSON primitives (`"Article title"`, `42`, `true`) cleanly
        if (depth === 0 && (node === null || typeof node !== "object")) {
          if (typeof node === "string" && node.length > 0 && !secrets?.isSecret("", node)) {
            if (isPaymentCardText(node)) {
              inlineScrubbedCount++;
              const pName = allocateParamName("content");
              inputs[pName] = { type: "string", required: true };
              return `{{${pName}}}`;
            }
            if (isWriteCandidate) {
              if (node.length > 600_000) {
                writeGeneralizationFailed = true;
                writeFailReason = "Recorded write JSON string exceeded 600KB generalization budget.";
                return node;
              }
              const pName = allocateParamName("content");
              inputs[pName] = { type: "string", required: true };
              return `{{${pName}}}`;
            }
          } else if (
            isWriteCandidate &&
            ((typeof node === "number" && Number.isFinite(node)) || typeof node === "boolean")
          ) {
            const pName = allocateParamName("value");
            const scalarType: "number" | "boolean" = typeof node === "number" ? "number" : "boolean";
            inputs[pName] = { type: scalarType, required: true };
            return `${typedSentinelPrefix}${pName}${typedSentinelSuffix}`;
          }
          return node;
        }

        if (!node || typeof node !== "object") return node;
        generalizeNodeCount++;

        if (Array.isArray(node)) {
          const effectiveKey = parentKey ?? "item";
          const isWriteArrayContext =
            isWriteCandidate &&
            (!parentKey ||
              SINGLE_POST_WRITE_CONTENT_KEY_RE.test(parentKey) ||
              WRITE_SCALAR_CONTENT_KEY_RE.test(parentKey));
          const isSearchOrWriteContext =
            (parentKey ? SAFE_RECORDED_DEFAULT_KEY_RE.test(parentKey) : false) ||
            isWriteArrayContext;
          const maxArrElLen = isWriteArrayContext ? 600_000 : 200;
          for (let idx = 0; idx < node.length; idx++) {
            const el = node[idx];
            const elPath = `${jsonPath}/${idx}`;
            if (isCompilerGeneratedLeaf(el, elPath)) {
              continue;
            }
            if (typeof el === "string" && secrets?.isSecret(effectiveKey, el)) continue;
            if (typeof el === "string" && isPaymentCardText(el)) {
              inlineScrubbedCount++;
              const pName = allocateParamName(effectiveKey);
              node[idx] = `{{${pName}}}`;
              inputs[pName] = { type: "string", required: true };
              continue;
            }
            if (el && typeof el === "object") {
              node[idx] = generalizeJsonNode(el, depth + 1, parentKey, elPath);
            } else if (typeof el === "string" && el.length > 0) {
              if (el.length > maxArrElLen) {
                if (isWriteArrayContext) {
                  writeGeneralizationFailed = true;
                  writeFailReason = "Recorded write array element exceeded generalization length budget.";
                }
                continue;
              }
              const resolved = resolveSafeRecordedDefault({
                paramName: effectiveKey,
                origKey: effectiveKey,
                sampleVal: el,
                recordedVal: el,
              });
              const isSecretOrPii = resolved.isSecret || looksLikeSinglePostPiiValue(el);
              if (isSecretOrPii) {
                inlineScrubbedCount++;
                const pName = allocateParamName(effectiveKey);
                node[idx] = `{{${pName}}}`;
                inputs[pName] = { type: "string", required: true };
              } else if (isSearchOrWriteContext || isEntered(el)) {
                const pName = allocateParamName(effectiveKey);
                node[idx] = `{{${pName}}}`;
                inputs[pName] = {
                  type: "string",
                  required: true,
                  ...(!isWriteCandidate && resolved.defaultValue !== undefined
                    ? { default: resolved.defaultValue }
                    : {}),
                };
              }
            } else if (
              isWriteArrayContext &&
              ((typeof el === "number" && Number.isFinite(el)) || typeof el === "boolean")
            ) {
              const pName = allocateParamName(effectiveKey);
              const elType: "number" | "boolean" = typeof el === "number" ? "number" : "boolean";
              node[idx] = `${typedSentinelPrefix}${pName}${typedSentinelSuffix}`;
              inputs[pName] = { type: elType, required: true };
            }
          }
          return node;
        }

        const obj = node as Record<string, unknown>;
        const scalarInput = (k: string, v: string | number | boolean): unknown => {
          const pName = allocateParamName(k);
          const type = typeof v === "number" ? "number" : typeof v === "boolean" ? "boolean" : "string";
          inputs[pName] = { type, required: true, ...(!isWriteCandidate && type === "string" && isSafeRecordedDefaultValue(String(v)) ? { default: v } : {}) };
          if (runtimeVerifyParams && !isWriteCandidate) runtimeVerifyParams[pName] = String(v);
          return type === "string" ? `{{${pName}}}` : `${typedSentinelPrefix}${pName}${typedSentinelSuffix}`;
        };
        for (const [k, v] of Object.entries(obj)) {
          const childPath = `${jsonPath}/${escapeJsonPtrSeg(k)}`;
          if (
            isPaymentPciParamKey(k) ||
            (typeof v === "string" && isPaymentCardText(v))
          ) {
            inlineScrubbedCount++;
            delete obj[k];
            continue;
          }
          if (isCompilerGeneratedLeaf(v, childPath)) {
            continue;
          }
          if ((typeof v === "string" || typeof v === "number") && secrets?.isSecret(k, String(v))) continue;
          if (v && typeof v === "object") {
            obj[k] = generalizeJsonNode(v, depth + 1, k, childPath);
            continue;
          }
          if (
            typeof v === "number" && Number.isFinite(v) && isEntered(v) && !MIRRORED_SEARCH_FIELD_KEY_RE.test(k)
          ) {
            obj[k] = scalarInput(k, v);
            continue;
          }
          if (
            isWriteCandidate &&
            ((typeof v === "number" && Number.isFinite(v)) || typeof v === "boolean")
          ) {
            if (
              SINGLE_POST_WRITE_CONTENT_KEY_RE.test(k) ||
              WRITE_SCALAR_CONTENT_KEY_RE.test(k) ||
              (allowWriteIdParams && WRITE_ENTITY_ID_KEY_RE.test(k))
            ) {
              const pName = allocateParamName(k);
              const valType: "number" | "boolean" = typeof v === "number" ? "number" : "boolean";
              obj[k] = `${typedSentinelPrefix}${pName}${typedSentinelSuffix}`;
              inputs[pName] = { type: valType, required: true };
            }
            continue;
          }
          if (typeof v !== "string" || v.length === 0) {
            continue;
          }
          // Apply write-scalar key classification to string-valued JSON fields too (e.g. decimal strings
          // `{"amount":"12.50","quantity":"2"}`) while preserving string representation.
          const isWriteContentField =
            isWriteCandidate &&
            (SINGLE_POST_WRITE_CONTENT_KEY_RE.test(k) ||
              WRITE_SCALAR_CONTENT_KEY_RE.test(k) ||
              (allowWriteIdParams && WRITE_ENTITY_ID_KEY_RE.test(k)));
          const maxFieldLen = isWriteContentField ? 600_000 : 200;
          if (v.length > maxFieldLen) {
            if (isWriteContentField) {
              writeGeneralizationFailed = true;
              writeFailReason = "Recorded write string field exceeded 600KB generalization budget.";
            }
            continue;
          }
          const isGraphQlDoc =
            /^(?:query|mutation|subscription|graphql)$/i.test(k) && /\{[\s\S]*\}/.test(v);
          const resolved = resolveSafeRecordedDefault({
            paramName: k,
            origKey: k,
            sampleVal: v,
            recordedVal: v,
          });
          const isSecretOrPii = resolved.isSecret || looksLikeSinglePostPiiValue(v);
          const isMirroredSearchKey = !isGraphQlDoc && MIRRORED_SEARCH_FIELD_KEY_RE.test(k);
          const exactVal = v.trim();
          // Resolve exact mirrored search values (including numeric search IDs like `12345`) BEFORE
          // allocating separate sensitive-looking numeric inputs, keeping numeric verification values
          // strictly in memory (never persisted as defaults).
          if (isMirroredSearchKey && !resolved.isSecret) {
            const existingMirrored = sharedSearchValToParam.get(exactVal);
            if (existingMirrored) {
              obj[k] = `{{${existingMirrored}}}`;
              if (runtimeVerifyParams && !isWriteCandidate && !(existingMirrored in runtimeVerifyParams)) {
                runtimeVerifyParams[existingMirrored] = v;
              }
              continue;
            }
            const pName = allocateParamName(k, true);
            sharedSearchValToParam.set(exactVal, pName);
            obj[k] = `{{${pName}}}`;
            if (isSecretOrPii) inlineScrubbedCount++;
            inputs[pName] = {
              type: "string",
              required: true,
              ...(!isWriteCandidate && !isSecretOrPii && resolved.defaultValue !== undefined
                ? { default: resolved.defaultValue }
                : {}),
            };
            if (runtimeVerifyParams && !isWriteCandidate) runtimeVerifyParams[pName] = v;
            continue;
          }
          if (isSecretOrPii) {
            inlineScrubbedCount++;
            const pName = allocateParamName(k);
            obj[k] = `{{${pName}}}`;
            inputs[pName] = { type: "string", required: true };
            continue;
          }
          if (!isGraphQlDoc && (SAFE_RECORDED_DEFAULT_KEY_RE.test(k) || isWriteContentField || isEntered(v))) {
            const pName = allocateParamName(k);
            obj[k] = `{{${pName}}}`;
            inputs[pName] = {
              type: "string",
              required: true,
              ...(!isWriteCandidate && resolved.defaultValue !== undefined
                ? { default: resolved.defaultValue }
                : {}),
            };
            if (runtimeVerifyParams && !isWriteCandidate) runtimeVerifyParams[pName] = v;
          }
        }
        return obj;
      };

      const transformed = generalizeJsonNode(parsedBody, 0, undefined, "");
      if (isWriteCandidate && writeGeneralizationFailed) {
        return {
          bodyTemplate,
          detectedEncoding: "json",
          inlineScrubbedCount,
          writeFailed: true,
          failureReason: writeFailReason,
        };
      }
      const serialized = JSON.stringify(transformed)
        .replace(
          new RegExp(`"${typedSentinelPrefix}([a-zA-Z0-9_]+)${typedSentinelSuffix}"`, "g"),
          "{{json:$1}}",
        )
        .replace(
          new RegExp(`"${rawPhSentinelPrefix}([a-zA-Z0-9_]+)${typedSentinelSuffix}"`, "g"),
          "{{$1}}",
        );
      return {
        bodyTemplate: serialized,
        detectedEncoding: "json",
        inlineScrubbedCount,
        writeFailed: false,
      };
    } else if (explicitJsonCt && isWriteCandidate) {
      return {
        bodyTemplate,
        detectedEncoding: "json",
        inlineScrubbedCount: 0,
        writeFailed: true,
        failureReason: "Recorded application/json write body could not be parsed cleanly.",
      };
    }
  }

  // Form-urlencoded path (`application/x-www-form-urlencoded` or `k=v` body)
  const looksFormUrlEncoded =
    explicitFormCt ||
    (bodyTemplate.includes("=") &&
      !bodyTemplate.trimStart().startsWith("{") &&
      !bodyTemplate.trimStart().startsWith("[") &&
      !bodyTemplate.trimStart().startsWith("<"));
  if (looksFormUrlEncoded) {
    try {
      const sp = new URLSearchParams(bodyTemplate);
      const entries = Array.from(sp.entries());
      if (entries.length > 0) {
        const outParts: string[] = [];
        const formKeyOccCount = new Map<string, number>();
        for (const [k, v] of entries) {
          const occ = formKeyOccCount.get(k) ?? 0;
          formKeyOccCount.set(k, occ + 1);
          if (isPaymentPciParamKey(k) || isPaymentCardText(v)) {
            inlineScrubbedCount++;
            continue;
          }
          // Match exact per-occurrence provenance (`k\0occ`) so repeated keys (`tags=R%26D&tags={{query}}`)
          // NEVER treat a literal occurrence as an unencoded placeholder.
          if (
            compilerTemplatedFormKeys.has(`${k}\0${occ}`) ||
            compilerExactBodyPlaceholders.has(v)
          ) {
            outParts.push(`${encodeURIComponent(k)}=${v}`);
            continue;
          }
          if (secrets?.isSecret(k, v)) {
            outParts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
            continue;
          }
          const trimmedVal = v.trim();
          const isTypedMatch =
            trimmedVal.length > 0 && typedSearchValues.includes(trimmedVal);
          const isMirroredSearchKey = MIRRORED_SEARCH_FIELD_KEY_RE.test(k);
          // What is typed into a form that sends something is no search: it keeps the name of its field.
          const isSearched = isMirroredSearchKey || (isTypedMatch && !isWriteCandidate);
          const isFilterOrSearchKey =
            isTypedMatch || isMirroredSearchKey || SAFE_RECORDED_DEFAULT_KEY_RE.test(k);
          const isWriteContentKey =
            isEntered(v) ||
            isWriteCandidate &&
            (SINGLE_POST_WRITE_CONTENT_KEY_RE.test(k) ||
              WRITE_SCALAR_CONTENT_KEY_RE.test(k) ||
              (allowWriteIdParams && WRITE_ENTITY_ID_KEY_RE.test(k)));
          const resolved = resolveSafeRecordedDefault({
            paramName: k,
            origKey: k,
            sampleVal: v,
            recordedVal: v,
          });
          const isSecretOrPii = resolved.isSecret || looksLikeSinglePostPiiValue(v);
          // Resolve exact mirrored numeric/search values BEFORE separate PII allocation
          if (isSecretOrPii) {
            inlineScrubbedCount++;
            if ((isTypedMatch || isMirroredSearchKey) && !resolved.isSecret) {
              const existingMirrored = sharedSearchValToParam.get(trimmedVal);
              if (existingMirrored) {
                outParts.push(`${encodeURIComponent(k)}={{${existingMirrored}}}`);
                if (runtimeVerifyParams && !isWriteCandidate && !(existingMirrored in runtimeVerifyParams)) {
                  runtimeVerifyParams[existingMirrored] = v;
                }
                continue;
              }
              const pName = allocateParamName(k, isSearched);
              outParts.push(`${encodeURIComponent(k)}={{${pName}}}`);
              inputs[pName] = { type: "string", required: true };
              sharedSearchValToParam.set(trimmedVal, pName);
              if (runtimeVerifyParams && !isWriteCandidate) {
                runtimeVerifyParams[pName] = v;
              }
              continue;
            }
            const pName = allocateParamName(k, false);
            outParts.push(`${encodeURIComponent(k)}={{${pName}}}`);
            inputs[pName] = { type: "string", required: true };
            continue;
          }
          const maxFormValLen = isWriteContentKey ? 600_000 : 200;
          if (v.length > maxFormValLen && isWriteContentKey) {
            return {
              bodyTemplate,
              detectedEncoding: "form",
              inlineScrubbedCount,
              writeFailed: true,
              failureReason:
                "Recorded form write payload exceeded safe generalization length budget; refused to compile literal write body.",
            };
          }
          if (v.length > 0 && v.length <= maxFormValLen && (isFilterOrSearchKey || isWriteContentKey)) {
            const exactVal = trimmedVal;
            if ((isMirroredSearchKey || isTypedMatch) && sharedSearchValToParam.has(exactVal)) {
              const sharedName = sharedSearchValToParam.get(exactVal)!;
              outParts.push(`${encodeURIComponent(k)}={{${sharedName}}}`);
              continue;
            }
            const pName = allocateParamName(k, isSearched);
            outParts.push(`${encodeURIComponent(k)}={{${pName}}}`);
            inputs[pName] = {
              type: "string",
              required: true,
              ...(!isWriteCandidate && resolved.defaultValue !== undefined
                ? { default: resolved.defaultValue }
                : {}),
            };
            if (isMirroredSearchKey || isTypedMatch) {
              sharedSearchValToParam.set(exactVal, pName);
            }
            if (runtimeVerifyParams && !isWriteCandidate) {
              runtimeVerifyParams[pName] = v;
            }
          } else {
            outParts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
          }
        }
        return {
          bodyTemplate: outParts.join("&"),
          detectedEncoding: "form",
          inlineScrubbedCount,
          writeFailed: false,
        };
      }
    } catch {
      if (isWriteCandidate) {
        return {
          bodyTemplate,
          detectedEncoding: "form",
          inlineScrubbedCount,
          writeFailed: true,
          failureReason: "Recorded form write body could not be generalized cleanly.",
        };
      }
    }
  }

  return {
    bodyTemplate,
    detectedEncoding: "unknown",
    inlineScrubbedCount,
    writeFailed: isWriteCandidate && bodyTemplate.trim().length > 0,
    ...(isWriteCandidate && bodyTemplate.trim().length > 0
      ? { failureReason: "Unsupported write request body format; refused to compile literal body." }
      : {}),
  };
}

const CANONICAL_FIELD_ALIASES: Record<
  string,
  { canonical: string; transform: FieldExtractRule["transform"]; priority: number }
> = {
  title: { canonical: "title", transform: "trim", priority: 11 },
  headline: { canonical: "title", transform: "trim", priority: 10 },
  product_name: { canonical: "title", transform: "trim", priority: 9 },
  producttitle: { canonical: "title", transform: "trim", priority: 9 },
  itemtitle: { canonical: "title", transform: "trim", priority: 9 },
  name: { canonical: "title", transform: "trim", priority: 8 },
  subject: { canonical: "title", transform: "trim", priority: 6 },
  task: { canonical: "title", transform: "trim", priority: 6 },
  label: { canonical: "title", transform: "trim", priority: 4 },
  text: { canonical: "title", transform: "trim", priority: 3 },
  content: { canonical: "title", transform: "trim", priority: 3 },
  message: { canonical: "title", transform: "trim", priority: 1 },
  price: { canonical: "price", transform: "price", priority: 10 },
  sale_price: { canonical: "price", transform: "price", priority: 9 },
  amount: { canonical: "price", transform: "price", priority: 7 },
  cost: { canonical: "price", transform: "price", priority: 6 },
  url: { canonical: "url", transform: "url", priority: 10 },
  permalink: { canonical: "url", transform: "url", priority: 9 },
  link: { canonical: "url", transform: "url", priority: 8 },
  href: { canonical: "url", transform: "url", priority: 7 },
  available: { canonical: "available", transform: "boolean", priority: 10 },
  in_stock: { canonical: "available", transform: "boolean", priority: 9 },
  instock: { canonical: "available", transform: "boolean", priority: 9 },
  vendor: { canonical: "vendor", transform: "trim", priority: 10 },
  brand: { canonical: "vendor", transform: "trim", priority: 9 },
  location: { canonical: "location", transform: "trim", priority: 10 },
  department: { canonical: "department", transform: "trim", priority: 10 },
  description: { canonical: "summary", transform: "trim", priority: 11 },
  summary: { canonical: "summary", transform: "trim", priority: 10 },
  excerpt: { canonical: "summary", transform: "trim", priority: 9 },
  snippet: { canonical: "summary", transform: "trim", priority: 9 },
  synopsis: { canonical: "summary", transform: "trim", priority: 9 },
  short_description: { canonical: "summary", transform: "trim", priority: 8 },
  subtitle: { canonical: "summary", transform: "trim", priority: 8 },
  lead: { canonical: "summary", transform: "trim", priority: 8 },
  standfirst: { canonical: "summary", transform: "trim", priority: 8 },
  tagline: { canonical: "summary", transform: "trim", priority: 7 },
  plot: { canonical: "summary", transform: "trim", priority: 7 },
  desc: { canonical: "summary", transform: "trim", priority: 6 },
  body: { canonical: "summary", transform: "trim", priority: 4 },
  status: { canonical: "status", transform: "trim", priority: 10 },
  state: { canonical: "status", transform: "trim", priority: 7 },
  published_at: { canonical: "publishedAt", transform: "trim", priority: 11 },
  publishedat: { canonical: "publishedAt", transform: "trim", priority: 10 },
  publish_date: { canonical: "publishedAt", transform: "trim", priority: 9 },
  pub_date: { canonical: "publishedAt", transform: "trim", priority: 9 },
  post_date: { canonical: "publishedAt", transform: "trim", priority: 8 },
  release_date: { canonical: "publishedAt", transform: "trim", priority: 8 },
  date: { canonical: "publishedAt", transform: "trim", priority: 6 },
  created_at: { canonical: "publishedAt", transform: "trim", priority: 4 },
  createdat: { canonical: "publishedAt", transform: "trim", priority: 4 },
  year: { canonical: "year", transform: "trim", priority: 10 },
  release_year: { canonical: "year", transform: "trim", priority: 9 },
  years: { canonical: "year", transform: "trim", priority: 7 },
  rating: { canonical: "rating", transform: "number", priority: 10 },
  average_rating: { canonical: "rating", transform: "number", priority: 9 },
  vote_average: { canonical: "rating", transform: "number", priority: 8 },
  stars: { canonical: "rating", transform: "number", priority: 7 },
  category: { canonical: "category", transform: "trim", priority: 10 },
  category_name: { canonical: "category", transform: "trim", priority: 9 },
  section: { canonical: "category", transform: "trim", priority: 7 },
  region: { canonical: "category", transform: "trim", priority: 4 },
};

const GENERIC_RATING_KEY_RE = /^(?:[a-z]{2,8}_)?rating(?:_\d+)?$/i;

const DATE_TIME_VALUE_RE =
  /^\d{4}[-./]\d{2}[-./]\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

const NON_TITLE_KEY_RE =
  /(?:^@|^(?:id|uid|uuid|guid|key|slug|hash|etag|cursor|token|secret|password|type|kind|role|color|colour|icon|avatar|image|img|src|mime|format|version|lang|locale|timezone|tz|date|time|timestamp|created|updated|modified|deleted|added|completed|due)(?:_?(?:id|at|date|time|url|uri|src|key|hash|code))?$|_(?:id|uid|uuid|guid|key|hash|token|cursor|etag|at|date|time)$|(?:Id|Uuid|Key|Hash|Token|At)$)/;

const MACHINE_VALUE_RE =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,}|[a-z0-9]+(?:_[a-z0-9]+)+|[a-z0-9]+(?:-[a-z0-9]+){2,}|\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}.*)?|\d+(?:\.\d+)?|true|false|null|none|active|inactive|pending|open|closed|ok|error|https?:\/\/\S+|\/\S+)$/i;

function isLikelyOpaqueId(val: string): boolean {
  if (/\s/.test(val)) return false;
  if (val.length >= 10 && /[0-9]/.test(val) && /[a-z]/.test(val) && /[A-Z]/.test(val)) {
    return true;
  }
  return false;
}

const CURRENCY_VALUE_RE = /^(?:[$€£¥₩₹]\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,]*(?:\.\d{1,2})?\s?(?:USD|EUR|GBP|KRW|JPY))$/i;

const IMAGE_KEY_TOKENS = new Set([
  "thumb", "thumbs", "thumbnail", "thumbnails", "image", "images", "img", "imgs",
  "photo", "photos", "poster", "posters", "avatar", "avatars", "banner", "banners",
  "icon", "icons", "pic", "pics", "picture", "pictures", "cover", "covers",
  "logo", "logos", "sprite", "sprites",
]);

/**
 * Splits camelCase / snake_case / kebab-case keys into component words and checks for image tokens,
 * so legitimate keys like `topic_url` ("topic", "url") are never rejected for containing substring "pic".
 */
function hasImageKeyComponent(rawKey: string): boolean {
  const spaced = rawKey.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
  const parts = spaced.split(/[^a-z0-9]+/).filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (IMAGE_KEY_TOKENS.has(p)) return true;
    if (p === "preview" && (parts[i + 1] === "img" || parts[i + 1] === "image")) return true;
  }
  return false;
}

const IMAGE_URL_VAL_RE =
  /\.(?:png|jpe?g|gif|svg|webp|ico|avif|woff2?|css|js)(?:\?|$)|\/(?:thumb|thumbs|thumbnail|avatars?)\//i;
const CONTAINS_HTML_TAG_RE = /<(?:br|p|div|span|b|i|em|strong|a|ul|li)\b[^>]*>/i;

const ENVELOPE_ONLY_KEY_RE =
  /^(?:ok|status|code|err|error|errors|msg|message|detail|details|results?|items?|data|hits|records?|entries|products?|articles?|posts?|total|count|page|pages|per_?page|limit|offset|next|prev|cursor|meta|timestamp|ts|request_?id|trace_?id|success)$/i;

const NON_CONTENT_MESSAGE_RE =
  /^(?:no\s+results?(?:\s+found)?(?:\s+for\b.*)?|0\s+results?|\d+\s+results?\s+found|not\s+found|empty|ok|success|error|unauthorized|forbidden|bad\s+request|internal\s+server\s+error|service\s+unavailable)$/i;

function sanitizeOriginUrlPrefix(raw?: string): string | undefined {
  if (!raw) return undefined;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin;
    }
  } catch {
    // ignore invalid URL prefix
  }
  return undefined;
}

function looksLikeStatusOrErrorEnvelope(sampleObject: Record<string, unknown>): boolean {
  const entries = Object.entries(sampleObject);
  if (entries.length === 0) return true;
  const hasArrayEnvelopeKey = entries.some(
    ([k, v]) => Array.isArray(v) && /^(?:results?|items?|data|hits|records?|entries|products?|articles?|posts?|errors?)$/i.test(k),
  );
  const allEnvelopeKeys = entries.every(([k]) => ENVELOPE_ONLY_KEY_RE.test(k));
  if (hasArrayEnvelopeKey && allEnvelopeKeys) return true;
  const msgVal =
    typeof sampleObject.message === "string"
      ? sampleObject.message.trim()
      : typeof sampleObject.msg === "string"
        ? sampleObject.msg.trim()
        : "";
  if (allEnvelopeKeys && msgVal && NON_CONTENT_MESSAGE_RE.test(msgVal)) {
    return true;
  }
  return false;
}

export const DEFAULT_MAX_VISIBLE_TEXT_ENTRIES = 200;
export const DEFAULT_MAX_VISIBLE_TEXT_CHARS = 200;

export const STRICT_NON_CONTENT_JSON_KEYS_RE =
  /^(?:DOMDocument|Timeline|cookieName|cookieCategory|consentId|consentState|iabVendors|cmpId|adUnit|adSlot|creativeId|impressionUrl|beaconUrl|pixelUrl|fonts|fontFamily|themeColors|breakpoints|maintenanceRoutine|exposeContents|adCntsSeq|adCntsUrl|coverage_sponsorship_settings|segment_geo_constraints|frequencyCapInterval)$/i;

const UNSAFE_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const NON_CONTENT_ARRAY_CONTAINER_KEY_RE =
  /^(?:ads|banners?|cookies?|consent|purposes?|tracking|analytics|metrics|logs?|styles?|fonts?|themes?|Timeline|DOMDocument)$/i;

const INLINE_BEARER_OR_BASIC_RE = /\b(?:bearer|basic)\s+[a-z0-9._~+/=-]{12,}/i;
const INLINE_SECRET_LABEL_RE =
  /\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|auth[_ -]?token|session[_ -]?token|session[_ -]?id|client[_ -]?secret|private[_ -]?key|secret[_ -]?key|password|passwd|cvv|cvc|ssn)\s*[:=]\s*\S+/i;
const INLINE_TOKEN_PREFIX_RE =
  /\b(?:wr_(?:live|test)_[a-z0-9_-]{4,}|wrs_[a-z0-9_-]{6,}|xox[baprs]-[a-z0-9-]{8,}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{24,})\b/i;
const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----/i;
const SSN_VALUE_RE = /\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/;
const INLINE_EMAIL_RE = /[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,128}\.[a-zA-Z]{2,12}/;

const BOILERPLATE_MATCH_RE =
  /^(?:true|false|null|none|undefined|nan|ok|yes|no|on|off|active|inactive|enabled|disabled|public|private|default|auto|normal|pending|open|closed|home|about|contact|menu|login|log\s+in|logout|log\s+out|sign\s+in|sign\s+up|register|search|cart|bag|shop|store|help|faq|support|privacy|terms|settings|account|profile|back|next|prev|previous|more|view|all|new|top|hot|sale|blog|news|pricing|docs|api|status|careers|jobs|overview|dashboard|inbox|today|close|cancel|submit|save|edit|delete|share|filter|sort|navigation|footer|header)$/i;

const NON_MATCH_LEAF_KEY_RE =
  /(?:^@|^(?:token|secret|password|passwd|hash|etag|cursor|avatar|icon|image|img|thumb|thumbnail|mime|charset|encoding)$|_(?:token|secret|hash|etag|cursor)$|(?:Token|Secret|Hash|Etag|Cursor)$)/;

const DOM_CURRENCY_TOKEN_RE =
  /(?:([$€£¥₩₹])\s?(\d{1,3}(?:[.,\s\u00A0']\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)(?![\d.,])|(\d{1,3}(?:[.,\s\u00A0']\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)\s?(USD|EUR|GBP|KRW|JPY|CAD|AUD|€|\$|£|¥|₩|₹)(?![A-Za-z\d]))/gi;

const STANDALONE_NUM_TOKEN_RE = /\b\d{3,10}(?:\.\d{1,2})?\b/g;

const TITLE_HINT_TOKENS = new Set([
  "title", "name", "nm", "lbl", "label", "head", "heading", "headline",
  "subj", "subject", "caption", "display", "prod", "item", "task",
]);

const SUMMARY_HINT_TOKENS = new Set([
  "sub", "desc", "description", "copy", "summary", "detail", "details",
  "body", "note", "blurb", "excerpt", "bio", "info", "tagline", "snippet", "text",
]);

const PRICE_HINT_TOKENS = new Set([
  "price", "amt", "amount", "cost", "usd", "eur", "gbp", "krw", "jpy",
  "cad", "aud", "val", "value", "fee", "rate", "total", "msrp", "currency",
  "money", "cents", "pay", "fare", "charge",
]);

const URL_HINT_TOKENS = new Set([
  "href", "link", "url", "uri", "dest", "destination", "nav", "path",
  "route", "slug", "target", "page", "permalink", "canonical",
]);

const NON_PRICE_KEY_RE =
  /^(?:id|uid|year|years|count|qty|quantity|page|pages|limit|offset|index|idx|rank|order|rating|stars|votes|views|likes|score|width|height|size|age|zip|postal|phone|port|status|code|version|v|priority|level|step|day|month|hour|minute|second|timestamp|ts)$/i;

const INTERNAL_URL_PATH_RE =
  /^\/(?:api|internal|admin|static|assets|cdn|webhook|callback|health|metrics|_next)\b/i;

function splitKeyTokens(rawKey: string): string[] {
  return rawKey
    .slice(0, 100)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function isWordBoundaryChar(ch: string | undefined): boolean {
  if (!ch) return true;
  return !/[\p{L}\p{N}]/u.test(ch);
}

/**
 * Returns true if a visible DOM text sample contains payment card numbers (PAN),
 * auth tokens, API keys, JWTs, labeled credentials, private keys, SSNs, or email PII.
 * Always runs in bounded linear time (ReDoS-safe).
 */
export function isSensitiveVisibleText(raw: string): boolean {
  if (!raw) return false;
  const bounded = raw.slice(0, 2000);
  // Normalize NFKC fullwidth digits, Unicode spaces, and Unicode dashes/bullets so obfuscated PANs/tokens cannot slip through
  const normalized = bounded
    .normalize("NFKC")
    .replace(/[\u00A0\u2000-\u200B\u202F\u205F\u3000]/g, " ")
    .replace(/[\u2010-\u2015\u2212\u2022\u00B7]/g, "-");
  for (const candidate of normalized === bounded ? [bounded] : [bounded, normalized]) {
    if (isPaymentCardText(candidate) || isLikelyPaymentCard(candidate)) return true;
    if (detectPlaintextSecretOrCard(candidate) !== null) return true;
    if (isSensitiveSecretValue(candidate)) return true;
    if (
      INLINE_BEARER_OR_BASIC_RE.test(candidate) ||
      INLINE_SECRET_LABEL_RE.test(candidate) ||
      INLINE_TOKEN_PREFIX_RE.test(candidate) ||
      PEM_PRIVATE_KEY_RE.test(candidate) ||
      SSN_VALUE_RE.test(candidate)
    ) {
      return true;
    }
    if (candidate.includes("@") && INLINE_EMAIL_RE.test(candidate)) {
      return true;
    }
  }
  const tokens = normalized.split(/\s+/);
  const maxTokCheck = Math.min(tokens.length, 64);
  for (let i = 0; i < maxTokCheck; i++) {
    const rawTok = tokens[i];
    if (!rawTok || rawTok.length < 16) continue;
    const tok = rawTok.replace(/^["'([<{,;:.!?]+/, "").replace(/["')\]}>,;:.!?]+$/, "");
    if (
      tok.length >= 16 &&
      !/^https?:\/\//i.test(tok) &&
      !tok.startsWith("/") &&
      isSensitiveSecretValue(tok)
    ) {
      return true;
    }
  }
  return false;
}

function sanitizeSafeVisibleHref(rawHref?: string): string | undefined {
  if (!rawHref || typeof rawHref !== "string") return undefined;
  const trimmed = rawHref.trim();
  if (!trimmed || trimmed.length > 500 || trimmed === "/" || trimmed.startsWith("#")) {
    return undefined;
  }
  if (/^(?:javascript|data|vbscript|mailto|tel|blob|file):/i.test(trimmed)) {
    return undefined;
  }
  if (isSensitiveVisibleText(trimmed) || isPaymentCardText(trimmed)) {
    return undefined;
  }
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
    const qIdx = trimmed.indexOf("?");
    const hIdx = trimmed.indexOf("#");
    let end = trimmed.length;
    if (qIdx >= 0 && qIdx < end) end = qIdx;
    if (hIdx >= 0 && hIdx < end) end = hIdx;
    let cleanPath = trimmed.slice(0, end);
    if (cleanPath.length > 1 && cleanPath.endsWith("/")) {
      cleanPath = cleanPath.slice(0, -1);
    }
    if (cleanPath.length < 2) return undefined;
    const pathScrub = scrubUrlPathTokens(`https://local.invalid${cleanPath}`);
    if (pathScrub.scrubbed.length > 0 || pathScrub.pciScrubbedCount > 0) return undefined;
    return cleanPath.slice(0, 200);
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(scrubUrlPaymentPci(trimmed));
      if (u.username || u.password) return undefined;
      let cleanPath = u.pathname;
      if (cleanPath.length > 1 && cleanPath.endsWith("/")) {
        cleanPath = cleanPath.slice(0, -1);
      }
      if (cleanPath.length < 2) return undefined;
      const baseOnly = `${u.origin}${cleanPath}`;
      const pathScrub = scrubUrlPathTokens(baseOnly);
      if (pathScrub.scrubbed.length > 0 || pathScrub.pciScrubbedCount > 0) return undefined;
      return baseOnly.slice(0, 200);
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Deduplicates, bounds, and scrubs sensitive secrets/PCI/PII out of captured visible DOM text samples.
 * Always evaluates secret/card detectors BEFORE truncation so partial secrets never slip through.
 */
export function sanitizeVisibleTextSamples(
  rawSamples?: readonly string[],
  opts?: { maxEntries?: number; maxCharsPerEntry?: number },
): string[] {
  if (!rawSamples || rawSamples.length === 0) return [];
  const maxEntries = Math.max(
    1,
    Math.min(opts?.maxEntries ?? DEFAULT_MAX_VISIBLE_TEXT_ENTRIES, 300),
  );
  const maxChars = Math.max(
    16,
    Math.min(opts?.maxCharsPerEntry ?? DEFAULT_MAX_VISIBLE_TEXT_CHARS, 400),
  );
  const out: string[] = [];
  const seen = new Set<string>();
  const scanLimit = Math.min(rawSamples.length, maxEntries * 4);
  for (let i = 0; i < scanLimit && out.length < maxEntries; i++) {
    const raw = rawSamples[i];
    if (typeof raw !== "string") continue;
    const boundedRaw = raw.slice(0, 2000);
    if (isSensitiveVisibleText(boundedRaw)) continue;
    const collapsed = boundedRaw.replace(/\s+/g, " ").trim();
    if (collapsed.length < 2) continue;
    const clipped = collapsed.slice(0, maxChars).trim();
    if (clipped.length < 2 || isSensitiveVisibleText(clipped)) continue;
    const dedupeKey = clipped.toLowerCase();
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    out.push(clipped);
  }
  return out;
}

/**
 * Deduplicates, bounds, and scrubs sensitive secrets/PCI/PII out of captured visible DOM role/href cues.
 */
export function sanitizeVisibleDomCues(
  rawCues?: readonly DomTextCue[],
  opts?: { maxEntries?: number; maxCharsPerEntry?: number },
): DomTextCue[] {
  if (!rawCues || rawCues.length === 0) return [];
  const maxEntries = Math.max(
    1,
    Math.min(opts?.maxEntries ?? DEFAULT_MAX_VISIBLE_TEXT_ENTRIES, 300),
  );
  const maxChars = Math.max(
    16,
    Math.min(opts?.maxCharsPerEntry ?? DEFAULT_MAX_VISIBLE_TEXT_CHARS, 400),
  );
  const out: DomTextCue[] = [];
  const seen = new Set<string>();
  const scanLimit = Math.min(rawCues.length, maxEntries * 4);
  for (let i = 0; i < scanLimit && out.length < maxEntries; i++) {
    const cue = rawCues[i];
    if (!cue || typeof cue.text !== "string") continue;
    const boundedRaw = cue.text.slice(0, 2000);
    if (isSensitiveVisibleText(boundedRaw)) continue;
    const collapsed = boundedRaw.replace(/\s+/g, " ").trim();
    if (collapsed.length < 2) continue;
    const clipped = collapsed.slice(0, maxChars).trim();
    if (clipped.length < 2 || isSensitiveVisibleText(clipped)) continue;
    const safeHref = sanitizeSafeVisibleHref(cue.href);
    const role = cue.role ?? "text";
    const dedupeKey = `${role}\0${clipped.toLowerCase()}\0${safeHref ?? ""}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    out.push({
      text: clipped,
      role,
      ...(safeHref ? { href: safeHref } : {}),
    });
  }
  return out;
}

function normalizeMatchText(raw: string): string {
  return raw.slice(0, 300).normalize("NFKC").toLowerCase().replace(/\s+/g, " ").trim();
}

function extractMatchTokens(norm: string): string[] {
  return norm
    .split(/[^\p{L}\p{N}]+/u)
    .filter((t) => t.length >= 3)
    .slice(0, 32);
}

function parseCanonicalPriceNumber(raw: string | number): string | null {
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0 || raw >= 1_000_000_000) return null;
    return raw.toFixed(2);
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 40) return null;
  const cleaned = trimmed
    .replace(/[$€£¥₩₹]/g, "")
    .replace(/\b(?:USD|EUR|GBP|KRW|JPY|CAD|AUD)\b/gi, "")
    .trim();
  if (!cleaned) return null;
  if (!/^\d[\d.,\s\u00A0']*\d$|^\d$/.test(cleaned)) {
    return null;
  }
  const num = parseLocalePriceNumber(trimmed);
  if (num === null || !Number.isFinite(num) || num < 0 || num >= 1_000_000_000) return null;
  return num.toFixed(2);
}

function extractCurrencyNumbersFromDomText(raw: string): string[] {
  const bounded = raw.slice(0, 200);
  const out: string[] = [];
  DOM_CURRENCY_TOKEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DOM_CURRENCY_TOKEN_RE.exec(bounded)) !== null) {
    const parsed = parseLocalePriceNumber(m[0]);
    if (parsed !== null && Number.isFinite(parsed) && parsed >= 0 && parsed < 1_000_000_000) {
      out.push(parsed.toFixed(2));
    }
    if (out.length >= 8) break;
  }
  return out;
}

interface ParsedHrefKeys {
  absKey?: string;
  absLowerKey?: string;
  relKey?: string;
  relLowerKey?: string;
  isAbsolute: boolean;
}

function extractHrefMatchKeys(rawUrlOrPath: string): ParsedHrefKeys | null {
  const trimmed = rawUrlOrPath.trim();
  if (!trimmed || trimmed.length > 500) return null;
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
    const qIdx = trimmed.indexOf("?");
    const hIdx = trimmed.indexOf("#");
    let end = trimmed.length;
    if (qIdx >= 0 && qIdx < end) end = qIdx;
    if (hIdx >= 0 && hIdx < end) end = hIdx;
    let p = trimmed.slice(0, end);
    if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
    if (p.length < 3) return null;
    return {
      relKey: p,
      relLowerKey: p.toLowerCase(),
      isAbsolute: false,
    };
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      let p = u.pathname;
      if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
      if (p.length < 3) return null;
      const origin = u.origin.toLowerCase();
      return {
        absKey: `${origin}${p}`,
        absLowerKey: `${origin}${p.toLowerCase()}`,
        relKey: p,
        relLowerKey: p.toLowerCase(),
        isAbsolute: true,
      };
    } catch {
      return null;
    }
  }
  return null;
}

interface DomMatchIndex {
  exactTexts: Set<string>;
  headingTexts: Set<string>;
  linkTexts: Set<string>;
  secondaryTexts: Set<string>;
  absLinkHrefs: Set<string>;
  absLowerLinkHrefs: Set<string>;
  relOnlyLinkHrefs: Set<string>;
  relOnlyLowerLinkHrefs: Set<string>;
  anyRelLinkHrefs: Set<string>;
  anyRelLowerLinkHrefs: Set<string>;
  currencyStrings: Set<string>;
  currencyNumbers: Set<string>;
  standaloneNumbers: Set<string>;
  normalizedList: string[];
  tokenSets: Array<Set<string>>;
  firstOrderMap: Map<string, number>;
}

function matchHrefAgainstDom(
  rawUrlOrPath: string,
  domIndex: DomMatchIndex,
): { score: number; normalizedKey?: string } {
  const keys = extractHrefMatchKeys(rawUrlOrPath);
  if (!keys) return { score: 0 };
  if (keys.isAbsolute) {
    // Prefer exact origin + case-preserved path match for absolute URLs (never collide across hosts)
    if (keys.absKey && domIndex.absLinkHrefs.has(keys.absKey)) {
      return { score: 140, normalizedKey: `href:${keys.absKey}` };
    }
    if (keys.absLowerKey && domIndex.absLowerLinkHrefs.has(keys.absLowerKey)) {
      return { score: 120, normalizedKey: `href:${keys.absLowerKey}` };
    }
    // Only fall back to pathname-only matching when the DOM href itself was relative
    if (keys.relKey && domIndex.relOnlyLinkHrefs.has(keys.relKey)) {
      return { score: 100, normalizedKey: `href:${keys.relKey}` };
    }
    if (keys.relLowerKey && domIndex.relOnlyLowerLinkHrefs.has(keys.relLowerKey)) {
      return { score: 75, normalizedKey: `href:${keys.relLowerKey}` };
    }
    return { score: 0 };
  }
  // Relative candidate URL can match relative or absolute DOM hrefs on exact (then case-folded) path
  if (keys.relKey && domIndex.anyRelLinkHrefs.has(keys.relKey)) {
    return { score: 110, normalizedKey: `href:${keys.relKey}` };
  }
  if (keys.relLowerKey && domIndex.anyRelLowerLinkHrefs.has(keys.relLowerKey)) {
    return { score: 85, normalizedKey: `href:${keys.relLowerKey}` };
  }
  return { score: 0 };
}

function buildDomMatchIndex(
  rawSamples?: readonly string[],
  rawCues?: readonly DomTextCue[],
): DomMatchIndex | null {
  const cleanSamples = sanitizeVisibleTextSamples(rawSamples);
  const cleanCues = sanitizeVisibleDomCues(rawCues);
  if (cleanSamples.length === 0 && cleanCues.length === 0) return null;

  const exactTexts = new Set<string>();
  const headingTexts = new Set<string>();
  const linkTexts = new Set<string>();
  const secondaryTexts = new Set<string>();
  const absLinkHrefs = new Set<string>();
  const absLowerLinkHrefs = new Set<string>();
  const relOnlyLinkHrefs = new Set<string>();
  const relOnlyLowerLinkHrefs = new Set<string>();
  const anyRelLinkHrefs = new Set<string>();
  const anyRelLowerLinkHrefs = new Set<string>();
  const currencyStrings = new Set<string>();
  const currencyNumbers = new Set<string>();
  const standaloneNumbers = new Set<string>();
  const normalizedList: string[] = [];
  const tokenSets: Array<Set<string>> = [];
  const firstOrderMap = new Map<string, number>();

  const registerHref = (rawHref: string) => {
    const parsed = extractHrefMatchKeys(rawHref);
    if (!parsed) return;
    if (parsed.isAbsolute) {
      if (parsed.absKey) absLinkHrefs.add(parsed.absKey);
      if (parsed.absLowerKey) absLowerLinkHrefs.add(parsed.absLowerKey);
    } else {
      if (parsed.relKey) relOnlyLinkHrefs.add(parsed.relKey);
      if (parsed.relLowerKey) relOnlyLowerLinkHrefs.add(parsed.relLowerKey);
    }
    if (parsed.relKey) anyRelLinkHrefs.add(parsed.relKey);
    if (parsed.relLowerKey) anyRelLowerLinkHrefs.add(parsed.relLowerKey);
  };

  const registerText = (text: string, role?: DomTextCue["role"]) => {
    const norm = normalizeMatchText(text);
    if (norm.length < 2) return;
    if (role === "heading") headingTexts.add(norm);
    else if (role === "link") linkTexts.add(norm);
    else if (role === "card" || role === "text" || role === "item" || role === "cell") {
      secondaryTexts.add(norm);
    }

    if (!exactTexts.has(norm) && normalizedList.length < DEFAULT_MAX_VISIBLE_TEXT_ENTRIES) {
      exactTexts.add(norm);
      firstOrderMap.set(norm, normalizedList.length);
      normalizedList.push(norm);
      const toks = extractMatchTokens(norm);
      if (toks.length >= 2) {
        tokenSets.push(new Set(toks));
      }
    }

    if (CURRENCY_VALUE_RE.test(text.trim())) {
      currencyStrings.add(norm);
    }
    for (const cNum of extractCurrencyNumbersFromDomText(text)) {
      currencyNumbers.add(cNum);
    }
    STANDALONE_NUM_TOKEN_RE.lastIndex = 0;
    let nm: RegExpExecArray | null;
    while ((nm = STANDALONE_NUM_TOKEN_RE.exec(text.slice(0, 200))) !== null) {
      standaloneNumbers.add(nm[0]);
    }
    if (text.startsWith("/") || /^https?:\/\//i.test(text)) {
      registerHref(text);
    }
  };

  for (const cue of cleanCues) {
    registerText(cue.text, cue.role);
    if (cue.href) {
      registerHref(cue.href);
    }
  }
  for (const sample of cleanSamples) {
    registerText(sample);
  }

  if (normalizedList.length === 0 && absLinkHrefs.size === 0 && anyRelLinkHrefs.size === 0) {
    return null;
  }
  return {
    exactTexts,
    headingTexts,
    linkTexts,
    secondaryTexts,
    absLinkHrefs,
    absLowerLinkHrefs,
    relOnlyLinkHrefs,
    relOnlyLowerLinkHrefs,
    anyRelLinkHrefs,
    anyRelLowerLinkHrefs,
    currencyStrings,
    currencyNumbers,
    standaloneNumbers,
    normalizedList,
    tokenSets,
    firstOrderMap,
  };
}

interface LeafDomMatch {
  score: number;
  kind: "text" | "currency" | "href" | "number" | "none";
  normalizedKey?: string;
  roleHint?: "heading" | "link" | "secondary";
  domOrder?: number;
}

function scoreLeafAgainstDom(val: unknown, domIndex: DomMatchIndex): LeafDomMatch {
  if (val === null || val === undefined || typeof val === "boolean") {
    return { score: 0, kind: "none" };
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return { score: 0, kind: "none" };
    const cPrice = parseCanonicalPriceNumber(val);
    if (cPrice && domIndex.currencyNumbers.has(cPrice)) {
      return { score: 0.7, kind: "currency", normalizedKey: `cur:${cPrice}` };
    }
    const rawNum = String(val);
    if (rawNum.length >= 3 && domIndex.standaloneNumbers.has(rawNum)) {
      return { score: 0.4, kind: "number", normalizedKey: `num:${rawNum}` };
    }
    return { score: 0, kind: "none" };
  }
  if (typeof val !== "string") return { score: 0, kind: "none" };

  const trimmed = val.trim();
  if (trimmed.length <= 2) return { score: 0, kind: "none" };
  if (isSensitiveVisibleText(trimmed)) return { score: 0, kind: "none" };
  if (IMAGE_URL_VAL_RE.test(trimmed)) return { score: 0, kind: "none" };

  const norm = normalizeMatchText(trimmed);
  if (norm.length <= 2) return { score: 0, kind: "none" };
  if (BOILERPLATE_MATCH_RE.test(norm)) return { score: 0, kind: "none" };
  if (UUID_DEFAULT_RE.test(norm) || /^[0-9a-f]{16,}$/i.test(norm) || isLikelyOpaqueId(trimmed)) {
    return { score: 0, kind: "none" };
  }

  if (trimmed.startsWith("/") || /^https?:\/\//i.test(trimmed)) {
    const hrefMatch = matchHrefAgainstDom(trimmed, domIndex);
    if (hrefMatch.score > 0 && hrefMatch.normalizedKey) {
      return {
        score: hrefMatch.score >= 120 ? 0.92 : 0.85,
        kind: "href",
        normalizedKey: hrefMatch.normalizedKey,
      };
    }
  }

  if (domIndex.exactTexts.has(norm)) {
    const roleHint: LeafDomMatch["roleHint"] = domIndex.headingTexts.has(norm)
      ? "heading"
      : domIndex.linkTexts.has(norm)
        ? "link"
        : domIndex.secondaryTexts.has(norm)
          ? "secondary"
          : undefined;
    return {
      score: 1.0,
      kind: CURRENCY_VALUE_RE.test(trimmed) ? "currency" : "text",
      normalizedKey: norm,
      roleHint,
      domOrder: domIndex.firstOrderMap.get(norm),
    };
  }

  if (CURRENCY_VALUE_RE.test(trimmed)) {
    const cPrice = parseCanonicalPriceNumber(trimmed);
    if (cPrice && domIndex.currencyNumbers.has(cPrice)) {
      return { score: 0.9, kind: "currency", normalizedKey: `cur:${cPrice}` };
    }
    return { score: 0, kind: "none" };
  }

  if (/^\d+(?:\.\d{1,2})?$/.test(norm)) {
    const cPrice = parseCanonicalPriceNumber(norm);
    if (cPrice && domIndex.currencyNumbers.has(cPrice)) {
      return { score: 0.7, kind: "currency", normalizedKey: `cur:${cPrice}` };
    }
    if (norm.length >= 3 && domIndex.standaloneNumbers.has(norm)) {
      return { score: 0.4, kind: "number", normalizedKey: `num:${norm}` };
    }
    return { score: 0, kind: "none" };
  }

  if (norm.length >= 4 && /\p{L}/u.test(norm)) {
    for (let i = 0; i < domIndex.normalizedList.length; i++) {
      const domStr = domIndex.normalizedList[i]!;
      if (domStr.length < 4) continue;
      const idxInDom = domStr.indexOf(norm);
      if (idxInDom !== -1) {
        const boundaryOk =
          isWordBoundaryChar(domStr[idxInDom - 1]) &&
          isWordBoundaryChar(domStr[idxInDom + norm.length]);
        if (boundaryOk && (norm.length >= 4 && norm.length / domStr.length >= 0.25)) {
          const roleHint: LeafDomMatch["roleHint"] = domIndex.headingTexts.has(domStr)
            ? "heading"
            : domIndex.linkTexts.has(domStr)
              ? "link"
              : domIndex.secondaryTexts.has(domStr)
                ? "secondary"
                : undefined;
          return {
            score: 0.8,
            kind: "text",
            normalizedKey: norm,
            roleHint,
            domOrder: i,
          };
        }
      }
      if (domStr.length >= 6) {
        const idxInVal = norm.indexOf(domStr);
        if (
          idxInVal !== -1 &&
          isWordBoundaryChar(norm[idxInVal - 1]) &&
          isWordBoundaryChar(norm[idxInVal + domStr.length]) &&
          domStr.length / norm.length >= 0.45
        ) {
          const roleHint: LeafDomMatch["roleHint"] = domIndex.headingTexts.has(domStr)
            ? "heading"
            : domIndex.linkTexts.has(domStr)
              ? "link"
              : domIndex.secondaryTexts.has(domStr)
                ? "secondary"
                : undefined;
          return {
            score: 0.75,
            kind: "text",
            normalizedKey: norm,
            roleHint,
            domOrder: i,
          };
        }
      }
    }

    const valTokens = extractMatchTokens(norm);
    if (valTokens.length >= 2) {
      for (let i = 0; i < domIndex.tokenSets.length; i++) {
        const domTokSet = domIndex.tokenSets[i]!;
        let overlap = 0;
        for (const t of valTokens) {
          if (domTokSet.has(t)) overlap++;
        }
        const minSize = Math.min(valTokens.length, domTokSet.size);
        const maxSize = Math.max(valTokens.length, domTokSet.size);
        if (overlap >= 2 && overlap / minSize >= 0.65 && overlap / maxSize >= 0.5) {
          return { score: 0.65, kind: "text", normalizedKey: norm };
        }
      }
    }
  }

  return { score: 0, kind: "none" };
}

export interface FindBestArrayOptions extends RecordedInferenceContext {
  maxDepth?: number;
  maxNodes?: number;
}

export interface FoundArrayCandidate {
  path: string;
  items: Record<string, unknown>[];
  domMatchCount?: number;
  domMatchRatio?: number;
}

/**
 * DOM-Guided JSON Array Selector (0-LLM-token):
 * Traverses candidate object arrays in a JSON payload under strict depth/node/cycle/prototype guards.
 * When `visibleTextSamples` (or `visibleDomCues`) are provided, scores EVERY candidate array against
 * visible rendered DOM text so user-visible content arrays (e.g. Todoist `items[5]`) decisively beat
 * longer invisible telemetry/metadata arrays (e.g. `karma_graph[40]`, `days_items[30]`).
 * Falls back identically to the longest-array heuristic when `visibleTextSamples` is omitted, empty,
 * or matches zero items across all candidates.
 */
export function findBestArrayOrObject(
  obj: unknown,
  opts?: FindBestArrayOptions,
): FoundArrayCandidate | null;
export function findBestArrayOrObject(
  obj: unknown,
  prefix: string,
  depth?: number,
  opts?: FindBestArrayOptions,
): FoundArrayCandidate | null;
export function findBestArrayOrObject(
  obj: unknown,
  prefixOrOpts: string | FindBestArrayOptions = "",
  depth = 0,
  explicitOpts?: FindBestArrayOptions,
): FoundArrayCandidate | null {
  const prefix = typeof prefixOrOpts === "string" ? prefixOrOpts : "";
  const opts = typeof prefixOrOpts === "object" && prefixOrOpts !== null ? prefixOrOpts : explicitOpts;
  const maxDepth = Math.max(0, Math.min(opts?.maxDepth ?? 4, 8));
  const maxNodes = Math.max(100, Math.min(opts?.maxNodes ?? 5_000, 20_000));
  const MAX_CANDIDATE_ARRAYS = 64;
  const MAX_KEYS_PER_OBJECT = 200;

  interface RawCandidate {
    path: string;
    items: Record<string, unknown>[];
    originalLength: number;
    order: number;
  }

  const candidates: RawCandidate[] = [];
  const activeAncestors = new WeakSet<object>();
  let visitedNodes = 0;

  const collectCandidates = (node: unknown, curPrefix: string, curDepth: number): void => {
    if (
      curDepth > maxDepth ||
      visitedNodes >= maxNodes ||
      candidates.length >= MAX_CANDIDATE_ARRAYS ||
      !node ||
      typeof node !== "object"
    ) {
      return;
    }
    if (activeAncestors.has(node)) return;
    activeAncestors.add(node);
    visitedNodes++;
    try {
      if (Array.isArray(node)) {
        const records: Record<string, unknown>[] = [];
        const remainingBudget = Math.max(0, maxNodes - visitedNodes);
        const scanCap = Math.min(node.length, remainingBudget, 2_000);
        for (let i = 0; i < scanCap; i++) {
          visitedNodes++;
          const el = node[i];
          if (el && typeof el === "object" && !Array.isArray(el)) {
            records.push(el as Record<string, unknown>);
          }
        }
        if (records.length >= 1) {
          const firstKeys = Object.keys(records[0]!).slice(0, MAX_KEYS_PER_OBJECT);
          if (!firstKeys.some((k) => STRICT_NON_CONTENT_JSON_KEYS_RE.test(k))) {
            const originalLength =
              scanCap > 0 && records.length === scanCap ? node.length : records.length;
            candidates.push({
              path: curPrefix,
              items: records,
              originalLength,
              order: candidates.length,
            });
          }
        }
        return;
      }

      const objRec = node as Record<string, unknown>;
      const looksLikeConsentBundle =
        Object.prototype.hasOwnProperty.call(objRec, "purposes") ||
        Object.prototype.hasOwnProperty.call(objRec, "consent") ||
        Object.prototype.hasOwnProperty.call(objRec, "specialFeatures");
      const ownKeys = Object.keys(objRec);
      let inspected = 0;
      for (const k of ownKeys) {
        if (visitedNodes >= maxNodes || candidates.length >= MAX_CANDIDATE_ARRAYS) break;
        if (UNSAFE_OBJECT_KEYS.has(k)) continue;
        if (++inspected > MAX_KEYS_PER_OBJECT) break;
        if (
          NON_CONTENT_ARRAY_CONTAINER_KEY_RE.test(k) ||
          (looksLikeConsentBundle && /^vendors?$/i.test(k))
        ) {
          continue;
        }
        const escaped = encodeJsonKeySegment(k);
        const nextPath = curPrefix ? `${curPrefix}.${escaped}` : escaped;
        collectCandidates(objRec[k], nextPath, curDepth + 1);
      }
    } finally {
      activeAncestors.delete(node);
    }
  };

  collectCandidates(obj, prefix, depth);
  if (candidates.length === 0) return null;

  const domIndex = buildDomMatchIndex(opts?.visibleTextSamples, opts?.visibleDomCues);
  if (domIndex) {
    const MAX_ITEMS_TO_SCORE = 50;
    const MAX_LEAVES_PER_ITEM = 40;
    const MAX_LEAF_DEPTH = 3;
    let remainingLeafBudget = Math.min(maxNodes * 4, 20_000);

    const collectItemLeaves = (item: Record<string, unknown>): unknown[] => {
      const leaves: unknown[] = [];
      const seenObjs = new WeakSet<object>();
      const walk = (node: unknown, d: number) => {
        if (
          d > MAX_LEAF_DEPTH ||
          leaves.length >= MAX_LEAVES_PER_ITEM ||
          remainingLeafBudget <= 0 ||
          !node ||
          typeof node !== "object"
        ) {
          return;
        }
        if (seenObjs.has(node)) return;
        seenObjs.add(node);
        if (Array.isArray(node)) {
          const cap = Math.min(node.length, 10);
          for (let i = 0; i < cap && leaves.length < MAX_LEAVES_PER_ITEM && remainingLeafBudget > 0; i++) {
            remainingLeafBudget--;
            const el = node[i];
            if (typeof el === "string" || typeof el === "number") {
              leaves.push(el);
            } else if (el && typeof el === "object") {
              walk(el, d + 1);
            }
          }
          return;
        }
        const rec = node as Record<string, unknown>;
        const keys = Object.keys(rec);
        let keyCount = 0;
        for (const k of keys) {
          if (leaves.length >= MAX_LEAVES_PER_ITEM || remainingLeafBudget <= 0) break;
          if (UNSAFE_OBJECT_KEYS.has(k)) continue;
          if (++keyCount > 80) break;
          if (NON_MATCH_LEAF_KEY_RE.test(k) || isSensitiveParamKey(k)) continue;
          remainingLeafBudget--;
          const v = rec[k];
          if (typeof v === "string" || typeof v === "number") {
            leaves.push(v);
          } else if (v && typeof v === "object") {
            walk(v, d + 1);
          }
        }
      };
      walk(item, 0);
      return leaves;
    };

    const kindRank = (kind: LeafDomMatch["kind"]): number =>
      kind === "text" ? 4 : kind === "href" ? 3 : kind === "currency" ? 2 : kind === "number" ? 1 : 0;

    let bestScored: {
      cand: RawCandidate;
      domScore: number;
      matchedItemCount: number;
      distinctCount: number;
      sampleCount: number;
    } | null = null;

    for (const cand of candidates) {
      if (remainingLeafBudget <= 0) break;
      const sampleCount = Math.min(cand.items.length, MAX_ITEMS_TO_SCORE);
      // Evaluate ALL bounded leaves per item (property-order-independent) and compute cross-row
      // repetition frequency so repeated labels (e.g. category="Mugs" on every product) NEVER mask
      // distinctive per-row product titles regardless of JSON key order.
      const perRowMatches: Array<LeafDomMatch[]> = [];
      const keyRowFreq = new Map<string, number>();

      for (let i = 0; i < sampleCount; i++) {
        if (remainingLeafBudget <= 0) break;
        const item = cand.items[i]!;
        const leaves = collectItemLeaves(item);
        const dedupedRow = new Map<string, LeafDomMatch>();
        for (const lv of leaves) {
          const m = scoreLeafAgainstDom(lv, domIndex);
          if (m.score <= 0 || !m.normalizedKey) continue;
          const prev = dedupedRow.get(m.normalizedKey);
          if (!prev || m.score > prev.score || (m.score === prev.score && kindRank(m.kind) > kindRank(prev.kind))) {
            dedupedRow.set(m.normalizedKey, m);
          }
        }
        const rowList = Array.from(dedupedRow.values());
        perRowMatches.push(rowList);
        for (const m of rowList) {
          if (m.normalizedKey) {
            keyRowFreq.set(m.normalizedKey, (keyRowFreq.get(m.normalizedKey) ?? 0) + 1);
          }
        }
      }

      const repeatedThreshold =
        sampleCount >= 3 ? Math.max(2, Math.ceil(sampleCount * 0.6)) : sampleCount + 1;

      let matchedItemCount = 0;
      let textMatchedItemCount = 0;
      let totalItemMatchScore = 0;
      let hasSpecificSingleMatch = false;
      const distinctMatchedKeys = new Set<string>();

      for (const rowMatches of perRowMatches) {
        if (rowMatches.length === 0) continue;
        let bestRowMatch: LeafDomMatch | null = null;
        let bestRowDistinctive = false;
        let bestRowEffScore = -1;

        for (const m of rowMatches) {
          const key = m.normalizedKey ?? "";
          const freq = keyRowFreq.get(key) ?? 1;
          const isRepeated = freq >= repeatedThreshold;
          const isDistinctive = !isRepeated;
          const effScore = isRepeated ? m.score * 0.25 : m.score;
          const better =
            !bestRowMatch ||
            (isDistinctive && !bestRowDistinctive) ||
            (isDistinctive === bestRowDistinctive && effScore > bestRowEffScore) ||
            (isDistinctive === bestRowDistinctive &&
              effScore === bestRowEffScore &&
              kindRank(m.kind) > kindRank(bestRowMatch.kind)) ||
            (isDistinctive === bestRowDistinctive &&
              effScore === bestRowEffScore &&
              kindRank(m.kind) === kindRank(bestRowMatch.kind) &&
              key < (bestRowMatch.normalizedKey ?? ""));
          if (better) {
            bestRowMatch = m;
            bestRowDistinctive = isDistinctive;
            bestRowEffScore = effScore;
          }
        }

        if (bestRowMatch && bestRowEffScore > 0) {
          matchedItemCount++;
          totalItemMatchScore += bestRowEffScore;
          if (bestRowMatch.normalizedKey) {
            distinctMatchedKeys.add(bestRowMatch.normalizedKey);
            if (
              bestRowMatch.kind === "text" &&
              bestRowMatch.score >= 0.8 &&
              (bestRowMatch.normalizedKey.length >= 8 ||
                bestRowMatch.normalizedKey.includes(" ") ||
                bestRowMatch.roleHint === "heading" ||
                bestRowMatch.roleHint === "link")
            ) {
              hasSpecificSingleMatch = true;
            }
          }
          if (bestRowMatch.kind === "text") textMatchedItemCount++;
        }
      }

      if (matchedItemCount === 0 || distinctMatchedKeys.size === 0) continue;

      // Minimum evidence gate: prevent a single generic/navigation word match from
      // overriding the structural longest-array heuristic.
      if (sampleCount >= 2 && distinctMatchedKeys.size < 2) {
        continue;
      }
      if (sampleCount === 1 && !hasSpecificSingleMatch) {
        continue;
      }

      const matchRatio = matchedItemCount / sampleCount;
      const uniqueRatio = Math.min(1, distinctMatchedKeys.size / sampleCount);
      const avgQuality = totalItemMatchScore / matchedItemCount;
      const distinctScore = Math.min(distinctMatchedKeys.size, 30) * 12;
      const ratioScore = matchRatio * 20 + uniqueRatio * 30;
      const diversityFactor = distinctMatchedKeys.size >= 2 ? 1.25 : 0.45;
      const textFactor = textMatchedItemCount > 0 ? 1.0 : 0.45;
      const domScore = (distinctScore + ratioScore) * avgQuality * diversityFactor * textFactor;

      if (
        !bestScored ||
        domScore > bestScored.domScore ||
        (domScore === bestScored.domScore && distinctMatchedKeys.size > bestScored.distinctCount) ||
        (domScore === bestScored.domScore &&
          distinctMatchedKeys.size === bestScored.distinctCount &&
          cand.originalLength > bestScored.cand.originalLength) ||
        (domScore === bestScored.domScore &&
          distinctMatchedKeys.size === bestScored.distinctCount &&
          cand.originalLength === bestScored.cand.originalLength &&
          cand.path < bestScored.cand.path)
      ) {
        bestScored = {
          cand,
          domScore,
          matchedItemCount,
          distinctCount: distinctMatchedKeys.size,
          sampleCount,
        };
      }
    }

    if (bestScored && bestScored.domScore > 0) {
      return {
        path: bestScored.cand.path,
        items: bestScored.cand.items,
        domMatchCount: bestScored.matchedItemCount,
        domMatchRatio: Number((bestScored.matchedItemCount / bestScored.sampleCount).toFixed(3)),
      };
    }
  }

  // Backward-compatible fallback when visibleTextSamples is omitted, empty, or lacks sufficient matches:
  // pick the longest array by original length (first-seen wins ties).
  let best = candidates[0]!;
  for (let i = 1; i < candidates.length; i++) {
    if (candidates[i]!.originalLength > best.originalLength) {
      best = candidates[i]!;
    }
  }
  return { path: best.path, items: best.items };
}

/**
 * Semantic Schema Auto-Aligner:
 * Layer 1 maps known canonical keys across commerce, dev tools, and SaaS APIs using specificity ranking
 * (independent of JSON property order).
 * Layer 2 combines deterministic value-shape inference with optional 0-LLM-token visible DOM cross-matching
 * (`visibleTextSamples` / `visibleDomCues`) so opaque enterprise field names (`lbl_x9`, `amt_display`,
 * `dest_href`, `sub_copy`, `cust_lbl_1`, `val_usd_2`, `nav_link_3`) map accurately to canonical fields.
 */
export function alignSemanticFields(
  sampleObject: Record<string, unknown>,
  baseOrigin?: string,
  opts?: {
    preserveScalarFields?: boolean;
    visibleTextSamples?: readonly string[];
    visibleDomCues?: readonly DomTextCue[];
    sampleItems?: readonly Record<string, unknown>[];
    /** What was asked for: in a list of breeds, "breed" is the name of each. */
    intent?: string;
  },
): Record<string, FieldExtractRule> {
  const asked = subjectWords(opts?.intent ?? "");
  const fields: Record<string, FieldExtractRule> = {};
  const fieldPriorities: Record<string, number> = {};
  const fieldSourceKeys: Record<string, string> = {};
  const mappedSourceKeys = new Set<string>();
  const excludedSourceKeys = new Set<string>();
  const isEnvelope = looksLikeStatusOrErrorEnvelope(sampleObject);
  // Never persist full document URLs (which may contain sensitive query parameters or exceed prefix length);
  // persist strictly the validated origin when an explicit cross-document baseOrigin is supplied.
  const safeOriginPrefix = sanitizeOriginUrlPrefix(baseOrigin);
  const MAX_ALIGN_KEYS = 200;
  const MAX_NESTED_KEYS = 100;

  const safeEntries: Array<[string, unknown]> = [];
  for (const rawKey of Object.keys(sampleObject)) {
    if (UNSAFE_OBJECT_KEYS.has(rawKey)) continue;
    safeEntries.push([rawKey, sampleObject[rawKey]]);
    if (safeEntries.length >= MAX_ALIGN_KEYS) break;
  }

  const domIndex = buildDomMatchIndex(opts?.visibleTextSamples, opts?.visibleDomCues);
  const sampleItems = (
    opts?.sampleItems && opts.sampleItems.length > 0 ? opts.sampleItems : [sampleObject]
  ).slice(0, 12);

  const compareDeterministic = (a: string, b: string): number => {
    const la = a.toLowerCase();
    const lb = b.toLowerCase();
    if (la !== lb) return la < lb ? -1 : 1;
    return a < b ? -1 : a > b ? 1 : 0;
  };

  const evaluateKeyDomTextMatch = (keyPath: readonly string[]) => {
    if (!domIndex) {
      return {
        hitCount: 0,
        hitRatio: 0,
        bestScore: 0,
        hasHeadingCue: false,
        hasLinkCue: false,
        hasSecondaryCue: false,
        firstDomOrder: -1,
      };
    }
    let hitCount = 0;
    let bestScore = 0;
    let hasHeadingCue = false;
    let hasLinkCue = false;
    let hasSecondaryCue = false;
    let firstDomOrder = -1;
    for (const item of sampleItems) {
      let cur: unknown = item;
      for (const seg of keyPath) {
        if (UNSAFE_OBJECT_KEYS.has(seg) || !cur || typeof cur !== "object" || Array.isArray(cur)) {
          cur = undefined;
          break;
        }
        cur = (cur as Record<string, unknown>)[seg];
      }
      if (typeof cur !== "string") continue;
      const m = scoreLeafAgainstDom(cur, domIndex);
      if (m.score > 0 && m.kind === "text") {
        hitCount++;
        if (m.score > bestScore) bestScore = m.score;
        if (m.roleHint === "heading") hasHeadingCue = true;
        else if (m.roleHint === "link") hasLinkCue = true;
        else if (m.roleHint === "secondary") hasSecondaryCue = true;
        if (m.domOrder !== undefined && (firstDomOrder === -1 || m.domOrder < firstDomOrder)) {
          firstDomOrder = m.domOrder;
        }
      }
    }
    return {
      hitCount,
      hitRatio: sampleItems.length > 0 ? hitCount / sampleItems.length : 0,
      bestScore,
      hasHeadingCue,
      hasLinkCue,
      hasSecondaryCue,
      firstDomOrder,
    };
  };

  for (const [rawKey, rawVal] of safeEntries) {
    if (isSensitiveParamKey(rawKey)) {
      excludedSourceKeys.add(rawKey);
      continue;
    }
    const normKey = rawKey.toLowerCase().replace(/[^a-z0-9_]/g, "");
    let mapped = Object.prototype.hasOwnProperty.call(CANONICAL_FIELD_ALIASES, normKey)
      ? CANONICAL_FIELD_ALIASES[normKey]
      : undefined;
    if (
      !mapped &&
      typeof rawVal === "number" &&
      Number.isFinite(rawVal) &&
      rawVal > 0 &&
      rawVal <= 100 &&
      GENERIC_RATING_KEY_RE.test(normKey)
    ) {
      mapped = { canonical: "rating", transform: "number", priority: 5 };
    }
    if (!mapped && typeof rawVal === "string" && asked.has(normKey.replace(/_?name$/, ""))) {
      mapped = { canonical: "title", transform: "trim", priority: 7 };
    }
    if (!mapped) continue;
    if (rawVal === undefined || rawVal === null) continue;
    if (typeof rawVal === "string") {
      if (!rawVal.trim()) continue;
      if (isPaymentCardText(rawVal) || detectPlaintextSecretOrCard(rawVal) !== null) {
        excludedSourceKeys.add(rawKey);
        continue;
      }
    }
    if (Array.isArray(rawVal) && rawVal.length === 0) continue;
    // Never map status/error envelope `message` strings (e.g. "No results for boots") as content titles
    if (
      normKey === "message" &&
      (isEnvelope || (typeof rawVal === "string" && NON_CONTENT_MESSAGE_RE.test(rawVal.trim())))
    ) {
      excludedSourceKeys.add(rawKey);
      continue;
    }
    if (mapped.canonical === "url") {
      if (hasImageKeyComponent(rawKey)) {
        excludedSourceKeys.add(rawKey);
        continue;
      }
      if (typeof rawVal === "string" && IMAGE_URL_VAL_RE.test(rawVal.trim())) {
        excludedSourceKeys.add(rawKey);
        continue;
      }
    }
    if (mapped.canonical === "status") {
      const sStr = String(rawVal).trim();
      if (typeof rawVal === "number" || /^\d+$/.test(sStr)) {
        excludedSourceKeys.add(rawKey);
        continue;
      }
    }
    const existingPriority = fieldPriorities[mapped.canonical] ?? -1;
    const existingKey = fieldSourceKeys[mapped.canonical];
    if (mapped.priority < existingPriority) continue;
    if (mapped.priority === existingPriority && existingKey !== undefined) {
      const lowerRaw = rawKey.toLowerCase();
      const lowerExisting = existingKey.toLowerCase();
      const cmpLower = lowerRaw < lowerExisting ? -1 : lowerRaw > lowerExisting ? 1 : 0;
      const cmpExact = rawKey < existingKey ? -1 : rawKey > existingKey ? 1 : 0;
      if (cmpLower > 0 || (cmpLower === 0 && cmpExact >= 0)) {
        continue;
      }
    }

    const effectiveTransform: FieldExtractRule["transform"] =
      (mapped.canonical === "summary" || mapped.canonical === "title") &&
      typeof rawVal === "string" &&
      CONTAINS_HTML_TAG_RE.test(rawVal)
        ? "strip_html"
        : mapped.transform;
    if (existingKey !== undefined) {
      mappedSourceKeys.delete(existingKey);
    }
    fields[mapped.canonical] = {
      path: encodeJsonKeySegment(rawKey),
      transform: effectiveTransform,
      regexGroup: 1,
      ...(effectiveTransform === "url" && safeOriginPrefix ? { urlPrefix: safeOriginPrefix } : {}),
    };
    fieldPriorities[mapped.canonical] = mapped.priority;
    fieldSourceKeys[mapped.canonical] = rawKey;
    mappedSourceKeys.add(rawKey);
  }

  // Generic timestamp value-shape fallback for unseen date/time field names (e.g. "2026.12.15 18:08")
  if (!fields.publishedAt) {
    for (const [rawKey, rawVal] of safeEntries) {
      if (mappedSourceKeys.has(rawKey) || excludedSourceKeys.has(rawKey)) continue;
      if (typeof rawVal !== "string") continue;
      if (/^(?:birth|dob|expir|valid_?until)/i.test(rawKey)) continue;
      const trimmed = rawVal.trim();
      if (DATE_TIME_VALUE_RE.test(trimmed)) {
        fields.publishedAt = {
          path: encodeJsonKeySegment(rawKey),
          transform: "trim",
          regexGroup: 1,
        };
        mappedSourceKeys.add(rawKey);
        break;
      }
    }
  }

  // Layer 2: Global title resolution with deterministic tie-breaking + optional visible DOM cues.
  // Exact 1-level nested canonical titles (`attributes.title`, `node.name`, `meta.headline`) outrank
  // weak generic top-level aliases (`label`, `text`, `content`, `message`, priority <= 4) AND
  // arbitrary top-level non-canonical strings so Strapi/GraphQL objects never map auxiliary labels as title.
  const hasWeakTopLevelTitle = Boolean(fields.title) && (fieldPriorities.title ?? 0) <= 4;
  const weakTitleDomHits =
    hasWeakTopLevelTitle && domIndex && fieldSourceKeys.title
      ? evaluateKeyDomTextMatch([fieldSourceKeys.title]).hitCount
      : 0;
  let resolvedTitleValue =
    fieldSourceKeys.title && typeof sampleObject[fieldSourceKeys.title] === "string"
      ? String(sampleObject[fieldSourceKeys.title]).trim()
      : "";

  if ((!fields.title || hasWeakTopLevelTitle) && !isEnvelope) {
    // Keep `meta` eligible for exact nested `meta.headline`/`meta.title` while excluding auxiliary entity parents (`author`, `vendor`, `user`)
    const NON_CONTENT_NESTED_PARENT_RE =
      /^(?:author|authors?|writer|creator|publisher|owner|user|users?|profile|account|member|sender|recipient|assignee|reviewer|company|org|organization|vendor|brand|seller|store|shop|channel|source|provider|category|categories|tag|tags|location|address|geo|place|venue|media|image|photo|avatar|thumbnail|icon|video|audio|file|asset|seo|stats|metrics|counts?|links?|urls?|social|contact|parent|breadcrumbs?|nav|menu|header|footer|config|settings|permissions?|flags?)$/i;
    const CONTENT_WRAPPER_PARENT_RE =
      /^(?:attributes|node|data|item|content|article|post|product|entry|record|doc|document|fields|details|info|properties|payload|body|summary|snippet|meta|metadata)$/i;
    const pickNestedTitleCandidate = (canonicalOnly: boolean) => {
      let nestedPath: string | null = null;
      let nestedParentKey: string | null = null;
      let nestedSubKey: string | null = null;
      let nestedScore = -Infinity;
      let nestedVal = "";
      for (const [rawKey, rawVal] of safeEntries) {
        if (!rawVal || typeof rawVal !== "object" || Array.isArray(rawVal)) continue;
        if (NON_TITLE_KEY_RE.test(rawKey) || NON_CONTENT_NESTED_PARENT_RE.test(rawKey)) continue;
        const subObj = rawVal as Record<string, unknown>;
        const subKeys = Object.keys(subObj);
        let subCount = 0;
        for (const subKey of subKeys) {
          if (UNSAFE_OBJECT_KEYS.has(subKey)) continue;
          if (++subCount > MAX_NESTED_KEYS) break;
          if (isSensitiveParamKey(subKey)) continue;
          const subVal = subObj[subKey];
          if (typeof subVal !== "string") continue;
          const val = subVal.trim();
          if (val.length < 3 || val.length > 240) continue;
          if (NON_TITLE_KEY_RE.test(subKey)) continue;
          if (MACHINE_VALUE_RE.test(val) || isLikelyOpaqueId(val)) continue;
          if (isSensitiveVisibleText(val)) continue;
          if (!/\p{L}/u.test(val)) continue;
          const normSub = subKey.toLowerCase().replace(/[^a-z0-9_]/g, "");
          const subAlias = Object.prototype.hasOwnProperty.call(CANONICAL_FIELD_ALIASES, normSub)
            ? CANONICAL_FIELD_ALIASES[normSub]
            : undefined;
          if (canonicalOnly) {
            if (!(subAlias?.canonical === "title" && subAlias.priority >= 8)) {
              continue;
            }
            // When overriding a weak top-level title (e.g. `text`/`label`), require an exact title/headline/product_name
            // OR a genuine content-wrapper parent (never promoting auxiliary entity names like `author.name`).
            if (hasWeakTopLevelTitle && subAlias.priority < 9 && !CONTENT_WRAPPER_PARENT_RE.test(rawKey)) {
              continue;
            }
          }
          const hasSpaces = /\s/.test(val);
          let s = (hasSpaces ? 20 : 5) + Math.min(val.length, 80) * 0.1;
          if (subAlias?.canonical === "title") {
            s += subAlias.priority * 20;
          } else if (subAlias?.canonical === "summary") {
            s -= 40;
          }
          if (domIndex) {
            const domMatch = evaluateKeyDomTextMatch([rawKey, subKey]);
            if (domMatch.hitCount > 0) {
              s += domMatch.hasHeadingCue
                ? 120
                : domMatch.hasLinkCue
                  ? 95
                  : domMatch.bestScore >= 0.95
                    ? 80
                    : 50;
              if (sampleItems.length >= 2) s += Math.round(domMatch.hitRatio * 40);
            }
          }
          const candPath = `${encodeJsonKeySegment(rawKey)}.${encodeJsonKeySegment(subKey)}`;
          if (
            s > nestedScore ||
            (s === nestedScore &&
              nestedPath !== null &&
              compareDeterministic(candPath, nestedPath) < 0)
          ) {
            nestedScore = s;
            nestedPath = candPath;
            nestedParentKey = rawKey;
            nestedSubKey = subKey;
            nestedVal = val;
          }
        }
      }
      return nestedPath && nestedParentKey && nestedSubKey
        ? { nestedPath, nestedParentKey, nestedSubKey, nestedVal }
        : null;
    };

    const applyNestedSelection = (sel: {
      nestedPath: string;
      nestedParentKey: string;
      nestedSubKey: string;
      nestedVal: string;
    }) => {
      const { nestedPath, nestedParentKey, nestedSubKey, nestedVal } = sel;
      if (hasWeakTopLevelTitle && fieldSourceKeys.title) {
        mappedSourceKeys.delete(fieldSourceKeys.title);
      }
      fields.title = {
        path: nestedPath,
        transform: CONTAINS_HTML_TAG_RE.test(nestedVal) ? "strip_html" : "trim",
        regexGroup: 1,
      };
      resolvedTitleValue = nestedVal;
      // Also inspect that same nested object structurally for a secondary description/category label or child record array
      const parentObj = sampleObject[nestedParentKey];
      if (parentObj && typeof parentObj === "object" && !Array.isArray(parentObj)) {
        let bestNestedSummary: { path: string; val: string; priority: number } | null = null;
        let bestNestedCategory: { path: string; priority: number } | null = null;
        const parentRec = parentObj as Record<string, unknown>;
        let pSubCount = 0;
        for (const sk of Object.keys(parentRec)) {
          if (UNSAFE_OBJECT_KEYS.has(sk)) continue;
          if (++pSubCount > MAX_NESTED_KEYS) break;
          if (sk === nestedSubKey || isSensitiveParamKey(sk)) continue;
          const sv = parentRec[sk];
          const normSk = sk.toLowerCase().replace(/[^a-z0-9_]/g, "");
          const skAlias = Object.prototype.hasOwnProperty.call(CANONICAL_FIELD_ALIASES, normSk)
            ? CANONICAL_FIELD_ALIASES[normSk]
            : undefined;
          const fullSubPath = `${encodeJsonKeySegment(nestedParentKey)}.${encodeJsonKeySegment(sk)}`;
          if (
            !fields.summary &&
            skAlias?.canonical === "summary" &&
            typeof sv === "string" &&
            sv.trim().length >= 5 &&
            !isSensitiveVisibleText(sv)
          ) {
            if (
              !bestNestedSummary ||
              skAlias.priority > bestNestedSummary.priority ||
              (skAlias.priority === bestNestedSummary.priority &&
                compareDeterministic(fullSubPath, bestNestedSummary.path) < 0)
            ) {
              bestNestedSummary = { path: fullSubPath, val: sv.trim(), priority: skAlias.priority };
            }
          } else if (
            !fields.category &&
            typeof sv === "string" &&
            sv.trim().length >= 2 &&
            sv.trim().length <= 60 &&
            sv.trim().toLowerCase() !== nestedVal.toLowerCase() &&
            /\p{L}/u.test(sv) &&
            !NON_TITLE_KEY_RE.test(sk) &&
            !MACHINE_VALUE_RE.test(sv.trim()) &&
            !isLikelyOpaqueId(sv.trim()) &&
            !isSensitiveVisibleText(sv) &&
            skAlias?.canonical !== "summary" &&
            skAlias?.canonical !== "url"
          ) {
            const catPrio = skAlias?.canonical === "category" ? skAlias.priority + 10 : 1;
            if (
              !bestNestedCategory ||
              catPrio > bestNestedCategory.priority ||
              (catPrio === bestNestedCategory.priority &&
                compareDeterministic(fullSubPath, bestNestedCategory.path) < 0)
            ) {
              bestNestedCategory = { path: fullSubPath, priority: catPrio };
            }
          } else if (
            !fields.summary &&
            !bestNestedSummary &&
            Array.isArray(sv) &&
            sv.length >= 1 &&
            sv[0] &&
            typeof sv[0] === "object" &&
            !Array.isArray(sv[0])
          ) {
            bestNestedSummary = { path: fullSubPath, val: "", priority: 1 };
          }
        }
        if (bestNestedCategory && !fields.category) {
          fields.category = { path: bestNestedCategory.path, transform: "trim", regexGroup: 1 };
        }
        if (bestNestedSummary && !fields.summary) {
          fields.summary = {
            path: bestNestedSummary.path,
            transform: CONTAINS_HTML_TAG_RE.test(bestNestedSummary.val) ? "strip_html" : "trim",
            regexGroup: 1,
          };
        }
      }
    };

    const nestedCanonical = pickNestedTitleCandidate(true);
    if (nestedCanonical) {
      applyNestedSelection(nestedCanonical);
    } else if (!fields.title || (Boolean(domIndex) && hasWeakTopLevelTitle && weakTitleDomHits === 0)) {
      const overridingWeakTitle = Boolean(fields.title) && hasWeakTopLevelTitle && weakTitleDomHits === 0;
      let bestKey: string | null = null;
      let bestScore = -1;
      let bestVal = "";
      let bestHadDomHit = false;
      for (const [rawKey, rawVal] of safeEntries) {
        if (excludedSourceKeys.has(rawKey) || mappedSourceKeys.has(rawKey)) continue;
        if (typeof rawVal !== "string") continue;
        const val = rawVal.trim();
        if (val.length < 3 || val.length > 240) continue;
        if (NON_TITLE_KEY_RE.test(rawKey) || isSensitiveParamKey(rawKey)) continue;
        if (MACHINE_VALUE_RE.test(val) || isLikelyOpaqueId(val)) continue;
        if (CURRENCY_VALUE_RE.test(val) || DATE_TIME_VALUE_RE.test(val)) continue;
        if (isSensitiveVisibleText(val)) continue;
        if (!/\p{L}/u.test(val)) continue;
        const hasSpaces = /\s/.test(val);
        let score = (hasSpaces ? 20 : 5) + Math.min(val.length, 80) * 0.1;
        let domHits = 0;
        if (domIndex) {
          const domMatch = evaluateKeyDomTextMatch([rawKey]);
          domHits = domMatch.hitCount;
          if (domMatch.hitCount > 0) {
            score += domMatch.hasHeadingCue
              ? 120
              : domMatch.hasLinkCue
                ? 95
                : domMatch.bestScore >= 0.95
                  ? 80
                  : 50;
            if (sampleItems.length >= 2) {
              score += Math.round(domMatch.hitRatio * 40);
            }
            if (val.length >= 4 && val.length <= 70 && !/[.!?]$/.test(val)) {
              score += 12;
            }
            if (val.length > 90 || /[.!?]\s+\p{L}/u.test(val)) {
              score -= 15;
            }
            const keyTokens = splitKeyTokens(rawKey);
            if (keyTokens.some((t) => TITLE_HINT_TOKENS.has(t))) {
              score += 18;
            }
            if (keyTokens.some((t) => SUMMARY_HINT_TOKENS.has(t))) {
              score -= 20;
            }
            if (domMatch.firstDomOrder >= 0) {
              score += Math.max(0, 8 - domMatch.firstDomOrder * 0.5);
            }
          }
        }
        if (overridingWeakTitle && domHits === 0) continue;
        if (
          score > bestScore ||
          (score === bestScore &&
            bestKey !== null &&
            compareDeterministic(rawKey, bestKey) < 0)
        ) {
          bestScore = score;
          bestKey = rawKey;
          bestVal = val;
          bestHadDomHit = domHits > 0;
        }
      }
      if (bestKey && (!overridingWeakTitle || bestHadDomHit)) {
        if (overridingWeakTitle && fieldSourceKeys.title) {
          mappedSourceKeys.delete(fieldSourceKeys.title);
        }
        fields.title = {
          path: encodeJsonKeySegment(bestKey),
          transform: CONTAINS_HTML_TAG_RE.test(bestVal) ? "strip_html" : "trim",
          regexGroup: 1,
        };
        fieldSourceKeys.title = bestKey;
        resolvedTitleValue = bestVal;
        mappedSourceKeys.add(bestKey);
      } else if (!fields.title) {
        const nestedAny = pickNestedTitleCandidate(false);
        if (nestedAny) {
          applyNestedSelection(nestedAny);
        }
      }
    }
  }

  // URL resolution: supports both unmapped URL inference AND DOM-guided correction of conflicting
  // canonical URL aliases, while preserving exact legacy selection on zero DOM match
  // and full host+path-case discrimination on absolute URLs.
  {
    const existingUrlKey = fieldSourceKeys.url;
    const isUrlCandidateValue = (rawKey: string, rawVal: unknown): string | null => {
      if (typeof rawVal !== "string") return null;
      if (hasImageKeyComponent(rawKey) || isSensitiveParamKey(rawKey)) return null;
      const val = rawVal.trim();
      if (!/^https?:\/\/\S+$/i.test(val) && !/^\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/.test(val)) {
        return null;
      }
      if (IMAGE_URL_VAL_RE.test(val) || isSensitiveVisibleText(val)) return null;
      return val;
    };

    if (!fields.url && !domIndex) {
      for (const [rawKey, rawVal] of safeEntries) {
        if (excludedSourceKeys.has(rawKey) || mappedSourceKeys.has(rawKey)) continue;
        if (!isUrlCandidateValue(rawKey, rawVal)) continue;
        fields.url = {
          path: encodeJsonKeySegment(rawKey),
          transform: "url",
          regexGroup: 1,
          ...(safeOriginPrefix ? { urlPrefix: safeOriginPrefix } : {}),
        };
        fieldSourceKeys.url = rawKey;
        mappedSourceKeys.add(rawKey);
        break;
      }
    } else if (domIndex) {
      const titleSlugTokens = new Set(extractMatchTokens(normalizeMatchText(resolvedTitleValue)));
      let legacyFirstUrlKey: string | null = null;
      let bestDomUrlKey: string | null = null;
      let bestDomUrlScore = -Infinity;
      let bestDomUrlEvidence = 0;
      let existingUrlEvidence = 0;

      for (const [rawKey, rawVal] of safeEntries) {
        const isExistingUrl = existingUrlKey !== undefined && rawKey === existingUrlKey;
        if (excludedSourceKeys.has(rawKey) || (mappedSourceKeys.has(rawKey) && !isExistingUrl)) {
          continue;
        }
        const val = isUrlCandidateValue(rawKey, rawVal);
        if (!val) continue;
        if (!legacyFirstUrlKey && !isExistingUrl) {
          legacyFirstUrlKey = rawKey;
        }

        let hrefDomHits = 0;
        let maxHrefScore = 0;
        for (const item of sampleItems) {
          const iv = item[rawKey];
          if (typeof iv !== "string") continue;
          const hm = matchHrefAgainstDom(iv, domIndex);
          if (hm.score > 0) {
            hrefDomHits++;
            if (hm.score > maxHrefScore) maxHrefScore = hm.score;
          }
        }
        let domEvidence = 0;
        if (hrefDomHits > 0) {
          domEvidence =
            maxHrefScore +
            (sampleItems.length >= 2 ? Math.round((hrefDomHits / sampleItems.length) * 30) : 0);
        } else if (domIndex.exactTexts.has(normalizeMatchText(val))) {
          domEvidence = 60;
        }
        if (isExistingUrl) {
          existingUrlEvidence = domEvidence;
        }
        if (domEvidence <= 0) continue;

        let s = 20 + domEvidence;
        const parsedKeys = extractHrefMatchKeys(val);
        const primaryPath = parsedKeys?.relLowerKey ?? val.toLowerCase();
        if (titleSlugTokens.size > 0) {
          const urlTokens = extractMatchTokens(primaryPath);
          let shared = 0;
          for (const ut of urlTokens) {
            if (titleSlugTokens.has(ut)) shared++;
          }
          if (shared > 0) s += Math.min(45, shared * 22);
        }
        const keyTokens = splitKeyTokens(rawKey);
        if (keyTokens.some((t) => URL_HINT_TOKENS.has(t))) {
          s += 20;
        }
        if (INTERNAL_URL_PATH_RE.test(primaryPath)) {
          s -= 35;
        }
        if (
          s > bestDomUrlScore ||
          (s === bestDomUrlScore && bestDomUrlKey !== null && compareDeterministic(rawKey, bestDomUrlKey) < 0)
        ) {
          bestDomUrlScore = s;
          bestDomUrlKey = rawKey;
          bestDomUrlEvidence = domEvidence;
        }
      }

      if (!fields.url) {
        const chosenKey = bestDomUrlKey ?? legacyFirstUrlKey;
        if (chosenKey) {
          fields.url = {
            path: encodeJsonKeySegment(chosenKey),
            transform: "url",
            regexGroup: 1,
            ...(safeOriginPrefix ? { urlPrefix: safeOriginPrefix } : {}),
          };
          fieldSourceKeys.url = chosenKey;
          mappedSourceKeys.add(chosenKey);
        }
      } else if (
        bestDomUrlKey &&
        bestDomUrlKey !== existingUrlKey &&
        bestDomUrlEvidence > existingUrlEvidence
      ) {
        if (existingUrlKey) {
          mappedSourceKeys.delete(existingUrlKey);
        }
        fields.url = {
          path: encodeJsonKeySegment(bestDomUrlKey),
          transform: "url",
          regexGroup: 1,
          ...(safeOriginPrefix ? { urlPrefix: safeOriginPrefix } : {}),
        };
        fieldSourceKeys.url = bestDomUrlKey;
        mappedSourceKeys.add(bestDomUrlKey);
      }
    }
  }

  // Price resolution: supports both unmapped price inference AND DOM-guided correction of conflicting
  // canonical price aliases (e.g. price: 65 vs sale_price: 49 when DOM renders $49.00),
  // while preserving exact legacy selection on zero DOM match and locale currency parsing.
  {
    const existingPriceKey = fieldSourceKeys.price;
    if (!fields.price && !domIndex) {
      for (const [rawKey, rawVal] of safeEntries) {
        if (excludedSourceKeys.has(rawKey) || mappedSourceKeys.has(rawKey)) continue;
        if (typeof rawVal === "string" && CURRENCY_VALUE_RE.test(rawVal.trim())) {
          if (isSensitiveVisibleText(rawVal)) continue;
          fields.price = { path: encodeJsonKeySegment(rawKey), transform: "price", regexGroup: 1 };
          fieldSourceKeys.price = rawKey;
          mappedSourceKeys.add(rawKey);
          break;
        }
      }
    } else if (domIndex) {
      let legacyFirstPriceKey: string | null = null;
      let bestDomPriceKey: string | null = null;
      let bestDomPriceTransform: "price" | "price_cents" = "price";
      let bestDomPriceScore = -Infinity;
      let bestDomPriceEvidence = 0;
      let existingPriceEvidence = 0;

      for (const [rawKey, rawVal] of safeEntries) {
        const isExistingPrice = existingPriceKey !== undefined && rawKey === existingPriceKey;
        if (excludedSourceKeys.has(rawKey) || (mappedSourceKeys.has(rawKey) && !isExistingPrice)) {
          continue;
        }
        const normKey = rawKey.toLowerCase().replace(/[^a-z0-9_]/g, "");
        const canonicalAlias = Object.prototype.hasOwnProperty.call(CANONICAL_FIELD_ALIASES, normKey)
          ? CANONICAL_FIELD_ALIASES[normKey]
          : undefined;
        const isCanonicalPriceAlias = canonicalAlias?.canonical === "price";
        if (
          !isCanonicalPriceAlias &&
          (isSensitiveParamKey(rawKey) || NON_TITLE_KEY_RE.test(rawKey) || NON_PRICE_KEY_RE.test(rawKey))
        ) {
          continue;
        }
        const keyTokens = splitKeyTokens(rawKey);
        const hasPriceHint = isCanonicalPriceAlias || keyTokens.some((t) => PRICE_HINT_TOKENS.has(t));
        let domEvidence = 0;
        let s = -Infinity;
        let transform: "price" | "price_cents" =
          canonicalAlias?.transform === "price_cents" ? "price_cents" : "price";

        if (typeof rawVal === "string" && CURRENCY_VALUE_RE.test(rawVal.trim())) {
          if (isSensitiveVisibleText(rawVal)) continue;
          if (!legacyFirstPriceKey && !isExistingPrice) {
            legacyFirstPriceKey = rawKey;
          }
          const normCur = normalizeMatchText(rawVal);
          const cPrice = parseCanonicalPriceNumber(rawVal);
          let curHits = 0;
          for (const item of sampleItems) {
            const iv = item[rawKey];
            if (typeof iv !== "string") continue;
            const ivPrice = parseCanonicalPriceNumber(iv);
            if (
              domIndex.currencyStrings.has(normalizeMatchText(iv)) ||
              (ivPrice && domIndex.currencyNumbers.has(ivPrice))
            ) {
              curHits++;
            }
          }
          if (curHits > 0 || (cPrice && domIndex.currencyNumbers.has(cPrice))) {
            domEvidence =
              90 + (sampleItems.length >= 2 ? Math.round((curHits / sampleItems.length) * 30) : 0);
            s = 40 + domEvidence + (hasPriceHint ? 20 : 0);
          } else if (domIndex.exactTexts.has(normCur)) {
            domEvidence = 70;
            s = 40 + domEvidence + (hasPriceHint ? 20 : 0);
          }
        } else if (
          (typeof rawVal === "number" && Number.isFinite(rawVal) && rawVal >= 0 && rawVal < 1_000_000_000) ||
          (typeof rawVal === "string" &&
            /^\d[\d.,\s\u00A0']*\d$|^\d$/.test(rawVal.trim()))
        ) {
          const cPrice =
            transform === "price_cents" && typeof rawVal === "number"
              ? (rawVal / 100).toFixed(2)
              : parseCanonicalPriceNumber(rawVal);
          if (cPrice && domIndex.currencyNumbers.has(cPrice)) {
            let curHits = 0;
            for (const item of sampleItems) {
              const iv = item[rawKey];
              if (typeof iv !== "number" && typeof iv !== "string") continue;
              const ivPrice =
                transform === "price_cents" && typeof iv === "number"
                  ? (iv / 100).toFixed(2)
                  : parseCanonicalPriceNumber(iv);
              if (ivPrice && domIndex.currencyNumbers.has(ivPrice)) curHits++;
            }
            domEvidence =
              100 + (sampleItems.length >= 2 ? Math.round((curHits / sampleItems.length) * 30) : 0);
            s = domEvidence + (hasPriceHint ? 20 : 0);
          } else if (
            typeof rawVal === "number" &&
            Number.isInteger(rawVal) &&
            rawVal >= 100 &&
            hasPriceHint &&
            domIndex.currencyNumbers.has((rawVal / 100).toFixed(2))
          ) {
            domEvidence = 85;
            s = 85 + (hasPriceHint ? 15 : 0);
            transform = "price_cents";
          }
        }

        if (isExistingPrice) {
          existingPriceEvidence = domEvidence;
        }
        if (domEvidence <= 0) continue;

        if (
          s > bestDomPriceScore ||
          (s === bestDomPriceScore &&
            bestDomPriceKey !== null &&
            compareDeterministic(rawKey, bestDomPriceKey) < 0)
        ) {
          bestDomPriceScore = s;
          bestDomPriceKey = rawKey;
          bestDomPriceTransform = transform;
          bestDomPriceEvidence = domEvidence;
        }
      }

      if (!fields.price) {
        if (bestDomPriceKey && bestDomPriceScore > 0) {
          fields.price = {
            path: encodeJsonKeySegment(bestDomPriceKey),
            transform: bestDomPriceTransform,
            regexGroup: 1,
          };
          fieldSourceKeys.price = bestDomPriceKey;
          mappedSourceKeys.add(bestDomPriceKey);
        } else if (legacyFirstPriceKey) {
          fields.price = {
            path: encodeJsonKeySegment(legacyFirstPriceKey),
            transform: "price",
            regexGroup: 1,
          };
          fieldSourceKeys.price = legacyFirstPriceKey;
          mappedSourceKeys.add(legacyFirstPriceKey);
        }
      } else if (
        bestDomPriceKey &&
        bestDomPriceKey !== existingPriceKey &&
        bestDomPriceEvidence > existingPriceEvidence
      ) {
        if (existingPriceKey) {
          mappedSourceKeys.delete(existingPriceKey);
        }
        fields.price = {
          path: encodeJsonKeySegment(bestDomPriceKey),
          transform: bestDomPriceTransform,
          regexGroup: 1,
        };
        fieldSourceKeys.price = bestDomPriceKey;
        mappedSourceKeys.add(bestDomPriceKey);
      }
    }
  }

  // DOM-guided summary mapping for opaque enterprise secondary copy fields (`sub_copy`, etc.)
  if (!fields.summary && fields.title && domIndex && !isEnvelope) {
    const titleNorm = normalizeMatchText(resolvedTitleValue);
    let bestSummaryKey: string | null = null;
    let bestSummaryVal = "";
    let bestSummaryScore = -Infinity;
    for (const [rawKey, rawVal] of safeEntries) {
      if (excludedSourceKeys.has(rawKey) || mappedSourceKeys.has(rawKey)) continue;
      if (typeof rawVal !== "string") continue;
      const val = rawVal.trim();
      if (val.length < 10 || val.length > 600) continue;
      if (NON_TITLE_KEY_RE.test(rawKey) || isSensitiveParamKey(rawKey)) continue;
      if (MACHINE_VALUE_RE.test(val) || isLikelyOpaqueId(val)) continue;
      if (CURRENCY_VALUE_RE.test(val) || DATE_TIME_VALUE_RE.test(val)) continue;
      if (isSensitiveVisibleText(val)) continue;
      if (!/\p{L}/u.test(val) || !/\s/.test(val)) continue;
      const valNorm = normalizeMatchText(val);
      if (titleNorm && valNorm === titleNorm) continue;

      const domMatch = evaluateKeyDomTextMatch([rawKey]);
      if (domMatch.hitCount === 0) continue;

      let s = domMatch.bestScore >= 0.95 ? 80 : 50;
      if (domMatch.hasSecondaryCue && !domMatch.hasHeadingCue) s += 25;
      if (sampleItems.length >= 2) s += Math.round(domMatch.hitRatio * 30);
      const keyTokens = splitKeyTokens(rawKey);
      if (keyTokens.some((t) => SUMMARY_HINT_TOKENS.has(t))) s += 25;
      s += Math.min(val.length, 160) * 0.15;

      if (
        s > bestSummaryScore ||
        (s === bestSummaryScore &&
          bestSummaryKey !== null &&
          compareDeterministic(rawKey, bestSummaryKey) < 0)
      ) {
        bestSummaryScore = s;
        bestSummaryKey = rawKey;
        bestSummaryVal = val;
      }
    }
    if (bestSummaryKey && bestSummaryScore >= 50) {
      fields.summary = {
        path: encodeJsonKeySegment(bestSummaryKey),
        transform: CONTAINS_HTML_TAG_RE.test(bestSummaryVal) ? "strip_html" : "trim",
        regexGroup: 1,
      };
      mappedSourceKeys.add(bestSummaryKey);
    }
  }

  // Layer 3: For single-record flat JSON objects (e.g. IP/geo/weather/status/metadata APIs),
  // preserve up to 10 safe non-sensitive scalar fields so we never discard 95% of the record.
  // Respects excludedSourceKeys (never reintroduces intentionally rejected numeric status or envelope fields).
  if (opts?.preserveScalarFields && !isEnvelope && Object.keys(fields).length <= 3) {
    const NON_MEASUREMENT_NUM_KEY_RE =
      /^(?:id|uid|code|status(?:_?code)?|err(?:or|no)?(?:_?code)?|ret|ok|success|count|total(?:_?(?:count|items?|results?|pages?|records?|hits?|rows?|elements?|entries))?|(?:current|last|first|next|prev(?:ious)?|start|end|from|to)_?page|page(?:_?(?:size|num(?:ber)?|count|index))?|per_?page|(?:items?|records?|rows?)_?per_?page|from|to|start|end|limit|max_?(?:results?|items?|pages?)|min_?(?:results?|items?)|offset|skip|take|size|length|(?:num|number)_?(?:of_?)?(?:results?|items?|pages?|elements?|records?|rows?|entries)|(?:item|result|record|row|hit|element|elements)_?count|index|idx|version|v|ttl|expires?_?in|timestamp|ts|time|created|updated)$/i;
    const extraFields: Record<string, FieldExtractRule> = {};
    let informativeExtra = 0;
    let informativeNumericExtra = 0;
    const mappedNumericFields = Object.values(fields).filter((r) => r.transform === "number").length;
    for (const [rawKey, rawVal] of safeEntries) {
      if (Object.keys(fields).length + Object.keys(extraFields).length >= 10) break;
      if (mappedSourceKeys.has(rawKey) || excludedSourceKeys.has(rawKey) || rawKey.startsWith("@")) continue;
      if (rawVal === undefined || rawVal === null) continue;
      if (typeof rawVal !== "string" && typeof rawVal !== "number" && typeof rawVal !== "boolean") {
        continue;
      }
      if (isSensitiveParamKey(rawKey)) continue;
      const cleanKey = rawKey.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^_+|(?<!_)_+$/g, "").slice(0, 32);
      if (
        !cleanKey ||
        cleanKey === "__proto__" ||
        cleanKey === "constructor" ||
        cleanKey === "prototype" ||
        cleanKey in fields ||
        cleanKey in extraFields
      ) {
        continue;
      }
      const encodedPath = encodeJsonKeySegment(rawKey);
      if (typeof rawVal === "string") {
        const trimmed = rawVal.trim();
        if (!trimmed || trimmed.length > 200) continue;
        if (isSensitiveSecretValue(trimmed) || isLikelyOpaqueId(trimmed) || isPaymentCardText(trimmed)) continue;
        if (UUID_DEFAULT_RE.test(trimmed)) continue;
        extraFields[cleanKey] = { path: encodedPath, transform: "trim", regexGroup: 1 };
        if (!NON_TITLE_KEY_RE.test(rawKey)) informativeExtra++;
      } else if (typeof rawVal === "number" && Number.isFinite(rawVal)) {
        const normNumKey = rawKey.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
        extraFields[cleanKey] = { path: encodedPath, transform: "number", regexGroup: 1 };
        if (!NON_TITLE_KEY_RE.test(rawKey) && !NON_MEASUREMENT_NUM_KEY_RE.test(normNumKey)) {
          informativeExtra++;
          informativeNumericExtra++;
        }
      } else if (typeof rawVal === "boolean") {
        extraFields[cleanKey] = { path: encodedPath, transform: "boolean", regexGroup: 1 };
      }
    }
    if (fields.title || informativeExtra >= 3 || mappedNumericFields + informativeNumericExtra >= 2) {
      Object.assign(fields, extraFields);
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
  const $ = loadPage(html);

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
