import type { InputParam, PreFlightExtract, PreFlightStep } from "../schema/blueprint.js";
import { encodeJsonKeySegment } from "../engine/extractor.js";
import { isStrictReadOnlyLookupPost } from "../engine/safety-policy.js";
import {
  inferDynamicParameters,
  enteredIn,
  isSafeRecordedDefaultValue,
  resolveSafeRecordedDefault,
} from "./diff-infer.js";

export interface ChainableExchange {
  timestamp: number;
  method: "GET" | "POST";
  url: string;
  pathname: string;
  postData?: string;
  requestHeaders?: Record<string, string>;
  status: number;
  responseJson: unknown;
}

interface ProducedScalar {
  exchangeIdx: number;
  jsonPath: string;
  fieldName: string;
  value: string;
}

export interface MultiStepChainResult {
  preFlight: PreFlightStep[];
  /** Indices into the input exchanges array for every upstream request synthesized into preFlight. */
  sourceIndices: number[];
  rewrittenUrlTemplate: string;
  rewrittenQueryParams: Record<string, string>;
  rewrittenBodyTemplate?: string;
  rewrittenHeaders: Record<string, string>;
  extraInputs: Record<string, InputParam>;
  chainStepCount: number;
  twoQueryDiffUsedOnChain: boolean;
  /** Exact `{{stepN_...}}` body placeholders emitted into `rewrittenBodyTemplate` (provenance). */
  boundBodyPlaceholders?: string[];
}

const IGNORED_SCALAR_VALUES = new Set([
  "true",
  "false",
  "null",
  "undefined",
  "http",
  "https",
  "json",
  "text",
  "html",
  "utf-8",
  "default",
  "index",
  "active",
  "enabled",
  "disabled",
  "success",
  "error",
  "search",
  "products",
  "items",
  "results",
  "admin",
  "public",
  "private",
]);

function isCandidateDynamicValue(raw: unknown): string | null {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    const s = String(raw);
    return s.length >= 3 && s.length <= 24 ? s : null;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.length < 4 || trimmed.length > 120) return null;
    if (/\s/.test(trimmed)) return null; // IDs, slugs, tokens, handles rarely have spaces
    if (IGNORED_SCALAR_VALUES.has(trimmed.toLowerCase())) return null;
    if (/^https?:\/\//i.test(trimmed)) return null;
    return trimmed;
  }
  return null;
}

function sanitizeParamName(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^_+/, "");
  return cleaned || "val";
}

function collectProducedScalars(
  obj: unknown,
  exchangeIdx: number,
  out: ProducedScalar[],
  prefix = "",
  depth = 0,
): void {
  if (depth > 6 || out.length >= 250 || obj === null || obj === undefined) return;
  if (Array.isArray(obj)) {
    // Index first 3 elements so `items.0.id`, `products.0.variantId`, etc. are discovered cleanly
    const cap = Math.min(obj.length, 3);
    for (let i = 0; i < cap; i++) {
      const next = prefix ? `${prefix}.${i}` : String(i);
      collectProducedScalars(obj[i], exchangeIdx, out, next, depth + 1);
    }
    return;
  }
  if (typeof obj === "object") {
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const escaped = encodeJsonKeySegment(k);
      const next = prefix ? `${prefix}.${escaped}` : escaped;
      const cand = isCandidateDynamicValue(v);
      if (cand) {
        out.push({
          exchangeIdx,
          jsonPath: next,
          fieldName: k,
          value: cand,
        });
      } else if (v && typeof v === "object") {
        collectProducedScalars(v, exchangeIdx, out, next, depth + 1);
      }
    }
  }
}

function findProducerBefore(
  producerMap: Map<string, ProducedScalar[]>,
  value: string,
  excludeIdx: number,
): ProducedScalar | undefined {
  const list = producerMap.get(value);
  if (!list) return undefined;
  // Pick the latest producer strictly BEFORE excludeIdx (so self-echoed IDs don't shadow step 0!)
  for (let i = list.length - 1; i >= 0; i--) {
    if (list[i].exchangeIdx < excludeIdx) {
      return list[i];
    }
  }
  return undefined;
}

function findMatchingValueInExchange(
  ex: ChainableExchange,
  producerMap: Map<string, ProducedScalar[]>,
  excludeIdx: number,
): Array<{ producer: ProducedScalar; where: "path" | "query" | "body" | "header"; key?: string }> {
  const matches: Array<{
    producer: ProducedScalar;
    where: "path" | "query" | "body" | "header";
    key?: string;
  }> = [];
  // Deduplicate by (location, key, value) instead of value alone so the same dynamic ID
  // appearing in BOTH path + query/body/header gets rewritten in EVERY location (4.2).
  const seenLocations = new Set<string>();
  const addMatch = (
    producer: ProducedScalar,
    where: "path" | "query" | "body" | "header",
    val: string,
    key?: string,
  ) => {
    const locKey = `${where}:${key ?? ""}:${val}`;
    if (seenLocations.has(locKey)) return;
    seenLocations.add(locKey);
    matches.push({ producer, where, ...(key !== undefined ? { key } : {}) });
  };

  const urlObj = new URL(ex.url);

  // 1) Check URL path segments (e.g. /api/products/prod_88 -> prod_88)
  for (const seg of urlObj.pathname.split("/").filter(Boolean)) {
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      decoded = seg;
    }
    const prod = findProducerBefore(producerMap, decoded, excludeIdx);
    if (prod) {
      addMatch(prod, "path", decoded);
    }
  }

  // 2) Check URL query params (e.g. ?productId=prod_88)
  for (const [k, v] of urlObj.searchParams.entries()) {
    const prod = findProducerBefore(producerMap, v, excludeIdx);
    if (prod) {
      addMatch(prod, "query", v, k);
    }
  }

  // 3) Check POST body scalar fields (JSON) or raw body substrings
  if (ex.postData) {
    try {
      const bodyObj = JSON.parse(ex.postData) as unknown;
      const walkBody = (node: unknown) => {
        if (Array.isArray(node)) {
          for (const el of node) walkBody(el);
        } else if (node && typeof node === "object") {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            const s = isCandidateDynamicValue(v);
            if (s) {
              const prod = findProducerBefore(producerMap, s, excludeIdx);
              if (prod) {
                addMatch(prod, "body", s, k);
              }
            } else if (v && typeof v === "object") {
              walkBody(v);
            }
          }
        }
      };
      walkBody(bodyObj);
    } catch {
      // Check form-urlencoded or raw non-JSON body against known produced tokens
      if (ex.postData.includes("=")) {
        try {
          const sp = new URLSearchParams(ex.postData);
          for (const [k, v] of sp.entries()) {
            const prod = findProducerBefore(producerMap, v, excludeIdx);
            if (prod) {
              addMatch(prod, "body", v, k);
            }
          }
        } catch {
          // ignore
        }
      }
      for (const val of producerMap.keys()) {
        if (val.length >= 6 && ex.postData.includes(val)) {
          const prod = findProducerBefore(producerMap, val, excludeIdx);
          if (prod) {
            addMatch(prod, "body", val);
          }
        }
      }
    }
  }

  // 4) Check safe non-cookie custom headers (e.g. x-csrf-token, x-session-token, x-cart-token)
  if (ex.requestHeaders) {
    for (const [hk, hv] of Object.entries(ex.requestHeaders)) {
      const lower = hk.toLowerCase();
      if (lower === "cookie" || lower === "authorization") continue;
      const trimmed = hv.trim();
      const prod = findProducerBefore(producerMap, trimmed, excludeIdx);
      if (prod) {
        addMatch(prod, "header", trimmed, hk);
      }
    }
  }

  return matches;
}

/**
 * Deterministic Multi-Step HTTP Workflow Chain Compiler:
 * Traces backward data-flow dependencies (IDs, slugs, variantIds, session/CSRF tokens)
 * from the final recorded exchange across up to 4 upstream JSON exchanges (5-step chain),
 * automatically parameterizing inter-step bindings (`{{step0_id}}`) and step-0 search queries.
 */
export function compileMultiStepChain(
  exchanges: ChainableExchange[],
  targetIdx: number,
  initialTarget: {
    urlTemplate: string;
    queryParams: Record<string, string>;
    bodyTemplate?: string;
    headers: Record<string, string>;
  },
  maxUpstreamHops = 4,
  /** What was typed or chosen on the page: it is asked for again on the next run, in whatever request it stands. */
  enteredValues: ReadonlySet<string> = new Set(),
): MultiStepChainResult {
  // Build chronological scalar producer map ONLY from read-only / replay-safe upstream exchanges
  // (NEVER emit an earlier mutating POST/PUT/PATCH/DELETE as an automatic preflight step!).
  const producerMap = new Map<string, ProducedScalar[]>();
  const targetEx = exchanges[targetIdx];
  const windowStart = Math.max(0, targetIdx - 25);
  for (let i = windowStart; i < targetIdx; i++) {
    const candidate = exchanges[i];
    // Never treat an earlier sample of the same non-GET endpoint, HTTP 201 creation responses,
    // or ambiguous REST collection POSTs (`POST /api/products`) as a preflight producer.
    if (candidate.method !== "GET") {
      if (candidate.method === targetEx.method && candidate.pathname === targetEx.pathname) {
        continue;
      }
      if (
        !isStrictReadOnlyLookupPost({
          method: candidate.method,
          status: candidate.status,
          url: candidate.url,
          bodyTemplate: candidate.postData,
        })
      ) {
        continue;
      }
    }
    const scalars: ProducedScalar[] = [];
    collectProducedScalars(candidate.responseJson, i, scalars);
    for (const sc of scalars) {
      const list = producerMap.get(sc.value) ?? [];
      list.push(sc);
      producerMap.set(sc.value, list);
    }
  }

  // An answer that repeats what the caller says is not where it comes from.
  for (const value of enteredValues) producerMap.delete(value);

  // Backward BFS/DFS from targetIdx to find minimal upstream dependency chain
  const stepExtracts = new Map<number, PreFlightExtract[]>();
  const stepParamReplacements = new Map<
    number,
    Array<{ value: string; paramName: string; where: "path" | "query" | "body" | "header"; key?: string }>
  >();
  const includedStepIndices = new Set<number>();
  const queue: Array<{ idx: number; depth: number }> = [{ idx: targetIdx, depth: 0 }];
  const visited = new Set<number>([targetIdx]);
  const usedParamNames = new Set<string>();
  // Reuse the same extracted parameter name when multiple consumer locations (e.g. path + body)
  // reference the exact same upstream producer field (4.2).
  const producerExtractParam = new Map<string, string>();

  const nextParamName = (stepIdx: number, fieldName: string): string => {
    const base = `step${stepIdx}_${sanitizeParamName(fieldName)}`;
    if (!usedParamNames.has(base)) {
      usedParamNames.add(base);
      return base;
    }
    let n = 2;
    while (usedParamNames.has(`${base}_${n}`)) n++;
    const unique = `${base}_${n}`;
    usedParamNames.add(unique);
    return unique;
  };

  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (cur.depth >= maxUpstreamHops) continue;
    const ex = exchanges[cur.idx];
    const matches = findMatchingValueInExchange(ex, producerMap, cur.idx);

    for (const m of matches) {
      const prodIdx = m.producer.exchangeIdx;
      // Avoid duplicate chain links to the exact same pathname unless it's a genuinely earlier step
      if (prodIdx === cur.idx) continue;
      // Enforce maxUpstreamHops BEFORE recording replacements so no orphan {{stepN_*}} placeholder is emitted
      if (!includedStepIndices.has(prodIdx) && includedStepIndices.size >= maxUpstreamHops) {
        continue;
      }

      const producerKey = `${prodIdx}::${m.producer.jsonPath}`;
      let paramName = producerExtractParam.get(producerKey);
      if (!paramName) {
        paramName = nextParamName(prodIdx, m.producer.fieldName);
        producerExtractParam.set(producerKey, paramName);
      }
      const extracts = stepExtracts.get(prodIdx) ?? [];
      if (!extracts.some((e) => e.selectorOrPath === m.producer.jsonPath && e.asParam === paramName)) {
        extracts.push({
          source: "json",
          selectorOrPath: m.producer.jsonPath,
          regexGroup: 1,
          asParam: paramName,
        });
      }
      stepExtracts.set(prodIdx, extracts);

      const reps = stepParamReplacements.get(cur.idx) ?? [];
      reps.push({ value: m.producer.value, paramName, where: m.where, key: m.key });
      stepParamReplacements.set(cur.idx, reps);

      if (!includedStepIndices.has(prodIdx)) {
        includedStepIndices.add(prodIdx);
      }
      if (!visited.has(prodIdx)) {
        visited.add(prodIdx);
        queue.push({ idx: prodIdx, depth: cur.depth + 1 });
      }
    }
  }

  if (includedStepIndices.size === 0) {
    return {
      preFlight: [],
      sourceIndices: [],
      rewrittenUrlTemplate: initialTarget.urlTemplate,
      rewrittenQueryParams: initialTarget.queryParams,
      rewrittenBodyTemplate: initialTarget.bodyTemplate,
      rewrittenHeaders: initialTarget.headers,
      extraInputs: {},
      chainStepCount: 1,
      twoQueryDiffUsedOnChain: false,
    };
  }

  const applyReplacements = (
    urlTemplate: string,
    queryParams: Record<string, string>,
    bodyTemplate: string | undefined,
    headers: Record<string, string>,
    reps: Array<{ value: string; paramName: string; where: "path" | "query" | "body" | "header"; key?: string }>,
  ) => {
    let u = urlTemplate;
    const qp = { ...queryParams };
    let body = bodyTemplate;
    const hdrs = { ...headers };

    for (const r of reps) {
      const token = `{{${r.paramName}}}`;
      if (r.where === "path") {
        u = u.split(`/${encodeURIComponent(r.value)}`).join(`/${token}`);
        u = u.split(`/${r.value}`).join(`/${token}`);
      } else if (r.where === "query" && r.key) {
        qp[r.key] = token;
      } else if (r.where === "body" && body) {
        // Replace quoted JSON string values, unquoted numeric values, AND form-urlencoded values cleanly
        body = body.split(`"${r.value}"`).join(`"${token}"`);
        if (/^\d+$/.test(r.value)) {
          body = body.replace(
            new RegExp(`(:\\s*)${r.value}(\\s*[,}\\]])`, "g"),
            `$1${token}$2`,
          );
        }
        const escapedRaw = r.value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const escapedEnc = encodeURIComponent(r.value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        body = body.replace(
          new RegExp(`(=)(?:${escapedEnc}|${escapedRaw})(?=&|$)`, "g"),
          `$1${token}`,
        );
      } else if (r.where === "header" && r.key) {
        hdrs[r.key] = token;
      }
    }
    return { urlTemplate: u, queryParams: qp, bodyTemplate: body, headers: hdrs };
  };

  // Build ordered upstream PreFlightStep[] in chronological execution order
  const orderedIndices = Array.from(includedStepIndices).sort((a, b) => a - b);
  const preFlight: PreFlightStep[] = [];
  const sourceIndexSet = new Set<number>(orderedIndices);
  const extraInputs: Record<string, InputParam> = {};
  let twoQueryDiffUsedOnChain = false;

  for (const idx of orderedIndices) {
    const ex = exchanges[idx];
    const urlObj = new URL(ex.url);
    let stepUrlTemplate = `${urlObj.origin}${urlObj.pathname}`;
    let stepQueryParams: Record<string, string> = {};
    let stepBody = ex.postData;
    let stepHeaders: Record<string, string> =
      ex.method === "POST"
        ? { "content-type": "application/json", accept: "application/json" }
        : { accept: "application/json" };

    // Check if this upstream step had a 2-Query Diff sibling on the same origin + method + pathname (4.3)
    const exOrigin = urlObj.origin.toLowerCase();
    const siblingIdx = exchanges.findIndex((other, oIdx) => {
      if (oIdx === idx || other.method !== ex.method || other.pathname !== ex.pathname) {
        return false;
      }
      if (other.url === ex.url && other.postData === ex.postData) return false;
      try {
        return new URL(other.url).origin.toLowerCase() === exOrigin;
      } catch {
        return false;
      }
    });
    const sibling = siblingIdx >= 0 ? exchanges[siblingIdx] : undefined;
    if (sibling && idx === orderedIndices[0]) {
      sourceIndexSet.add(siblingIdx);
      const diff = inferDynamicParameters(
        { method: ex.method, url: ex.url, body: ex.postData },
        { method: sibling.method, url: sibling.url, body: sibling.postData },
        "query",
      );
      if (diff.inferredParams.length > 0) {
        stepUrlTemplate = diff.urlTemplate;
        stepQueryParams = diff.queryParams;
        stepBody = diff.bodyTemplate;
        twoQueryDiffUsedOnChain = true;
        for (const pName of diff.inferredParams) {
          const origKey = diff.inferredOriginalKeys?.[pName] ?? pName;
          const inferredType = diff.inferredParamTypes?.[pName] ?? "string";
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
          const typedDefault =
            resolved.isSecret
              ? undefined
              : inferredType === "number"
                ? Number.isFinite(Number(recordedVal))
                  ? Number(recordedVal)
                  : undefined
                : inferredType === "boolean"
                  ? recordedVal === "true"
                  : resolved.defaultValue;
          extraInputs[pName] = {
            type: inferredType,
            required: true,
            ...(typedDefault !== undefined ? { default: typedDefault } : {}),
          };
        }
      }
    } else {
      for (const [k, v] of urlObj.searchParams.entries()) {
        if (idx === orderedIndices[0] && /^(q|query|search|keyword|term|s)$/i.test(k) && v.trim()) {
          stepQueryParams[k] = "{{query}}";
          extraInputs.query = {
            type: "string",
            required: true,
            default: isSafeRecordedDefaultValue(v) ? v : "sample",
          };
        } else if (enteredIn(enteredValues, ex.url)(v)) {
          const name = sanitizeParamName(k);
          stepQueryParams[k] = `{{${name}}}`;
          extraInputs[name] = { type: "string", required: true, ...(isSafeRecordedDefaultValue(v) ? { default: v } : {}) };
        } else {
          stepQueryParams[k] = v;
        }
      }
    }

    const stepReps = stepParamReplacements.get(idx) ?? [];
    const rewrittenStep = applyReplacements(
      stepUrlTemplate,
      stepQueryParams,
      stepBody,
      stepHeaders,
      stepReps,
    );
    stepUrlTemplate = rewrittenStep.urlTemplate;
    stepQueryParams = rewrittenStep.queryParams;
    stepBody = rewrittenStep.bodyTemplate;
    stepHeaders = rewrittenStep.headers;

    preFlight.push({
      method: ex.method,
      urlTemplate: stepUrlTemplate,
      queryParams: Object.keys(stepQueryParams).length > 0 ? stepQueryParams : undefined,
      headers: stepHeaders,
      bodyTemplate: stepBody,
      extract: stepExtracts.get(idx) ?? [],
    });
  }

  // Rewrite target exchange using its upstream dependencies
  const targetReps = stepParamReplacements.get(targetIdx) ?? [];
  const rewrittenTarget = applyReplacements(
    initialTarget.urlTemplate,
    initialTarget.queryParams,
    initialTarget.bodyTemplate,
    initialTarget.headers,
    targetReps,
  );

  const boundBodyPlaceholders = Array.from(
    new Set(targetReps.filter((r) => r.where === "body").map((r) => `{{${r.paramName}}}`)),
  );

  return {
    preFlight,
    sourceIndices: Array.from(sourceIndexSet),
    rewrittenUrlTemplate: rewrittenTarget.urlTemplate,
    rewrittenQueryParams: rewrittenTarget.queryParams,
    rewrittenBodyTemplate: rewrittenTarget.bodyTemplate,
    rewrittenHeaders: rewrittenTarget.headers,
    extraInputs,
    chainStepCount: preFlight.length + 1,
    twoQueryDiffUsedOnChain,
    ...(boundBodyPlaceholders.length > 0 ? { boundBodyPlaceholders } : {}),
  };
}
