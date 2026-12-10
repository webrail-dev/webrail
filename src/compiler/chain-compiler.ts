import type { InputParam, PreFlightExtract, PreFlightStep } from "../schema/blueprint.js";
import {
  inferDynamicParameters,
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
  rewrittenUrlTemplate: string;
  rewrittenQueryParams: Record<string, string>;
  rewrittenBodyTemplate?: string;
  rewrittenHeaders: Record<string, string>;
  extraInputs: Record<string, InputParam>;
  chainStepCount: number;
  twoQueryDiffUsedOnChain: boolean;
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
      const next = prefix ? `${prefix}.${k}` : k;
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
  const seenValues = new Set<string>();

  const urlObj = new URL(ex.url);

  // 1) Check URL path segments (e.g. /api/products/prod_88 -> prod_88)
  for (const seg of urlObj.pathname.split("/").filter(Boolean)) {
    const decoded = decodeURIComponent(seg);
    const prod = findProducerBefore(producerMap, decoded, excludeIdx);
    if (prod && !seenValues.has(decoded)) {
      seenValues.add(decoded);
      matches.push({ producer: prod, where: "path" });
    }
  }

  // 2) Check URL query params (e.g. ?productId=prod_88)
  for (const [k, v] of urlObj.searchParams.entries()) {
    const prod = findProducerBefore(producerMap, v, excludeIdx);
    if (prod && !seenValues.has(v)) {
      seenValues.add(v);
      matches.push({ producer: prod, where: "query", key: k });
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
              if (prod && !seenValues.has(s)) {
                seenValues.add(s);
                matches.push({ producer: prod, where: "body", key: k });
              }
            } else if (v && typeof v === "object") {
              walkBody(v);
            }
          }
        }
      };
      walkBody(bodyObj);
    } catch {
      // Check raw non-JSON body against known produced tokens (length >= 6 to avoid false positives)
      for (const val of producerMap.keys()) {
        if (val.length >= 6 && !seenValues.has(val) && ex.postData.includes(val)) {
          const prod = findProducerBefore(producerMap, val, excludeIdx);
          if (prod) {
            seenValues.add(val);
            matches.push({ producer: prod, where: "body" });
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
      const prod = findProducerBefore(producerMap, hv.trim(), excludeIdx);
      if (prod && !seenValues.has(hv.trim())) {
        seenValues.add(hv.trim());
        matches.push({ producer: prod, where: "header", key: hk });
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
): MultiStepChainResult {
  // Build chronological scalar producer map from earlier exchanges
  const producerMap = new Map<string, ProducedScalar[]>();
  const windowStart = Math.max(0, targetIdx - 25);
  for (let i = windowStart; i < targetIdx; i++) {
    const scalars: ProducedScalar[] = [];
    collectProducedScalars(exchanges[i].responseJson, i, scalars);
    for (const sc of scalars) {
      const list = producerMap.get(sc.value) ?? [];
      list.push(sc);
      producerMap.set(sc.value, list);
    }
  }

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

      const paramName = nextParamName(prodIdx, m.producer.fieldName);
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
        // Replace both quoted JSON string values and unquoted numeric values cleanly
        body = body.split(`"${r.value}"`).join(`"${token}"`);
        if (/^\d+$/.test(r.value)) {
          body = body.replace(
            new RegExp(`(:\\s*)${r.value}(\\s*[,}\\]])`, "g"),
            `$1${token}$2`,
          );
        }
      } else if (r.where === "header" && r.key) {
        hdrs[r.key] = token;
      }
    }
    return { urlTemplate: u, queryParams: qp, bodyTemplate: body, headers: hdrs };
  };

  // Build ordered upstream PreFlightStep[] in chronological execution order
  const orderedIndices = Array.from(includedStepIndices).sort((a, b) => a - b);
  const preFlight: PreFlightStep[] = [];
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

    // Check if this upstream step had a 2-Query Diff sibling (e.g. user searched twice before clicking!)
    const sibling = exchanges.find(
      (other, oIdx) =>
        oIdx !== idx &&
        other.method === ex.method &&
        other.pathname === ex.pathname &&
        (other.url !== ex.url || other.postData !== ex.postData),
    );
    if (sibling && idx === orderedIndices[0]) {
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
          extraInputs[pName] = {
            type: "string",
            required: true,
            ...(resolved.isSecret ? {} : { default: resolved.defaultValue }),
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

  return {
    preFlight,
    rewrittenUrlTemplate: rewrittenTarget.urlTemplate,
    rewrittenQueryParams: rewrittenTarget.queryParams,
    rewrittenBodyTemplate: rewrittenTarget.bodyTemplate,
    rewrittenHeaders: rewrittenTarget.headers,
    extraInputs,
    chainStepCount: preFlight.length + 1,
    twoQueryDiffUsedOnChain,
  };
}
