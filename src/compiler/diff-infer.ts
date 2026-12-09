import * as cheerio from "cheerio";
import type { FieldExtractRule, PreFlightStep } from "../schema/blueprint.js";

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

  // 1) Diff URL path segments
  const segsA = urlA.pathname.split("/");
  const segsB = urlB.pathname.split("/");
  let pathParamIndex = 0;
  const templateSegs = segsA.map((seg, idx) => {
    if (idx < segsB.length && seg !== segsB[idx] && seg.length > 0 && segsB[idx].length > 0) {
      const paramName = pathParamIndex === 0 ? primaryParamName : `param${pathParamIndex + 1}`;
      pathParamIndex++;
      inferredParams.add(paramName);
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

      const templated = diffNode(objA, objB, primaryParamName);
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
};

/**
 * Semantic Schema Auto-Aligner:
 * Maps arbitrary raw JSON keys from an unknown site into standardized canonical fields
 * (title, price, url, available, vendor, location, department) with deterministic transforms.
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
    fields[mapped.canonical] = {
      path: rawKey,
      transform: mapped.transform,
      regexGroup: 1,
      ...(mapped.transform === "url" && baseOrigin ? { urlPrefix: baseOrigin } : {}),
    };
    // Preserve raw numeric/string sample sanity check
    void rawVal;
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
