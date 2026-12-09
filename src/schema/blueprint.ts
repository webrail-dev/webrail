import { z } from "zod";

export const FORBIDDEN_HEADERS = new Set([
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
]);

/**
 * Static ReDoS safety guard for untrusted declarative blueprint regexes:
 * Rejects patterns >120 chars, nested quantifiers (`(a+)+`), polynomial adjacent/repeated
 * unbounded quantifiers (`^a*a*a*...$`, `^.*.*.*=$`, max 2 unbounded quantifiers total),
 * alternations under quantifiers (`(a|aa)+`), backreferences (`\1`), lookbehinds, and huge `{m,n}`.
 */
export function isSafeRegex(pattern: string): boolean {
  if (typeof pattern !== "string" || pattern.length === 0 || pattern.length > 120) {
    return false;
  }
  // Reject backreferences and lookbehinds
  if (/\\[1-9]|\(\?<[=!]/.test(pattern)) return false;
  // Reject huge explicit repetition bounds like {25} or {1,100}
  const braceMatches = pattern.matchAll(/\{(\d+)(?:,(\d*))?\}/g);
  for (const m of braceMatches) {
    const low = Number(m[1]);
    const high = m[2] ? Number(m[2]) : low;
    if (low > 12 || high > 12) return false;
  }
  // Reject nested quantifiers AND cap total quantifiers (*, +, {m,n}) to <= 2 and optional (?) to <= 3
  let depth = 0;
  let totalQuantifiers = 0;
  let optionalCount = 0;
  let dotWildcardCount = 0;
  const groupHasQuantifier: boolean[] = [];
  let inCharClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "[" && !inCharClass) {
      inCharClass = true;
      continue;
    }
    if (ch === "]" && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (inCharClass) continue;
    if (ch === "." && (pattern[i + 1] === "*" || pattern[i + 1] === "+")) {
      dotWildcardCount++;
      if (dotWildcardCount > 1) return false; // Blocks .*.* polynomial backtracking
    }
    if (ch === "(") {
      depth++;
      if (depth > 3) return false;
      groupHasQuantifier.push(false);
      continue;
    }
    if (ch === ")") {
      const hadQuant = groupHasQuantifier.pop() ?? false;
      depth = Math.max(0, depth - 1);
      const next = pattern[i + 1];
      const nextIsQuant = next === "+" || next === "*" || next === "{";
      if (hadQuant && nextIsQuant) {
        return false; // Catastrophic backtracking: e.g. (a+)+, (a|b+)*, ((a+))+
      }
      if (hadQuant || nextIsQuant) {
        for (let d = 0; d < groupHasQuantifier.length; d++) {
          groupHasQuantifier[d] = true;
        }
      }
      continue;
    }
    if (ch === "?") {
      const prev = i > 0 ? pattern[i - 1] : "";
      // Ignore non-capturing/lookahead syntax (?:, (?=, (?! and lazy modifiers *?, +?, }?
      if (prev !== "(" && prev !== "*" && prev !== "+" && prev !== "}") {
        optionalCount++;
        if (optionalCount > 3) return false; // Blocks a?a?a?...aaa exponential backtracking
      }
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "{") {
      totalQuantifiers++;
      if (totalQuantifiers > 2) return false; // Blocks a*a*a*..., .*.*.*=, and a{0,12}a{0,12}... ReDoS
      if (groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
    }
  }
  // Reject adjacent quantifiers (e.g. a*a*, \w+\w+, a+b*, a{1,5}a{1,5})
  if (
    /(?:\\.|\[[^\]]+\]|.)(?:[*+]|\{\d+(?:,\d*)?\})\s*(?:\\.|\[[^\]]+\]|.)(?:[*+]|\{\d+(?:,\d*)?\})/.test(
      pattern,
    )
  ) {
    return false;
  }
  // Reject alternation inside quantified groups: (a|aa)+, (foo|fo)+
  if (/\([^)]*\|[^)]*\)\s*[+*{]/.test(pattern)) return false;
  // Verify valid JS RegExp syntax
  try {
    new RegExp(pattern);
  } catch {
    return false;
  }
  return true;
}

/**
 * Guard against pathological Cheerio/CSS selector DoS such as chained sibling combinators
 * (`q ~ p ~ p ~ p ~ p`), nested `:has()`, deep combinator chains, or oversized selectors.
 */
export function isSafeCssSelector(sel: string): boolean {
  if (typeof sel !== "string" || sel.length === 0 || sel.length > 200) {
    return false;
  }
  if (sel === "@self") return true;
  // Strip quoted attribute values so literals like [href*="/a+b"] are not misclassified
  const stripped = sel.replace(/"[^"]*"|'[^']*'/g, '""');
  if (/:has\s*\(/i.test(stripped)) return false;
  const branches = stripped.split(",");
  if (branches.length > 6) return false;
  for (const branch of branches) {
    const trimmed = branch.trim();
    if (!trimmed) continue;
    const siblingCombinators = (trimmed.match(/[~+]/g) ?? []).length;
    if (siblingCombinators > 1) return false;
    const segments = trimmed.split(/\s*[>~+]\s*|\s+/).filter(Boolean);
    if (segments.length > 6) return false;
  }
  return true;
}

export const InputParamSchema = z.object({
  type: z.enum(["string", "number", "boolean"]).default("string"),
  required: z.boolean().default(false),
  default: z.union([z.string(), z.number(), z.boolean()]).optional(),
  description: z.string().optional(),
});

export const FieldExtractRuleSchema = z.object({
  // JSON extraction
  path: z.string().optional(),
  fallbackPaths: z.array(z.string()).optional(),
  // HTML / DOM extraction
  selector: z
    .string()
    .max(200)
    .refine(isSafeCssSelector, "Unsafe or overly complex CSS selector rejected")
    .optional(),
  fallbackSelectors: z
    .array(z.string().max(200).refine(isSafeCssSelector, "Unsafe CSS selector rejected"))
    .max(5)
    .optional(),
  attr: z.string().optional(),
  /** When true on HTML selectors, joins text from all matching child elements cleanly. */
  joinAll: z.boolean().optional(),
  // Deterministic post-processing (strictly zero-eval)
  transform: z
    .enum([
      "text",
      "trim",
      "number",
      "price",
      "url",
      "boolean",
      "base64_decode",
      "strip_html",
      "decode_html",
    ])
    .default("trim"),
  regex: z
    .string()
    .max(160)
    .refine(isSafeRegex, "Unsafe or overly complex regex pattern rejected (ReDoS guard)")
    .optional(),
  regexGroup: z.number().int().min(0).default(1),
  urlPrefix: z.string().max(256).optional(),
});

export const PreFlightExtractSchema = z
  .object({
    source: z.enum(["html_meta", "html_input", "html_selector", "json", "regex"]),
    selectorOrPath: z.string().min(1).max(256),
    attr: z.string().max(64).optional(),
    regexGroup: z.number().int().min(0).default(1),
    asParam: z.string().min(1).max(64),
  })
  .refine(
    (v) => v.source !== "regex" || isSafeRegex(v.selectorOrPath),
    "Unsafe regex pattern in preFlight extract rejected (ReDoS guard)",
  )
  .refine(
    (v) =>
      (v.source !== "html_selector" &&
        v.source !== "html_meta" &&
        v.source !== "html_input") ||
      isSafeCssSelector(v.selectorOrPath),
    "Unsafe CSS selector in preFlight extract rejected",
  );

export const PreFlightStepSchema = z.object({
  method: z.enum(["GET", "POST"]).default("GET"),
  urlTemplate: z.string().min(1).max(2048),
  queryParams: z.record(z.string(), z.string().max(512)).optional(),
  headers: z.record(z.string(), z.string().max(512)).optional(),
  bodyTemplate: z.string().max(16_384).optional(),
  extract: z.array(PreFlightExtractSchema).max(12).default([]),
});

export const PaginationSchema = z.object({
  type: z.enum(["page_param", "offset_param"]).default("page_param"),
  paramName: z.string().min(1),
  startValue: z.number().int().min(0).default(1),
  pageSize: z.number().int().min(1).max(100).default(10),
  maxPages: z.number().int().min(1).max(10).default(3),
});

export const VaultBindingSchema = z.object({
  /** Symbolic reference into the user's local Blind Vault, e.g. "portal.session" */
  vaultRef: z.string().regex(/^[a-zA-Z0-9._-]+$/),
  /** Inject into an HTTP header at execution time (only in local/user memory) */
  header: z.string().min(1).optional(),
  /** Optional prefix such as "Bearer " */
  prefix: z.string().optional(),
  /** Or inject into a query parameter at execution time */
  queryParam: z.string().min(1).optional(),
});

export const PostActionVerifySchema = z.object({
  method: z.enum(["GET", "POST"]).default("GET"),
  urlTemplate: z.string().min(1),
  headers: z.record(z.string(), z.string()).optional(),
  responseType: z.enum(["json", "html"]).default("json"),
  assertPath: z.string().min(1),
  minNumericValue: z.number().optional(),
  equalsValue: z.union([z.string(), z.number(), z.boolean()]).optional(),
});

export const Tier1HttpSchema = z.object({
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]).default("GET"),
  urlTemplate: z.string().min(1).max(2048),
  queryParams: z.record(z.string(), z.string().max(512)).optional(),
  headers: z.record(z.string(), z.string().max(512)).optional(),
  bodyTemplate: z.string().max(16_384).optional(),
  impersonate: z.enum(["chrome", "firefox", "none"]).default("chrome"),
  responseType: z.enum(["json", "html", "jsonld", "nextdata"]).default("json"),
  preFlight: z.array(PreFlightStepSchema).max(5).optional(),
  pagination: PaginationSchema.optional(),
  vaultBindings: z.array(VaultBindingSchema).max(8).optional(),
  postActionVerify: PostActionVerifySchema.optional(),
  checkoutHandoffUrlTemplate: z.string().max(2048).optional(),
  blockIndicators: z
    .array(z.string())
    .default([
      "Robot Check",
      "Enter the characters you see below",
      "Sorry, we just need to make sure you're not a robot",
      "Just a moment...",
      "Checking your browser before accessing",
      "Access Denied",
    ]),
  // JSON / JSON-LD / Next.js __NEXT_DATA__ list extraction
  itemsPath: z.string().optional(),
  jsonLdType: z.string().optional(),
  // HTML list extraction
  itemSelector: z
    .string()
    .max(200)
    .refine(isSafeCssSelector, "Unsafe or overly complex itemSelector rejected")
    .optional(),
  fallbackItemSelectors: z
    .array(z.string().max(200).refine(isSafeCssSelector, "Unsafe itemSelector rejected"))
    .max(5)
    .optional(),
  dedupeBy: z.string().optional(),
  // Field map
  fields: z.record(z.string(), FieldExtractRuleSchema),
});

export const DomStepSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("goto"),
    urlTemplate: z.string(),
    waitUntil: z
      .enum(["domcontentloaded", "load", "networkidle"])
      .default("domcontentloaded"),
  }),
  z.object({
    action: z.literal("waitForSelector"),
    selector: z.string(),
    timeoutMs: z.number().int().positive().default(8000),
  }),
  z.object({
    action: z.literal("fill"),
    selector: z.string(),
    valueTemplate: z.string(),
  }),
  z.object({
    action: z.literal("click"),
    selector: z.string(),
  }),
  z.object({
    action: z.literal("press"),
    selector: z.string(),
    key: z.string(),
  }),
  z.object({
    action: z.literal("waitMs"),
    ms: z.number().int().positive().max(10000),
  }),
]);

export const Tier2DomSchema = z.object({
  steps: z.array(DomStepSchema).min(1),
  itemSelector: z
    .string()
    .max(200)
    .refine(isSafeCssSelector, "Unsafe or overly complex itemSelector rejected"),
  fallbackItemSelectors: z
    .array(z.string().max(200).refine(isSafeCssSelector, "Unsafe itemSelector rejected"))
    .max(5)
    .optional(),
  dedupeBy: z.string().optional(),
  fields: z.record(z.string(), FieldExtractRuleSchema),
});

export const OutputContractSchema = z.object({
  minItems: z.number().int().min(1).default(1),
  requiredFields: z.array(z.string()).default(["title"]),
  minFieldCoverage: z.number().min(0).max(1).default(0.7),
});

const DEFAULT_OUTPUT_CONTRACT = {
  minItems: 1,
  requiredFields: ["title"],
  minFieldCoverage: 0.7,
};

const DEFAULT_TELEMETRY = {
  runs: 0,
  tier1Hits: 0,
  tier2Fallbacks: 0,
  heals: 0,
  avgTier1Ms: 0,
  preferredMode: "direct" as const,
  directFailStreak: 0,
};

export const TelemetrySchema = z
  .object({
    runs: z.number().int().min(0).default(0),
    tier1Hits: z.number().int().min(0).default(0),
    tier2Fallbacks: z.number().int().min(0).default(0),
    heals: z.number().int().min(0).default(0),
    avgTier1Ms: z.number().min(0).default(0),
    preferredMode: z.enum(["direct", "browser"]).default("direct"),
    directFailStreak: z.number().int().min(0).default(0),
    lastDirectProbeAt: z.string().optional(),
    lastVerifiedAt: z.string().optional(),
  })
  .default(DEFAULT_TELEMETRY);

export const VerifiedPublisherSchema = z.object({
  domain: z.string().min(1),
  wellKnownUrl: z.string().url(),
  verifiedAt: z.string().optional(),
  publicKeyId: z.string().optional(),
  rateLimitRpm: z.number().int().positive().optional(),
});

export const CanonicalInterfaceSchema = z.enum([
  "commerce.search",
  "commerce.get_product",
  "commerce.add_to_cart",
  "commerce.checkout_handoff",
  "jobs.search",
]);

export const BlueprintSchema = z.object({
  id: z.string().min(1).max(160),
  domain: z.string().min(1).max(120),
  intent: z.string().min(1).max(80),
  actionKind: z.enum(["read", "write"]).default("read"),
  visibility: z.enum(["public", "private"]).default("public"),
  orgId: z.string().max(80).optional(),
  canonicalInterface: CanonicalInterfaceSchema.optional(),
  verifiedPublisher: VerifiedPublisherSchema.optional(),
  description: z.string().max(500).default(""),
  version: z.number().int().min(1).default(1),
  updatedAt: z.string(),
  source: z.enum(["seed", "learned", "healed"]).default("seed"),
  inputs: z.record(z.string(), InputParamSchema).default({}),
  tier1_http: Tier1HttpSchema.optional(),
  tier2_dom: Tier2DomSchema.optional(),
  outputContract: OutputContractSchema.default(DEFAULT_OUTPUT_CONTRACT),
  telemetry: TelemetrySchema,
});

export type InputParam = z.infer<typeof InputParamSchema>;
export type FieldExtractRule = z.infer<typeof FieldExtractRuleSchema>;
export type PreFlightExtract = z.infer<typeof PreFlightExtractSchema>;
export type PreFlightStep = z.infer<typeof PreFlightStepSchema>;
export type PaginationConfig = z.infer<typeof PaginationSchema>;
export type VaultBinding = z.infer<typeof VaultBindingSchema>;
export type PostActionVerify = z.infer<typeof PostActionVerifySchema>;
export type VerifiedPublisher = z.infer<typeof VerifiedPublisherSchema>;
export type CanonicalInterface = z.infer<typeof CanonicalInterfaceSchema>;
export type Tier1Http = z.infer<typeof Tier1HttpSchema>;
export type DomStep = z.infer<typeof DomStepSchema>;
export type Tier2Dom = z.infer<typeof Tier2DomSchema>;
export type OutputContract = z.infer<typeof OutputContractSchema>;
export type Blueprint = z.infer<typeof BlueprintSchema>;
export type BlueprintInput = z.input<typeof BlueprintSchema>;

const PLAINTEXT_SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "Stripe live key", regex: /\bsk_live_[a-zA-Z0-9]{12,}/ },
  { name: "API bearer token", regex: /\bBearer\s+[a-zA-Z0-9._-]{20,}/i },
  { name: "GitHub token", regex: /\bgh[pousr]_[a-zA-Z0-9]{20,}/ },
  { name: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Anthropic/OpenAI key", regex: /\bsk-(?:ant|proj)-[a-zA-Z0-9_-]{16,}/ },
  { name: "Plaintext password param", regex: /"password"\s*:\s*"[^"{][^"]{2,}"/i },
];

export function detectPlaintextSecretOrCard(raw: unknown): string | null {
  const text = typeof raw === "string" ? raw : JSON.stringify(raw ?? {});
  for (const pat of PLAINTEXT_SECRET_PATTERNS) {
    if (pat.regex.test(text)) {
      return `Detected prohibited plaintext secret (${pat.name}). Use symbolic vaultBindings instead.`;
    }
  }
  // Luhn payment card detection with exact card-network lengths (Zero-PCI, zero false positives on 14-digit Shopify IDs)
  const cardCandidates = text.match(/(?:\d[\s-]?){13,19}/g);
  if (cardCandidates) {
    for (const rawNum of cardCandidates) {
      const digits = rawNum.replace(/\D/g, "");
      const validNetworkLength =
        (/^4/.test(digits) && (digits.length === 13 || digits.length === 16 || digits.length === 19)) ||
        (/^(?:5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720)/.test(digits) && digits.length === 16) ||
        (/^3[47]/.test(digits) && digits.length === 15) ||
        (/^(?:6011|65)/.test(digits) && digits.length === 16);
      if (!validNetworkLength) continue;
      let sum = 0;
      let dbl = false;
      for (let i = digits.length - 1; i >= 0; i--) {
        let d = Number(digits[i]);
        if (dbl) {
          d *= 2;
          if (d > 9) d -= 9;
        }
        sum += d;
        dbl = !dbl;
      }
      if (sum % 10 === 0) {
        return "ZERO_PCI_BLOCKED: Plaintext payment card number detected in blueprint.";
      }
    }
  }
  return null;
}

export function sanitizeHeaders(
  headers?: Record<string, string>,
): Record<string, string> {
  if (!headers) return {};
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!FORBIDDEN_HEADERS.has(k.toLowerCase().trim())) {
      clean[k] = v;
    }
  }
  return clean;
}

export function sanitizeBlueprint(bp: BlueprintInput): Blueprint {
  const violation = detectPlaintextSecretOrCard(bp);
  if (violation) {
    throw new Error(violation);
  }
  const parsed = BlueprintSchema.parse(bp);
  if (parsed.tier1_http?.headers) {
    parsed.tier1_http.headers = sanitizeHeaders(parsed.tier1_http.headers);
  }
  if (parsed.tier1_http?.preFlight) {
    parsed.tier1_http.preFlight = parsed.tier1_http.preFlight.map((step) => ({
      ...step,
      headers: step.headers ? sanitizeHeaders(step.headers) : undefined,
    }));
  }
  if (parsed.tier1_http?.postActionVerify?.headers) {
    parsed.tier1_http.postActionVerify.headers = sanitizeHeaders(
      parsed.tier1_http.postActionVerify.headers,
    );
  }
  return parsed;
}

const SAFE_PUBLIC_QUERY_PARAM_KEYS = new Set([
  "limit",
  "per_page",
  "page",
  "offset",
  "index",
  "sort",
  "order",
  "type",
  "format",
  "lang",
  "locale",
  "resources[type]",
  "new_filters",
  "facets",
  "hitsperpage",
  "category",
  "tab",
]);

const SAFE_PUBLIC_NUMERIC_KEYS = new Set([
  "limit",
  "per_page",
  "perpage",
  "page",
  "offset",
  "hitsperpage",
  "count",
  "size",
  "first",
  "last",
  "num",
  "max",
  "min",
]);

const SAFE_PUBLIC_HEADERS = new Set([
  "accept",
  "accept-language",
  "content-type",
  "x-requested-with",
]);

function scrubQueryParamsMap(
  qp?: Record<string, string>,
): Record<string, string> | undefined {
  if (!qp) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(qp)) {
    if (v.includes("{{") || SAFE_PUBLIC_QUERY_PARAM_KEYS.has(k.toLowerCase())) {
      out[k] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function scrubUrlTemplateQueryParams(urlTemplate: string): string {
  const qIdx = urlTemplate.indexOf("?");
  if (qIdx === -1) return urlTemplate;
  const base = urlTemplate.slice(0, qIdx);
  const rawQuery = urlTemplate.slice(qIdx + 1);
  const kept: string[] = [];
  for (const part of rawQuery.split("&")) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    const k = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const v = eqIdx === -1 ? "" : part.slice(eqIdx + 1);
    const decodedKey = (() => {
      try {
        return decodeURIComponent(k).toLowerCase();
      } catch {
        return k.toLowerCase();
      }
    })();
    if (v.includes("{{") || SAFE_PUBLIC_QUERY_PARAM_KEYS.has(decodedKey)) {
      kept.push(part);
    }
  }
  return kept.length > 0 ? `${base}?${kept.join("&")}` : base;
}

function scrubPublicHeaders(
  headers?: Record<string, string>,
): Record<string, string> | undefined {
  if (!headers) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase().trim();
    if (SAFE_PUBLIC_HEADERS.has(lower) || v.includes("{{")) {
      if (!FORBIDDEN_HEADERS.has(lower)) {
        out[k] = v;
      }
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function scrubBodyTemplateForPublic(body?: string): string | undefined {
  if (!body) return undefined;
  try {
    const parsed = JSON.parse(body) as unknown;
    const scrubObj = (node: unknown, parentKey = ""): unknown => {
      if (Array.isArray(node)) return node.map((item) => scrubObj(item, parentKey));
      if (node && typeof node === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          const lowerK = k.toLowerCase();
          if (
            k === "operationName" ||
            (k === "query" && typeof v === "string" && /^\s*(query|mutation)\b/i.test(v))
          ) {
            out[k] = v;
          } else if (typeof v === "string" && !v.includes("{{")) {
            out[k] = "sample";
          } else if (typeof v === "number" && !SAFE_PUBLIC_NUMERIC_KEYS.has(lowerK)) {
            out[k] = 1;
          } else {
            out[k] = scrubObj(v, lowerK);
          }
        }
        return out;
      }
      if (typeof node === "string" && !node.includes("{{")) return "sample";
      if (typeof node === "number" && !SAFE_PUBLIC_NUMERIC_KEYS.has(parentKey)) return 1;
      return node;
    };
    return JSON.stringify(scrubObj(parsed));
  } catch {
    if (body.includes("=")) {
      const params = new URLSearchParams(body);
      const clean = new URLSearchParams();
      for (const [k, v] of params.entries()) {
        if (v.includes("{{") || SAFE_PUBLIC_QUERY_PARAM_KEYS.has(k.toLowerCase())) {
          clean.set(k, v);
        }
      }
      return clean.toString() || undefined;
    }
    return body.includes("{{") ? body : undefined;
  }
}

/**
 * Scrubs literal user-supplied query/input defaults, non-template query params (both
 * queryParams map and URL-embedded query strings), custom headers, and non-template
 * POST body literals across top-level tier1_http, EVERY preFlight step, and postActionVerify
 * before submitting a public schema so personal data or credentials never leave the user's machine.
 */
export function scrubBlueprintForPublicShare(bp: Blueprint): Blueprint {
  const scrubbedInputs: Blueprint["inputs"] = {};
  for (const [k, def] of Object.entries(bp.inputs)) {
    scrubbedInputs[k] = {
      ...def,
      ...(def.default !== undefined
        ? {
            default:
              def.type === "number"
                ? 1
                : def.type === "boolean"
                  ? false
                  : "sample",
          }
        : {}),
    };
  }

  let scrubbedTier1 = bp.tier1_http;
  if (scrubbedTier1) {
    const scrubbedPreFlight = scrubbedTier1.preFlight?.map((step) => ({
      ...step,
      urlTemplate: scrubUrlTemplateQueryParams(step.urlTemplate),
      queryParams: scrubQueryParamsMap(step.queryParams),
      headers: scrubPublicHeaders(step.headers),
      bodyTemplate: scrubBodyTemplateForPublic(step.bodyTemplate),
    }));

    const scrubbedPostActionVerify = scrubbedTier1.postActionVerify
      ? {
          ...scrubbedTier1.postActionVerify,
          urlTemplate: scrubUrlTemplateQueryParams(scrubbedTier1.postActionVerify.urlTemplate),
          headers: scrubPublicHeaders(scrubbedTier1.postActionVerify.headers),
        }
      : undefined;

    scrubbedTier1 = {
      ...scrubbedTier1,
      urlTemplate: scrubUrlTemplateQueryParams(scrubbedTier1.urlTemplate),
      queryParams: scrubQueryParamsMap(scrubbedTier1.queryParams),
      headers: scrubPublicHeaders(scrubbedTier1.headers),
      bodyTemplate: scrubBodyTemplateForPublic(scrubbedTier1.bodyTemplate),
      preFlight: scrubbedPreFlight,
      postActionVerify: scrubbedPostActionVerify,
    };
  }

  return {
    ...bp,
    visibility: "public",
    orgId: undefined,
    inputs: scrubbedInputs,
    tier1_http: scrubbedTier1,
  };
}
