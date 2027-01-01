import { createRequire } from "node:module";
import * as cheerio from "cheerio";
import type tsTypes from "typescript";

type CheerioAnyNode = ReturnType<cheerio.CheerioAPI>[number];
type CheerioElement = Extract<CheerioAnyNode, { tagName: string }>;
import {
  assertSafePublicUrlSync,
  ByteBudget,
  checkRobotsAllowed,
  classifyHtmlDocumentRendering,
  computeRobotsTimeoutMs,
  fetchPinnedPublicHttp,
  isSameFirstPartySite,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  normalizeUserInputUrl,
  safeSlicePrefix,
  sanitizePublicUrlForOutput,
  type CheckRobotsResult,
} from "../engine/public-fetch.js";
import { flattenExcessDomDepth } from "../engine/bounded-dom.js";
import {
  detectAccessBoundary,
  extractFormsFromCheerio,
  extractPageState,
  findPrimaryRecordArray,
  inferFormInputParamType,
  safeJsonParse,
  type PageAccessBlock,
  type PageForm,
} from "../engine/page-state.js";
import {
  buildRequestUrl,
  extractFromHtml,
  extractFromJson,
  resolveParams,
  verifyOutput,
} from "../engine/extractor.js";
import { isOfflineMode } from "../engine/safety-policy.js";
import { buildHonestUserAgent } from "../engine/http-client.js";
import {
  isSafeCssSelector,
  sanitizeBlueprint,
  type Blueprint,
  type FieldExtractRule,
} from "../schema/blueprint.js";
import { loadSiteOwnerFile, type OfficialAction, type SiteOwnerFile } from "./site-owner-file.js";

export type CandidateLifecycle =
  | "discovered"
  | "validated"
  | "validation_failed"
  | "verified"
  | "verification_failed";

export interface ActionBotOptions {
  url: string;
  /** When true, live-verifies up to maxVerifyCandidates validated read-only GET blueprints (default false). */
  verifyCandidates?: boolean;
  /** Legacy alias for verifyCandidates. */
  verify?: boolean;
  maxVerifyCandidates?: number;
  totalTimeoutMs?: number;
  maxScripts?: number;
  maxBytesPerScript?: number;
  maxTotalBytes?: number;
  allowLocalhost?: boolean;
  /** Explicit offline override (defaults to WEBRAIL_OFFLINE env). Blocks all outbound network traffic when true. */
  offline?: boolean;
  /** Optional policy hook enforced BEFORE initial connect and every redirect/script/probe hop. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** False for a page that a person or their agent asks for on their own computer: it is read like any page they open. */
  respectRobots?: boolean;
}

const nobodyAsked: typeof checkRobotsAllowed = async () => ({ allowed: true, fetchMs: 0 }) as CheckRobotsResult;

export interface DetectedPlatform {
  name: string;
  confidence: number;
  evidence: string[];
  extractedSlugs?: Record<string, string>;
}

export interface DiscoveredJsonLdAction {
  type: string;
  urlTemplate?: string;
  queryInput?: string;
}

export interface DiscoveredFeedOrSpec {
  kind: "rss" | "atom" | "opensearch" | "wp_json";
  url: string;
  title?: string;
}

export interface DiscoveredJsEndpoint {
  method: string;
  urlTemplate: string;
  rawMatch: string;
  source: "inline_script" | "external_bundle";
  bundleUrl?: string;
  detector: string;
  sameSite: boolean;
  confidence: number;
  informationalOnly?: boolean;
  graphqlOperations?: string[];
}

export interface StaticCandidateBlueprint {
  id: string;
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  visibility: "public";
  description: string;
  version: number;
  source: "action_bot_static";
  /** Set only for actions read from the site's own file. */
  verifiedPublisher?: Blueprint["verifiedPublisher"];
  publisherDomain?: string;
  wellKnownUrl?: string;
  inputs: Record<
    string,
    {
      type: string;
      required?: boolean;
      default?: string | number | boolean;
      example?: string | number | boolean;
      description?: string;
    }
  >;
  tier1_http: {
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    urlTemplate: string;
    queryParams?: Record<string, string>;
    headers?: Record<string, string>;
    bodyTemplate?: string;
    responseType: "json" | "html";
    itemsPath?: string;
    itemSelector?: string;
    fallbackItemSelectors?: string[];
    fields?: Record<string, FieldExtractRule>;
  };
  outputContract: {
    minItems: number;
    requiredFields: string[];
    minFieldCoverage: number;
  };
}

export interface CandidateVerificationReceipt {
  probeUrl: string;
  httpStatus: number;
  latencyMs: number;
  bytesRead: number;
  itemCount?: number;
}

export interface CandidateBlueprintEntry {
  /** "site_owner": published by the site itself in /.well-known/webrail.json. */
  source: "site_owner" | "platform" | "jsonld" | "html_form" | "feed" | "js_bundle";
  confidence: number;
  lifecycle: CandidateLifecycle;
  verified: boolean;
  blueprint: StaticCandidateBlueprint;
  /** Exact sanitized Blueprint proven against Runner's extractor during verification. */
  executableBlueprint?: Blueprint;
  validationError?: string;
  verificationError?: string;
  verification?: CandidateVerificationReceipt;
}

export interface ActionBotTelemetry {
  totalMs: number;
  htmlFetchMs: number;
  robotsFetchMs: number;
  scriptsDiscovered: number;
  scriptsFetched: number;
  scriptsSkippedThirdParty: number;
  scriptsSkippedCap: number;
  totalBytesFetched: number;
  totalRawBytesObserved: number;
  totalDecodedBytesObserved: number;
  totalAcceptedBytes: number;
}

export interface ActionBotReport {
  ok: boolean;
  url: string;
  finalUrl?: string;
  domain?: string;
  status?: number;
  blockedByRobots?: boolean;
  robotsReason?: string;
  blocked?: PageAccessBlock;
  needsBrowser?: boolean;
  needsBrowserReason?: string;
  errorCode?: string;
  error?: string;
  platforms: DetectedPlatform[];
  forms: PageForm[];
  jsonLdActions: DiscoveredJsonLdAction[];
  feedsAndSpecs: DiscoveredFeedOrSpec[];
  jsEndpoints: DiscoveredJsEndpoint[];
  candidateBlueprints: CandidateBlueprintEntry[];
  rejectedCandidates: CandidateBlueprintEntry[];
  /** What the site publishes in /.well-known/webrail.json. Absent when there is no such file. */
  siteOwnerFile?: { url: string; actions: number; rejected: SiteOwnerFile["rejected"]; problem?: string };
  telemetry?: ActionBotTelemetry;
}

const THIRD_PARTY_SCRIPT_DENYLIST = [
  "google-analytics.com",
  "googletagmanager.com",
  "googlesyndication.com",
  "doubleclick.net",
  "connect.facebook.net",
  "facebook.com",
  "cdn.segment.com",
  "js.stripe.com",
  "browser.sentry-cdn.com",
  "widget.intercom.io",
  "static.hotjar.com",
  "cdn.cookielaw.org",
  "cdn.optimizely.com",
  "challenges.cloudflare.com",
  "static.cloudflareinsights.com",
  "clarity.ms",
  "mc.yandex.ru",
  "bat.bing.com",
  "snap.licdn.com",
  "analytics.tiktok.com",
];

const ATS_JOB_API_HOSTS = new Set([
  "boards-api.greenhouse.io",
  "api.ashbyhq.com",
  "api.lever.co",
]);

const FORBIDDEN_BLUEPRINT_HEADERS = new Set([
  "authorization",
  "cookie",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
]);

const ALLOWED_HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const ALLOWED_RESPONSE_TYPES = new Set(["json", "html"]);
const HARD_MAX_VERIFY_CANDIDATES = 3;

const STATIC_ASSET_EXT_RE =
  /\.(?:png|jpe?g|gif|webp|avif|svg|ico|css|scss|less|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|pdf|zip|map|js|mjs|cjs)(?:[?#]|$)/i;
const SAFE_ENDPOINT_CHARS_RE = /^[a-zA-Z0-9_./:?&=%{}$+-]+$/;
const NOISE_ENDPOINT_PATH_RE =
  /(?:^|\/)(?:_errors|errors?|error[-_]?log|frontlog|telemetry|metrics|analytics|beacon|ping|heartbeat|healthz?|consent|cookie[-_]?consent|gdpr|track(?:ing)?|registerevent|event[-_]?log|log\/store|rum|csp[-_]?report|sentry)(?:\/|$|\?)/i;

const PAYMENT_CHECKOUT_ALWAYS_BLOCKED_RE =
  /(?:^|[/?&#=._:\s-])(?:shopify[_-]?pay|accelerated[_-]?checkout|checkouts?|payments?|billing|stripe|paypal|braintree|adyen|klarna|afterpay|apple[_-]?pay|google[_-]?pay|shop[_-]?pay|credit[_-]?card|debit[_-]?card|payment[_-]?card|card[_-]?token|tokenize|pci)(?:$|[/?&#=._:\s-])/i;

const PAYMENT_CARD_WRITE_BLOCKED_RE =
  /(?:^|[/?&#=._:\s-])(?:cards?)(?:$|[/?&#=._:\s-])/i;

const AUTH_ACCOUNT_SECURITY_ALWAYS_BLOCKED_RE =
  /webauthn|passkey|totp|(?:^|[^a-z0-9])(?:mfa|2fa)(?:$|[^a-z0-9])|two[-_]?factor|password[-_]?reset|reset[-_]?password|change[-_]?password|forgot[-_]?password|delete[-_]?account|deactivate[-_]?account|account[-_]?delete|manage\/account|oauth\/(?:token|revoke|authorize)|auth\/(?:login|signin|sign[-_]?in|logout|signout|sign[-_]?out|register|signup|sign[-_]?up)|(?:^|[/?&#=._:\s-])(?:login|signin|sign[-_]?in|logout|signout|sign[-_]?out|signup|sign[-_]?up)(?:$|[/?&#=._:\s-])/i;

function safePercentDecodeOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw.replace(/%[0-9a-fA-F]{2}/g, (m) => {
      try {
        return decodeURIComponent(m);
      } catch {
        return m;
      }
    });
  }
}

/**
 * Safely normalizes a URL or path for security policy matching:
 * - Preserves raw form and percent-decodes up to 2 passes (safely catching malformed `%`).
 * - Extracts pathname, search, hash, and decoded query parameter keys/values so encoded or
 *   query-smuggled tokens (e.g. `/%63heckout`, `/api/%70ayment/charge`, `/api?action=checkout`,
 *   `/api?provider=stripe`, `/%6cogin`) are ALWAYS caught.
 */
function normalizeSafetyCheckTarget(rawUrlOrPath: string): string[] {
  const out = new Set<string>();
  const addVariant = (s: string) => {
    const trimmed = s.trim();
    if (!trimmed) return;
    out.add(trimmed);
    const stripped = trimmed.replace(/\{\{[^}]+\}\}/g, "placeholder");
    try {
      const u = new URL(stripped, "https://safety.invalid");
      if (u.pathname) out.add(u.pathname);
      if (u.search) out.add(u.search);
      if (u.pathname || u.search) out.add(`${u.pathname}${u.search}`);
      if (u.hash) out.add(u.hash);
      for (const [k, v] of u.searchParams.entries()) {
        if (k) out.add(k);
        if (v) out.add(v);
        if (k && v) out.add(`${k}=${v}`);
      }
    } catch {
      // keep raw variant
    }
  };

  let cur = String(rawUrlOrPath ?? "");
  addVariant(cur);
  for (let pass = 0; pass < 2; pass++) {
    const decoded = safePercentDecodeOnce(cur);
    if (decoded === cur) break;
    cur = decoded;
    addVariant(cur);
  }
  return Array.from(out);
}

function getBlockedEndpointSafetyReason(urlOrPath: string, intent = "", method = "GET"): string | null {
  const candidates: string[] = [...normalizeSafetyCheckTarget(urlOrPath)];
  if (intent && intent.trim()) {
    candidates.push(intent.trim(), ...normalizeSafetyCheckTarget(intent));
    candidates.push(`${urlOrPath} ${intent}`);
    for (const v of normalizeSafetyCheckTarget(urlOrPath)) {
      candidates.push(`${v} ${intent}`);
    }
  }
  const isWrite = method.toUpperCase() !== "GET";
  for (const target of candidates) {
    if (PAYMENT_CHECKOUT_ALWAYS_BLOCKED_RE.test(target)) {
      return "Rejected payment/checkout endpoint (Zero-PCI and write-safety policy)";
    }
    if (isWrite && PAYMENT_CARD_WRITE_BLOCKED_RE.test(target)) {
      return "Rejected payment/checkout endpoint (Zero-PCI and write-safety policy)";
    }
    if (AUTH_ACCOUNT_SECURITY_ALWAYS_BLOCKED_RE.test(target)) {
      return "Rejected auth/account-security endpoint (credential and account-safety policy)";
    }
  }
  return null;
}

function isBlockedSensitiveEndpoint(urlOrPath: string, intent = "", method = "GET"): boolean {
  return getBlockedEndpointSafetyReason(urlOrPath, intent, method) !== null;
}

const PARAM_SENTINEL = "__WB_PARAM_SENTINEL__";
const AXIOS_HTTP_VERBS = new Set(["get", "post", "put", "patch", "delete"]);
const FETCH_GLOBAL_RECEIVERS = new Set(["window", "globalThis", "self"]);
const MAX_JS_SOURCE_UTF8_BYTES = 512 * 1024; // exact 512 KiB (524,288 UTF-8 bytes)

const requireFromHere = createRequire(import.meta.url);
let cachedTs: typeof tsTypes | null = null;

function getTs(): typeof tsTypes {
  if (!cachedTs) {
    cachedTs = requireFromHere("typescript") as typeof tsTypes;
  }
  return cachedTs;
}

function skipJsTrivia(src: string, pos: number, sf: tsTypes.SourceFile, node?: tsTypes.Node): number {
  const tsInternal = getTs() as typeof tsTypes & {
    skipTrivia?: (text: string, pos: number) => number;
  };
  if (typeof tsInternal.skipTrivia === "function") {
    return tsInternal.skipTrivia(src, pos);
  }
  return node ? node.getStart(sf) : pos;
}

function isDeniedScriptHost(hostname: string): boolean {
  const h = String(hostname ?? "").toLowerCase();
  return THIRD_PARTY_SCRIPT_DENYLIST.some((d) => h === d || h.endsWith(`.${d}`));
}

function scoreScriptBundlePriority(scriptUrl: string): number {
  const lower = scriptUrl.toLowerCase();
  let score = 10;
  if (
    /(?:_next\/static\/chunks\/(?:app|pages)|\/assets\/index|\/app\.|\/main\.|\/bundle|\/search|\/api|\/client)/i.test(
      lower,
    )
  ) {
    score += 40;
  }
  if (
    /(?:chunk|webpack|runtime|polyfill|vendor|jquery|bootstrap|gtag|analytics|tracking|pixel|ads|cookie|consent|sentry|datadog)/i.test(
      lower,
    )
  ) {
    score -= 30;
  }
  return score;
}

function isJsWhitespace(ch: string | undefined): boolean {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  if (c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12 || c === 0xa0 || c === 0xfeff) {
    return true;
  }
  return c > 127 && /\s/.test(ch);
}

function toAsciiUpperHttpMethod(s: unknown): string {
  if (typeof s !== "string" || !/^[A-Za-z]+$/.test(s)) return "";
  return s.toUpperCase();
}

function sliceUtf8Bytes(input: unknown, maxBytes: number): string {
  const s = String(input ?? "");
  if (maxBytes <= 0 || s.length === 0) return "";
  // Fast path: worst case is 3 UTF-8 bytes per UTF-16 code unit (surrogate pairs are 2 units -> 4 bytes = 2 bytes/unit)
  if (s.length * 3 <= maxBytes) return s;
  let bytes = 0;
  let i = 0;
  while (i < s.length) {
    const code = s.charCodeAt(i);
    let charBytes: number;
    let step = 1;
    if (code <= 0x7f) {
      charBytes = 1;
    } else if (code <= 0x7ff) {
      charBytes = 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        charBytes = 4;
        step = 2;
      } else {
        charBytes = 3;
      }
    } else {
      charBytes = 3;
    }
    if (bytes + charBytes > maxBytes) break;
    bytes += charBytes;
    i += step;
  }
  return i >= s.length ? s : s.slice(0, i);
}

const INFORMATIONAL_PATH_NEEDLES = [
  { needle: "/graphql", detector: "graphql", conf: 0.72 },
  { needle: "/_next/data/", detector: "next_data", conf: 0.85 },
  { needle: "/api/v1/", detector: "rest_path", conf: 0.78 },
  { needle: "/api/v2/", detector: "rest_path", conf: 0.78 },
  { needle: "/api/v3/", detector: "rest_path", conf: 0.78 },
  { needle: "/api/", detector: "rest_path", conf: 0.72 },
  { needle: "/wp-json/", detector: "rest_path", conf: 0.85 },
  { needle: "/search.json", detector: "rest_path", conf: 0.85 },
  { needle: "/suggest.json", detector: "rest_path", conf: 0.85 },
  { needle: "/products.json", detector: "rest_path", conf: 0.85 },
];

function unwrapParens(ts: typeof tsTypes, node: tsTypes.Node | undefined): tsTypes.Node | undefined {
  let cur = node;
  while (cur && ts.isParenthesizedExpression(cur)) {
    cur = cur.expression;
  }
  return cur;
}

function extractStaticStringFromAst(ts: typeof tsTypes, node: tsTypes.Node | undefined): string | null {
  const n = unwrapParens(ts, node);
  if (!n) return null;
  if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
    return n.text;
  }
  return null;
}

function extractUrlTemplateFromAst(ts: typeof tsTypes, node: tsTypes.Node | undefined): string | null {
  const n = unwrapParens(ts, node);
  if (!n) return null;
  if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
    return n.text;
  }
  if (ts.isTemplateExpression(n)) {
    let out = n.head.text;
    for (const span of n.templateSpans) {
      out += `{{param}}${span.literal.text}`;
    }
    return out;
  }
  return null;
}

function extractStaticPropNameFromAst(
  ts: typeof tsTypes,
  nameNode: tsTypes.PropertyName | undefined,
): { name: string | null; isComputed: boolean } {
  if (!nameNode) return { name: null, isComputed: false };
  if (ts.isIdentifier(nameNode)) {
    return { name: nameNode.text, isComputed: false };
  }
  if (ts.isStringLiteral(nameNode) || ts.isNoSubstitutionTemplateLiteral(nameNode)) {
    return { name: nameNode.text, isComputed: false };
  }
  if (ts.isNumericLiteral(nameNode) || ts.isBigIntLiteral(nameNode)) {
    return { name: nameNode.text, isComputed: false };
  }
  if (ts.isComputedPropertyName(nameNode)) {
    const expr = unwrapParens(ts, nameNode.expression);
    if (
      expr &&
      (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr) || ts.isNumericLiteral(expr))
    ) {
      return { name: expr.text, isComputed: true };
    }
    return { name: null, isComputed: true };
  }
  return { name: null, isComputed: false };
}

interface ParseDiagLike {
  start?: number;
  length?: number;
}

function hasOverlappingParseError(
  ts: typeof tsTypes,
  node: tsTypes.Node | undefined,
  src: string,
  sf: tsTypes.SourceFile,
  parseDiagnostics: readonly ParseDiagLike[],
  annexBOffsets: readonly number[] | null = null,
): boolean {
  if (!node) return true;
  if (node.flags & (ts.NodeFlags.ThisNodeHasError | ts.NodeFlags.ThisNodeOrAnySubNodesHasError)) {
    return true;
  }
  const nodeStart = skipJsTrivia(src, node.pos, sf, node);
  if (ts.isCallExpression(node)) {
    if (!src.slice(nodeStart, node.end).trimEnd().endsWith(")")) {
      return true;
    }
  }
  if (annexBOffsets && annexBOffsets.length > 0) {
    for (let k = 0; k < annexBOffsets.length; k++) {
      if (annexBOffsets[k]! < node.end) {
        return true;
      }
    }
  }
  if (!parseDiagnostics || parseDiagnostics.length === 0) return false;
  let endAfterWs = node.end;
  while (endAfterWs < src.length && isJsWhitespace(src[endAfterWs])) endAfterWs++;
  for (let k = 0; k < parseDiagnostics.length; k++) {
    const d = parseDiagnostics[k]!;
    const dStart = d.start ?? 0;
    const dEnd = dStart + Math.max(1, d.length ?? 0);
    if (dStart <= endAfterWs && dEnd > nodeStart) {
      return true;
    }
  }
  return false;
}

/**
 * Spec-compliant ECMAScript AST `fetch(url, init?)` HTTP method analyzer.
 * Fails closed (`"UNKNOWN"`) on any overlapping syntax diagnostic, Annex-B HTML comment token,
 * truncated call, ANY spread argument at any index, non-object init, ANY `__proto__` property/accessor/
 * method/shorthand, later spread, dynamic computed key, getter/setter/method for `method`,
 * shorthand `{ method }`, or non-ASCII/non-literal `method` value.
 */
function inferFetchMethodFromAst(
  ts: typeof tsTypes,
  callNode: tsTypes.CallExpression,
  src: string,
  sf: tsTypes.SourceFile,
  parseDiagnostics: readonly ParseDiagLike[],
  annexBOffsets: readonly number[],
): string {
  if (hasOverlappingParseError(ts, callNode, src, sf, parseDiagnostics, annexBOffsets)) return "UNKNOWN";
  const args = callNode.arguments;
  if (!args || args.length === 0) return "UNKNOWN";
  if (args.some((a) => ts.isSpreadElement(a))) return "UNKNOWN";
  if (args.length === 1) return "GET";

  const initArg = unwrapParens(ts, args[1]);
  if (!initArg || !ts.isObjectLiteralExpression(initArg)) return "UNKNOWN";
  if (!src.slice(skipJsTrivia(src, initArg.pos, sf, initArg), initArg.end).trimEnd().endsWith("}")) {
    return "UNKNOWN";
  }

  let lastMethod: string | null = null;
  let unresolvedOverride = false;
  let hasProtoMutation = false;

  for (const prop of initArg.properties) {
    if (ts.isSpreadAssignment(prop)) {
      unresolvedOverride = true;
      continue;
    }
    if (ts.isShorthandPropertyAssignment(prop)) {
      if (prop.name.text === "__proto__") hasProtoMutation = true;
      else if (prop.name.text === "method") unresolvedOverride = true;
      continue;
    }
    if (
      ts.isGetAccessorDeclaration(prop) ||
      ts.isSetAccessorDeclaration(prop) ||
      ts.isMethodDeclaration(prop)
    ) {
      const { name } = extractStaticPropNameFromAst(ts, prop.name);
      if (name === "__proto__") {
        hasProtoMutation = true;
      } else if (name === null || name === "method") {
        unresolvedOverride = true;
      }
      continue;
    }
    if (ts.isPropertyAssignment(prop)) {
      const { name } = extractStaticPropNameFromAst(ts, prop.name);
      if (name === null) {
        unresolvedOverride = true;
        continue;
      }
      if (name === "__proto__") {
        hasProtoMutation = true;
        continue;
      }
      if (name === "method") {
        const valStr = extractStaticStringFromAst(ts, prop.initializer);
        const upper = valStr !== null ? toAsciiUpperHttpMethod(valStr) : "";
        if (upper && ALLOWED_HTTP_METHODS.has(upper)) {
          lastMethod = upper;
          unresolvedOverride = false;
        } else {
          unresolvedOverride = true;
        }
      }
      continue;
    }
    unresolvedOverride = true;
  }

  if (hasProtoMutation || unresolvedOverride) return "UNKNOWN";
  return lastMethod ?? "GET";
}

function normalizeExtractedEndpoint(
  rawPath: unknown,
  pageOrigin: string,
  pageHost: string,
): { urlTemplate: string; sameSite: boolean } | null {
  let s = String(rawPath ?? "").trim();
  if (!s || s.length < 3 || s.length > 220) return null;
  if (s.startsWith("//") || s.startsWith("data:") || s.startsWith("javascript:") || s.startsWith("mailto:")) {
    return null;
  }

  s = s.replace(/\$\{[^}]{1,40}\}/g, "{{param}}");

  if (STATIC_ASSET_EXT_RE.test(s)) return null;
  if (/^\/(?:static|assets|images|img|fonts|icons|media|css|styles|_next\/static)\//i.test(s)) return null;
  if (!s.startsWith("/") && !/^https?:\/\//i.test(s)) return null;
  if (!SAFE_ENDPOINT_CHARS_RE.test(s)) return null;
  if (/^https?:\/\/[^/]*\{\{param\}\}/i.test(s)) return null;

  let resolved: string;
  let sameSite = false;
  try {
    const probe = s.replaceAll("{{param}}", PARAM_SENTINEL);
    const u = new URL(probe, pageOrigin);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (isDeniedScriptHost(u.hostname)) return null;
    if (/^\/(?:api|v\d+|rest)\/?$/i.test(u.pathname)) return null;
    if (NOISE_ENDPOINT_PATH_RE.test(u.pathname)) return null;
    sameSite = isSameFirstPartySite(u.hostname, pageHost);
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
        u.searchParams.set(k, "{{secret}}");
      }
    }
    resolved = u.toString().replaceAll(PARAM_SENTINEL, "{{param}}");
  } catch {
    return null;
  }

  return { urlTemplate: resolved, sameSite };
}

function extractEmbeddedQuotedPath(text: string, needle: string): string | null {
  const pos = text.indexOf(needle);
  if (pos < 0) return null;
  let qStart = pos;
  const backLim = Math.max(0, pos - 80);
  while (qStart > backLim && text[qStart] !== '"' && text[qStart] !== "'" && text[qStart] !== "`") {
    qStart--;
  }
  const quote = text[qStart];
  if (quote !== '"' && quote !== "'" && quote !== "`") return null;
  const qEnd = text.indexOf(quote, pos + needle.length);
  if (qEnd < 0 || qEnd - qStart > 200) return null;
  return text.slice(qStart + 1, qEnd);
}

export interface ScanJsBundleOptions {
  pageOrigin: string;
  pageHost: string;
  sourceKind: "inline_script" | "external_bundle";
  bundleUrl?: string;
}

/**
 * Bounded, ReDoS-free, spec-compliant ECMAScript AST JS bundle analyzer.
 * Parses strictly via `ts.createSourceFile` (pure AST, zero eval), enforces exact 524,288 UTF-8 byte cap,
 * walks AST iteratively (max 250,000 nodes), and applies fail-closed Annex-B comment guards.
 */
export function scanJsBundleLinear(
  rawSource: string,
  opts: ScanJsBundleOptions,
): { endpoints: DiscoveredJsEndpoint[]; graphqlOperations: string[] } {
  const { pageOrigin, pageHost, sourceKind, bundleUrl } = opts;
  const src = sliceUtf8Bytes(rawSource, MAX_JS_SOURCE_UTF8_BYTES);
  const endpoints: DiscoveredJsEndpoint[] = [];
  const graphqlOps = new Set<string>();
  const seen = new Set<string>();
  const MAX_HITS = 80;

  interface RawEndpointHit {
    method: string;
    rawPath: string;
    detector: string;
    confidence: number;
    rawMatch: string;
    informationalOnly?: boolean;
  }

  const record = ({ method, rawPath, detector, confidence, rawMatch, informationalOnly = false }: RawEndpointHit) => {
    if (endpoints.length >= MAX_HITS) return;
    const norm = normalizeExtractedEndpoint(rawPath, pageOrigin, pageHost);
    if (!norm) return;
    const effectiveDetector = norm.urlTemplate.toLowerCase().includes("/graphql") ? "graphql" : detector;
    if (method === "UNKNOWN" && endpoints.some((e) => e.urlTemplate === norm.urlTemplate)) return;
    if (method !== "UNKNOWN") {
      const priorIdx = endpoints.findIndex((e) => e.urlTemplate === norm.urlTemplate && e.method === "UNKNOWN");
      if (priorIdx >= 0) {
        seen.delete(`UNKNOWN|${norm.urlTemplate}`);
        endpoints[priorIdx]!.method = method;
        endpoints[priorIdx]!.detector = effectiveDetector;
        endpoints[priorIdx]!.confidence = Math.max(endpoints[priorIdx]!.confidence, confidence);
        if (informationalOnly) endpoints[priorIdx]!.informationalOnly = true;
        else delete endpoints[priorIdx]!.informationalOnly;
        seen.add(`${method}|${norm.urlTemplate}`);
        return;
      }
    }
    const key = `${method}|${norm.urlTemplate}`;
    if (seen.has(key)) return;
    seen.add(key);
    endpoints.push({
      method,
      urlTemplate: norm.urlTemplate,
      rawMatch: safeSlicePrefix(String(rawMatch ?? rawPath), 120),
      source: sourceKind,
      ...(bundleUrl ? { bundleUrl } : {}),
      detector: effectiveDetector,
      sameSite: norm.sameSite,
      confidence,
      ...(informationalOnly ? { informationalOnly: true } : {}),
    });
  };

  const ts = getTs();
  let sourceFile: tsTypes.SourceFile;
  try {
    sourceFile = ts.createSourceFile("bundle.js", src, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  } catch {
    return { endpoints: [], graphqlOperations: [] };
  }

  const parseDiagnostics =
    (sourceFile as tsTypes.SourceFile & { parseDiagnostics?: readonly ParseDiagLike[] }).parseDiagnostics ?? [];
  const mayHaveAnnexB = src.includes("<!--") || src.includes("-->");
  const literalSpans: Array<[number, number]> = [];
  const annexBOffsets: number[] = [];
  const rawCalls: tsTypes.CallExpression[] = [];
  const infoRecords: RawEndpointHit[] = [];

  const scanStringForInfoLeads = (text: string) => {
    if (!text || text.length < 4) return;
    if (text.includes("operationName") && graphqlOps.size < 30) {
      const opM = /operationName["']?\s*[:=]\s*["']([A-Za-z][A-Za-z0-9_]{1,48})["']/.exec(text);
      if (opM?.[1]) graphqlOps.add(opM[1]);
    }
    if (infoRecords.length >= MAX_HITS * 2) return;
    for (let k = 0; k < INFORMATIONAL_PATH_NEEDLES.length; k++) {
      const { needle, detector, conf } = INFORMATIONAL_PATH_NEEDLES[k]!;
      if (!text.includes(needle)) continue;
      const trimmed = text.trim();
      if (trimmed.length <= 220 && (trimmed.startsWith("/") || /^https?:\/\//i.test(trimmed))) {
        infoRecords.push({
          method: "UNKNOWN",
          rawPath: trimmed,
          detector,
          confidence: conf,
          rawMatch: trimmed,
          informationalOnly: true,
        });
      } else {
        const embedded = extractEmbeddedQuotedPath(text, needle);
        if (embedded) {
          infoRecords.push({
            method: "UNKNOWN",
            rawPath: embedded,
            detector,
            confidence: conf,
            rawMatch: embedded,
            informationalOnly: true,
          });
        }
      }
      break;
    }
  };

  const MAX_AST_NODES = 250_000;
  let visited = 0;
  const stack: Array<{ node: tsTypes.Node; inPlusConcat: boolean }> = [{ node: sourceFile, inPlusConcat: false }];

  while (stack.length > 0 && visited < MAX_AST_NODES) {
    const frame = stack.pop()!;
    const { node, inPlusConcat } = frame;
    visited++;

    if (mayHaveAnnexB) {
      if (
        ts.isStringLiteral(node) ||
        ts.isNoSubstitutionTemplateLiteral(node) ||
        ts.isTemplateHead(node) ||
        ts.isTemplateMiddle(node) ||
        ts.isTemplateTail(node) ||
        ts.isRegularExpressionLiteral(node)
      ) {
        literalSpans.push([skipJsTrivia(src, node.pos, sourceFile, node), node.end]);
      }
    }

    if (ts.isCallExpression(node)) {
      rawCalls.push(node);
    } else if (ts.isPropertyAssignment(node)) {
      const { name } = extractStaticPropNameFromAst(ts, node.name);
      if (name === "operationName" && graphqlOps.size < 30) {
        const val = extractStaticStringFromAst(ts, node.initializer);
        if (val && /^[A-Za-z][A-Za-z0-9_]{1,48}$/.test(val)) graphqlOps.add(val);
      }
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const left = unwrapParens(ts, node.left);
      const isOpName =
        Boolean(left && ts.isIdentifier(left) && left.text === "operationName") ||
        Boolean(left && ts.isPropertyAccessExpression(left) && left.name.text === "operationName");
      if (isOpName && graphqlOps.size < 30) {
        const val = extractStaticStringFromAst(ts, node.right);
        if (val && /^[A-Za-z][A-Za-z0-9_]{1,48}$/.test(val)) graphqlOps.add(val);
      }
    } else if (!inPlusConcat && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))) {
      scanStringForInfoLeads(node.text);
    } else if (!inPlusConcat && ts.isTemplateExpression(node)) {
      const tpl = extractUrlTemplateFromAst(ts, node);
      if (tpl) scanStringForInfoLeads(tpl);
    }

    const childInPlus = ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
    const children: tsTypes.Node[] = [];
    ts.forEachChild(node, (child) => {
      children.push(child);
    });
    for (let k = children.length - 1; k >= 0; k--) {
      stack.push({ node: children[k]!, inPlusConcat: childInPlus });
    }
  }

  if (visited >= MAX_AST_NODES && stack.length > 0) {
    return { endpoints: [], graphqlOperations: [] };
  }

  if (mayHaveAnnexB) {
    literalSpans.sort((a, b) => a[0] - b[0]);
    const mergedLiterals: Array<[number, number]> = [];
    for (let k = 0; k < literalSpans.length; k++) {
      const [s, e] = literalSpans[k]!;
      if (mergedLiterals.length > 0 && s <= mergedLiterals[mergedLiterals.length - 1]![1]) {
        if (e > mergedLiterals[mergedLiterals.length - 1]![1]) {
          mergedLiterals[mergedLiterals.length - 1]![1] = e;
        }
      } else {
        mergedLiterals.push([s, e]);
      }
    }
    const isLineTerm = (c: string | undefined) =>
      c === "\n" || c === "\r" || c === "\u2028" || c === "\u2029";
    let spanIdx = 0;
    let p = 0;
    while (p < src.length) {
      while (spanIdx < mergedLiterals.length && mergedLiterals[spanIdx]![1] <= p) spanIdx++;
      if (spanIdx < mergedLiterals.length && p >= mergedLiterals[spanIdx]![0] && p < mergedLiterals[spanIdx]![1]) {
        p = mergedLiterals[spanIdx]![1];
        continue;
      }
      const ch = src[p];
      const nxt = p + 1 < src.length ? src[p + 1] : "";
      if (p === 0 && ch === "#" && nxt === "!") {
        p += 2;
        while (p < src.length && !isLineTerm(src[p])) p++;
        continue;
      }
      if (ch === "/" && nxt === "/") {
        p += 2;
        while (p < src.length && !isLineTerm(src[p])) p++;
        continue;
      }
      if (ch === "/" && nxt === "*") {
        const closeIdx = src.indexOf("*/", p + 2);
        p = closeIdx >= 0 ? closeIdx + 2 : src.length;
        continue;
      }
      if (ch === "<" && src.startsWith("<!--", p)) {
        annexBOffsets.push(p);
        p += 4;
        while (p < src.length && !isLineTerm(src[p])) p++;
        continue;
      }
      if (ch === "-" && src.startsWith("-->", p)) {
        annexBOffsets.push(p);
        p += 3;
        while (p < src.length && !isLineTerm(src[p])) p++;
        continue;
      }
      p++;
    }
  }

  const callRecords: RawEndpointHit[] = [];
  for (const node of rawCalls) {
    const expr = unwrapParens(ts, node.expression);
    const isDirectFetch = Boolean(expr && ts.isIdentifier(expr) && expr.text === "fetch");
    const exprRecv = expr && ts.isPropertyAccessExpression(expr) ? unwrapParens(ts, expr.expression) : undefined;
    const isGlobalFetch = Boolean(
      expr &&
        ts.isPropertyAccessExpression(expr) &&
        expr.name.text === "fetch" &&
        exprRecv &&
        ts.isIdentifier(exprRecv) &&
        FETCH_GLOBAL_RECEIVERS.has(exprRecv.text),
    );

    if ((isDirectFetch || isGlobalFetch) && node.arguments.length >= 1 && !ts.isSpreadElement(node.arguments[0]!)) {
      const rawPath = extractUrlTemplateFromAst(ts, node.arguments[0]);
      if (rawPath) {
        const method = inferFetchMethodFromAst(ts, node, src, sourceFile, parseDiagnostics, annexBOffsets);
        callRecords.push({
          method,
          rawPath,
          detector: "fetch",
          confidence: method === "UNKNOWN" ? 0.65 : 0.85,
          rawMatch: `fetch(${rawPath})`,
          informationalOnly: method === "UNKNOWN",
        });
      }
    } else if (expr && ts.isPropertyAccessExpression(expr)) {
      const methodProp = expr.name.text;
      const recv = unwrapParens(ts, expr.expression);
      const hasAnySpread = node.arguments.some((a) => ts.isSpreadElement(a));
      if (
        recv &&
        ts.isIdentifier(recv) &&
        recv.text === "axios" &&
        AXIOS_HTTP_VERBS.has(methodProp) &&
        node.arguments.length >= 1 &&
        !hasAnySpread &&
        !hasOverlappingParseError(ts, node, src, sourceFile, parseDiagnostics, annexBOffsets)
      ) {
        const rawPath = extractUrlTemplateFromAst(ts, node.arguments[0]);
        if (rawPath) {
          callRecords.push({
            method: methodProp.toUpperCase(),
            rawPath,
            detector: "axios",
            confidence: 0.88,
            rawMatch: `axios.${methodProp}(${rawPath})`,
          });
        }
      }
      const isDomWindowOpen = Boolean(
        recv && ts.isIdentifier(recv) && (FETCH_GLOBAL_RECEIVERS.has(recv.text) || recv.text === "document"),
      );
      if (
        methodProp === "open" &&
        !isDomWindowOpen &&
        node.arguments.length >= 2 &&
        !hasAnySpread &&
        !hasOverlappingParseError(ts, node, src, sourceFile, parseDiagnostics, annexBOffsets)
      ) {
        const mStr = extractStaticStringFromAst(ts, node.arguments[0]);
        const upperM = mStr !== null ? toAsciiUpperHttpMethod(mStr) : "";
        if (upperM && ALLOWED_HTTP_METHODS.has(upperM)) {
          const rawPath = extractUrlTemplateFromAst(ts, node.arguments[1]);
          if (rawPath) {
            callRecords.push({
              method: upperM,
              rawPath,
              detector: "xhr",
              confidence: 0.8,
              rawMatch: `.open(${upperM}, ${rawPath})`,
            });
          }
        }
      }
    }
  }

  for (const hit of callRecords) record(hit);
  for (const hit of infoRecords) record(hit);

  if (graphqlOps.size > 0) {
    const opsList = Array.from(graphqlOps).slice(0, 15);
    for (const ep of endpoints) {
      if (ep.detector === "graphql" || ep.urlTemplate.toLowerCase().includes("/graphql")) {
        ep.detector = "graphql";
        ep.graphqlOperations = opsList;
      }
    }
  }

  return { endpoints, graphqlOperations: Array.from(graphqlOps).slice(0, 15) };
}

const GREENHOUSE_RESERVED_SEGMENTS = new Set([
  "embed",
  "v1",
  "api",
  "js",
  "assets",
  "static",
  "job_board",
  "jobs",
  "applications",
  "departments",
  "offices",
]);

const ASHBY_RESERVED_SEGMENTS = new Set([
  "embed",
  "v1",
  "api",
  "js",
  "assets",
  "static",
  "posting-api",
  "job-board",
]);

const LEVER_RESERVED_SEGMENTS = new Set([
  "embed",
  "v0",
  "v1",
  "api",
  "js",
  "assets",
  "static",
  "postings",
]);

const SAFE_BOARD_SLUG_RE = /^[a-zA-Z0-9_-]{2,64}$/;
const SAFE_ASHBY_SLUG_RE = /^[a-zA-Z0-9_.-]{2,64}$/;

function extractGreenhouseBoardToken(
  $: cheerio.CheerioAPI,
  htmlChunk: string,
  pageUrl?: string,
): string | null {
  const candidates: string[] = [];
  if (pageUrl && /greenhouse\.io/i.test(pageUrl)) {
    candidates.push(pageUrl);
  }
  $("script[src], iframe[src], a[href], link[href]").each((_, el) => {
    const raw = ($(el).attr("src") ?? $(el).attr("href") ?? "").trim();
    if (raw && /greenhouse\.io/i.test(raw)) candidates.push(raw);
  });
  const urlRe = /https?:\/\/(?:job-)?boards(?:-api)?\.greenhouse\.io\/[^\s"'<>)]+/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRe.exec(htmlChunk)) !== null) {
    candidates.push(m[0]);
    if (candidates.length >= 20) break;
  }
  for (const rawUrl of candidates) {
    try {
      const normalized = rawUrl.startsWith("//") ? `https:${rawUrl}` : rawUrl;
      const u = new URL(normalized);
      if (!/(?:^|\.)greenhouse\.io$/i.test(u.hostname)) continue;
      // 1) Official embed URL: boards.greenhouse.io/embed/job_board?for=<board_token>
      const forParam = (u.searchParams.get("for") ?? "").trim();
      if (forParam && SAFE_BOARD_SLUG_RE.test(forParam) && !GREENHOUSE_RESERVED_SEGMENTS.has(forParam.toLowerCase())) {
        return forParam;
      }
      // 2) API URL: boards-api.greenhouse.io/v1/boards/<board_token>/jobs
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts[0]?.toLowerCase() === "v1" && parts[1]?.toLowerCase() === "boards" && parts[2]) {
        if (SAFE_BOARD_SLUG_RE.test(parts[2]) && !GREENHOUSE_RESERVED_SEGMENTS.has(parts[2].toLowerCase())) {
          return parts[2];
        }
      }
      // 3) Direct board URL: boards.greenhouse.io/<board_token>
      if (parts[0] && SAFE_BOARD_SLUG_RE.test(parts[0]) && !GREENHOUSE_RESERVED_SEGMENTS.has(parts[0].toLowerCase())) {
        return parts[0];
      }
    } catch {
      // ignore malformed URL
    }
  }
  return null;
}

function extractAshbyBoardSlug(
  $: cheerio.CheerioAPI,
  htmlChunk: string,
  pageUrl?: string,
): string | null {
  const candidates: string[] = [];
  if (pageUrl && /ashbyhq\.com/i.test(pageUrl)) {
    candidates.push(pageUrl);
  }
  $("script[src], iframe[src], a[href], link[href]").each((_, el) => {
    const raw = ($(el).attr("src") ?? $(el).attr("href") ?? "").trim();
    if (raw && /ashbyhq\.com/i.test(raw)) candidates.push(raw);
  });
  const urlRe = /https?:\/\/(?:jobs|api)\.ashbyhq\.com\/[^\s"'<>)]+/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRe.exec(htmlChunk)) !== null) {
    candidates.push(m[0]);
    if (candidates.length >= 20) break;
  }
  for (const rawUrl of candidates) {
    try {
      const u = new URL(rawUrl.startsWith("//") ? `https:${rawUrl}` : rawUrl);
      if (!/(?:^|\.)ashbyhq\.com$/i.test(u.hostname)) continue;
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts[0]?.toLowerCase() === "posting-api" && parts[1]?.toLowerCase() === "job-board" && parts[2]) {
        if (SAFE_ASHBY_SLUG_RE.test(parts[2]) && !ASHBY_RESERVED_SEGMENTS.has(parts[2].toLowerCase())) {
          return parts[2];
        }
      }
      if (parts[0] && SAFE_ASHBY_SLUG_RE.test(parts[0]) && !ASHBY_RESERVED_SEGMENTS.has(parts[0].toLowerCase())) {
        return parts[0];
      }
    } catch {
      // ignore malformed URL
    }
  }
  return null;
}

function extractLeverBoardSlug(
  $: cheerio.CheerioAPI,
  htmlChunk: string,
  pageUrl?: string,
): string | null {
  const candidates: string[] = [];
  if (pageUrl && /lever\.co/i.test(pageUrl)) {
    candidates.push(pageUrl);
  }
  $("script[src], iframe[src], a[href], link[href]").each((_, el) => {
    const raw = ($(el).attr("src") ?? $(el).attr("href") ?? "").trim();
    if (raw && /lever\.co/i.test(raw)) candidates.push(raw);
  });
  const urlRe = /https?:\/\/(?:jobs|api)\.lever\.co\/[^\s"'<>)]+/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRe.exec(htmlChunk)) !== null) {
    candidates.push(m[0]);
    if (candidates.length >= 20) break;
  }
  for (const rawUrl of candidates) {
    try {
      const u = new URL(rawUrl.startsWith("//") ? `https:${rawUrl}` : rawUrl);
      if (!/(?:^|\.)lever\.co$/i.test(u.hostname)) continue;
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts[0]?.toLowerCase() === "v0" && parts[1]?.toLowerCase() === "postings" && parts[2]) {
        if (SAFE_BOARD_SLUG_RE.test(parts[2]) && !LEVER_RESERVED_SEGMENTS.has(parts[2].toLowerCase())) {
          return parts[2];
        }
      }
      if (parts[0] && SAFE_BOARD_SLUG_RE.test(parts[0]) && !LEVER_RESERVED_SEGMENTS.has(parts[0].toLowerCase())) {
        return parts[0];
      }
    } catch {
      // ignore malformed URL
    }
  }
  return null;
}

interface PlatformCandidateSpec {
  confidence: number;
  intent: string;
  actionKind?: "read" | "write";
  description: string;
  inputs?: StaticCandidateBlueprint["inputs"];
  tier1_http: StaticCandidateBlueprint["tier1_http"];
  outputContract?: StaticCandidateBlueprint["outputContract"];
}

interface PlatformProtocolAdapter {
  name: string;
  detect: (ctx: {
    $: cheerio.CheerioAPI;
    headHtml: string;
    scanHtml: string;
    headers: Record<string, string>;
    generator: string;
    poweredBy: string;
    serverHdr: string;
    finalUrl?: string;
  }) => DetectedPlatform | null;
  synthesize?: (ctx: {
    platform: DetectedPlatform;
    domain: string;
    finalOrigin: string;
  }) => PlatformCandidateSpec[];
}

/**
 * Declarative open-protocol CMS/ATS/framework adapter table.
 * Matches only generic software protocols and explicit page evidence (zero hardcoded merchant/site domains).
 */
const PLATFORM_PROTOCOL_ADAPTERS: readonly PlatformProtocolAdapter[] = [
  {
    name: "shopify",
    detect: ({ headHtml, headers }) => {
      const ev: string[] = [];
      if (/(?:Shopify\.theme|Shopify\.shop\s*=|window\.Shopify\s*=)/i.test(headHtml)) ev.push("Shopify.theme/shop");
      if (/<(?:script|link)\b[^>]+cdn\.shopify\.com\/(?:s\/files|shopifycloud)/i.test(headHtml)) ev.push("cdn.shopify.com asset");
      if (/class=["'][^"']*shopify-section/i.test(headHtml)) ev.push("shopify-section class");
      if (headers["x-shopify-stage"] || headers["x-shopid"]) ev.push("x-shopify-header");
      return ev.length > 0 ? { name: "shopify", confidence: 0.96, evidence: ev } : null;
    },
    synthesize: ({ domain, finalOrigin }): PlatformCandidateSpec[] => [
      {
        confidence: 0.95,
        intent: "search_products",
        description: `Storefront predictive search API on ${domain}`,
        inputs: {
          query: { type: "string", required: true },
          limit: { type: "number", required: false, default: 10 },
        },
        tier1_http: {
          method: "GET",
          urlTemplate: `${finalOrigin}/search/suggest.json`,
          queryParams: { q: "{{query}}", "resources[type]": "product", "resources[limit]": "{{limit}}" },
          responseType: "json",
          itemsPath: "resources.results.products",
          fields: {
            title: { path: "title", transform: "trim", regexGroup: 1 },
            url: { path: "url", transform: "url", regexGroup: 1 },
            price: { path: "price", transform: "trim", regexGroup: 1 },
          },
        },
      },
      {
        confidence: 0.9,
        intent: "add_to_cart",
        actionKind: "write",
        description: `Storefront cart add POST on ${domain}`,
        inputs: {
          variantId: { type: "string", required: true },
          quantity: { type: "number", required: false, default: 1 },
        },
        tier1_http: {
          method: "POST",
          urlTemplate: `${finalOrigin}/cart/add.js`,
          headers: { "content-type": "application/json", accept: "application/json" },
          bodyTemplate: '{"items":[{"id":"{{variantId}}","quantity":{{quantity}}}]}',
          responseType: "json",
          fields: {
            title: { path: "title", fallbackPaths: ["items.0.title"], transform: "trim", regexGroup: 1 },
          },
        },
      },
    ],
  },
  {
    name: "woocommerce",
    detect: ({ headHtml, generator }) =>
      /woocommerce|wc-blocks|\/wp-json\/wc\//i.test(headHtml) || generator.includes("woocommerce")
        ? { name: "woocommerce", confidence: 0.94, evidence: ["woocommerce markup/generator"] }
        : null,
    synthesize: ({ domain, finalOrigin }): PlatformCandidateSpec[] => [
      {
        confidence: 0.92,
        intent: "search_products",
        description: `WooCommerce Store API product search on ${domain}`,
        inputs: {
          query: { type: "string", required: false },
          limit: { type: "number", required: false, default: 10 },
        },
        tier1_http: {
          method: "GET",
          urlTemplate: `${finalOrigin}/wp-json/wc/store/v1/products`,
          queryParams: { search: "{{query}}", per_page: "{{limit}}" },
          responseType: "json",
          fields: {
            title: { path: "name", fallbackPaths: ["title"], transform: "trim", regexGroup: 1 },
            url: { path: "permalink", fallbackPaths: ["url"], transform: "url", regexGroup: 1 },
          },
        },
      },
    ],
  },
  {
    name: "wordpress",
    detect: ({ $, headHtml, generator }) => {
      const wpLink = $('link[rel="https://api.w.org/"]').attr("href");
      const isWp = Boolean(wpLink) || generator.includes("wordpress") || /\/wp-content\/|\/wp-includes\//i.test(headHtml);
      if (!isWp) return null;
      return {
        name: "wordpress",
        confidence: 0.95,
        evidence: [wpLink ? "link[rel=api.w.org]" : "wp-content/generator"],
        ...(wpLink ? { extractedSlugs: { wpApiRoot: wpLink } } : {}),
      };
    },
    synthesize: ({ domain, finalOrigin }): PlatformCandidateSpec[] => [
      {
        confidence: 0.9,
        intent: "search_articles",
        description: `WordPress REST API posts on ${domain}`,
        inputs: {
          query: { type: "string", required: false },
          limit: { type: "number", required: false, default: 10 },
        },
        tier1_http: {
          method: "GET",
          urlTemplate: `${finalOrigin}/wp-json/wp/v2/posts`,
          queryParams: { search: "{{query}}", per_page: "{{limit}}" },
          responseType: "json",
          fields: {
            title: { path: "title.rendered", fallbackPaths: ["title"], transform: "trim", regexGroup: 1 },
            url: { path: "link", fallbackPaths: ["url"], transform: "url", regexGroup: 1 },
          },
        },
      },
    ],
  },
  {
    name: "greenhouse",
    detect: ({ $, scanHtml, finalUrl }) => {
      const boardToken = extractGreenhouseBoardToken($, scanHtml, finalUrl);
      if (!boardToken) return null;
      return {
        name: "greenhouse",
        confidence: 0.95,
        evidence: ["boards.greenhouse.io embed/link"],
        extractedSlugs: { boardToken },
      };
    },
    synthesize: ({ platform, domain }) => {
      const token = platform.extractedSlugs?.boardToken;
      if (!token) return [];
      return [
        {
          confidence: 0.95,
          intent: "list_jobs",
          description: `Greenhouse public jobs board for ${domain}`,
          tier1_http: {
            method: "GET",
            urlTemplate: `https://boards-api.greenhouse.io/v1/boards/${encodeURIComponent(token)}/jobs`,
            responseType: "json",
            itemsPath: "jobs",
            fields: {
              title: { path: "title", transform: "trim", regexGroup: 1 },
              url: { path: "absolute_url", fallbackPaths: ["url"], transform: "url", regexGroup: 1 },
            },
          },
        },
      ];
    },
  },
  {
    name: "ashby",
    detect: ({ $, scanHtml, finalUrl }) => {
      const boardSlug = extractAshbyBoardSlug($, scanHtml, finalUrl);
      if (!boardSlug) return null;
      return {
        name: "ashby",
        confidence: 0.95,
        evidence: ["ashbyhq.com embed/link"],
        extractedSlugs: { boardSlug },
      };
    },
    synthesize: ({ platform, domain }) => {
      const slug = platform.extractedSlugs?.boardSlug;
      if (!slug) return [];
      return [
        {
          confidence: 0.95,
          intent: "list_jobs",
          description: `Ashby public jobs board for ${domain}`,
          tier1_http: {
            method: "GET",
            urlTemplate: `https://api.ashbyhq.com/posting-api/job-board/${encodeURIComponent(slug)}`,
            responseType: "json",
            itemsPath: "jobs",
            fields: {
              title: { path: "title", transform: "trim", regexGroup: 1 },
              url: { path: "jobUrl", fallbackPaths: ["applyUrl", "url"], transform: "url", regexGroup: 1 },
            },
          },
        },
      ];
    },
  },
  {
    name: "lever",
    detect: ({ $, scanHtml, finalUrl }) => {
      const boardSlug = extractLeverBoardSlug($, scanHtml, finalUrl);
      if (!boardSlug) return null;
      return {
        name: "lever",
        confidence: 0.95,
        evidence: ["lever.co embed/link"],
        extractedSlugs: { boardSlug },
      };
    },
    synthesize: ({ platform, domain }) => {
      const slug = platform.extractedSlugs?.boardSlug;
      if (!slug) return [];
      return [
        {
          confidence: 0.95,
          intent: "list_jobs",
          description: `Lever public jobs board for ${domain}`,
          tier1_http: {
            method: "GET",
            urlTemplate: `https://api.lever.co/v0/postings/${encodeURIComponent(slug)}`,
            queryParams: { mode: "json" },
            responseType: "json",
            fields: {
              title: { path: "text", fallbackPaths: ["title"], transform: "trim", regexGroup: 1 },
              url: { path: "hostedUrl", fallbackPaths: ["applyUrl", "url"], transform: "url", regexGroup: 1 },
            },
          },
        },
      ];
    },
  },
  {
    name: "discourse",
    detect: ({ headHtml, generator }) =>
      generator.includes("discourse") || /discourse-cdn|data-discourse-setup/i.test(headHtml)
        ? { name: "discourse", confidence: 0.95, evidence: ["Discourse generator/setup"] }
        : null,
    synthesize: ({ domain, finalOrigin }): PlatformCandidateSpec[] => [
      {
        confidence: 0.92,
        intent: "search_topics",
        description: `Discourse public JSON search on ${domain}`,
        inputs: { query: { type: "string", required: true } },
        tier1_http: {
          method: "GET",
          urlTemplate: `${finalOrigin}/search.json`,
          queryParams: { q: "{{query}}" },
          responseType: "json",
          itemsPath: "topics",
          fields: {
            title: { path: "title", fallbackPaths: ["fancy_title"], transform: "trim", regexGroup: 1 },
            url: { path: "slug", transform: "trim", regexGroup: 1 },
          },
        },
      },
    ],
  },
  {
    name: "mediawiki",
    detect: ({ headHtml, generator }) =>
      generator.includes("mediawiki") || /\/w\/api\.php|\/w\/load\.php|mw-content-text/i.test(headHtml)
        ? { name: "mediawiki", confidence: 0.95, evidence: ["MediaWiki generator/assets"] }
        : null,
    synthesize: ({ domain, finalOrigin }): PlatformCandidateSpec[] => [
      {
        confidence: 0.92,
        intent: "search_articles",
        description: `MediaWiki Search API on ${domain}`,
        inputs: { query: { type: "string", required: true } },
        tier1_http: {
          method: "GET",
          urlTemplate: `${finalOrigin}/w/api.php`,
          queryParams: { action: "query", list: "search", srsearch: "{{query}}", format: "json" },
          responseType: "json",
          itemsPath: "query.search",
          fields: {
            title: { path: "title", transform: "trim", regexGroup: 1 },
            summary: { path: "snippet", transform: "strip_html", regexGroup: 1 },
          },
        },
      },
    ],
  },
  {
    name: "nextjs",
    detect: ({ $, headHtml, poweredBy }) => {
      const nextRaw = $("script#__NEXT_DATA__").first().html()?.trim();
      const hasNextStatic = /\/_next\/static\//i.test(headHtml) || poweredBy.includes("next.js");
      if (!nextRaw && !hasNextStatic) return null;
      let buildId: string | undefined;
      if (nextRaw && nextRaw.length < 500_000) {
        try {
          const parsed = safeJsonParse(nextRaw) as Record<string, unknown>;
          if (typeof parsed?.buildId === "string" && parsed.buildId.length <= 64) buildId = parsed.buildId;
        } catch {
          // ignore invalid __NEXT_DATA__
        }
      }
      return {
        name: "nextjs",
        confidence: 0.95,
        evidence: [nextRaw ? "#__NEXT_DATA__" : "/_next/static/"],
        ...(buildId ? { extractedSlugs: { nextBuildId: buildId } } : {}),
      };
    },
  },
  {
    name: "nuxt",
    detect: ({ headHtml }) =>
      /window\.__NUXT__|id="__nuxt"|id="__NUXT_DATA__"|\/_nuxt\//i.test(headHtml)
        ? { name: "nuxt", confidence: 0.92, evidence: ["__NUXT__/_nuxt"] }
        : null,
  },
  {
    name: "ghost",
    detect: ({ headHtml, generator }) =>
      generator.includes("ghost") || /\/ghost\/api\//i.test(headHtml)
        ? { name: "ghost", confidence: 0.92, evidence: ["Ghost generator"] }
        : null,
  },
  {
    name: "squarespace",
    detect: ({ headHtml, serverHdr }) =>
      /static\d*\.squarespace\.com|Squarespace\.Constants/i.test(headHtml) || serverHdr.includes("squarespace")
        ? { name: "squarespace", confidence: 0.92, evidence: ["Squarespace CDN/server"] }
        : null,
  },
  {
    name: "substack",
    detect: ({ headHtml }) =>
      /substackcdn\.com|substack\.com\/api\/v1/i.test(headHtml)
        ? { name: "substack", confidence: 0.92, evidence: ["Substack CDN/API"] }
        : null,
  },
  {
    name: "statuspage",
    detect: ({ headHtml }) =>
      /statuspage\.io|statuspage-production|sp-status/i.test(headHtml)
        ? { name: "statuspage", confidence: 0.92, evidence: ["Atlassian Statuspage"] }
        : null,
    synthesize: ({ domain, finalOrigin }): PlatformCandidateSpec[] => [
      {
        confidence: 0.92,
        intent: "get_status",
        description: `Statuspage summary JSON on ${domain}`,
        tier1_http: {
          method: "GET",
          urlTemplate: `${finalOrigin}/api/v2/summary.json`,
          responseType: "json",
          itemsPath: "components",
          fields: {
            title: { path: "name", fallbackPaths: ["title"], transform: "trim", regexGroup: 1 },
            status: { path: "status", transform: "trim", regexGroup: 1 },
          },
        },
      },
    ],
  },
];

const PLATFORM_ADAPTER_BY_NAME = new Map<string, PlatformProtocolAdapter>(
  PLATFORM_PROTOCOL_ADAPTERS.map((a) => [a.name, a]),
);

function detectPlatforms(
  $: cheerio.CheerioAPI,
  html: string,
  headers: Record<string, string>,
  finalUrl?: string,
): DetectedPlatform[] {
  const platforms: DetectedPlatform[] = [];
  const generator = ($('meta[name="generator"]').attr("content") ?? "").toLowerCase();
  const poweredBy = String(headers["x-powered-by"] ?? "").toLowerCase();
  const serverHdr = String(headers["server"] ?? "").toLowerCase();
  const headHtml = html.slice(0, 150_000);
  const scanHtml = html.slice(0, 250_000);

  for (const adapter of PLATFORM_PROTOCOL_ADAPTERS) {
    const detected = adapter.detect({
      $,
      headHtml,
      scanHtml,
      headers,
      generator,
      poweredBy,
      serverHdr,
      finalUrl,
    });
    if (detected) platforms.push(detected);
  }
  return platforms;
}

export function validateCandidateBlueprint(
  bp: unknown,
  pageHost: string,
  opts: { allowLocalhost?: boolean } = {},
): { ok: true } | { ok: false; reason: string } {
  const allowLocalhost = Boolean(opts.allowLocalhost);
  if (!bp || typeof bp !== "object") return { ok: false, reason: "Missing blueprint object" };
  const b = bp as Record<string, unknown>;
  if (typeof b.id !== "string" || typeof b.domain !== "string" || typeof b.intent !== "string") {
    return { ok: false, reason: "Missing id/domain/intent" };
  }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/.test(b.intent)) {
    return { ok: false, reason: `Invalid intent "${b.intent}"` };
  }
  if (b.actionKind !== "read" && b.actionKind !== "write") {
    return { ok: false, reason: `Missing or invalid actionKind "${String(b.actionKind)}"` };
  }
  const t1 = b.tier1_http as Record<string, unknown> | undefined;
  if (!t1 || typeof t1.urlTemplate !== "string") {
    return { ok: false, reason: "Missing tier1_http.urlTemplate" };
  }
  if (!ALLOWED_HTTP_METHODS.has(String(t1.method ?? "").toUpperCase())) {
    return { ok: false, reason: `Missing or invalid tier1_http.method "${String(t1.method)}"` };
  }
  if (!ALLOWED_RESPONSE_TYPES.has(String(t1.responseType ?? ""))) {
    return { ok: false, reason: `Missing or invalid tier1_http.responseType "${String(t1.responseType)}"` };
  }
  const oc = b.outputContract as Record<string, unknown> | undefined;
  if (!oc || typeof oc !== "object" || Array.isArray(oc)) {
    return { ok: false, reason: "Missing valid outputContract" };
  }
  if (typeof oc.minItems !== "number" || !Number.isInteger(oc.minItems) || oc.minItems < 0) {
    return { ok: false, reason: `Invalid outputContract.minItems "${String(oc.minItems)}"` };
  }
  if (
    !Array.isArray(oc.requiredFields) ||
    !oc.requiredFields.every((f) => typeof f === "string" && f.trim().length > 0)
  ) {
    return { ok: false, reason: "Invalid outputContract.requiredFields (must be non-empty strings)" };
  }
  if (
    oc.minFieldCoverage !== undefined &&
    (typeof oc.minFieldCoverage !== "number" ||
      !Number.isFinite(oc.minFieldCoverage) ||
      oc.minFieldCoverage < 0 ||
      oc.minFieldCoverage > 1)
  ) {
    return { ok: false, reason: `Invalid outputContract.minFieldCoverage "${String(oc.minFieldCoverage)}"` };
  }
  const serialized = JSON.stringify(bp);
  if (Buffer.byteLength(serialized, "utf-8") > 32_768) {
    return { ok: false, reason: "Candidate exceeds 32KB blueprint limit" };
  }
  if (/javascript\s*:|<\s*script\b|\beval\s*\(|\bFunction\s*\(/i.test(serialized)) {
    return { ok: false, reason: "Rejected unsafe executable pattern" };
  }
  if (t1.headers && typeof t1.headers === "object") {
    for (const k of Object.keys(t1.headers as Record<string, unknown>)) {
      if (FORBIDDEN_BLUEPRINT_HEADERS.has(k.toLowerCase().trim())) {
        return { ok: false, reason: `Forbidden credential header "${k}"` };
      }
    }
  }
  const querySuffix =
    t1.queryParams && typeof t1.queryParams === "object"
      ? Object.entries(t1.queryParams as Record<string, unknown>)
          .map(([k, v]) => `${k}=${String(v ?? "")}`)
          .join("&")
      : "";
  const safetyUrlInput = querySuffix
    ? `${t1.urlTemplate}${t1.urlTemplate.includes("?") ? "&" : "?"}${querySuffix}`
    : t1.urlTemplate;
  const blockedSafetyReason = getBlockedEndpointSafetyReason(
    safetyUrlInput,
    b.intent,
    String(t1.method ?? "GET"),
  );
  if (blockedSafetyReason) {
    return {
      ok: false,
      reason: blockedSafetyReason,
    };
  }
  try {
    const sampleUrl = t1.urlTemplate.replace(/\{\{[^}]+\}\}/g, "sample");
    const parsed = assertSafePublicUrlSync(sampleUrl, { allowLocalhost });
    const hostOk =
      isSameFirstPartySite(parsed.hostname, pageHost) ||
      (b.intent === "list_jobs" && ATS_JOB_API_HOSTS.has(parsed.hostname.toLowerCase()));
    if (!hostOk) {
      return { ok: false, reason: `Host "${parsed.hostname}" is not bound to site "${pageHost}"` };
    }
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
  return { ok: true };
}

function getByDottedPath(obj: unknown, dottedPath: string): unknown {
  if (!dottedPath) return obj;
  let cur: unknown = obj;
  for (const part of dottedPath.split(".")) {
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

export interface ContractEvalResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  finalUrl?: string;
}

export type CandidateContractEvalResult =
  | { ok: true; itemCount: number; executableBlueprint: Blueprint }
  | { ok: false; reason: string };

const JSON_TITLE_CANDIDATE_PATHS = [
  "title.rendered",
  "title",
  "name",
  "headline",
  "text",
  "label",
];

const JSON_URL_CANDIDATE_PATHS = [
  "url",
  "link",
  "href",
  "absolute_url",
  "hostedUrl",
  "jobUrl",
  "applyUrl",
  "permalink",
];

const JSON_SUMMARY_CANDIDATE_PATHS = [
  "summary",
  "description",
  "excerpt.rendered",
  "excerpt",
  "snippet",
];

const JSON_PRICE_CANDIDATE_PATHS = ["price", "price_min", "prices.price", "amount"];

const JSON_DATE_CANDIDATE_PATHS = [
  "date",
  "published_at",
  "publishedAt",
  "updated_at",
  "updatedAt",
  "created_at",
  "createdAt",
];

function isUsableScalar(v: unknown): boolean {
  if (v === undefined || v === null) return false;
  if (typeof v === "string") return v.trim().length > 0;
  if (typeof v === "number") return Number.isFinite(v);
  if (typeof v === "boolean") return true;
  return false;
}

function pickBestJsonPath(
  records: Record<string, unknown>[],
  candidates: string[],
): { path: string; fallbackPaths?: string[]; coverage: number } | null {
  if (records.length === 0) return null;
  const scored: Array<{ path: string; count: number }> = [];
  for (const p of candidates) {
    let count = 0;
    for (const rec of records) {
      if (isUsableScalar(getByDottedPath(rec, p))) count++;
    }
    if (count > 0) scored.push({ path: p, count });
  }
  if (scored.length === 0) return null;
  scored.sort((a, b) => b.count - a.count);
  const best = scored[0]!;
  const fallbacks = scored.slice(1, 4).map((s) => s.path);
  return {
    path: best.path,
    ...(fallbacks.length > 0 ? { fallbackPaths: fallbacks } : {}),
    coverage: best.count / records.length,
  };
}

function inferJsonFieldsFromRecords(
  records: Record<string, unknown>[],
  requiredFields: string[],
  existingFields?: Record<string, FieldExtractRule>,
): Record<string, FieldExtractRule> {
  const fields: Record<string, FieldExtractRule> = { ...(existingFields ?? {}) };
  const sample = records.slice(0, 500);

  const ensureRule = (
    fieldName: string,
    candidates: string[],
    transform: FieldExtractRule["transform"],
    forceIfRequired: boolean,
  ) => {
    const existing = fields[fieldName];
    if (existing?.path) {
      const existingPaths = [existing.path, ...(existing.fallbackPaths ?? [])];
      const existingHits = sample.filter((r) =>
        existingPaths.some((p) => isUsableScalar(getByDottedPath(r, p))),
      ).length;
      if (existingHits > 0) return;
    }
    const picked = pickBestJsonPath(sample, candidates);
    if (picked) {
      fields[fieldName] = {
        path: picked.path,
        ...(picked.fallbackPaths ? { fallbackPaths: picked.fallbackPaths } : {}),
        transform,
        regexGroup: 1,
      };
    } else if (forceIfRequired && !fields[fieldName]) {
      fields[fieldName] = { path: fieldName, transform, regexGroup: 1 };
    }
  };

  const reqSet = new Set(requiredFields);
  ensureRule("title", JSON_TITLE_CANDIDATE_PATHS, "trim", reqSet.has("title") || reqSet.size === 0);
  ensureRule("url", JSON_URL_CANDIDATE_PATHS, "url", reqSet.has("url"));
  if (reqSet.has("link")) {
    ensureRule("link", JSON_URL_CANDIDATE_PATHS, "url", true);
  }
  ensureRule("price", JSON_PRICE_CANDIDATE_PATHS, "trim", reqSet.has("price"));
  ensureRule("summary", JSON_SUMMARY_CANDIDATE_PATHS, "trim", reqSet.has("summary"));
  ensureRule("date", JSON_DATE_CANDIDATE_PATHS, "trim", reqSet.has("date"));

  for (const fieldName of requiredFields) {
    if (fields[fieldName]) continue;
    ensureRule(fieldName, [fieldName, `${fieldName}.rendered`], "trim", true);
  }
  return fields;
}

/**
 * Converts a StaticCandidateBlueprint into a full sanitized executable `Blueprint`
 * matching the exact schema executed by `WebRailRunner`.
 */
export function buildExecutableBlueprintFromCandidate(
  rawBp: StaticCandidateBlueprint,
): Blueprint {
  const inputsMapped: Blueprint["inputs"] = {};
  for (const [k, def] of Object.entries(rawBp.inputs ?? {})) {
    const safeType =
      def.type === "number" || def.type === "boolean" ? def.type : "string";
    inputsMapped[k] = {
      type: safeType,
      required: Boolean(def.required),
      ...(def.default !== undefined ? { default: def.default } : {}),
      ...(def.example !== undefined ? { example: def.example } : {}),
      ...(def.description ? { description: def.description } : {}),
    };
  }
  const t1 = rawBp.tier1_http;
  const hasExplicitFields = Boolean(t1.fields && Object.keys(t1.fields).length > 0);
  const fields: Record<string, FieldExtractRule> = hasExplicitFields
    ? { ...t1.fields }
    : t1.responseType === "json"
      ? { title: { path: "title", fallbackPaths: ["name", "headline", "text", "label"], transform: "trim", regexGroup: 1 } }
      : { title: { selector: "h1, h2, h3, h4, a", transform: "trim", regexGroup: 1 } };

  const contract = rawBp.outputContract ?? {
    minItems: 1,
    requiredFields: ["title"],
    minFieldCoverage: 0.7,
  };

  return sanitizeBlueprint({
    id: rawBp.id,
    domain: rawBp.domain,
    intent: rawBp.intent,
    actionKind: rawBp.actionKind,
    visibility: "public",
    description: rawBp.description || `${rawBp.intent} on ${rawBp.domain}`,
    version: rawBp.version ?? 1,
    updatedAt: new Date().toISOString(),
    source: rawBp.source ?? "action_bot_static",
    ...(rawBp.verifiedPublisher
      ? {
          verifiedPublisher: rawBp.verifiedPublisher,
          publisherDomain: rawBp.publisherDomain,
          wellKnownUrl: rawBp.wellKnownUrl,
        }
      : {}),
    inputs: inputsMapped,
    tier1_http: {
      method: t1.method,
      urlTemplate: t1.urlTemplate,
      queryParams: t1.queryParams,
      headers: t1.headers,
      bodyTemplate: t1.bodyTemplate,
      impersonate: "none",
      responseType: t1.responseType,
      itemsPath: t1.itemsPath,
      itemSelector: t1.itemSelector,
      fallbackItemSelectors: t1.fallbackItemSelectors,
      fields,
    },
    outputContract: {
      minItems: Math.max(1, contract.minItems ?? 1),
      requiredFields: Array.isArray(contract.requiredFields) ? contract.requiredFields : ["title"],
      minFieldCoverage: contract.minFieldCoverage ?? 0.7,
    },
  });
}

function inferHtmlContainerCandidate(
  $: cheerio.CheerioAPI,
  itemSelector: string,
  requiredFields: string[],
): Record<string, FieldExtractRule> | null {
  if (!isSafeCssSelector(itemSelector)) return null;
  const matched = $(itemSelector);
  if (matched.length === 0) return null;

  const titleOptions = ["h1, h2, h3, h4", "h1, h2, h3", "a", "[class*='title']", "@self"];
  let bestTitleSel = "h1, h2, h3, h4";
  let bestTitleCount = -1;
  for (const sel of titleOptions) {
    let hits = 0;
    matched.each((_, el) => {
      const txt =
        sel === "@self"
          ? $(el).text().replace(/\s+/g, " ").trim()
          : $(el).find(sel).first().text().replace(/\s+/g, " ").trim();
      if (txt.length > 0) hits++;
    });
    if (hits > bestTitleCount) {
      bestTitleCount = hits;
      bestTitleSel = sel;
    }
    if (hits === matched.length) break;
  }
  if (bestTitleCount <= 0) return null;

  const fields: Record<string, FieldExtractRule> = {
    title: { selector: bestTitleSel, transform: "trim", regexGroup: 1 },
  };

  let anyLink = false;
  let anyPrice = false;
  let anySummary = false;
  let anyDate = false;
  let anyImage = false;
  matched.each((_, el) => {
    const $el = $(el);
    if (!anyLink && ($el.is("a[href]") || $el.find("a[href]").length > 0)) anyLink = true;
    if (!anyPrice && $el.find("[class*='price'], [itemprop='price']").length > 0) anyPrice = true;
    if (!anySummary && $el.find("p").length > 0) anySummary = true;
    if (!anyDate && $el.find("time").length > 0) anyDate = true;
    if (!anyImage && $el.find("img[src]").length > 0) anyImage = true;
  });

  const reqSet = new Set(requiredFields);
  if (anyLink || reqSet.has("url") || reqSet.has("link")) {
    const linkRule: FieldExtractRule = {
      selector: "a[href]",
      attr: "href",
      transform: "url",
      regexGroup: 1,
    };
    fields.url = linkRule;
    if (reqSet.has("link")) fields.link = { ...linkRule };
  }
  if (anyPrice || reqSet.has("price")) {
    fields.price = { selector: "[class*='price'], [itemprop='price']", transform: "price", regexGroup: 1 };
  }
  if (anySummary || reqSet.has("summary")) {
    fields.summary = { selector: "p", transform: "trim", regexGroup: 1 };
  }
  if (anyDate || reqSet.has("date")) {
    fields.date = { selector: "time", transform: "trim", regexGroup: 1 };
  }
  if (anyImage || reqSet.has("imageUrl")) {
    fields.imageUrl = { selector: "img[src]", attr: "src", transform: "url", regexGroup: 1 };
  }
  return fields;
}

function inferHtmlTableCandidate(
  $: cheerio.CheerioAPI,
  requiredFields: string[],
): { itemSelector: string; fields: Record<string, FieldExtractRule> } | null {
  const $tbodyRows = $("table tbody tr");
  if ($tbodyRows.length === 0) return null;

  const firstRowHasOnlyTh =
    $tbodyRows.first().find("th").length > 0 && $tbodyRows.first().find("td").length === 0;
  const itemSelector = firstRowHasOnlyTh ? "table tbody tr:nth-child(n+2)" : "table tbody tr";
  if (!isSafeCssSelector(itemSelector)) return null;
  const dataRows = $(itemSelector);
  if (dataRows.length === 0) return null;

  // Read optional column headers
  const headers: string[] = [];
  const headerCells =
    $("table thead tr").first().find("th, td").length > 0
      ? $("table thead tr").first().find("th, td")
      : firstRowHasOnlyTh
        ? $tbodyRows.first().find("th, td")
        : null;
  if (headerCells) {
    headerCells.each((_, el) => {
      headers.push($(el).text().replace(/\s+/g, " ").trim().toLowerCase());
    });
  }

  // Inspect first data row to find populated <td> columns
  const firstDataCells = dataRows.first().find("td");
  if (firstDataCells.length === 0) return null;

  let titleColIdx = -1;
  firstDataCells.each((idx, el) => {
    if (titleColIdx === -1 && $(el).text().replace(/\s+/g, " ").trim().length > 0) {
      titleColIdx = idx + 1;
    }
  });
  if (titleColIdx === -1) return null;

  const fields: Record<string, FieldExtractRule> = {
    title: { selector: `td:nth-of-type(${titleColIdx})`, transform: "trim", regexGroup: 1 },
  };

  const reqSet = new Set(requiredFields);
  headers.forEach((rawHeader, idx) => {
    const colNum = idx + 1;
    const norm = rawHeader.replace(/[^a-z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "");
    if (!norm || norm === "title" || norm === "name") return;
    if (colNum <= firstDataCells.length) {
      if (norm === "url" || norm === "link") {
        fields[norm] = {
          selector: `td:nth-of-type(${colNum}) a[href]`,
          fallbackSelectors: [`td:nth-of-type(${colNum})`],
          attr: "href",
          transform: "url",
          regexGroup: 1,
        };
      } else if (norm === "price" || reqSet.has(norm) || ["date", "location", "summary", "description", "status", "category"].includes(norm)) {
        fields[norm] = {
          selector: `td:nth-of-type(${colNum})`,
          transform: "trim",
          regexGroup: 1,
        };
      }
    }
  });

  // Also bind url/link if any data row contains an anchor
  let hasRowLink = false;
  dataRows.each((_, el) => {
    if (!hasRowLink && $(el).find("a[href]").length > 0) hasRowLink = true;
  });
  if ((hasRowLink || reqSet.has("url") || reqSet.has("link")) && !fields.url) {
    fields.url = { selector: "a[href]", attr: "href", transform: "url", regexGroup: 1 };
    if (reqSet.has("link") && !fields.link) {
      fields.link = { selector: "a[href]", attr: "href", transform: "url", regexGroup: 1 };
    }
  }

  return { itemSelector, fields };
}

export function evaluateCandidateOutputContract(
  bp: StaticCandidateBlueprint,
  res: ContractEvalResponse,
  probeUrl: string,
  opts: { limit?: number } = {},
): CandidateContractEvalResult {
  const contract = bp.outputContract ?? { minItems: 1, requiredFields: ["title"], minFieldCoverage: 0.7 };
  const minItems = Math.max(1, contract.minItems ?? 1);
  const requiredFields = Array.isArray(contract.requiredFields) ? contract.requiredFields : ["title"];
  const t1 = bp.tier1_http;
  const effectiveBaseUrl = res.finalUrl ?? probeUrl;
  const runnerLimit = opts.limit ?? 10;

  if (t1.responseType === "json") {
    let parsed: unknown;
    try {
      parsed = safeJsonParse(res.body);
    } catch {
      return { ok: false, reason: "Response is not valid JSON" };
    }
    if (parsed === null || typeof parsed !== "object") {
      return { ok: false, reason: "JSON response is primitive/null" };
    }
    let effectiveItemsPath: string | undefined = t1.itemsPath;
    let records: Record<string, unknown>[] | null = null;
    if (effectiveItemsPath) {
      const target = getByDottedPath(parsed, effectiveItemsPath);
      if (Array.isArray(target)) {
        records = target.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === "object");
      }
    } else if (Array.isArray(parsed)) {
      records = parsed.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === "object");
    } else {
      const jsonArrState = { depthExhausted: false };
      const found = findPrimaryRecordArray(parsed, 0, 14, jsonArrState);
      if (jsonArrState.depthExhausted) {
        return {
          ok: false,
          reason: "JSON probe extraction was incomplete (nested search depth exceeded); cannot verify full field coverage",
        };
      }
      if (found) {
        records = found.records;
        effectiveItemsPath = found.path || undefined;
      }
    }
    if (!records || records.length < minItems) {
      return { ok: false, reason: `Extracted ${records?.length ?? 0} JSON items (required >= ${minItems})` };
    }

    const inferredFields = inferJsonFieldsFromRecords(records, requiredFields, t1.fields);
    let execBp: Blueprint;
    try {
      execBp = buildExecutableBlueprintFromCandidate({
        ...bp,
        tier1_http: {
          ...t1,
          ...(effectiveItemsPath ? { itemsPath: effectiveItemsPath } : {}),
          fields: inferredFields,
        },
      });
    } catch (err) {
      return {
        ok: false,
        reason: `Blueprint sanitization failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    let extracted;
    try {
      extracted = extractFromJson(
        res.body,
        execBp.tier1_http?.itemsPath,
        execBp.tier1_http?.fields ?? {},
        effectiveBaseUrl,
        runnerLimit,
        execBp.tier1_http?.dedupeBy,
        { allowAutoEnrich: true },
      );
    } catch (err) {
      return {
        ok: false,
        reason: `JSON extractor failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    const check = verifyOutput(extracted, execBp.outputContract, runnerLimit);
    if (!check.valid) {
      return { ok: false, reason: check.reason ?? "JSON output contract verification failed" };
    }
    return { ok: true, itemCount: extracted.length, executableBlueprint: execBp };
  }

  if (t1.itemSelector === "item" || t1.itemSelector === "entry") {
    const ct = String(res.headers?.["content-type"] ?? "").toLowerCase();
    if (ct.includes("text/html") || ct.includes("application/xhtml")) {
      return { ok: false, reason: `Expected RSS/Atom XML feed, got Content-Type "${ct}"` };
    }
    const xmlBody = res.body.slice(0, 512_000);
    const $xml = cheerio.load(xmlBody, { xmlMode: true });
    flattenExcessDomDepth($xml.root()[0]);
    const rootTagEl = $xml.root().children().filter((_, el) => el.type === "tag").first();
    const rootName = String((rootTagEl[0] as CheerioElement | undefined)?.name ?? "").toLowerCase();
    const validFeedRoot = rootName === "rss" || rootName === "feed" || rootName === "rdf:rdf";
    if (!validFeedRoot) {
      return { ok: false, reason: `Expected RSS/Atom XML root (<rss>, <feed>, <rdf:RDF>), got <${rootName || "none"}>` };
    }

    const isAtom = rootName === "feed";
    const feedItemSelector = isAtom ? "entry" : "item";
    const feedFields: Record<string, FieldExtractRule> = isAtom
      ? {
          title: { selector: "title", fallbackSelectors: ["summary", "content"], transform: "trim", regexGroup: 1 },
          url: { selector: 'link[rel="alternate"]', attr: "href", fallbackSelectors: ["link"], transform: "url", regexGroup: 1 },
          link: { selector: 'link[rel="alternate"]', attr: "href", fallbackSelectors: ["link"], transform: "url", regexGroup: 1 },
          summary: { selector: "summary, content", transform: "trim", regexGroup: 1 },
          date: { selector: "updated, published", transform: "trim", regexGroup: 1 },
        }
      : {
          title: { selector: "title", fallbackSelectors: ["description"], transform: "trim", regexGroup: 1 },
          url: { selector: "link", fallbackSelectors: ["guid"], transform: "url", regexGroup: 1 },
          link: { selector: "link", fallbackSelectors: ["guid"], transform: "url", regexGroup: 1 },
          summary: { selector: "description", transform: "trim", regexGroup: 1 },
          date: { selector: "pubDate", transform: "trim", regexGroup: 1 },
        };

    let execBp: Blueprint;
    try {
      execBp = buildExecutableBlueprintFromCandidate({
        ...bp,
        tier1_http: {
          ...t1,
          itemSelector: feedItemSelector,
          fields: t1.fields && Object.keys(t1.fields).length > 0 ? t1.fields : feedFields,
        },
      });
    } catch (err) {
      return {
        ok: false,
        reason: `Feed blueprint sanitization failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }

    const extracted = extractFromHtml(
      xmlBody,
      execBp.tier1_http!.itemSelector!,
      execBp.tier1_http!.fallbackItemSelectors,
      execBp.tier1_http!.fields,
      effectiveBaseUrl,
      opts.limit,
      execBp.tier1_http!.dedupeBy,
    );
    const check = verifyOutput(extracted, execBp.outputContract, runnerLimit);
    if (!check.valid) {
      return { ok: false, reason: check.reason ?? `Feed output contract verification failed` };
    }
    return { ok: true, itemCount: extracted.length, executableBlueprint: execBp };
  }

  const ps = extractPageState({
    url: probeUrl,
    finalUrl: effectiveBaseUrl,
    status: res.status,
    contentType: res.headers["content-type"] ?? "text/html",
    body: res.body,
    limits: {
      maxItems: 50_000,
      maxDomItemScan: 50_000,
      maxJsonLdScripts: 5_000,
      maxJsonLdNodes: 50_000,
      maxJsonLdListItems: 50_000,
      maxTables: 100,
      maxTableRows: 50_000,
      maxSections: 200,
      maxMainTextChars: 12_000,
    },
  });
  if (ps.blocked) {
    return { ok: false, reason: `Probe hit access boundary: ${ps.blocked.reason}` };
  }
  if (ps.needsBrowser) {
    return { ok: false, reason: `Probe returned JS shell requiring browser: ${ps.needsBrowserReason ?? "SPA"}` };
  }
  if (
    ps.completeness?.truncatedFields?.includes("htmlInput") ||
    ps.completeness?.counts?.items?.incompleteScan ||
    ps.completeness?.truncatedFields?.includes("items")
  ) {
    return { ok: false, reason: "HTML probe extraction was incomplete; cannot verify full field coverage" };
  }

  const VERIFY_BLOCK_TAGS = new Set([
    "address", "article", "aside", "blockquote", "br", "caption", "dd", "details", "dialog",
    "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "hr", "li", "main",
    "nav", "ol", "p", "pre", "section", "summary", "table", "tbody", "td", "tfoot",
    "th", "thead", "title", "tr", "ul",
  ]);
  const fullVisibleText = (() => {
    const $v = cheerio.load(String(res.body ?? ""));
    flattenExcessDomDepth($v.root()[0]);
    $v("script, style, noscript, template, svg").remove();
    const parts: string[] = [];
    const roots = $v("title, body").toArray();
    const stack: Array<{ kind: "enter"; node: CheerioAnyNode } | { kind: "sep" }> = [];
    for (let k = roots.length - 1; k >= 0; k--) stack.push({ kind: "enter", node: roots[k]! });
    while (stack.length > 0) {
      const frame = stack.pop();
      if (!frame) continue;
      if (frame.kind === "sep") {
        parts.push(" ");
        continue;
      }
      const node = frame.node;
      if (!node) continue;
      if (node.type === "text") {
        parts.push(String((node as { data?: string }).data ?? ""));
      } else if (node.type === "tag") {
        const el = node as CheerioElement;
        const tag = String(el.name ?? "").toLowerCase();
        const isBlock = VERIFY_BLOCK_TAGS.has(tag);
        if (isBlock) parts.push(" ");
        if (Array.isArray(el.children) && el.children.length > 0) {
          if (isBlock) stack.push({ kind: "sep" });
          for (let k = el.children.length - 1; k >= 0; k--) {
            stack.push({ kind: "enter", node: el.children[k]! });
          }
        }
      }
    }
    return parts
      .join("")
      .replace(/[\u00ad\u200b\u200c\u200d\ufeff]/g, "")
      .replace(/[\s\u00a0]+/g, " ")
      .trim();
  })();

  const NO_RESULTS_RE =
    /\b(?:no\s+results?(?:\s+found)?|nothing\s+found|0\s+results?|no\s+matches?(?:\s+found)?|did\s+not\s+match\s+any|no\s+items?\s+found|empty\s+search)\b/i;
  if (NO_RESULTS_RE.test(fullVisibleText)) {
    return { ok: false, reason: "HTML probe explicitly signaled no search results" };
  }

  // Build candidate executable HTML selectors + field rules and verify STRICTLY via Runner's `extractFromHtml` + `verifyOutput`!
  const $html = cheerio.load(res.body);
  flattenExcessDomDepth($html.root()[0]);
  $html("script, style, noscript, svg, template").remove();

  const candidatePairs: Array<{ itemSelector: string; fields: Record<string, FieldExtractRule>; priority: number }> = [];
  if (t1.itemSelector && t1.fields && Object.keys(t1.fields).length > 0 && isSafeCssSelector(t1.itemSelector)) {
    candidatePairs.push({ itemSelector: t1.itemSelector, fields: t1.fields, priority: 100 });
  }

  const semanticSelectors: Array<{ sel: string; priority: number }> = [
    { sel: "article", priority: 90 },
    { sel: "[itemtype*='Product']", priority: 88 },
    { sel: "[itemtype*='Article']", priority: 88 },
    { sel: "[itemtype*='NewsArticle']", priority: 88 },
    { sel: "[itemtype*='JobPosting']", priority: 88 },
    { sel: ".product-card", priority: 85 },
    { sel: ".job-card", priority: 85 },
    { sel: ".search-result", priority: 84 },
    { sel: ".result-item", priority: 84 },
    { sel: ".result", priority: 82 },
    { sel: ".card", priority: 80 },
    { sel: "li.story", priority: 80 },
    { sel: ".post", priority: 78 },
    { sel: "main li", priority: 65 },
    { sel: "ul li", priority: 50 },
    { sel: "ol li", priority: 50 },
  ];

  for (const { sel, priority } of semanticSelectors) {
    if ($html(sel).length < minItems) continue;
    const fields = inferHtmlContainerCandidate($html, sel, requiredFields);
    if (fields) {
      candidatePairs.push({ itemSelector: sel, fields, priority });
    }
  }

  const tableCand = inferHtmlTableCandidate($html, requiredFields);
  if (tableCand) {
    if (ps.completeness?.truncatedFields?.includes("tables")) {
      return { ok: false, reason: "HTML probe table extraction was incomplete; cannot verify full field coverage" };
    }
    candidatePairs.push({ itemSelector: tableCand.itemSelector, fields: tableCand.fields, priority: 86 });
  }

  let bestValid: { execBp: Blueprint; itemCount: number; score: number } | null = null;
  let lastFailureReason = "HTML probe produced no executable selector matching outputContract";

  for (const cand of candidatePairs) {
    let execBp: Blueprint;
    try {
      execBp = buildExecutableBlueprintFromCandidate({
        ...bp,
        tier1_http: {
          ...t1,
          itemSelector: cand.itemSelector,
          fields: cand.fields,
        },
      });
    } catch (err) {
      lastFailureReason = err instanceof Error ? err.message : String(err);
      continue;
    }

    let extracted;
    try {
      extracted = extractFromHtml(
        res.body,
        execBp.tier1_http!.itemSelector!,
        execBp.tier1_http!.fallbackItemSelectors,
        execBp.tier1_http!.fields,
        effectiveBaseUrl,
        undefined,
        execBp.tier1_http!.dedupeBy,
        { pageUrl: effectiveBaseUrl },
      );
    } catch (err) {
      lastFailureReason = err instanceof Error ? err.message : String(err);
      continue;
    }

    const check = verifyOutput(extracted, execBp.outputContract);
    if (!check.valid) {
      lastFailureReason = check.reason ?? lastFailureReason;
      continue;
    }
    if (opts.limit !== undefined) {
      const limitCheck = verifyOutput(extracted.slice(0, opts.limit), execBp.outputContract);
      if (!limitCheck.valid) {
        lastFailureReason = limitCheck.reason ?? lastFailureReason;
        continue;
      }
    }
    const score = cand.priority * 1000 + Math.round(check.coverage * 100) + Math.min(extracted.length, 500);
    if (!bestValid || score > bestValid.score) {
      bestValid = {
        execBp,
        itemCount: opts.limit !== undefined ? Math.min(extracted.length, opts.limit) : extracted.length,
        score,
      };
    }
  }

  if (!bestValid) {
    return { ok: false, reason: lastFailureReason };
  }
  return {
    ok: true,
    itemCount: bestValid.itemCount,
    executableBlueprint: bestValid.execBp,
  };
}

function buildTypedProbeParams(bp: StaticCandidateBlueprint): Record<string, string | number | boolean> {
  const sample: Record<string, string | number | boolean> = {};
  for (const [k, def] of Object.entries(bp.inputs ?? {})) {
    if (
      def.default !== undefined &&
      (typeof def.default === "string" || typeof def.default === "number" || typeof def.default === "boolean")
    ) {
      sample[k] = def.default;
    } else if (def.example !== undefined) {
      sample[k] = def.example;
    } else if (def.type === "number") {
      sample[k] = 10;
    } else if (def.type === "boolean") {
      sample[k] = true;
    } else {
      sample[k] = "test";
    }
  }
  return sample;
}

function buildProbeHeadersFromCandidate(bp: StaticCandidateBlueprint): Record<string, string> {
  const headers: Record<string, string> = { ...(bp.tier1_http.headers ?? {}) };
  const hasAccept = Object.keys(headers).some((k) => k.toLowerCase() === "accept");
  if (!hasAccept) {
    headers.accept =
      bp.tier1_http.responseType === "json"
        ? "application/json, */*;q=0.5"
        : "text/html,application/xml,application/rss+xml,*/*;q=0.5";
  }
  return headers;
}

function buildProbeUrlFromCandidate(bp: StaticCandidateBlueprint): string {
  const execBp = buildExecutableBlueprintFromCandidate(bp);
  const typedSample = buildTypedProbeParams(bp);
  const resolved = resolveParams(execBp.inputs, typedSample);
  const withPlaceholders: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(resolved)) {
    if (v !== undefined) withPlaceholders[k] = v;
  }
  const collectPlaceholders = (tmpl: string) => {
    for (const m of tmpl.matchAll(/\{\{([a-zA-Z0-9_]+)\}\}/g)) {
      const key = m[1]!;
      if (withPlaceholders[key] === undefined) {
        withPlaceholders[key] = key === "limit" ? 10 : "test";
      }
    }
  };
  collectPlaceholders(bp.tier1_http.urlTemplate);
  for (const v of Object.values(bp.tier1_http.queryParams ?? {})) {
    collectPlaceholders(String(v));
  }
  return buildRequestUrl(bp.tier1_http.urlTemplate, bp.tier1_http.queryParams, withPlaceholders);
}

/** Without rules for reading the answer, its type was only a guess from the address. */
export function answerType(headers: Record<string, string>, guess: "json" | "html"): "json" | "html" {
  const contentType = headers["content-type"] ?? "";
  return /json/i.test(contentType) ? "json" : /html|xml/i.test(contentType) ? "html" : guess;
}

async function verifyReadCandidatesLive(
  candidates: CandidateBlueprintEntry[],
  opts: {
    allowLocalhost: boolean;
    signal: AbortSignal;
    deadlineMs: number;
    startMs: number;
    maxVerify?: number;
    byteBudget: ByteBudget;
    policyCheck?: (url: string, actionKind: "read" | "write") => void;
    mayAsk: typeof checkRobotsAllowed;
  },
): Promise<void> {
  const { allowLocalhost, signal, deadlineMs, startMs, maxVerify = HARD_MAX_VERIFY_CANDIDATES, byteBudget, policyCheck, mayAsk } = opts;
  const effectiveMax = Math.max(0, Math.min(Number(maxVerify) || 0, HARD_MAX_VERIFY_CANDIDATES));
  let verifiedAttempts = 0;
  for (const cand of candidates) {
    if (verifiedAttempts >= effectiveMax) break;
    if (cand.lifecycle !== "validated") continue;
    const bp = cand.blueprint;
    if (bp.actionKind !== "read" || bp.tier1_http?.method !== "GET") continue;
    if (bp.tier1_http.urlTemplate.includes("{{param}}")) continue;
    if (byteBudget && byteBudget.remainingUnreserved <= 0) break;

    const remaining = deadlineMs - (performance.now() - startMs);
    if (remaining < 600) break;
    verifiedAttempts++;

    let probeUrl: string;
    try {
      probeUrl = buildProbeUrlFromCandidate(bp);
    } catch (err) {
      cand.lifecycle = "verification_failed";
      cand.verificationError = err instanceof Error ? err.message : String(err);
      continue;
    }

    try {
      policyCheck?.(probeUrl, "read");
      const robots = await mayAsk(probeUrl, {
        timeoutMs: Math.min(1000, remaining / 2),
        allowLocalhost,
        byteBudget,
        signal,
        policyCheck,
      });
      if (!robots.allowed) {
        cand.lifecycle = "verification_failed";
        cand.verificationError = robots.reason || "Disallowed by robots.txt";
        continue;
      }
      const probeHeaders = buildProbeHeadersFromCandidate(bp);
      let domainForUa = "webrail.dev";
      try {
        domainForUa = new URL(probeUrl).hostname.replace(/^www\./, "");
      } catch {
        // ignore malformed URL
      }
      const hasExplicitUa = Object.keys(probeHeaders).some((k) => k.toLowerCase() === "user-agent");
      const requestHeaders = hasExplicitUa
        ? probeHeaders
        : { ...probeHeaders, "user-agent": buildHonestUserAgent(domainForUa) };
      const res = await fetchPinnedPublicHttp({
        url: probeUrl,
        timeoutMs: Math.min(2500, Math.max(400, deadlineMs - (performance.now() - startMs))),
        maxBytes: Math.min(512 * 1024, byteBudget ? byteBudget.remainingUnreserved : 512 * 1024),
        maxRedirects: 2,
        headers: requestHeaders,
        allowLocalhost,
        byteBudget,
        signal,
        policyCheck,
        coalesce: false,
        onBeforeRedirect: async (nextUrl, _prevOrigin, _nextOrigin, ctx) => {
          const rr = await mayAsk(nextUrl, {
            timeoutMs: Math.min(1000, ctx?.remainingMs ?? 1000),
            allowLocalhost,
            byteBudget,
            signal: ctx?.signal ?? signal,
            policyCheck,
          });
          if (!rr.allowed) throw new Error("ROBOTS_DISALLOWED_REDIRECT");
        },
      });

      if (res.status < 200 || res.status >= 300 || !res.body.trim()) {
        cand.lifecycle = "verification_failed";
        cand.verificationError = `HTTP ${res.status} or empty body`;
        continue;
      }

      const bpWithEffectiveHeaders: StaticCandidateBlueprint = {
        ...bp,
        tier1_http: {
          ...bp.tier1_http,
          headers: probeHeaders,
          ...(bp.tier1_http.fields ? {} : { responseType: answerType(res.headers, bp.tier1_http.responseType) }),
        },
      };
      const contractResult = evaluateCandidateOutputContract(bpWithEffectiveHeaders, res, probeUrl, {
        limit: 10,
      });
      if (!contractResult.ok) {
        cand.lifecycle = "verification_failed";
        cand.verified = false;
        cand.verificationError = contractResult.reason;
        continue;
      }
      const cliDefaultContractResult = evaluateCandidateOutputContract(
        bpWithEffectiveHeaders,
        res,
        probeUrl,
        { limit: 5 },
      );
      if (!cliDefaultContractResult.ok) {
        cand.lifecycle = "verification_failed";
        cand.verified = false;
        cand.verificationError = `CLI default limit=5 replay check failed: ${cliDefaultContractResult.reason}`;
        continue;
      }

      const verifiedT1 = contractResult.executableBlueprint.tier1_http;
      if (verifiedT1) {
        cand.blueprint.tier1_http = {
          ...cand.blueprint.tier1_http,
          responseType: verifiedT1.responseType === "json" ? "json" : "html",
          ...(verifiedT1.headers ? { headers: verifiedT1.headers } : {}),
          ...(verifiedT1.itemsPath ? { itemsPath: verifiedT1.itemsPath } : {}),
          ...(verifiedT1.itemSelector ? { itemSelector: verifiedT1.itemSelector } : {}),
          ...(verifiedT1.fallbackItemSelectors ? { fallbackItemSelectors: verifiedT1.fallbackItemSelectors } : {}),
          fields: verifiedT1.fields,
        };
      }
      cand.executableBlueprint = contractResult.executableBlueprint;
      cand.lifecycle = "verified";
      cand.verified = true;
      cand.verification = {
        probeUrl: sanitizePublicUrlForOutput(probeUrl),
        httpStatus: res.status,
        latencyMs: res.latencyMs,
        bytesRead: res.bytesRead,
        itemCount: contractResult.itemCount,
      };
    } catch (err) {
      cand.lifecycle = "verification_failed";
      cand.verified = false;
      cand.verificationError = err instanceof Error ? err.message : String(err);
    }
  }
}

/** An official action in the form the scan checks and prints. */
export function toCandidateBlueprint({ blueprint, describesAnswer }: OfficialAction): StaticCandidateBlueprint {
  const t1 = blueprint.tier1_http!;
  return {
    id: blueprint.id,
    domain: blueprint.domain,
    intent: blueprint.intent,
    actionKind: blueprint.actionKind,
    visibility: "public",
    description: blueprint.description,
    version: 1,
    source: "action_bot_static",
    verifiedPublisher: blueprint.verifiedPublisher,
    publisherDomain: blueprint.publisherDomain,
    wellKnownUrl: blueprint.wellKnownUrl,
    inputs: blueprint.inputs,
    tier1_http: {
      method: t1.method,
      urlTemplate: t1.urlTemplate,
      queryParams: t1.queryParams,
      headers: t1.headers,
      bodyTemplate: t1.bodyTemplate,
      responseType: t1.responseType === "json" ? "json" : "html",
      itemsPath: t1.itemsPath,
      itemSelector: t1.itemSelector,
      ...(describesAnswer ? { fields: t1.fields } : {}),
    },
    outputContract: describesAnswer
      ? blueprint.outputContract
      : { minItems: 1, requiredFields: ["title"], minFieldCoverage: 0.7 },
  };
}

function synthesizeCandidateBlueprints(opts: {
  domain: string;
  finalOrigin: string;
  finalHost: string;
  platforms: DetectedPlatform[];
  forms: PageForm[];
  jsonLdActions: DiscoveredJsonLdAction[];
  feedsAndSpecs: DiscoveredFeedOrSpec[];
  jsEndpoints: DiscoveredJsEndpoint[];
  allowLocalhost: boolean;
  officialActions: OfficialAction[];
}): { validated: CandidateBlueprintEntry[]; rejected: CandidateBlueprintEntry[] } {
  const { domain, finalOrigin, finalHost, platforms, forms, jsonLdActions, feedsAndSpecs, jsEndpoints, allowLocalhost, officialActions } =
    opts;
  const validated: CandidateBlueprintEntry[] = [];
  const rejected: CandidateBlueprintEntry[] = [];
  const seenIds = new Set<string>();

  const addCandidate = (
    source: CandidateBlueprintEntry["source"],
    confidence: number,
    intent: string,
    bpPatch: {
      actionKind?: "read" | "write";
      description: string;
      inputs?: StaticCandidateBlueprint["inputs"];
      tier1_http: StaticCandidateBlueprint["tier1_http"];
      outputContract?: StaticCandidateBlueprint["outputContract"];
    },
  ) => {
    const id = `${domain}/${intent}`;
    if (seenIds.has(id) || validated.length >= 12) return;
    seenIds.add(id);
    const blueprint: StaticCandidateBlueprint = {
      id,
      domain,
      intent,
      actionKind: bpPatch.actionKind ?? "read",
      visibility: "public",
      description: bpPatch.description,
      version: 1,
      source: "action_bot_static",
      inputs: bpPatch.inputs ?? {},
      tier1_http: bpPatch.tier1_http,
      outputContract: bpPatch.outputContract ?? {
        minItems: 1,
        requiredFields: ["title"],
        minFieldCoverage: 0.7,
      },
    };
    const check = validateCandidateBlueprint(blueprint, finalHost, { allowLocalhost });
    if (check.ok) {
      validated.push({
        source,
        confidence,
        lifecycle: "validated",
        verified: false,
        blueprint,
      });
    } else {
      rejected.push({
        source,
        confidence,
        lifecycle: "validation_failed",
        verified: false,
        validationError: check.reason,
        blueprint,
      });
    }
  };

  // The site's own list comes first; what is guessed from its pages never replaces an action in it.
  for (const official of officialActions.slice(0, 12)) {
    const blueprint = toCandidateBlueprint(official);
    seenIds.add(blueprint.id);
    const check = validateCandidateBlueprint(blueprint, finalHost, { allowLocalhost });
    const entry = { source: "site_owner" as const, confidence: 1, verified: false, blueprint };
    if (check.ok) validated.push({ ...entry, lifecycle: "validated" });
    else rejected.push({ ...entry, lifecycle: "validation_failed", validationError: check.reason });
  }

  for (const p of platforms) {
    const adapter = PLATFORM_ADAPTER_BY_NAME.get(p.name);
    if (!adapter?.synthesize) continue;
    const specs = adapter.synthesize({ platform: p, domain, finalOrigin });
    for (const spec of specs) {
      addCandidate("platform", spec.confidence, spec.intent, {
        actionKind: spec.actionKind,
        description: spec.description,
        inputs: spec.inputs,
        tier1_http: spec.tier1_http,
        outputContract: spec.outputContract,
      });
    }
  }

  for (const act of jsonLdActions) {
    if (/SearchAction/i.test(act.type) && act.urlTemplate) {
      let absTemplate = act.urlTemplate;
      try {
        const probe = absTemplate.replaceAll("{{query}}", PARAM_SENTINEL);
        absTemplate = new URL(probe, finalOrigin).toString().replaceAll(PARAM_SENTINEL, "{{query}}");
      } catch {
        continue;
      }
      addCandidate("jsonld", 0.88, "site_search", {
        description: `JSON-LD SearchAction on ${domain}`,
        inputs: { query: { type: "string", required: true } },
        tier1_http: {
          method: "GET",
          urlTemplate: absTemplate,
          responseType: "html",
        },
      });
    }
  }

  for (const form of forms) {
    if (form.method === "GET" && (form.purpose === "search" || form.purpose === "filter")) {
      const visible = form.inputs.filter((i) => !i.hidden && !/^:[a-zA-Z0-9_-]+:$/.test(i.name));
      if (visible.length === 0) continue;
      const queryParams: Record<string, string> = {};
      const inputs: StaticCandidateBlueprint["inputs"] = {};
      for (const inp of visible.slice(0, 6)) {
        const paramKey =
          form.purpose === "search" && visible.length === 1
            ? "query"
            : inp.name.replace(/[^a-zA-Z0-9_]/g, "_");
        queryParams[inp.name] = `{{${paramKey}}}`;
        inputs[paramKey] = {
          type: inferFormInputParamType(inp),
          required: inp.required || form.purpose === "search",
        };
      }
      addCandidate("html_form", 0.82, form.purpose === "search" ? "search_site" : "filter_items", {
        description: `Static HTML <form> ${form.purpose} on ${domain}`,
        inputs,
        tier1_http: {
          method: "GET",
          urlTemplate: form.action,
          queryParams,
          responseType: "html",
        },
      });
    }
  }

  for (const feed of feedsAndSpecs) {
    if (feed.kind === "rss" || feed.kind === "atom") {
      addCandidate("feed", 0.85, "list_feed", {
        description: `Public ${feed.kind.toUpperCase()} feed on ${domain}`,
        tier1_http: {
          method: "GET",
          urlTemplate: feed.url,
          responseType: "html",
          itemSelector: feed.kind === "atom" ? "entry" : "item",
        },
      });
    }
  }

  const actionableJs = jsEndpoints.filter(
    (e) =>
      e.sameSite &&
      !e.informationalOnly &&
      e.method !== "UNKNOWN" &&
      ALLOWED_HTTP_METHODS.has(e.method) &&
      !e.urlTemplate.includes("{{secret}}") &&
      !isBlockedSensitiveEndpoint(e.urlTemplate, "", e.method),
  );
  for (const ep of actionableJs.slice(0, 4)) {
    const cleanPath = (() => {
      try {
        return new URL(ep.urlTemplate.replaceAll("{{param}}", "x")).pathname;
      } catch {
        return "/api";
      }
    })();
    const slug =
      cleanPath
        .split("/")
        .filter(Boolean)
        .filter((seg) => seg !== "x")
        .slice(-2)
        .join("_")
        .replace(/[^a-zA-Z0-9_]/g, "")
        .slice(0, 32) || "api_call";
    if (isBlockedSensitiveEndpoint(cleanPath, slug, ep.method)) continue;
    const isRead = ep.method === "GET";
    addCandidate("js_bundle", ep.confidence * 0.85, `js_${slug}`, {
      actionKind: isRead ? "read" : "write",
      description: `Discovered ${ep.detector} endpoint (${ep.method}) from static JS bundle on ${domain}`,
      tier1_http: {
        method: ep.method as StaticCandidateBlueprint["tier1_http"]["method"],
        urlTemplate: ep.urlTemplate,
        responseType: "json",
      },
    });
  }

  return { validated, rejected };
}

/**
 * Canonical static site-action scanner entrypoint (0 Chrome, 0 clicks, honest WebrailAgent/1.0 identity,
 * strict RFC 9309 robots.txt compliance, DNS-pinned SSRF guard, real-time ByteBudget, and
 * spec-compliant TypeScript AST bundle analysis).
 */
export async function runStaticActionBot(
  input: ActionBotOptions | string,
  extraOpts: Partial<ActionBotOptions> = {},
): Promise<ActionBotReport> {
  const opts: Partial<ActionBotOptions> =
    typeof input === "string"
      ? { ...extraOpts, url: input }
      : input && typeof input === "object"
        ? { ...input, ...extraOpts }
        : {};
  const rawTargetUrl = typeof opts.url === "string" ? opts.url : "";
  const sanitizedDisplayUrl = rawTargetUrl.replace(/[\r\n\x00-\x1f\x7f]+/g, " ").trim();
  const verifyCandidates = Boolean(opts.verifyCandidates ?? opts.verify ?? false);
  const allowLocalhost = Boolean(opts.allowLocalhost);

  const start = performance.now();
  const mayAsk = opts.respectRobots === false ? nobodyAsked : checkRobotsAllowed;
  const totalTimeoutMs = Math.max(1500, Math.min(opts.totalTimeoutMs ?? 5500, 15_000));
  const maxScripts = Math.max(0, Math.min(opts.maxScripts ?? 5, 8));
  const maxBytesPerScript = Math.min(opts.maxBytesPerScript ?? 512 * 1024, 512 * 1024);
  const maxTotalBytes = Math.max(1, opts.maxTotalBytes ?? 3 * 1024 * 1024);
  const byteBudget = new ByteBudget(maxTotalBytes);
  const robotsIntervals: Array<[number, number]> = [];
  const recordRobotsInterval = (tStart: number, tEnd: number) => {
    if (tEnd > tStart) robotsIntervals.push([tStart, tEnd]);
  };
  const computeWallRobotsMs = (wallTotalMs: number): number => {
    if (robotsIntervals.length === 0) return 0;
    const sorted = [...robotsIntervals].sort((a, b) => a[0] - b[0]);
    let mergedMs = 0;
    let [curS, curE] = sorted[0]!;
    for (let i = 1; i < sorted.length; i++) {
      const [s, e] = sorted[i]!;
      if (s <= curE) {
        if (e > curE) curE = e;
      } else {
        mergedMs += curE - curS;
        curS = s;
        curE = e;
      }
    }
    mergedMs += curE - curS;
    return Math.min(wallTotalMs, Math.round(mergedMs));
  };

  const makeTelemetry = (extra: Partial<ActionBotTelemetry> = {}): ActionBotTelemetry => {
    const wallTotalMs = Math.round(performance.now() - start);
    return {
      totalMs: wallTotalMs,
      htmlFetchMs: 0,
      robotsFetchMs: computeWallRobotsMs(wallTotalMs),
      scriptsDiscovered: 0,
      scriptsFetched: 0,
      scriptsSkippedThirdParty: 0,
      scriptsSkippedCap: 0,
      totalBytesFetched: byteBudget.rawBytesObserved,
      totalRawBytesObserved: byteBudget.rawBytesObserved,
      totalDecodedBytesObserved: byteBudget.decodedBytesObserved,
      totalAcceptedBytes: byteBudget.acceptedBytes,
      ...extra,
    };
  };

  const controller = new AbortController();
  const deadlineTimer = setTimeout(() => controller.abort(), totalTimeoutMs);

  let targetUrl: string;
  let urlObj: URL;
  try {
    targetUrl = normalizeUserInputUrl(rawTargetUrl, { allowLocalhost });
    urlObj = new URL(targetUrl);
  } catch (err) {
    clearTimeout(deadlineTimer);
    return {
      ok: false,
      url: sanitizedDisplayUrl,
      error: sanitizedDisplayUrl ? (err instanceof Error ? err.message : "INVALID_URL") : "INVALID_URL",
      platforms: [],
      forms: [],
      jsonLdActions: [],
      feedsAndSpecs: [],
      jsEndpoints: [],
      candidateBlueprints: [],
      rejectedCandidates: [],
    };
  }
  const domain = urlObj.hostname.toLowerCase().replace(/^www\./, "");

  if (isOfflineMode(opts.offline)) {
    clearTimeout(deadlineTimer);
    return {
      ok: false,
      url: targetUrl,
      finalUrl: targetUrl,
      domain,
      status: 0,
      errorCode: "OFFLINE_BLOCKED",
      error: `OFFLINE_BLOCKED: Live site scan for ${targetUrl} is blocked in offline mode. Disable --offline / WEBRAIL_OFFLINE to permit network traffic.`,
      platforms: [],
      forms: [],
      jsonLdActions: [],
      feedsAndSpecs: [],
      jsEndpoints: [],
      candidateBlueprints: [],
      rejectedCandidates: [],
      telemetry: makeTelemetry(),
    };
  }

  try {
    // Enforce policy BEFORE robots.txt lookup or any TCP connect
    opts.policyCheck?.(targetUrl, "read");
    const r0Start = performance.now();
    const robots = await mayAsk(targetUrl, {
      timeoutMs: Math.min(computeRobotsTimeoutMs(totalTimeoutMs), Math.floor(totalTimeoutMs * 0.5)),
      allowLocalhost,
      offline: opts.offline,
      byteBudget,
      signal: controller.signal,
      policyCheck: opts.policyCheck,
    });
    recordRobotsInterval(r0Start, performance.now());
    if (!robots.allowed) {
      return {
        ok: false,
        url: targetUrl,
        finalUrl: targetUrl,
        domain,
        status: 0,
        blockedByRobots: true,
        ...(robots.reason ? { robotsReason: robots.reason } : {}),
        needsBrowser: false,
        platforms: [],
        forms: [],
        jsonLdActions: [],
        feedsAndSpecs: [],
        jsEndpoints: [],
        candidateBlueprints: [],
        rejectedCandidates: [],
        telemetry: makeTelemetry(),
      };
    }

    const htmlStart = performance.now();
    let blockedRedirectUrl: string | null = null;
    let blockedRedirectReason: string | null = null;
    let htmlRes;
    try {
      htmlRes = await fetchPinnedPublicHttp({
        url: targetUrl,
        timeoutMs: Math.max(1000, totalTimeoutMs - (performance.now() - start)),
        maxBytes: Math.min(2 * 1024 * 1024, byteBudget.remainingUnreserved),
        allowLocalhost,
        byteBudget,
        signal: controller.signal,
        policyCheck: opts.policyCheck,
        coalesce: false,
        onBeforeRedirect: async (nextUrl, _prevOrigin, _nextOrigin, ctx) => {
          const hopStart = performance.now();
          const hopRobots = await mayAsk(nextUrl, {
            timeoutMs: Math.min(
              2500,
              ctx?.remainingMs ?? Math.max(50, totalTimeoutMs - (performance.now() - start)),
            ),
            allowLocalhost,
            byteBudget,
            signal: ctx?.signal ?? controller.signal,
            policyCheck: opts.policyCheck,
          });
          recordRobotsInterval(hopStart, performance.now());
          if (!hopRobots.allowed) {
            blockedRedirectUrl = nextUrl;
            blockedRedirectReason = hopRobots.reason || "Disallowed by redirect-target robots.txt";
            throw Object.assign(new Error("ROBOTS_DISALLOWED_REDIRECT"), { isRobotsBlock: true });
          }
        },
      });
    } catch (err) {
      if ((err as { isRobotsBlock?: boolean } | undefined)?.isRobotsBlock) {
        return {
          ok: false,
          url: targetUrl,
          finalUrl: blockedRedirectUrl || targetUrl,
          domain,
          status: 0,
          blockedByRobots: true,
          ...(blockedRedirectReason ? { robotsReason: blockedRedirectReason } : {}),
          needsBrowser: false,
          platforms: [],
          forms: [],
          jsonLdActions: [],
          feedsAndSpecs: [],
          jsEndpoints: [],
          candidateBlueprints: [],
          rejectedCandidates: [],
          telemetry: makeTelemetry({ htmlFetchMs: Math.round(performance.now() - htmlStart) }),
        };
      }
      throw err;
    }
    const htmlFetchMs = Math.round(performance.now() - htmlStart);

    const finalUrl = htmlRes.finalUrl || targetUrl;
    const finalUrlObj = new URL(finalUrl);
    const finalOrigin = finalUrlObj.origin;
    const finalHost = finalUrlObj.hostname.toLowerCase();

    const html = htmlRes.body ?? "";
    const $ = cheerio.load(safeSlicePrefix(html, 1_500_000));
    flattenExcessDomDepth($.root()[0]);
    const title = $("title").first().text().trim();
    const boundary = detectAccessBoundary(htmlRes.status, html, finalUrl, title);

    if (boundary || htmlRes.status < 200 || htmlRes.status >= 400) {
      return {
        ok: false,
        url: targetUrl,
        finalUrl,
        domain,
        status: htmlRes.status,
        blockedByRobots: false,
        ...(boundary ? { blocked: boundary } : {}),
        needsBrowser: boundary?.kind === "login_wall",
        needsBrowserReason: boundary?.reason ?? `HTTP ${htmlRes.status}`,
        platforms: [],
        forms: [],
        jsonLdActions: [],
        feedsAndSpecs: [],
        jsEndpoints: [],
        candidateBlueprints: [],
        rejectedCandidates: [],
        telemetry: makeTelemetry({ htmlFetchMs }),
      };
    }

    // Asked for while the scripts load, so it rarely adds waiting time.
    const siteOwnerFilePromise = loadSiteOwnerFile(finalOrigin, { allowLocalhost, policyCheck: opts.policyCheck });

    const { forms } = extractFormsFromCheerio($, finalUrl);

    const jsonLdActions: DiscoveredJsonLdAction[] = [];
    $('script[type="application/ld+json"]')
      .slice(0, 12)
      .each((_, el) => {
        const raw = $(el).html()?.trim();
        if (!raw || raw.length > 300_000) return;
        try {
          const parsed = safeJsonParse(raw);
          const nodes: Record<string, unknown>[] = [];
          const walk = (n: unknown) => {
            if (!n || typeof n !== "object") return;
            if (Array.isArray(n)) n.slice(0, 25).forEach(walk);
            else if (Array.isArray((n as Record<string, unknown>)["@graph"])) {
              ((n as Record<string, unknown>)["@graph"] as unknown[]).slice(0, 25).forEach(walk);
            } else nodes.push(n as Record<string, unknown>);
          };
          walk(parsed);
          for (const n of nodes) {
            const pot = n.potentialAction;
            const list = Array.isArray(pot) ? pot : pot ? [pot] : [];
            for (const rawA of list.slice(0, 5)) {
              if (!rawA || typeof rawA !== "object") continue;
              const a = rawA as Record<string, unknown>;
              const rawTarget =
                typeof a.target === "string"
                  ? a.target
                  : a.target && typeof a.target === "object"
                    ? (a.target as Record<string, unknown>).urlTemplate
                    : undefined;
              const urlTemplate =
                typeof rawTarget === "string"
                  ? rawTarget.replace(/\{[^}]{1,40}\}/g, "{{query}}")
                  : undefined;
              jsonLdActions.push({
                type: String(a["@type"] ?? "Action"),
                ...(urlTemplate ? { urlTemplate } : {}),
                ...(typeof a["query-input"] === "string" ? { queryInput: a["query-input"] } : {}),
              });
            }
          }
        } catch {
          // ignore malformed JSON-LD
        }
      });

    const feedsAndSpecs: DiscoveredFeedOrSpec[] = [];
    const seenFeeds = new Set<string>();
    $('link[rel="alternate"], link[rel="search"], link[rel="https://api.w.org/"]').each((_, el) => {
      const rel = ($(el).attr("rel") ?? "").toLowerCase();
      const type = ($(el).attr("type") ?? "").toLowerCase();
      const href = ($(el).attr("href") ?? "").trim();
      if (!href) return;
      let resolved: string;
      try {
        const u = new URL(href, finalUrl);
        if (u.protocol !== "http:" && u.protocol !== "https:") return;
        resolved = sanitizePublicUrlForOutput(u.toString());
      } catch {
        return;
      }
      if (!resolved || seenFeeds.has(resolved)) return;
      let kind: DiscoveredFeedOrSpec["kind"] | null = null;
      if (type.includes("rss")) kind = "rss";
      else if (type.includes("atom")) kind = "atom";
      else if (type.includes("opensearch")) kind = "opensearch";
      else if (rel.includes("api.w.org")) kind = "wp_json";
      if (!kind) return;
      seenFeeds.add(resolved);
      const rawTitle = ($(el).attr("title") ?? "").trim();
      feedsAndSpecs.push({
        kind,
        url: resolved,
        ...(rawTitle ? { title: safeSlicePrefix(rawTitle, 80) } : {}),
      });
    });

    const platforms = detectPlatforms($, html, htmlRes.headers, finalUrl);

    const allEndpoints: DiscoveredJsEndpoint[] = [];
    const seenEpKeys = new Set<string>();
    const mergeEndpoints = (list: DiscoveredJsEndpoint[]) => {
      for (const ep of list) {
        if (ep.method === "UNKNOWN" && allEndpoints.some((e) => e.urlTemplate === ep.urlTemplate)) continue;
        if (ep.method !== "UNKNOWN") {
          const priorIdx = allEndpoints.findIndex((e) => e.urlTemplate === ep.urlTemplate && e.method === "UNKNOWN");
          if (priorIdx >= 0) {
            seenEpKeys.delete(`UNKNOWN|${ep.urlTemplate}`);
            allEndpoints[priorIdx] = ep;
            seenEpKeys.add(`${ep.method}|${ep.urlTemplate}`);
            continue;
          }
        }
        const k = `${ep.method}|${ep.urlTemplate}`;
        if (seenEpKeys.has(k) || allEndpoints.length >= 60) continue;
        seenEpKeys.add(k);
        allEndpoints.push(ep);
      }
    };

    let inlineChars = 0;
    $("script:not([src])").each((_, el) => {
      const type = ($(el).attr("type") ?? "").toLowerCase();
      if (type.includes("json") || type.includes("ld+json")) return;
      const code = $(el).html() ?? "";
      if (!code || code.length < 20 || inlineChars > 256_000) return;
      inlineChars += code.length;
      const scanned = scanJsBundleLinear(code, {
        pageOrigin: finalOrigin,
        pageHost: finalHost,
        sourceKind: "inline_script",
      });
      mergeEndpoints(scanned.endpoints);
    });

    const scriptCandidates: Array<{ url: string; priority: number }> = [];
    const seenScriptUrls = new Set<string>();
    let scriptsDiscovered = 0;
    let scriptsSkippedThirdParty = 0;
    $("script[src]").each((_, el) => {
      const rawSrc = ($(el).attr("src") ?? "").trim();
      if (!rawSrc) return;
      scriptsDiscovered++;
      try {
        const su = new URL(rawSrc, finalUrl);
        if (su.protocol !== "http:" && su.protocol !== "https:") return;
        const cleanUrl = su.toString();
        if (seenScriptUrls.has(cleanUrl)) return;
        seenScriptUrls.add(cleanUrl);
        if (isDeniedScriptHost(su.hostname) || !isSameFirstPartySite(su.hostname, finalHost)) {
          scriptsSkippedThirdParty++;
          return;
        }
        scriptCandidates.push({
          url: cleanUrl,
          priority: scoreScriptBundlePriority(cleanUrl),
        });
      } catch {
        // ignore invalid script src
      }
    });

    scriptCandidates.sort((a, b) => b.priority - a.priority);
    const toFetch = scriptCandidates.slice(0, maxScripts);
    const scriptsSkippedCap = Math.max(0, scriptCandidates.length - toFetch.length);

    let scriptsFetched = 0;
    const remainingBudgetMs = Math.max(0, totalTimeoutMs - (performance.now() - start));
    if (toFetch.length > 0 && remainingBudgetMs > 400 && byteBudget.remainingUnreserved > 0) {
      // Deduplicate in-flight robots.txt priming per script origin within this scan
      const originRobotsPrimed = new Map<string, Promise<CheckRobotsResult | null>>();
      const checkScriptRobotsDeduped = async (
        scriptUrl: string,
        reservation: Awaited<ReturnType<ByteBudget["acquireReservation"]>>,
      ): Promise<CheckRobotsResult> => {
        const origin = new URL(scriptUrl).origin;
        const existingPrime = originRobotsPrimed.get(origin);
        if (existingPrime) {
          const primed = await existingPrime;
          if (primed && !primed.allowed && primed.reason && /^robots_/i.test(primed.reason)) {
            return { ...primed, fetchMs: 0 };
          }
          return mayAsk(scriptUrl, {
            timeoutMs: 1200,
            allowLocalhost,
            byteBudget,
            budgetReservation: reservation,
            signal: controller.signal,
            policyCheck: opts.policyCheck,
          });
        }
        const rsStart = performance.now();
        const primePromise = mayAsk(scriptUrl, {
          timeoutMs: 1200,
          allowLocalhost,
          byteBudget,
          budgetReservation: reservation,
          signal: controller.signal,
          policyCheck: opts.policyCheck,
        })
          .then((res) => {
            recordRobotsInterval(rsStart, performance.now());
            return res;
          })
          .catch(() => null);
        originRobotsPrimed.set(origin, primePromise);
        const firstRes = await primePromise;
        return (
          firstRes ?? {
            allowed: false,
            fetchMs: 0,
            status: 0,
            bytesRead: 0,
            reason: "robots_unreachable",
          }
        );
      };

      const results = await Promise.allSettled(
        toFetch.map(async (item) => {
          const reservation = await byteBudget.acquireReservation(maxBytesPerScript, controller.signal);
          if (!reservation) return null;
          try {
            opts.policyCheck?.(item.url, "read");
            const allowed = await checkScriptRobotsDeduped(item.url, reservation);
            if (!allowed.allowed) return null;
            const scriptCap = Math.min(maxBytesPerScript, reservation.remaining);
            if (scriptCap <= 0) return null;
            const res = await fetchPinnedPublicHttp({
              url: item.url,
              timeoutMs: Math.min(2500, Math.max(400, totalTimeoutMs - (performance.now() - start))),
              maxBytes: scriptCap,
              maxRedirects: 2,
              headers: { accept: "application/javascript,text/javascript,*/*;q=0.5" },
              allowLocalhost,
              byteBudget,
              budgetReservation: reservation,
              signal: controller.signal,
              policyCheck: opts.policyCheck,
              coalesce: false,
              onBeforeRedirect: async (nextUrl, _prevOrigin, _nextOrigin, ctx) => {
                const rrStart = performance.now();
                const rr = await mayAsk(nextUrl, {
                  timeoutMs: Math.min(1000, ctx?.remainingMs ?? 1000),
                  allowLocalhost,
                  byteBudget,
                  budgetReservation: reservation,
                  signal: ctx?.signal ?? controller.signal,
                  policyCheck: opts.policyCheck,
                });
                recordRobotsInterval(rrStart, performance.now());
                if (!rr.allowed) throw new Error("ROBOTS_DISALLOWED_SCRIPT_REDIRECT");
              },
            });
            if (res.status < 200 || res.status >= 300 || !res.body) return null;
            return { url: item.url, body: res.body, bytesRead: res.bytesRead };
          } finally {
            reservation.release();
          }
        }),
      );

      for (const r of results) {
        if (r.status !== "fulfilled" || !r.value) continue;
        scriptsFetched++;
        const scanned = scanJsBundleLinear(r.value.body, {
          pageOrigin: finalOrigin,
          pageHost: finalHost,
          sourceKind: "external_bundle",
          bundleUrl: sanitizePublicUrlForOutput(r.value.url),
        });
        mergeEndpoints(scanned.endpoints);
      }
    }

    const siteOwnerFile = await siteOwnerFilePromise;
    const { validated: candidateBlueprints, rejected: rejectedCandidates } = synthesizeCandidateBlueprints({
      domain,
      finalOrigin,
      finalHost,
      platforms,
      forms,
      jsonLdActions,
      feedsAndSpecs,
      jsEndpoints: allEndpoints,
      allowLocalhost,
      officialActions: siteOwnerFile.actions,
    });
    const officialCount = candidateBlueprints.filter((c) => c.source === "site_owner").length;

    if (verifyCandidates && candidateBlueprints.length > 0) {
      await verifyReadCandidatesLive(candidateBlueprints, {
        allowLocalhost,
        signal: controller.signal,
        deadlineMs: totalTimeoutMs,
        startMs: start,
        maxVerify: opts.maxVerifyCandidates ?? HARD_MAX_VERIFY_CANDIDATES,
        byteBudget,
        policyCheck: opts.policyCheck,
        mayAsk,
      });
    }

    const renderClass = classifyHtmlDocumentRendering($);

    return {
      ok: true,
      url: targetUrl,
      finalUrl,
      domain,
      status: htmlRes.status,
      blockedByRobots: false,
      needsBrowser: renderClass.needsBrowser,
      ...(renderClass.reason ? { needsBrowserReason: renderClass.reason } : {}),
      platforms,
      forms,
      jsonLdActions,
      feedsAndSpecs,
      jsEndpoints: allEndpoints,
      candidateBlueprints,
      rejectedCandidates,
      ...(siteOwnerFile.found
        ? {
            siteOwnerFile: {
              url: siteOwnerFile.url,
              actions: officialCount,
              rejected: [
                ...siteOwnerFile.rejected,
                ...rejectedCandidates.flatMap((c) =>
                  c.source === "site_owner"
                    ? [{ intent: c.blueprint.intent, reason: c.validationError ?? "not a valid action" }]
                    : [],
                ),
              ],
              ...(siteOwnerFile.problem ? { problem: siteOwnerFile.problem } : {}),
            },
          }
        : {}),
      telemetry: makeTelemetry({
        htmlFetchMs,
        scriptsDiscovered,
        scriptsFetched,
        scriptsSkippedThirdParty,
        scriptsSkippedCap,
      }),
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    const policyCode = errMsg.match(/^(POLICY_[A-Z_]+):/)?.[1];
    return {
      ok: false,
      url: targetUrl,
      finalUrl: targetUrl,
      domain,
      status: 0,
      blockedByRobots: false,
      ...(policyCode ? { errorCode: policyCode } : {}),
      needsBrowser: !policyCode,
      error: errMsg,
      platforms: [],
      forms: [],
      jsonLdActions: [],
      feedsAndSpecs: [],
      jsEndpoints: [],
      candidateBlueprints: [],
      rejectedCandidates: [],
      telemetry: makeTelemetry(),
    };
  } finally {
    clearTimeout(deadlineTimer);
  }
}

/** SDK alias for `runStaticActionBot`. */
export const scanSiteActions = runStaticActionBot;
