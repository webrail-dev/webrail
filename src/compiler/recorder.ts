import fs from "node:fs";
import { WEBRAIL } from "../config/own-command.js";
import { addPaging } from "./paging-infer.js";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { type Page, type Request as PwRequest, type Response as PwResponse } from "playwright";
import { launchChromiumWithFallback } from "../engine/dom-runner.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  installPageSsrfGuards,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type PersistentProfileConnection,
} from "../engine/cdp-fallback.js";
import { openSavedBrowser } from "../engine/session-browser.js";
import { discoverTier15Http } from "./tier15-discovery.js";
import { assessDiscoveryQuality, describeLowQuality } from "./discovery-quality.js";
import { scopeFromName } from "../registry/address-scope.js";
import {
  DEFAULT_BLOCK_INDICATORS,
  isPaymentCardText,
  isPaymentPciParamKey,
  isSafeCssSelector,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  scrubBlueprintForPublicShare,
  scrubBodyPaymentPci,
  scrubJsonValuePaymentPci,
  scrubUrlPathTokens,
  scrubUrlPaymentPci,
  type Blueprint,
  type DomStep,
  type PreFlightStep,
  type Tier2Dom,
} from "../schema/blueprint.js";
import { partsTakenOut } from "../sites/address-parts.js";
export { scrubBlueprintForPublicShare };
import { isLikelyPaymentCard, LocalBlindVault } from "../vault/local-vault.js";
import { drawnHtml } from "../engine/page-settle.js";
import { ExecutionLedger } from "../engine/write-guard.js";
import {
  assertZeroPciRenderedRequest,
  isEffectiveWriteBlueprint,
  isReplaySafeHttpRequest,
  isStrictReadOnlyLookupPost,
  isWriteIntentName,
} from "../engine/safety-policy.js";
export { isWriteIntentName };
import {
  synthesizeBlueprintWithLlm,
  type LlmTransportFn,
} from "./llm-synthesizer.js";
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { WebRailRunner } from "../engine/runner.js";
import {
  alignSemanticFields,
  DEFAULT_MAX_VISIBLE_TEXT_CHARS,
  DEFAULT_MAX_VISIBLE_TEXT_ENTRIES,
  findBestArrayOrObject,
  generalizeRecordedRequestBody,
  inferDynamicParameters,
  isSafeRecordedDefaultValue,
  resolveSafeRecordedDefault,
  sanitizeVisibleDomCues,
  sanitizeVisibleTextSamples,
  STRICT_NON_CONTENT_JSON_KEYS_RE,
  synthesizePreFlightCsrfStep,
  enteredIn,
} from "./diff-infer.js";
import { TypedSecrets } from "./typed-secrets.js";
import { isPersonal, quoteShown, saveAsSteps } from "./action-path.js";
import { ask, markOfSteps, marksOfSent, newWords, proofOf } from "./judging.js";
import { ChangeWatch, PressWatch, WATCH_MS } from "../engine/press-watch.js";
import type { Choice, KnownCover, NamedControl } from "../engine/named-control.js";
export { findBestArrayOrObject, sanitizeVisibleTextSamples };
import type { DomTextCue } from "./learn-types.js";
import {
  inferHtmlBlueprintFromPages,
  type RecordedHtmlPage,
} from "./html-infer.js";
import { explainPageNumbers, GuestTokens, numbersOfPage, withoutExamples, type GuestToken } from "./guest-token.js";
import { letsNoBrowserIn, noteNoBrowser, rememberDoor } from "../engine/door-memory.js";
import { findPageTokens, inputsOfForm, withPageTokens } from "./sent-form.js";
import { compileMultiStepChain } from "./chain-compiler.js";
import { isNamedBySite, isSameList, printRecords } from "./find-records.js";
import { waitForPerson } from "../engine/browser-window.js";
import { lookAtPage, waitForScreenList } from "./page-check.js";
import { bodyWithPlaces, factsOf, lookFor, stillHolds, tidyExample, withPlaces, type Answer, type Example, type FoundExample, type Given, readWhere, sourceAround, whyNotWhere, type ReadWhere, type Where, inWords, settle, valueOf, withOthers, type Another, type Doubt } from "./from-example.js";
import { ANSWERS_PLAINLY, pageLines, waitForExample } from "./page-words.js";
import { isCheckPage } from "../engine/robot-check.js";
import { forNothing } from "../engine/request-shape.js";
import { askAgain, isStillThere, lostQuestion } from "./lost-question.js";
import { areNamedIn, asksForList, findOnScreen, isOnScreen, isSameAsScreen, readPageWords, inItsBox, rowsFound, lookThrough, readScreenLists, searchedOn, type ScreenList, withinItsPlace } from "./screen-list.js";
import {
  assertSafePublicUrl,
  isLocalhostAllowedByEnv,
  isPrivateOrReservedIp,
} from "../engine/net-guard.js";
import { isProfileDomain, profileDomainRefusal } from "../engine/profile-domains.js";
import { getRegistrableDomain } from "../engine/public-suffix.js";
import {
  classifyHttpResponseFailure,
  detectGeoRestriction,
  detectNegativeWriteAck,
  encodeJsonKeySegment,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  formatSafeOriginUrl,
  getByPath,
  sanitizeDiagnosticMessage,
  verifyOutput,
  type ExtractedItem,
  type HttpFailureClassification,
  type PageFailureKind,
} from "../engine/extractor.js";

const ANALYTICS_BLOCKLIST = [
  "google-analytics.com",
  "googletagmanager.com",
  "googleadservices.com",
  "doubleclick.net",
  "segment.io",
  "segment.com",
  "sentry.io",
  "datadoghq.com",
  "hotjar.com",
  "intercom.io",
  "facebook.net",
  "clarity.ms",
  "aditude.io",
  "optable.co",
  "klaviyo.com",
  "getelevar.com",
  "shopifysvc.com",
  "okendo.io",
  "shop.app",
  "stripe.com",
  "launchdarkly.com",
  "amplitude.com",
  "mixpanel.com",
  "fullstory.com",
  "optimizely.com",
  "onetrust.com",
  "cookielaw.org",
];

/** Settings, logging and tracking endpoints, which are never the point of an action. */
export const NOISE_PATH_REGEX =
  /(?:\/(?:feature[-_]?flags?|config|ad_configs?|analytics_config|hero-banner|maintenance|metrics|telemetry|analytics|collect|exlog|log(?:ger|ging)?|translations?|settings|context|consent|cookies?|browsing_context|ravenconfig|revenuesourcemaps|envelope|session|auth\/session|health|ping|geo-?chk|geoip|ip-?check|country-?check|region-?check|build-manifest|tags|header-lazy|country_regions|location|manifest\.json|site\.webmanifest|asset-manifest\.json|browserconfig\.xml|gfp|ads|adserver|pixel|beacon|(?:analytics|track|telemetry|ingest|beacon|pixel)[-_]?events?|banner\/v\d+|widget-config|theme|lottie|animations?|bubbles\.json)(?:\/|$)|\/(?:_assets|_nuxt\/builds|_next\/static)\/|\/_next\/data\/[^/]+\/index\.json(?:$|\?))/i;

const NICHE_SIDEBAR_PATH_REGEX =
  /\/(?:sidebar|widget|promo|sponsored|ticker)\b/i;

const DATA_ENDPOINT_HINT_REGEX =
  /\/(search|suggest|products?|jobs?|items?|catalog|collection|listings?|repos?|repositories|packages?|mods?|projects?|articles?|stories|topics?|headlines?|news|date|matches|fixtures|papers?|books?|issues?|graphql|query)\b/i;

function rootSiteDomain(hostname: string): string {
  const host = normalizeDomain(hostname);
  return getRegistrableDomain(host) ?? host;
}

/** The request that a chain of redirects began with. */
function firstOfRedirects(req: PwRequest): PwRequest {
  let first = req;
  for (let i = 0; i < 10; i++) {
    const from = typeof first.redirectedFrom === "function" ? first.redirectedFrom() : null;
    if (!from) break;
    first = from;
  }
  return first;
}

export interface RecordedExchange {
  seq?: number;
  timestamp: number;
  method: "GET" | "POST";
  url: string;
  pathname: string;
  postData?: string;
  requestContentType?: string;
  requestHeaders?: Record<string, string>;
  hadAuthHeader?: boolean;
  /** Strictly non-secret auth mechanism observed (never stores secret values). */
  authKind?: "authorization" | "cookie";
  /** True when the raw captured request (URL, headers, or body) contained PCI signals before normalization. */
  hadPci?: boolean;
  /** It carried a token that the site gives to every visitor. */
  guest?: GuestToken;
  status: number;
  responseJson: unknown;
}

interface CompileOptions {
  skipLiveVerify?: boolean;
  /** Why the site is not asked a second time now, in words for whoever learns the action. */
  askLater?: string;
  intent?: string;
  domain?: string;
  actionKind?: "read" | "write";
  visibility?: "public" | "private";
  orgId?: string;
  allowLlmAssist?: boolean;
  llmCall?: LlmTransportFn;
  requiredFields?: string[];
  visibleTextSamples?: string[];
  visibleDomCues?: DomTextCue[];
  /** False when the steps could not be done again by a later run. */
  asSteps?: boolean;
  /** Words on the page that say that the change was made. */
  proof?: string;
  /** Whoever did it names a reading action that shows it. */
  isReadBack?: boolean;
  /** What was read, said by the one who did it. */
  example?: Example;
  /** What was given to get it, and may be something else next time. */
  answersTo?: Given;
  /** Where the values of the example stand, said by whoever has looked at the source. */
  where?: Where;
  /** The same for another value of what was given, to try it there before it is saved. */
  another?: Another;
}

export interface SessionRecorderOptions {
  intent: string;
  domain?: string;
  actionKind?: "read" | "write";
  visibility?: "public" | "private";
  orgId?: string;
  sampleQuery?: string;
  /** The page is a copy that nothing is added to any more. */
  isStill?: boolean;
  /**
   * True when the browser carries a pre-existing user session (e.g. --cdp, --profile, --private, or direct unit tests).
   * Set to false for fresh ephemeral unauthenticated browser sessions so anonymous cookies minted during public page load
   * do not skip direct-HTTP verification or attach bogus Vault cookie bindings.
   */
  isAuthenticatedSession?: boolean;
  /** The browser started empty: no saved sign-in, no profile, not the person's own Chrome. */
  isVisitor?: boolean;
  /** The kind of browser this runs in, when it was opened because the site refuses plain requests or may do so. */
  door?: "hidden" | "window" | "own";
  /** It refused a plain request a moment ago. More of them would only make it close the door that is open now. */
  refusesPlain?: boolean;
  /** The page went on drawing after it seemed to be done, so each run has to wait for it as well. */
  isSlow?: boolean;
  /** Optional bounded visible DOM text samples for 0-LLM-token DOM-to-JSON cross-matching. */
  visibleTextSamples?: string[];
  /** Optional lightweight DOM role/href cues paired with visible text samples. */
  visibleDomCues?: DomTextCue[];
}

export type RecordedActionStep =
  | { action: "goto"; url: string }
  | { action: "fill"; selector: string; value: string; label?: string; control?: NamedControl; /** How it is known when filling it in sends something. */ sent?: NamedControl }
  | { action: "click"; selector: string; label?: string; control?: NamedControl; choice?: Choice }
  | { action: "select"; selector: string; value: string; label?: string; control?: NamedControl; sent?: NamedControl }
  | { action: "press"; selector: string; key: string; label?: string; control?: NamedControl }
  | { action: "waitMs"; ms: number };

export interface CompiledRecordingResult {
  /** The page was read in the Chrome that the person uses every day, signed in as they are. */
  readInOwnChrome?: true;
  ok: boolean;
  blueprint?: Blueprint;
  capturedExchanges: number;
  capturedHtmlPages: number;
  chainStepCount: number;
  responseTypeUsed: "json" | "html" | "jsonld" | "nextdata" | "binary" | "none";
  autoClassifiedVisibility: "public" | "private";
  preFlightDetected: boolean;
  twoQueryDiffUsed: boolean;
  verifiedDirect: boolean;
  /** Nobody has said yet whether the change was made. Whoever can read answers it once. */
  question?: { id: string; asks: string; says: string[]; contentTrust: "untrusted_web_content" };
  /** Number of LLM tokens spent during compilation (0 on Fast Path). */
  llmTokensUsed?: number;
  /** True when the action succeeded in an authenticated session (e.g. --cdp) and requires local encrypted vault credentials for direct HTTP replay. */
  authRequiredForDirect?: boolean;
  /** Safe local CLI command to bind credentials in the local encrypted vault for 0-browser direct replay. */
  vaultSetupHint?: string;
  tierUsed?: "tier1.5_http_discovery" | "tier2_cdp" | "tier2_profile" | "tier2_playwright";
  /** Where the site answers the same question now, when it dropped it from the address it was given. */
  askedAgainAt?: string;
  /** Inputs the recorded page had. Only for a first run right after saving; never stored with the action. */
  sampleParams?: Record<string, string>;
  /** What was typed and chosen, and on which page. Only for what is done right after saving; never stored with the action. */
  entered?: { values: Array<{ input: string; value: string }>; page: string; /** Marks of what the page said when it was done. */ said: string[] };
  /** The page as it was opened. Only for what is kept on this computer right after saving; never stored with the action and never told. */
  openedAt?: string;
  failureKind?: PageFailureKind;
  /** The browser got 401 for the page itself, and was not led to a sign-in. */
  isBrowserUnknown?: boolean;
  /** The site says that it wants no programs. */
  saysNo?: boolean;
  axSnapshot?: CompactAxSnapshot;
  sampleItems: ExtractedItem[];
  summary: string;
  /** The words of the page in their order, for the one who asked, to say which of them name the entries. */
  pageShows?: string[];
  /** The source around the values of an example that was not found, for whoever is to say where they stand. */
  source?: Array<{ from: string; address: string; shows: string[] }>;
  /** What stands at the places that were named. */
  gave?: ExtractedItem[];
  /** What the example does not settle, in words. */
  unsure?: string[];
  /** What the site shows for a thing that does not exist, when that looks like an answer. */
  forNothing?: string;
  /** The values that it was held against. Others were not tried, unless `another` is there. */
  rightFor?: Record<string, string>;
  /** Why the other one that was given was not tried. */
  notTried?: string;
  /** What was read for the other one before this was saved. */
  another?: { given: Record<string, string>; count: number; items: ExtractedItem[]; asItsPageSays?: boolean };
  /** Whether the records are what the page shows, or what they were said to be. Nobody has looked when it is not set. */
  isConfirmed?: boolean;
}

/**
 * Strictly anonymous telemetry / consent / bot-check / locale / storefront-currency cookie names.
 * FAIL-CLOSED privacy invariant: ANY cookie NOT matching this tiny anonymous allowlist
 * (including Rails `_app_session`, Laravel `laravel_session`, `ASP.NET_SessionId`,
 * `.AspNetCore.Session`, Django `sessionid`, Shopify `secure_customer_sig`, custom corp cookies)
 * is treated as a session/auth cookie and forces recorded visibility to `private`.
 */
const ANONYMOUS_COOKIE_NAME_REGEX =
  /^(?:_ga(?:_[a-z0-9]+)?|_gid|_gat(?:_[a-z0-9]+)?|_gcl_[a-z]+|_fbp|_fbc|_hj[a-z0-9_]*|_clck|_clsk|_tt_[a-z0-9_]+|_pin_[a-z0-9_]+|_uetsid|_uetvid|__cf_bm|cf_clearance|_cfuvid|_shopify_y|_shopify_s|_shopify_sa_[a-z]+|localization|cart_currency|keep_alive|optanon[a-z0-9_]*|cookieconsent[a-z0-9_]*|cookieyes[a-z0-9_-]*|cc_cookie|euconsent[a-z0-9_-]*|viewed_cookie_policy|ajs_[a-z0-9_]+|mp_[a-z0-9_]+|ph_[a-z0-9_]+|locale|lang|language|theme|color_scheme|currency|country|region|tz|timezone)$/i;

export function hasSessionAuthCookie(cookieHeader?: string): boolean {
  if (!cookieHeader || !cookieHeader.trim()) return false;
  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf("=");
    const name = (eqIdx === -1 ? trimmed : trimmed.slice(0, eqIdx)).trim();
    if (!name) continue;
    if (!ANONYMOUS_COOKIE_NAME_REGEX.test(name)) {
      return true;
    }
  }
  return false;
}

export function hasSessionSetCookie(setCookieHeader?: string): boolean {
  if (!setCookieHeader || !setCookieHeader.trim()) return false;
  for (const line of setCookieHeader.split(/\r?\n/)) {
    const firstPair = line.split(";")[0]?.trim();
    if (firstPair && hasSessionAuthCookie(firstPair)) {
      return true;
    }
  }
  return false;
}

const SENSITIVE_AUTH_PATH_REGEX =
  /(?:^|\/)(?:login|log-in|signin|sign-in|sign_in|auth|oauth|sso|session|sessions|password|reset-password|account|billing|checkout|admin)(?:\/|$)/i;

const CREDENTIAL_BODY_KEY_REGEX =
  /(?:^|[&{,"'\s])(?:password|passwd|pwd|passcode|pass|secret|otp|totp|mfa|pin|ssn|cvv|card_number|credit_card|access_?token|refresh_?token|session_?token|session_?key|api_?key|auth_?token|id_?token|csrf_?token|jwt)(?:["']?\s*[:=])/i;

function hasSensitiveQueryOrBodyToken(opts: {
  searchParams?: URLSearchParams;
  postData?: string;
}): boolean {
  if (opts.searchParams) {
    for (const [k, v] of opts.searchParams.entries()) {
      if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) return true;
    }
  }
  if (opts.postData) {
    if (CREDENTIAL_BODY_KEY_REGEX.test(opts.postData)) return true;
    try {
      const parsed = JSON.parse(opts.postData) as unknown;
      const scan = (node: unknown, depth = 0): boolean => {
        if (depth > 6 || !node) return false;
        if (Array.isArray(node)) return node.some((x) => scan(x, depth + 1));
        if (typeof node === "object") {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            if (isSensitiveParamKey(k)) return true;
            if (typeof v === "string" && isSensitiveSecretValue(v)) return true;
            if (v && typeof v === "object" && scan(v, depth + 1)) return true;
          }
        }
        return false;
      };
      if (scan(parsed)) return true;
    } catch {
      if (isSensitiveSecretValue(opts.postData)) return true;
    }
  }
  return false;
}

// Proxy-Authorization is left out: it is addressed to the local egress proxy, not to the site.
const API_AUTH_HEADER_RE =
  /^(?:authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-session-token|x-user-token|x-secret-key)$/i;

function hasApiAuthRequestHeader(headers?: Record<string, string>): boolean {
  if (!headers) return false;
  for (const [k, v] of Object.entries(headers)) {
    if (API_AUTH_HEADER_RE.test(k.trim()) && v && v.trim().length > 0) {
      return true;
    }
  }
  return false;
}

function hasSensitiveAuthSignal(opts: {
  pathname: string;
  searchParams?: URLSearchParams;
  cookieHeader?: string;
  setCookieHeader?: string;
  authorization?: string;
  requestHeaders?: Record<string, string>;
  postData?: string;
}): boolean {
  if (opts.authorization) return true;
  if (hasApiAuthRequestHeader(opts.requestHeaders)) return true;
  if (hasSessionAuthCookie(opts.cookieHeader)) return true;
  if (hasSessionSetCookie(opts.setCookieHeader)) return true;
  if (SENSITIVE_AUTH_PATH_REGEX.test(opts.pathname)) return true;
  if (hasSensitiveQueryOrBodyToken({ searchParams: opts.searchParams, postData: opts.postData })) {
    return true;
  }
  return false;
}

/**
 * Default Visibility Classifier:
 * - Explicit `private`, private/internal hosts (`localhost`, RFC1918, `*.internal`, `*.local`, `*.corp`),
 *   or authenticated requests (`Authorization` header, session cookies, Set-Cookie, or login payloads) -> ALWAYS `private`.
 * - Public unauthenticated websites passing direct HTTP verification -> `public`.
 */
export function classifyRecordedVisibility(opts: {
  explicitVisibility?: "public" | "private";
  hostname: string;
  hadAuthHeader?: boolean;
  hadSessionCookie?: boolean;
}): "public" | "private" {
  if (opts.explicitVisibility === "private") return "private";
  if (opts.hadAuthHeader || opts.hadSessionCookie) return "private";
  const h = opts.hostname.toLowerCase().trim();
  if (
    !h ||
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".corp") ||
    h.endsWith(".lan") ||
    h.endsWith(".intranet") ||
    (net.isIP(h) !== 0 && isPrivateOrReservedIp(h))
  ) {
    return "private";
  }
  if (scopeFromName(h) === "internal") return "private";
  return opts.explicitVisibility ?? "public";
}

/** Some sites answer only when their own page says who is asking, as `x-consumer-name: Web Cart` does. Words only: what looks like a number of somebody stays out. */
function wordsInHeaders(headers: Record<string, string> | undefined): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers ?? {}).filter(
      ([name, value]) =>
        /^(?:x-[a-z][a-z-]{2,40}|accept-language)$/i.test(name) &&
        !/token|session|trace|request-?id|correlation|csrf|xsrf|auth|key|cookie|fingerprint|device|visitor|user|b3|datadog|newrelic|amz|forward|real-ip|client-data|secret|sign|time|date/i.test(name) &&
        /^[A-Za-z][A-Za-z .,/;-]{0,60}$/.test(value),
    ),
  );
}

/** What the check at the door adds to an address for itself. */
function withoutCheckMarks(address: string): string {
  if (!URL.canParse(address)) return address;
  const url = new URL(address);
  for (const name of [...url.searchParams.keys()]) if (/^(?:__cf_|chal_t$|force_referer$)/.test(name)) url.searchParams.delete(name);
  return url.toString();
}

/** Whether a request names the thing whose page is open, as `/product/1438` and `pid=1438` do. */
function carriesPageNumber(pageUrl: string, body: string | undefined): boolean {
  if (!body || !URL.canParse(pageUrl)) return false;
  const { pathname, search } = new URL(pageUrl);
  return (`${pathname}${search}`.match(/\d{3,}/g) ?? []).some((number) => new RegExp(`(?<!\\d)${number}(?!\\d)`).test(body));
}

function isPageReport(url: URL, kind: string): boolean {
  return kind === "ping" || /^\/cdn-cgi\//.test(url.pathname) || /\/(?:rmkt|ccm|g|j|r)\/collect(?:\/|$)|\/(?:rum|beacons?|telemetry|metrics|collect|pixel|track(?:ing)?|analytics|events?\/(?:batch|track)|csp-report|errorlog|client-?log(?:s|ging)?)(?:\/|$)/i.test(url.pathname);
}

function isAnalyticsHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return ANALYTICS_BLOCKLIST.some((blocked) => h === blocked || h.endsWith(`.${blocked}`));
}

const TRIVIAL_STATUS_VALUE_RE = /^(?:ok|success|true|false|pong|healthy|alive|accepted|received|done|error|fail|failed)$/i;
const STATUS_ONLY_KEY_RE = /^(?:code|status|err|error|msg|message|result|ok|timestamp|ts|requestId|traceId)$/i;

/**
 * Identifies non-content READ payloads (CMP/ad configs, empty pings like `{"status":"ok"}`)
 * while preserving responses that also carry content arrays (e.g. `{ vendors: [...], products: [...] }`)
 * AND preserving informative numeric records (e.g. `/weather` with temperature/pressure/wind).
 * Never invoked to discard write acknowledgements (`POST`/`PUT`/`PATCH`/`DELETE`).
 */
function looksLikeNonContentReadJsonPayload(payload: unknown): boolean {
  if (!payload || typeof payload !== "object") return true;
  if (!Array.isArray(payload)) {
    const rec = payload as Record<string, unknown>;
    const keys = Object.keys(rec);
    if (keys.length === 0) return true;
    const hasContentArray = Boolean(findBestArrayOrObject(rec));
    if (!hasContentArray && keys.some((k) => STRICT_NON_CONTENT_JSON_KEYS_RE.test(k))) {
      return true;
    }
    if (
      !hasContentArray &&
      keys.some((k) => /^(?:purposes|vendors)$/i.test(k)) &&
      keys.every((k) => /^(?:purposes|vendors|specialFeatures|features|stacks|gvlSpecificationVersion|vendorListVersion|tcfPolicyVersion|lastUpdated|consent|cookies?)$/i.test(k))
    ) {
      return true;
    }
    if (hasContentArray) return false;
    // Reject trivial status-ping objects like {"status":"ok"} or {"message":"Success","code":0}
    // while accepting informative numeric/scalar records like {"temperature":21.5,"pressure":1013,"wind":12}
    let meaningfulStrings = 0;
    let informativeNumericScalars = 0;
    let hasNestedObjects = false;
    for (const [k, v] of Object.entries(rec)) {
      if (v && typeof v === "object") {
        hasNestedObjects = true;
        continue;
      }
      if (typeof v === "string") {
        const t = v.trim();
        if (!t || TRIVIAL_STATUS_VALUE_RE.test(t)) continue;
        if (STATUS_ONLY_KEY_RE.test(k) && t.length < 24) continue;
        meaningfulStrings++;
      } else if (typeof v === "number" && Number.isFinite(v)) {
        if (!STATUS_ONLY_KEY_RE.test(k)) informativeNumericScalars++;
      }
    }
    if (!hasNestedObjects && meaningfulStrings === 0 && informativeNumericScalars < 2) return true;
  }
  return false;
}

/**
 * Safely captures a bounded, deduplicated, secret/card-scrubbed snapshot of visible rendered DOM text
 * and role/href cues from a live Playwright page (skipping `<script>`, `<style>`, `<noscript>`, hidden
 * elements, and form inputs). Strictly bounded to <= 200 entries, <= 200 chars each, and a hard
 * evaluation deadline (`timeoutMs`, default 1500ms) so hung pages can never strand callers.
 */
export async function captureVisibleDomTextSamples(
  page: Page,
  opts?: { maxEntries?: number; maxCharsPerEntry?: number; timeoutMs?: number },
): Promise<{ visibleTextSamples: string[]; visibleDomCues: DomTextCue[] }> {
  if (
    !page ||
    (typeof page.isClosed === "function" && page.isClosed()) ||
    typeof page.evaluate !== "function"
  ) {
    return { visibleTextSamples: [], visibleDomCues: [] };
  }
  const maxEntries = Math.max(
    1,
    Math.min(opts?.maxEntries ?? DEFAULT_MAX_VISIBLE_TEXT_ENTRIES, 300),
  );
  const maxChars = Math.max(
    16,
    Math.min(opts?.maxCharsPerEntry ?? DEFAULT_MAX_VISIBLE_TEXT_CHARS, 400),
  );
  const timeoutMs = Math.max(100, Math.min(opts?.timeoutMs ?? 1_500, 5_000));
  let timer: NodeJS.Timeout | undefined;
  try {
    const evalPromise = page.evaluate(
      ({ capEntries }: { capEntries: number }) => {
        if (typeof document === "undefined" || !document.body) {
          return [] as Array<{
            text: string;
            role: "heading" | "link" | "item" | "cell" | "card" | "text";
            href?: string;
          }>;
        }
        const SKIP_TAGS = new Set([
          "SCRIPT",
          "STYLE",
          "NOSCRIPT",
          "TEMPLATE",
          "SVG",
          "CANVAS",
          "IFRAME",
          "OBJECT",
          "EMBED",
          "HEAD",
          "META",
          "LINK",
          "TITLE",
          "INPUT",
          "TEXTAREA",
          "SELECT",
          "OPTION",
        ]);
        const BLOCK_TAGS = new Set([
          "DIV",
          "P",
          "UL",
          "OL",
          "LI",
          "TABLE",
          "THEAD",
          "TBODY",
          "TR",
          "SECTION",
          "ARTICLE",
          "HEADER",
          "FOOTER",
          "MAIN",
          "NAV",
          "ASIDE",
          "H1",
          "H2",
          "H3",
          "H4",
          "H5",
          "H6",
          "FORM",
          "DL",
        ]);
        const MAX_NODES = 2000;
        const rawCap = Math.min(capEntries * 2, 400);
        const out: Array<{
          text: string;
          role: "heading" | "link" | "item" | "cell" | "card" | "text";
          href?: string;
        }> = [];
        const seen = new Set<string>();
        let visited = 0;

        const isHidden = (el: Element): boolean => {
          if (SKIP_TAGS.has(el.tagName)) return true;
          if (
            el.closest(
              '[hidden], [aria-hidden="true"], script, style, noscript, template, svg, canvas',
            )
          ) {
            return true;
          }
          const cs = window.getComputedStyle(el);
          if (
            cs.display === "none" ||
            cs.visibility === "hidden" ||
            cs.visibility === "collapse" ||
            parseFloat(cs.opacity || "1") === 0
          ) {
            return true;
          }
          if (
            el instanceof HTMLElement &&
            el.offsetParent === null &&
            cs.position !== "fixed" &&
            cs.position !== "sticky" &&
            el.tagName !== "BODY"
          ) {
            return true;
          }
          let parent = el.parentElement;
          let steps = 0;
          while (parent && parent !== document.body && steps < 6) {
            const pcs = window.getComputedStyle(parent);
            if (pcs.display === "none" || parseFloat(pcs.opacity || "1") === 0) {
              return true;
            }
            parent = parent.parentElement;
            steps++;
          }
          return false;
        };

        const pushCue = (
          rawText: string | null | undefined,
          role: "heading" | "link" | "item" | "cell" | "card" | "text",
          href?: string | null,
        ) => {
          if (!rawText || out.length >= rawCap) return;
          const collapsed = rawText.replace(/\s+/g, " ").trim();
          if (collapsed.length < 2 || collapsed.length > 1600) return;
          const bounded = collapsed.slice(0, 600);
          const cleanHref = href && href.trim().length > 0 ? href.trim().slice(0, 400) : undefined;
          const dedupeKey = `${role}\0${bounded.toLowerCase()}\0${cleanHref ?? ""}`;
          if (seen.has(dedupeKey)) return;
          seen.add(dedupeKey);
          out.push(cleanHref ? { text: bounded, role, href: cleanHref } : { text: bounded, role });
        };

        const readDirectText = (el: Element): string => {
          const parts: string[] = [];
          for (let n = el.firstChild; n; n = n.nextSibling) {
            if (n.nodeType === Node.TEXT_NODE && n.textContent) {
              const t = n.textContent.replace(/\s+/g, " ").trim();
              if (t) parts.push(t);
            }
          }
          return parts.join(" ");
        };

        const hasBlockChild = (el: Element): boolean => {
          for (let c = el.firstElementChild; c; c = c.nextElementSibling) {
            if (BLOCK_TAGS.has(c.tagName)) return true;
          }
          return false;
        };

        // Pass 1: Headings (strongest primary title cues)
        for (const el of Array.from(document.querySelectorAll('h1, h2, h3, h4, h5, h6, [role="heading"]'))) {
          if (++visited > MAX_NODES || out.length >= rawCap) break;
          if (isHidden(el)) continue;
          const linkChild = el.querySelector("a[href]");
          const href = linkChild ? linkChild.getAttribute("href") : el.closest("a[href]")?.getAttribute("href");
          const txt = el instanceof HTMLElement ? el.innerText : el.textContent;
          pushCue(txt, "heading", href);
        }

        // Pass 2: Visible links with hrefs
        for (const el of Array.from(document.querySelectorAll("a[href]"))) {
          if (++visited > MAX_NODES || out.length >= rawCap) break;
          if (isHidden(el)) continue;
          const txt = el instanceof HTMLElement ? el.innerText : el.textContent;
          pushCue(txt, "link", el.getAttribute("href"));
        }

        // Pass 3: Table cells
        for (const el of Array.from(document.querySelectorAll('td, th, [role="cell"], [role="gridcell"]'))) {
          if (++visited > MAX_NODES || out.length >= rawCap) break;
          if (isHidden(el)) continue;
          const txt = el instanceof HTMLElement ? el.innerText : el.textContent;
          pushCue(txt, "cell");
        }

        // Pass 4: List items, cards, and atomic leaf text blocks
        const contentNodes = document.querySelectorAll(
          'li, [role="listitem"], [role="option"], article, [role="article"], [class*="card"], [data-testid*="card"], [class*="item"], [data-testid*="item"], p, dd, dt, span, em, strong, small, time, label, div',
        );
        for (const el of Array.from(contentNodes)) {
          if (++visited > MAX_NODES || out.length >= rawCap) break;
          if (isHidden(el)) continue;
          const tag = el.tagName;
          const roleAttr = el.getAttribute("role");
          const isListItem = tag === "LI" || roleAttr === "listitem" || roleAttr === "option";
          const isCard =
            tag === "ARTICLE" ||
            roleAttr === "article" ||
            (typeof el.className === "string" && /card/i.test(el.className));
          const cueRole: "item" | "card" | "text" = isListItem ? "item" : isCard ? "card" : "text";

          const directText = readDirectText(el);
          if (directText.length >= 2) {
            pushCue(directText, cueRole);
          }
          if (!hasBlockChild(el)) {
            const inner = el instanceof HTMLElement ? el.innerText : el.textContent;
            if (inner && inner.trim().length <= 320) {
              pushCue(inner, cueRole);
            }
          } else if (isListItem || isCard) {
            const inner = el instanceof HTMLElement ? el.innerText : el.textContent;
            if (inner && inner.trim().length <= 160) {
              pushCue(inner, cueRole);
            }
          }
        }

        return out;
      },
      { capEntries: maxEntries },
    );
    // Attach no-op rejection handler so late post-timeout rejections never become unhandled
    void evalPromise.catch(() => {});

    const rawCues = await Promise.race([
      evalPromise,
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs);
        if (typeof timer.unref === "function") timer.unref();
      }),
    ]);
    if (!Array.isArray(rawCues)) {
      return { visibleTextSamples: [], visibleDomCues: [] };
    }

    const visibleDomCues = sanitizeVisibleDomCues(rawCues, {
      maxEntries,
      maxCharsPerEntry: maxChars,
    });
    const visibleTextSamples = sanitizeVisibleTextSamples(
      visibleDomCues.map((c) => c.text),
      { maxEntries, maxCharsPerEntry: maxChars },
    );
    return { visibleTextSamples, visibleDomCues };
  } catch {
    return { visibleTextSamples: [], visibleDomCues: [] };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function extractFirstCsrfTokenValue(html: string): string | null {
  const metaMatch = html.match(
    /<meta[^>]+name=["'](?:csrf-token|x-csrf-token|authenticity_token)["'][^>]+content=["']([^"']{6,})["']/i,
  );
  if (metaMatch?.[1]) return metaMatch[1].trim();
  const inputMatch = html.match(
    /<input[^>]+name=["'](?:_csrf|csrf_token|csrfmiddlewaretoken|authenticity_token)["'][^>]+value=["']([^"']{6,})["']/i,
  );
  if (inputMatch?.[1]) return inputMatch[1].trim();
  return null;
}

/**
 * Interactive 1-Shot Session Recorder (`webrail record`):
 * Attaches to a live Playwright Page, captures GET/POST JSON exchanges and HTML CSRF pre-flight tokens
 * while the user clicks/searches/submits once, strips forbidden headers, and compiles a verified
 * zero-eval declarative Blueprint JSON (no video recording, 0 bytes of media).
 */
/** A signed-in app can ask a hundred small things before it shows its list. The size is limited below. */
const MAX_RECORDED_EXCHANGES = 160;
const MAX_TOTAL_EXCHANGE_BYTES = 4 * 1024 * 1024;
const MAX_TOTAL_HTML_BYTES = 8 * 1024 * 1024;
const MAX_CONCURRENT_RESPONSE_READS = 24;
const SKIP_RECORDER_RESOURCE_TYPES = new Set([
  "image",
  "font",
  "media",
  "stylesheet",
  "script",
  "websocket",
  "eventsource",
  "manifest",
  "texttrack",
  "ping",
]);

export function createSessionRecorder(
  page: Page,
  opts: SessionRecorderOptions,
) {
  const exchanges: RecordedExchange[] = [];
  const exchangeByteSizes: number[] = [];
  let totalExchangeBytes = 0;
  let firstActAt = 0;
  // Extract RPC/command discriminator (`action`, `op`, `operation`, `operationName`, `command`, `cmd`,
  // `intent`, `method`, `mutation`) from JSON/form POST bodies so separate operations sharing one endpoint
  // (e.g. `POST /api/articles` with `action: "save_draft"` vs `"publish"`) are NEVER merged as sibling samples.
  const OP_DISCRIMINATOR_KEY_RE =
    /^(?:action|op|operation|operationName|command|cmd|intent|method|mutation)$/i;
  const OP_DISCRIMINATOR_VAL_RE = /^[a-zA-Z][a-zA-Z0-9_.:-]{0,39}$/;
  const extractOperationDiscriminator = (postData?: string): string | undefined => {
    if (!postData) return undefined;
    const trimmed = postData.trim();
    if (!trimmed) return undefined;
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
            if (OP_DISCRIMINATOR_KEY_RE.test(k) && typeof v === "string") {
              const tv = v.trim();
              if (OP_DISCRIMINATOR_VAL_RE.test(tv)) return tv;
            }
          }
        }
      } catch {
        // ignore invalid json
      }
      return undefined;
    }
    if (!trimmed.startsWith("[") && !trimmed.startsWith("<") && trimmed.includes("=")) {
      try {
        const sp = new URLSearchParams(trimmed);
        for (const [k, v] of sp.entries()) {
          if (OP_DISCRIMINATOR_KEY_RE.test(k)) {
            const tv = v.trim();
            if (OP_DISCRIMINATOR_VAL_RE.test(tv)) return tv;
          }
        }
      } catch {
        // ignore
      }
    }
    return undefined;
  };
  const makeOperationGroupKey = (
    origin: string,
    method: string,
    pathname: string,
    postData?: string,
    includeOpDisc = false,
  ): { groupKey: string; opDiscriminator?: string } => {
    const opDisc = includeOpDisc ? extractOperationDiscriminator(postData) : undefined;
    return {
      groupKey: opDisc
        ? `${origin}|${method}|${pathname}#op=${opDisc.toLowerCase()}`
        : `${origin}|${method}|${pathname}`,
      ...(opDisc ? { opDiscriminator: opDisc } : {}),
    };
  };

  // Unified sequence-aware ledger of EVERY mutating attempt (JSON, HTML, HTTP 4xx/5xx, 204, network-failed,
  // unresolved, or oversized/dropped) registered at request time and reconciled on response/failure.
  type MutatingAttemptRecord = {
    /** It carries the number of the thing whose page is open. */
    isAboutPage?: boolean;
    seq: number;
    timestamp: number;
    method: string;
    url: string;
    origin: string;
    pathname: string;
    opDiscriminator?: string;
    groupKey: string;
    status: number;
    outcome: "json_ok" | "html_ok" | "negative_ack" | "http_error" | "dropped";
    reason?: string;
  };
  const recordedMutatingAttempts: MutatingAttemptRecord[] = [];
  const requestMutatingAttemptMap = new WeakMap<PwRequest, MutatingAttemptRecord>();
  const htmlPages: RecordedHtmlPage[] = [];
  const htmlPageByteSizes: number[] = [];
  let totalHtmlBytes = 0;
  const typedInputs: string[] = [];
  /** Typed or chosen, also what is no search word. */
  const enteredValues = new Set<string>();
  const guestTokens = new GuestTokens();
  const secrets = new TypedSecrets();
  /** Watches what came of the last press. */
  let lastPress: PressWatch | null = null;
  let untouched: Array<{ selector: string; value: string; control?: NamedControl }> = [];
  /** What was changed on the site since something was done on the page, and how much of it before the last press. */
  let sentChanges: ChangeWatch | null = null;
  /** How much may have been changed before the step that is done now, and before each one that is kept. */
  let changesSoFar = 0;
  let lastFilledAt = 0;
  const changesAt = new Map<RecordedActionStep, number>();
  let changesBefore = 0;
  let stepsBegun = 0;
  let ownPresses = 0;
  let isOnlyLooking = false;
  const covers: KnownCover[] = [];
  const actedOn = new Set<string>();
  /** Why the recorded steps are not all that was done. */
  let missingStep: string | null = null;
  const recordedSteps: RecordedActionStep[] = [];
  let visibleTextSamples: string[] = sanitizeVisibleTextSamples(opts.visibleTextSamples);
  let visibleDomCues: DomTextCue[] = sanitizeVisibleDomCues(opts.visibleDomCues);
  let hasCapturedLiveVisibleDom = false;
  const pendingReads = new Set<Promise<void>>();
  // Single per-admitted-operation concurrency counter (retained until BOTH task and raw body read settle; no double-counting)
  let activeReadOps = 0;
  let activeRawReads = 0;
  let requestSeq = 0;
  const requestSeqMap = new WeakMap<PwRequest, number>();
  let detectedCsrfStep: PreFlightStep | null = null;
  let detectedCsrfValue: string | null = null;
  let detectedCsrfStepHadPci = false;
  let detectedCsrfStepHadAuth = false;
  let detectedCsrfMintedCookies = new Set<string>();
  let observedAuthOnHtml = false;
  let observedPreExistingAuthHeaderOrCookie = false;
  let mainDocGeneration = 0;
  let pendingMainDocNavs = 0;
  let lastMainDocumentUnsettled = false;
  let lastMainDocumentStatus = 200;
  let lastMainDocumentUrl = "";
  let lastMainDocumentFailure: HttpFailureClassification | null = null;
  const treatCookiesAsSessionAuth = opts.isAuthenticatedSession !== false;
  // Nobody is signed in here. Once a password is typed, that is over.
  let isVisitor = opts.isVisitor ?? opts.isAuthenticatedSession === false;

  let lastPageHost = "";
  /** What the last look at the page has shown. */
  let shownNow: Pick<CompiledRecordingResult, "isConfirmed" | "pageShows"> = {};
  let lastPageOrigin = "";
  const trackPageHost = () => {
    try {
      const pu = new URL(page.url());
      if (pu.hostname) {
        lastPageHost = normalizeDomain(pu.hostname);
        if (pu.protocol === "http:" || pu.protocol === "https:") {
          lastPageOrigin = pu.origin;
        }
      }
    } catch {
      // ignore about:blank
    }
  };
  page.on("framenavigated", trackPageHost);
  trackPageHost();

  const readResponseTextBoundedWithMeta = async (
    response: PwResponse,
    timeoutMs = 2500,
    onRawReadPromise?: (p: Promise<string>) => void,
  ): Promise<{ text: string; timedOut: boolean; errored: boolean }> => {
    let timer: NodeJS.Timeout | undefined;
    let errored = false;
    // Account for the underlying `response.text()` read until it ACTUALLY settles, even if timeout wins Promise.race
    activeRawReads++;
    const rawRead = response
      .text()
      .catch(() => {
        errored = true;
        return "";
      })
      .finally(() => {
        activeRawReads = Math.max(0, activeRawReads - 1);
      });
    onRawReadPromise?.(rawRead);
    try {
      const outcome = await Promise.race([
        rawRead.then((text) => ({ text, timedOut: false })),
        new Promise<{ text: string; timedOut: boolean }>((resolve) => {
          timer = setTimeout(() => resolve({ text: "", timedOut: true }), timeoutMs);
          if (typeof timer.unref === "function") timer.unref();
        }),
      ]);
      return { text: outcome.text, timedOut: outcome.timedOut, errored };
    } finally {
      if (timer) clearTimeout(timer);
    }
  };
  const readResponseTextBounded = async (
    response: PwResponse,
    timeoutMs = 2500,
    onRawReadPromise?: (p: Promise<string>) => void,
  ): Promise<string> => (await readResponseTextBoundedWithMeta(response, timeoutMs, onRawReadPromise)).text;

  const registerMutatingAttemptFromRequest = (
    req: PwRequest,
    seq: number,
    explicitUrl?: string,
    status = 0,
  ): MutatingAttemptRecord | null => {
    const existing = requestMutatingAttemptMap.get(req);
    if (existing) {
      if (status > 0) {
        existing.status = status;
        existing.outcome = status >= 400 ? "http_error" : "dropped";
        existing.reason =
          status >= 400
            ? `HTTP ${status} error`
            : status === 204
              ? "HTTP 204 empty response"
              : "response exceeded capture limits or was not retained";
      }
      return existing;
    }
    const reqMethod = req.method();
    if (
      reqMethod !== "POST" &&
      reqMethod !== "PUT" &&
      reqMethod !== "PATCH" &&
      reqMethod !== "DELETE"
    ) {
      return null;
    }
    try {
      const rawUrl = explicitUrl ?? req.url();
      const urlObj = new URL(rawUrl);
      if (isAnalyticsHost(urlObj.hostname)) return null;
      // What a page reports about its visitors, and the checks that stand in front of it, are not what was done on it.
      if (isPageReport(urlObj, req.resourceType())) return null;
      const postData = req.postData() ?? undefined;
      if (
        isStrictReadOnlyLookupPost({
          method: reqMethod,
          status: status > 0 ? status : undefined,
          url: rawUrl,
          bodyTemplate: postData,
        })
      ) {
        return null;
      }
      const origin = urlObj.origin.toLowerCase();
      const { groupKey, opDiscriminator } = makeOperationGroupKey(
        origin,
        reqMethod,
        urlObj.pathname,
        postData,
        true,
      );
      const attempt: MutatingAttemptRecord = {
        seq,
        timestamp: Date.now(),
        isAboutPage: carriesPageNumber(page.url(), postData),
        method: reqMethod,
        url: scrubUrlPaymentPci(rawUrl),
        origin,
        pathname: urlObj.pathname,
        ...(opDiscriminator ? { opDiscriminator } : {}),
        groupKey,
        status,
        outcome: status >= 400 ? "http_error" : "dropped",
        reason:
          status >= 400
            ? `HTTP ${status} error`
            : status === 204
              ? "HTTP 204 empty response"
              : status === 0
                ? "mutating request failed or did not receive a response"
                : "response exceeded capture limits or was not retained",
      };
      requestMutatingAttemptMap.set(req, attempt);
      recordedMutatingAttempts.push(attempt);
      return attempt;
    } catch {
      return null;
    }
  };

  const onRequest = (req: PwRequest) => {
    let seq = requestSeqMap.get(req);
    if (seq === undefined) {
      seq = ++requestSeq;
      requestSeqMap.set(req, seq);
    }
    registerMutatingAttemptFromRequest(req, seq);
  };
  const onRequestFailed = (req: PwRequest) => {
    try {
      let seq = requestSeqMap.get(req);
      if (seq === undefined) {
        seq = ++requestSeq;
        requestSeqMap.set(req, seq);
      }
      const attempt = registerMutatingAttemptFromRequest(req, seq);
      if (attempt) {
        attempt.outcome = "http_error";
        const errText =
          typeof req.failure === "function" ? req.failure()?.errorText : undefined;
        attempt.reason = errText ? `network request failed (${errText})` : "network request failed";
      }
    } catch {
      // ignore
    }
  };
  page.on("request", onRequest);
  page.on("requestfailed", onRequestFailed);

  const onResponse = (response: PwResponse) => {
    trackPageHost();
    const req = response.request();
    const seq = requestSeqMap.get(req) ?? ++requestSeq;
    let isMainFrameNavPre = false;
    try {
      isMainFrameNavPre = req.isNavigationRequest() && response.frame() === page.mainFrame();
    } catch {
      isMainFrameNavPre = false;
    }
    // Synchronously skip static asset resource types (images/fonts/CSS/JS) BEFORE entering pendingReads
    // so bursty page loads never shed genuine XHR/fetch/document responses.
    if (!isMainFrameNavPre && typeof req.resourceType === "function") {
      try {
        if (SKIP_RECORDER_RESOURCE_TYPES.has(req.resourceType())) {
          return;
        }
      } catch {
        // ignore
      }
    }
    // Bound concurrent background response reads using a single per-operation slot
    // (retained until BOTH the task and any timed-out underlying body read settle, with zero double-counting).
    if (!isMainFrameNavPre && activeReadOps >= MAX_CONCURRENT_RESPONSE_READS) {
      return;
    }
    const status = response.status();
    let navGen = 0;
    if (isMainFrameNavPre && (status < 300 || status >= 400)) {
      navGen = ++mainDocGeneration;
      pendingMainDocNavs++;
      lastMainDocumentUnsettled = false;
      lastMainDocumentStatus = status;
      lastMainDocumentUrl = response.url();
      lastMainDocumentFailure = null;
    }
    activeReadOps++;
    const rawReadsForOp: Promise<unknown>[] = [];
    const trackRawRead = (p: Promise<string>) => {
      rawReadsForOp.push(p);
    };
    const task = (async () => {
      // Track whether a terminal main-frame document was actually classified or retained;
      // any early exit (empty body, >600KB JSON, declared >600KB Content-Length, evicted budget,
      // unsupported content-type, or error) marks the final document unsettled so stale fetches
      // can NEVER be compiled in its place.
      let mainDocSettled = false;
      try {
        if (isMainFrameNavPre && navGen > 0 && status >= 400) {
          const errHeaders = await response.allHeaders().catch(() => response.headers());
          const errCt = (errHeaders["content-type"] ?? "").toLowerCase();
          const errBody = await readResponseTextBounded(response, 1500, trackRawRead);
          const failure = classifyHttpResponseFailure({
            status,
            body: errBody,
            finalUrl: response.url(),
            contentType: errCt,
            blockIndicators: DEFAULT_BLOCK_INDICATORS,
            checkLoginAndGeo: true,
          });
          if (navGen === mainDocGeneration) {
            lastMainDocumentFailure = failure;
          }
          mainDocSettled = true;
        }
        // Reconcile/register mutating non-GET attempts BEFORE status/content-type/size early exits so HTTP 422, 204,
        // network failures, undeclared >600KB responses, HTTP 201 creations, and HTML write confirmations are ALL tracked.
        const mutAttempt = registerMutatingAttemptFromRequest(req, seq, response.url(), status);
        if (status < 200 || status >= 400) return;
        const urlObj = new URL(response.url());
        if (isAnalyticsHost(urlObj.hostname)) return;

        const method = req.method();
        const [allReqHeaders, rawResHeaders] = await Promise.all([
          req.allHeaders().catch(() => req.headers()),
          response.allHeaders().catch(() => response.headers()),
        ]);
        // A token that every visitor gets is no sign-in.
        const guest = isVisitor ? guestTokens.of(allReqHeaders) : null;
        const rawReqHeaders = guest ? Object.fromEntries(Object.entries(allReqHeaders).filter(([name]) => name.toLowerCase() !== guest.header)) : allReqHeaders;
        const ct = (rawResHeaders["content-type"] ?? "").toLowerCase();
        const declaredContentLength = Number(rawResHeaders["content-length"] ?? "");
        const rawReqContentLength = rawReqHeaders["content-length"];
        const hasDeclaredReqContentLength =
          rawReqContentLength !== undefined && String(rawReqContentLength).trim() !== "";
        const declaredReqContentLength = hasDeclaredReqContentLength
          ? Number(rawReqContentLength)
          : NaN;
        const reqTransferEncoding = (rawReqHeaders["transfer-encoding"] ?? "").toLowerCase();
        const reqContentTypeHeader = (rawReqHeaders["content-type"] ?? "").trim();
        const isExplicitlyEmptyPost =
          hasDeclaredReqContentLength &&
          Number.isFinite(declaredReqContentLength) &&
          declaredReqContentLength === 0;
        const postData = method === "POST" || method === "PUT" || method === "PATCH"
          ? (req.postData() ?? undefined)
          : undefined;
        // Detect unavailable POST/PUT/PATCH bodies (oversized >600KB, chunked/streamed without
        // Content-Length, or typed payload bodies where Playwright returns null/undefined) so we
        // NEVER retain or compile an empty-body POST.
        const unavailablePostBody =
          (method === "POST" || method === "PUT" || method === "PATCH") &&
          postData === undefined &&
          !isExplicitlyEmptyPost &&
          ((Number.isFinite(declaredReqContentLength) && declaredReqContentLength > 0) ||
            reqTransferEncoding.includes("chunked") ||
            Boolean(reqContentTypeHeader));

        const hasExplicitApiAuthHeader = hasApiAuthRequestHeader(rawReqHeaders);
        // A browser that started empty and in which nobody typed a password has only a visitor's cookies.
        const cookieCountsAsAuth =
          treatCookiesAsSessionAuth && !isVisitor && hasSessionAuthCookie(rawReqHeaders.cookie);
        if (hasExplicitApiAuthHeader || cookieCountsAsAuth) {
          // Track whether pre-existing auth headers/cookies were sent on non-CSRF-minted requests
          const reqCookieNames = (rawReqHeaders.cookie ?? "")
            .split(";")
            .map((p) => p.split("=")[0]?.trim())
            .filter(Boolean) as string[];
          const allCookiesMintedByCsrfGet =
            !hasExplicitApiAuthHeader &&
            reqCookieNames.length > 0 &&
            reqCookieNames.every(
              (cn) =>
                !hasSessionAuthCookie(`${cn}=1`) || detectedCsrfMintedCookies.has(cn.toLowerCase()),
            );
          if (!allCookiesMintedByCsrfGet) {
            observedPreExistingAuthHeaderOrCookie = true;
          }
        }
        // Fail-closed auth/session/login detection across EVERY response (2xx + 3xx redirects, Set-Cookie via allHeaders, API key headers).
        // In fresh ephemeral unauthenticated browser sessions (`isAuthenticatedSession === false`), ignore anonymous server-minted
        // cookies AND third-party/background subresource requests (e.g. login widget iframes on public homepages) so public pages
        // still verify directly over HTTP instead of fabricating bogus Vault/private gates.
        let isMainFrameNav = false;
        try {
          isMainFrameNav = req.isNavigationRequest() && response.frame() === page.mainFrame();
        } catch {
          isMainFrameNav = false;
        }
        if (
          (treatCookiesAsSessionAuth || isMainFrameNav) &&
          hasSensitiveAuthSignal({
            pathname: urlObj.pathname,
            searchParams: urlObj.searchParams,
            cookieHeader: treatCookiesAsSessionAuth ? rawReqHeaders.cookie : undefined,
            setCookieHeader: treatCookiesAsSessionAuth ? rawResHeaders["set-cookie"] : undefined,
            authorization: rawReqHeaders.authorization,
            requestHeaders: rawReqHeaders,
            postData,
          })
        ) {
          observedAuthOnHtml = true;
        }
        if (status >= 300) return;

        // Inspect RAW captured request (URL, headers, and body) for PCI BEFORE any header stripping,
        // query deduplication, or parameterization: retaining only a boolean flag (never raw PCI values).
        let capturedHadPci = false;
        try {
          assertZeroPciRenderedRequest(
            response.url(),
            postData || undefined,
            rawReqHeaders,
          );
          const origReqUrl = req.url();
          if (origReqUrl && origReqUrl !== response.url()) {
            assertZeroPciRenderedRequest(
              origReqUrl,
              postData || undefined,
              rawReqHeaders,
            );
          }
        } catch {
          capturedHadPci = true;
        }

        // Scrub PCI literals IMMEDIATELY on ingest (AFTER computing `capturedHadPci` on the raw request)
        // so zero raw PCI values are ever retained in memory or returned by recorder getters.
        const safeRecordedUrl = scrubUrlPaymentPci(response.url());
        const safeRecordedPathname = (() => {
          try {
            return new URL(safeRecordedUrl).pathname;
          } catch {
            return urlObj.pathname;
          }
        })();
        const safeRecordedPostData =
          method === "POST" && postData ? scrubBodyPaymentPci(postData) : undefined;
        const postDataBytes = safeRecordedPostData ? Buffer.byteLength(safeRecordedPostData, "utf8") : 0;

        // Capture HTML / XHTML pages (and classify missing-Content-Type main-frame documents)
        // for CSRF pre-flight tokens, pure-SSR GET pages, AND legacy POST form responses.
        const isHtmlLikeCt =
          ct.includes("text/html") || ct.includes("application/xhtml+xml");
        const isMissingCtMainDoc = !ct && isMainFrameNavPre;
        if ((isHtmlLikeCt || isMissingCtMainDoc) && (method === "GET" || method === "POST")) {
          if (
            !isMainFrameNavPre &&
            Number.isFinite(declaredContentLength) &&
            declaredContentLength > 3_500_000
          ) {
            return;
          }
          const htmlRead = await readResponseTextBoundedWithMeta(response, 2500, trackRawRead);
          const html = htmlRead.text;
          const htmlBytes = html ? Buffer.byteLength(html, "utf8") : 0;
          // Fail closed if a main-frame document body read timed out or errored before classification
          if (isMainFrameNavPre && navGen > 0 && (htmlRead.timedOut || htmlRead.errored)) {
            if (navGen === mainDocGeneration) {
              lastMainDocumentUnsettled = true;
            }
            return;
          }
          const trimmedHtml = html.replace(/^\uFEFF/, "").trimStart();
          // Distinguish structured JSON without Content-Type (which may contain `<p>` HTML excerpts inside
          // JSON string values!) from an actual HTML document before applying markup heuristics.
          const startsLikeJsonBody =
            trimmedHtml.startsWith("{") ||
            trimmedHtml.startsWith("[") ||
            (trimmedHtml.startsWith('"') &&
              (() => {
                try {
                  return typeof JSON.parse(trimmedHtml) === "string";
                } catch {
                  return false;
                }
              })());
          const looksLikeHtmlBody =
            trimmedHtml.length > 0 &&
            !startsLikeJsonBody &&
            /<(?:!doctype\s+html|html|head|title|body|form|main|div|p|h1|section)\b/i.test(
              trimmedHtml.slice(0, 4096),
            );
          // Always classify non-empty main-frame HTML/XHTML (including missing Content-Type) BEFORE size caps;
          // NEVER mark missing-Content-Type non-HTML (e.g. JSON) or whitespace-only HTML as settled.
          if (trimmedHtml.length > 0 && isMainFrameNavPre && navGen > 0) {
            const docFailure = classifyHttpResponseFailure({
              status,
              body: html.length > 800_000 ? html.slice(0, 800_000) : html,
              finalUrl: safeRecordedUrl,
              contentType: ct,
              blockIndicators: DEFAULT_BLOCK_INDICATORS,
              checkLoginAndGeo: true,
            });
            if (navGen === mainDocGeneration) {
              lastMainDocumentFailure = docFailure;
            }
            if (docFailure) {
              mainDocSettled = true;
            }
          }
          if (!isHtmlLikeCt && !looksLikeHtmlBody) {
            return;
          }
          if (trimmedHtml.length === 0) {
            return;
          }
          // Never retain a POST HTML capture if its POST body is oversized or unavailable
          if (method === "POST" && (postDataBytes > 600_000 || unavailablePostBody)) {
            if (mutAttempt) {
              mutAttempt.outcome = "dropped";
              mutAttempt.reason = "POST HTML request body exceeded 600KB capture limit or was unavailable";
            }
            return;
          }
          const totalPageBytes = htmlBytes + postDataBytes;
          if (html && htmlBytes < 3_500_000) {
            if (method === "GET" && !detectedCsrfStep && htmlBytes < 500_000) {
              const step = synthesizePreFlightCsrfStep(html, safeRecordedUrl);
              if (step) {
                detectedCsrfStep = step;
                detectedCsrfValue = extractFirstCsrfTokenValue(html);
                detectedCsrfStepHadPci = capturedHadPci;
                detectedCsrfStepHadAuth =
                  hasExplicitApiAuthHeader || hasSessionAuthCookie(rawReqHeaders.cookie);
                if (rawResHeaders["set-cookie"]) {
                  for (const line of rawResHeaders["set-cookie"].split(/\r?\n/)) {
                    const cn = line.split(";")[0]?.split("=")[0]?.trim();
                    if (cn) detectedCsrfMintedCookies.add(cn.toLowerCase());
                  }
                }
              }
            }
            if (totalPageBytes > MAX_TOTAL_HTML_BYTES) {
              return;
            }
            while (
              htmlPages.length >= 12 ||
              (htmlPages.length > 0 && totalHtmlBytes + totalPageBytes > MAX_TOTAL_HTML_BYTES)
            ) {
              const oldestGetIdx = htmlPages.findIndex((p) => (p.method ?? "GET") === "GET");
              const evictIdx = oldestGetIdx >= 0 ? oldestGetIdx : 0;
              totalHtmlBytes = Math.max(0, totalHtmlBytes - (htmlPageByteSizes[evictIdx] ?? 0));
              htmlPages.splice(evictIdx, 1);
              htmlPageByteSizes.splice(evictIdx, 1);
            }
            if (totalHtmlBytes + totalPageBytes <= MAX_TOTAL_HTML_BYTES) {
              totalHtmlBytes += totalPageBytes;
              htmlPageByteSizes.push(totalPageBytes);
              // Nobody presses anything on a page that opened by itself. A form it sent is the check at the door handing
              // the page over, with values that are good for this one time.
              const isHandedOver = Boolean(opts.door) && firstActAt === 0 && method === "POST" && isMainFrameNavPre;
              htmlPages.push({
                timestamp: Date.now(),
                url: isHandedOver ? withoutCheckMarks(safeRecordedUrl) : safeRecordedUrl,
                pathname: safeRecordedPathname,
                status,
                html,
                method: isHandedOver ? "GET" : method,
                ...(safeRecordedPostData && !isHandedOver ? { postData: safeRecordedPostData } : {}),
                ...(rawReqHeaders["content-type"] && !isHandedOver
                  ? { requestContentType: rawReqHeaders["content-type"] }
                  : {}),
                ...(capturedHadPci ? { hadPci: true } : {}),
              });
              if (mutAttempt) {
                mutAttempt.outcome = "html_ok";
                mutAttempt.reason = undefined;
              }
              // Most forms answer by sending the browser on to a page that says thank you.
              const form = method === "GET" && isMainFrameNavPre ? firstOfRedirects(req) : req;
              const formAttempt = form === req ? undefined : requestMutatingAttemptMap.get(form);
              const formBody = formAttempt?.method === "POST" ? form.postData() : null;
              if (formAttempt && formBody && Buffer.byteLength(formBody, "utf8") < 600_000 && formAttempt.origin === urlObj.origin.toLowerCase()) {
                let formHadPci = false;
                try {
                  assertZeroPciRenderedRequest(form.url(), formBody, form.headers());
                } catch {
                  formHadPci = true;
                }
                const sentBody = scrubBodyPaymentPci(formBody) ?? "";
                htmlPageByteSizes.push(Buffer.byteLength(sentBody, "utf8"));
                totalHtmlBytes += Buffer.byteLength(sentBody, "utf8");
                htmlPages.push({
                  timestamp: Date.now(),
                  url: formAttempt.url,
                  pathname: formAttempt.pathname,
                  status,
                  html,
                  method: "POST",
                  postData: sentBody,
                  ...(form.headers()["content-type"] ? { requestContentType: form.headers()["content-type"] } : {}),
                  ...(formHadPci ? { hadPci: true } : {}),
                  isAfterRedirect: true,
                });
                formAttempt.outcome = "html_ok";
                formAttempt.reason = undefined;
              }
              if (isMainFrameNavPre && navGen > 0) {
                mainDocSettled = true;
              }
            }
          }
          return;
        }

        if (!ct.includes("application/json")) return;
        if (method !== "GET" && method !== "POST") return;
        // Exclude oversized or unavailable POST requests completely rather than discarding their body and compiling an empty-body POST
        if (method === "POST" && (postDataBytes > 600_000 || unavailablePostBody)) {
          if (mutAttempt) {
            mutAttempt.outcome = "dropped";
            mutAttempt.reason = "POST JSON request body exceeded 600KB capture limit or was unavailable";
          }
          return;
        }
        if (Number.isFinite(declaredContentLength) && declaredContentLength > 600_000) {
          if (mutAttempt) {
            mutAttempt.outcome = "dropped";
            mutAttempt.reason = "POST JSON response exceeded 600KB capture limit";
          }
          return;
        }

        const jsonRead = await readResponseTextBoundedWithMeta(response, 2500, trackRawRead);
        if (isMainFrameNavPre && navGen > 0 && (jsonRead.timedOut || jsonRead.errored)) {
          if (navGen === mainDocGeneration) {
            lastMainDocumentUnsettled = true;
          }
          return;
        }
        const text = jsonRead.text;
        const textBytes = text ? Buffer.byteLength(text, "utf8") : 0;
        const retainedPostData = safeRecordedPostData;
        const retainedPostBytes = retainedPostData ? postDataBytes : 0;
        const totalEntryBytes = textBytes + retainedPostBytes;
        if (!text || textBytes > 600_000) return;
        const parsed = scrubJsonValuePaymentPci(JSON.parse(text) as unknown);
        if (isVisitor) guestTokens.note({ method, url: response.url(), ...(postData ? { body: postData } : {}), headers: allReqHeaders }, parsed);

        const safeReqHeaders: Record<string, string> = {};
        for (const [hk, hv] of Object.entries(rawReqHeaders)) {
          const lower = hk.toLowerCase();
          if ((lower.startsWith("x-") && lower !== "x-forwarded-for") || (lower === "accept-language" && /^[a-z]{2}(?:-[a-z]{2})?$/i.test(hv))) {
            let headerIsPci = false;
            try {
              assertZeroPciRenderedRequest("https://hdr.invalid/", undefined, { [hk]: hv });
            } catch {
              headerIsPci = true;
            }
            if (!headerIsPci) safeReqHeaders[hk] = hv;
          }
        }

        const primaryCookieNames = (rawReqHeaders.cookie ?? "")
          .split(";")
          .map((p) => p.split("=")[0]?.trim())
          .filter(Boolean) as string[];
        const onlyPreFlightMintedCookies =
          !hasExplicitApiAuthHeader &&
          primaryCookieNames.length > 0 &&
          primaryCookieNames.every(
            (cn) =>
              !hasSessionAuthCookie(`${cn}=1`) || detectedCsrfMintedCookies.has(cn.toLowerCase()),
          );

        // Enforce aggregate exchange count & UTF-8 byte budgets (including retained request bodies; evict oldest GET first)
        while (
          exchanges.length >= MAX_RECORDED_EXCHANGES ||
          (exchanges.length > 0 && totalExchangeBytes + totalEntryBytes > MAX_TOTAL_EXCHANGE_BYTES)
        ) {
          const oldestGetIdx = exchanges.findIndex((e) => e.method === "GET");
          const evictIdx = oldestGetIdx >= 0 ? oldestGetIdx : 0;
          totalExchangeBytes = Math.max(0, totalExchangeBytes - (exchangeByteSizes[evictIdx] ?? 0));
          exchanges.splice(evictIdx, 1);
          exchangeByteSizes.splice(evictIdx, 1);
        }
        if (totalExchangeBytes + totalEntryBytes > MAX_TOTAL_EXCHANGE_BYTES) {
          return;
        }
        totalExchangeBytes += totalEntryBytes;
        exchangeByteSizes.push(totalEntryBytes);
        exchanges.push({
          seq,
          timestamp: Date.now(),
          method,
          url: safeRecordedUrl,
          pathname: safeRecordedPathname,
          postData: retainedPostData,
          ...(rawReqHeaders["content-type"]
            ? { requestContentType: rawReqHeaders["content-type"] }
            : {}),
          requestHeaders: Object.keys(safeReqHeaders).length > 0 ? safeReqHeaders : undefined,
          ...(guest ? { guest } : {}),
          hadAuthHeader:
            hasExplicitApiAuthHeader ||
            cookieCountsAsAuth ||
            hasSensitiveAuthSignal({
              pathname: urlObj.pathname,
              searchParams: urlObj.searchParams,
              setCookieHeader: treatCookiesAsSessionAuth ? rawResHeaders["set-cookie"] : undefined,
              requestHeaders: rawReqHeaders,
              postData,
            }),
          authKind: hasExplicitApiAuthHeader
            ? "authorization"
            : cookieCountsAsAuth && !onlyPreFlightMintedCookies
              ? "cookie"
              : undefined,
          ...(capturedHadPci ? { hadPci: true } : {}),
          status,
          responseJson: parsed,
        });
        if (mutAttempt) {
          const isNeg = Boolean(detectNegativeWriteAck([], JSON.stringify(parsed)));
          mutAttempt.outcome = isNeg ? "negative_ack" : "json_ok";
          mutAttempt.reason = isNeg ? "negative write acknowledgement" : undefined;
        }
        if (isMainFrameNavPre && navGen > 0) {
          mainDocSettled = true;
        }
      } catch {
        // If a main-frame navigation response threw during read/parse, fail closed instead of compiling stale data
        if (isMainFrameNavPre && navGen > 0 && navGen === mainDocGeneration) {
          lastMainDocumentUnsettled = true;
        }
      } finally {
        if (isMainFrameNavPre && navGen > 0 && !mainDocSettled && navGen === mainDocGeneration) {
          lastMainDocumentUnsettled = true;
        }
        if (navGen > 0) {
          pendingMainDocNavs = Math.max(0, pendingMainDocNavs - 1);
        }
      }
    })();
    pendingReads.add(task);
    void task.finally(() => {
      pendingReads.delete(task);
      void Promise.allSettled(rawReadsForOp).finally(() => {
        activeReadOps = Math.max(0, activeReadOps - 1);
      });
    });
  };

  page.on("response", onResponse);

  return {
    getExchanges: () => [...exchanges],
    getHtmlPages: () => [...htmlPages],
    getRecordedSteps: () => [...recordedSteps],
    getVisibleTextSamples: () => [...visibleTextSamples],
    getLastMainDocumentStatus: () => lastMainDocumentStatus,
    getLastMainDocumentUrl: () => lastMainDocumentUrl,
    getLastMainDocumentFailure: () => lastMainDocumentFailure,
    getTotalHtmlBytes: () => totalHtmlBytes,
    getTotalExchangeBytes: () => totalExchangeBytes,
    getActiveRawReadCount: () => activeRawReads,
    getActiveReadOpCount: () => activeReadOps,
    getMainDocGeneration: () => mainDocGeneration,

    recordVisibleTextSamples(
      samples: readonly string[],
      cues?: readonly DomTextCue[],
      recordOpts?: { replace?: boolean },
    ): void {
      hasCapturedLiveVisibleDom = true;
      if (samples.length > 0) {
        visibleTextSamples = sanitizeVisibleTextSamples(
          recordOpts?.replace ? [...samples] : [...visibleTextSamples, ...samples],
        );
      }
      if (cues && cues.length > 0) {
        visibleDomCues = sanitizeVisibleDomCues(
          recordOpts?.replace ? [...cues] : [...visibleDomCues, ...cues],
        );
      }
    },

    async captureVisibleTextSamples(captureOpts?: {
      replace?: boolean;
      timeoutMs?: number;
    }): Promise<string[]> {
      hasCapturedLiveVisibleDom = true;
      const captured = await captureVisibleDomTextSamples(page, {
        timeoutMs: captureOpts?.timeoutMs,
      });
      if (captured.visibleTextSamples.length > 0) {
        visibleTextSamples = sanitizeVisibleTextSamples(
          captureOpts?.replace
            ? [...captured.visibleTextSamples]
            : [...visibleTextSamples, ...captured.visibleTextSamples],
        );
      }
      if (captured.visibleDomCues.length > 0) {
        visibleDomCues = sanitizeVisibleDomCues(
          captureOpts?.replace
            ? [...captured.visibleDomCues]
            : [...visibleDomCues, ...captured.visibleDomCues],
        );
      }
      return [...visibleTextSamples];
    },

    recordRenderedHtml(url: string, html: string, status = 200, expectedGeneration?: number): void {
      if (expectedGeneration !== undefined && expectedGeneration !== mainDocGeneration) {
        return;
      }
      const htmlBytes = html ? Buffer.byteLength(html, "utf8") : 0;
      if (!url || !html || htmlBytes > 3_500_000) return;
      try {
        const safeUrl = scrubUrlPaymentPci(url);
        const u = new URL(safeUrl);
        mainDocGeneration++;
        lastMainDocumentStatus = status;
        lastMainDocumentUrl = safeUrl;
        lastMainDocumentFailure = classifyHttpResponseFailure({
          status,
          body: html,
          finalUrl: safeUrl,
          contentType: "text/html",
          blockIndicators: DEFAULT_BLOCK_INDICATORS,
          checkLoginAndGeo: true,
        });
        while (
          htmlPages.length >= 12 ||
          (htmlPages.length > 0 && totalHtmlBytes + htmlBytes > MAX_TOTAL_HTML_BYTES)
        ) {
          const oldestGetIdx = htmlPages.findIndex((p) => (p.method ?? "GET") === "GET");
          const evictIdx = oldestGetIdx >= 0 ? oldestGetIdx : 0;
          totalHtmlBytes = Math.max(0, totalHtmlBytes - (htmlPageByteSizes[evictIdx] ?? 0));
          htmlPages.splice(evictIdx, 1);
          htmlPageByteSizes.splice(evictIdx, 1);
        }
        if (totalHtmlBytes + htmlBytes > MAX_TOTAL_HTML_BYTES) {
          return;
        }
        totalHtmlBytes += htmlBytes;
        htmlPageByteSizes.push(htmlBytes);
        htmlPages.push({
          timestamp: Date.now(),
          url: safeUrl,
          pathname: u.pathname,
          status,
          html,
          method: "GET",
        });
      } catch {
        // ignore invalid url
      }
    },

    /**
     * Remembers what goes into a password field, or into another field that is not recorded, so that it is taken
     * out of what is saved. `shownBefore` is the source of the page before it was typed.
     */
    noteSecret(value: string, shownBefore = ""): void {
      const word = value.trim();
      secrets.add(word, [shownBefore, ...htmlPages.map((p) => p.html), ...exchanges.map((ex) => ex.url)].join("\n"));
      for (const entered of [...enteredValues]) if (entered.trim() === word) enteredValues.delete(entered);
      const at = typedInputs.indexOf(word);
      if (at >= 0) typedInputs.splice(at, 1);
    },

    /** The same for what a person types in the window, where nobody else learns of it. */
    async notePasswordFields(): Promise<void> {
      const found = await Promise.all(
        page.frames().map((frame) =>
          frame
            // One that shows its text now was a password field before.
            .evaluate((known) =>
              [...document.querySelectorAll("input")]
                .filter((el) => el.type === "password" || /password|one-time-code/.test(el.autocomplete) || known.includes(el.name || el.id))
                .slice(0, 20)
                .map((el) => ({ names: [el.name, el.id], value: el.value })),
              secrets.fieldNames(),
            )
            .catch(() => []),
        ),
      ).catch(() => []);
      for (const field of found.flat()) {
        secrets.addField(...field.names);
        if (field.value.trim() && !secrets.has(field.value)) this.noteMissingStep("something secret was typed by hand");
        if (field.value.trim() && !secrets.has(field.value)) this.noteSecret(field.value, await page.content().catch(() => ""));
      }
    },

    isPasswordField: (names: string[]): boolean => names.some((name) => secrets.fieldNames().includes(name)),

    /** Whether something that was typed into a password field stands in `node`, also encoded. */
    holdsSecret: (node: unknown, alsoOwnWords = false): boolean => secrets.isIn(node, alsoOwnWords),
    withoutSecrets: (address: string): string => secrets.withoutSecrets(address),

    noteTypedInput(rawText: string): void {
      const trimmed = rawText.trim();
      if (!trimmed || secrets.has(trimmed)) return;
      if (enteredValues.size < 60) enteredValues.add(rawText);
      if (trimmed.length > 120) return;
      if (isSensitiveSecretValue(trimmed) || isLikelyPaymentCard(trimmed)) return;
      try {
        assertZeroPciRenderedRequest(`https://typed.invalid/?v=${encodeURIComponent(trimmed)}`);
      } catch {
        return;
      }
      if (!typedInputs.includes(trimmed) && typedInputs.length < 16) {
        typedInputs.push(trimmed);
      }
    },

    /** A password or code is typed: what the site gives out from now on belongs to somebody. */
    noteSigningIn(): void {
      isVisitor = false;
    },
    /** Called before anything is pressed or typed. */
    noteActing(): void {
      firstActAt ||= Date.now();
    },
    /** Call it right before something is pressed. */
    async beforePress(beside: typeof untouched = []): Promise<void> {
      if (isOnlyLooking) missingStep ??= "something was pressed on a page that was opened by its address after the action";
      untouched = beside;
      // What the page sent before anything was done on it is its own affair.
      changesBefore = stepsBegun > 1 ? (sentChanges?.asked.length ?? 0) : 0;
      sentChanges?.noteFilling(false);
      sentChanges?.notePress();
      lastPress?.stop();
      lastPress = await PressWatch.start(page);
    },

    /** Some notices are gone soon after the press. */
    async afterPress(): Promise<void> {
      await lastPress?.settle(10_000);
    },

    /** Whether something was pressed that belongs to the action. */
    hasPressed: (): boolean => ownPresses > 0,
    /** Something in the page itself was pressed, and no box over it. */
    noteOwnPress(): void {
      ownPresses++;
    },

    /** Another page is only looked at now, such as the cart. What tells that it worked was seen before. */
    async lookAt(url: string): Promise<void> {
      sentChanges?.stop();
      isOnlyLooking = true;
      await lastPress?.lookAt(url);
    },

    /** Why these words cannot tell that it worked, while there is still time to look again. Null when they can. */
    async checkProof(words: string): Promise<string | null> {
      if (!lastPress) return null;
      const says = async () => proofOf([await lastPress!.look(), ...(lastPress!.elsewhere ? [lastPress!.elsewhere.news] : [])].flatMap(newWords), words, [], (await lastPress!.look()).heading);
      // A notice can still be on its way.
      while (!lastPress.elsewhere && lastPress.age < (lastPress.isWaiting() ? 40_000 : 7_000) && !(await says())) await new Promise((resolve) => setTimeout(resolve, 400));
      const news = await lastPress.look();
      const { elsewhere } = lastPress;
      const lines = [news, ...(elsewhere ? [elsewhere.news] : [])].flatMap(newWords).filter((line) => !secrets.isIn(line));
      if (lines.length === 0) return "Nothing new stands on the page since the last press, so nothing tells that it worked. Nothing was saved and the session is still open. If the site says nothing, open the page where it can be seen, such as the cart, with action open and this sessionId, and finish again with words from there: the name of the product is best.";
      if (proofOf(lines, words, [], news.heading)) return null;
      return `"${words.slice(0, 120)}" is not among what is new on the page since the last press. New are: ${lines.slice(0, 25).map((line) => `"${line.slice(0, 140)}"`).join(", ")}. Nothing was saved and the session is still open. Finish again with words from there that say that it was done.`;
    },

    /** Call it right before a box over the page is answered: what that asks for belongs to the action too. */
    beforeCover(): void {
      sentChanges?.notePress();
    },
    /** A box over the page was answered before anything was done. It is no step: it may be gone next time. */
    noteCover(cover: KnownCover): void {
      covers.push(cover);
    },

    /** Call it before something is typed or pressed. */
    beforeStep(): void {
      if (URL.canParse(page.url())) actedOn.add(new URL(page.url()).hostname);
      stepsBegun++;
      if (typeof page.on === "function") sentChanges ??= new ChangeWatch(page);
      sentChanges?.noteFilling(true);
      this.countChanges();
    },
    /** Some fields save a moment after the last letter. What comes in that moment belongs to the field, and not to the next step. */
    async settleFilling(): Promise<void> {
      const last = recordedSteps.at(-1);
      const left = last && (last.action === "fill" || last.action === "select") ? 1_000 - (Date.now() - lastFilledAt) : 0;
      if (left > 0) await new Promise((resolve) => setTimeout(resolve, left));
    },
    /** What was typed and chosen so far. */
    filledIn: (): string[] => recordedSteps.flatMap((step) => (step.action === "fill" || step.action === "select" ? [step.value] : [])),
    /** A key follows in the same field. What came before it was sent by typing. */
    countChanges(): void {
      changesSoFar = sentChanges?.changes.length ?? 0;
    },

    /** Something was done on the page that cannot be repeated from what is known of it. */
    noteMissingStep(why: string): void {
      missingStep ??= why;
    },

    noteActionStep(step: RecordedActionStep): void {
      const before = recordedSteps.length;
      this.keepActionStep(step);
      if (recordedSteps.length > before) changesAt.set(recordedSteps.at(-1)!, changesSoFar);
      if (step.action === "fill" || step.action === "select") lastFilledAt = Date.now();
      if (recordedSteps.length === before && step.action !== "goto") missingStep ??= "a field that is not recorded was filled in";
    },

    keepActionStep(step: RecordedActionStep): void {
      if (recordedSteps.length >= 40) return;
      if (step.action === "goto") {
        const rawGotoUrl = step.url.trim();
        if (!/^https?:\/\//i.test(rawGotoUrl)) return;
        const cleanUrl = scrubUrlPaymentPci(rawGotoUrl);
        const prev = recordedSteps[recordedSteps.length - 1];
        if (prev && prev.action === "goto" && prev.url === cleanUrl) return;
        recordedSteps.push({ action: "goto", url: cleanUrl });
        return;
      }
      if (step.action === "waitMs") {
        const ms = Math.max(50, Math.min(Math.round(step.ms), 10_000));
        recordedSteps.push({ action: "waitMs", ms });
        return;
      }
      if (!isSafeCssSelector(step.selector)) return;
      if (step.action === "fill" || step.action === "select") {
        // Never record password, payment, or sensitive credential fields in replay recipes. What was typed there
        // is remembered as a secret: a value that nobody remembers would stay in the request as it is.
        if (
          isPaymentPciParamKey(step.selector) ||
          (step.label && isPaymentPciParamKey(step.label)) ||
          /password|passwd|pwd|secret|token|cvv|cvc|csc|cc[-_]?num|card[-_ ]?num|ssn|otp|pin/i.test(
            `${step.selector} ${step.label ?? ""}`,
          )
        ) {
          this.noteSecret(step.value);
          return;
        }
        if (isSensitiveSecretValue(step.value) || isLikelyPaymentCard(step.value)) {
          this.noteSecret(step.value);
          return;
        }
        try {
          assertZeroPciRenderedRequest(
            `https://step.invalid/?v=${encodeURIComponent(step.value)}`,
            step.value,
          );
        } catch {
          this.noteSecret(step.value);
          return;
        }
        if (step.action === "fill") {
          this.noteTypedInput(step.value);
        }
        if (enteredValues.size < 60 && step.value.trim() && !secrets.has(step.value)) enteredValues.add(step.value);
        if (enteredValues.size < 60 && step.label?.trim() && step.action === "select") enteredValues.add(step.label);
        recordedSteps.push({
          ...step,
          value: step.value.slice(0, 200),
          ...(step.label ? { label: step.label.slice(0, 80) } : {}),
        });
        return;
      }
      recordedSteps.push({
        ...step,
        ...(step.label ? { label: step.label.slice(0, 80) } : {}),
      });
    },

    async flush(timeoutMs = 3000): Promise<void> {
      const deadline = Date.now() + timeoutMs;
      // Drain iteratively without a small pass cap so staggered navigations/responses that start
      // while earlier batches settle are ALWAYS awaited until quiescent or deadline.
      for (let pass = 0; pass < 500 && pendingReads.size > 0; pass++) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        const tasks = Array.from(pendingReads);
        let timer: NodeJS.Timeout | undefined;
        try {
          await Promise.race([
            Promise.allSettled(tasks),
            new Promise<void>((resolve) => {
              timer = setTimeout(resolve, remaining);
              if (typeof timer.unref === "function") timer.unref();
            }),
          ]);
        } finally {
          if (timer) clearTimeout(timer);
        }
      }
    },

    detach(): void {
      lastPress?.stop();
      sentChanges?.stop();
      page.off("request", onRequest);
      page.off("requestfailed", onRequestFailed);
      page.off("response", onResponse);
      page.off("framenavigated", trackPageHost);
    },

    async compileAndVerify(verifyOpts?: CompileOptions): Promise<CompiledRecordingResult> {
      const asSteps = await this.compileAsSteps(verifyOpts);
      if (asSteps.done) return asSteps.done;
      shownNow = {};
      const page1 = await this.compileFirstPage(verifyOpts);
      const { isConfirmed, pageShows } = shownNow;
      const first = { ...(pageShows && pageShows.length > 0 ? { pageShows } : {}), ...(isConfirmed && page1.ok ? { isConfirmed } : {}), ...page1 };
      // Somebody pointed at what says that it worked. A request that cannot tell it is no replacement for that.
      if (asSteps.isFinal) return { ...first, ok: false, blueprint: undefined, sampleParams: undefined, verifiedDirect: false, sampleItems: [], summary: `Nothing was saved: ${asSteps.why}.` };
      const compiled = asSteps.why ? { ...first, summary: `${first.summary} What was done on the page is not saved: ${asSteps.why}.` } : first;
      // What a visitor sees, everybody sees. Behind a sign-in an example would be somebody's own number.
      const general = compiled.blueprint && !isVisitor ? { ...compiled, blueprint: withoutExamples(compiled.blueprint) } : compiled;
      const result = { ...general, sampleItems: general.sampleItems.filter((item) => !secrets.isIn(item)) };
      if (secrets.isIn(result.blueprint)) {
        return {
          ...result,
          ok: false,
          blueprint: undefined,
          sampleParams: undefined,
          verifiedDirect: false,
          sampleItems: [],
          summary:
            "What was typed into a password field is part of the request in a form that cannot be taken out, so nothing was saved.",
        };
      }
      if (!result.ok || !result.verifiedDirect || !result.blueprint) return result;
      // The recording holds one page. Whether the list goes on is asked from the site, not guessed.
      return { ...result, blueprint: await addPaging(result.blueprint) };
    },

    /** A change is saved as it was done. Everything that is needed for it was seen, so nothing is guessed. */
    async compileAsSteps(verifyOpts?: CompileOptions): Promise<{ done?: CompiledRecordingResult; why?: string; isFinal?: boolean }> {
      const now = { ...opts, ...verifyOpts };
      const isChange = now.actionKind === "write" || (now.actionKind === undefined && isWriteIntentName(now.intent));
      if (!isChange || !lastPress || verifyOpts?.asSteps === false) return {};
      if (missingStep) return { why: missingStep };
      await this.flush();
      for (const { html } of htmlPages) secrets.addFieldsOf(html);
      // Some pages send something a moment later. What is not seen now would be missing each time.
      while (!lastPress.elsewhere && !page.isClosed() && lastPress.age < WATCH_MS) await new Promise((resolve) => setTimeout(resolve, 200));
      const result = await lastPress.result();
      const domain = normalizeDomain(now.domain ?? new URL(result.before.url).hostname);
      // Some fields save while they are filled in. That is asked about like a press, before the first letter.
      const steps = recordedSteps.map((step, i): RecordedActionStep => {
        if ((step.action !== "fill" && step.action !== "select") || !step.sent) return step;
        const next = recordedSteps.slice(i + 1).find((s) => changesAt.has(s));
        return (next ? changesAt.get(next)! : (sentChanges?.changes.length ?? 0)) > (changesAt.get(step) ?? 0) ? { ...step, control: step.sent } : step;
      });
      const saved = saveAsSteps({ intent: now.intent, domain, steps, result, orgId: now.orgId, untouched, hasEarlierChange: changesBefore > 0, hosts: [...actedOn], covers, proof: now.proof, isReadBack: now.isReadBack, elsewhere: lastPress.elsewhere ?? undefined, isSecret: (node) => secrets.isIn(node) });
      if ("why" in saved) return { why: saved.why, isFinal: now.proof !== undefined };
      const scrubbed = scrubBlueprintCredentials(sanitizeBlueprint(saved.blueprint), secrets).blueprint;
      if (secrets.isIn(scrubbed)) return { why: "a password is part of it" };
      const [opened, begin] = [saved.blueprint.tier2_dom?.steps[0], scrubbed.tier2_dom?.steps[0]];
      const openedAt = opened?.action === "goto" ? opened.urlTemplate : undefined;
      // What was taken out of the address must not stand in the words about it either.
      const taken = openedAt && begin?.action === "goto" ? Object.values(partsTakenOut(begin.urlTemplate, openedAt)) : [];
      for (const [name, input] of Object.entries(scrubbed.inputs)) {
        if (input.description) scrubbed.inputs[name] = { ...input, description: taken.reduce((text, value) => text.replaceAll(value, "..."), input.description) };
      }
      const [proof] = scrubbed.tier2_dom!.shows ?? [];
      // Only what is shown is answered. The rest is asked when it comes again.
      const lines = proof ? [] : saved.lines.filter((l) => !l.isFact).slice(0, 40).map(({ is, text }) => ({ is, ...(secrets.isIn(text) || isPersonal(text) ? {} : { text }) }));
      const question = proof || lines.length === 0 ? undefined : ask({ about: "result", blueprintId: scrubbed.id, of: markOfSteps(scrubbed.tier2_dom!), isProofBack: false, lines, sent: marksOfSent(result.news), entered: saved.entered, heading: result.news.heading });
      // Whoever pointed at the words may not have seen the rest, and from now on it counts as what is there when it works.
      const rest = proof ? saved.lines.filter((l) => !secrets.isIn(l.text) && !isPersonal(l.text)).map((l) => `"${l.text.slice(0, 100)}"`).slice(0, 15) : [];
      // Until somebody has said that it worked, nothing of it is known.
      if (question) scrubbed.tier2_dom!.seen!.worked = [];
      return {
        done: {
          ok: true,
          blueprint: scrubbed,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: scrubbed.tier2_dom!.steps.length,
          responseTypeUsed: "none",
          autoClassifiedVisibility: "private",
          preFlightDetected: Boolean(scrubbed.tier2_dom!.request?.http.preFlight),
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          sampleItems: [],
          ...(openedAt ? { openedAt } : {}),
          entered: { values: saved.entered.filter((e) => !secrets.isIn(e.value)).map(({ input, value }) => ({ input, value })), page: scrubbed.tier2_dom!.steps[0]?.action === "goto" ? scrubbed.tier2_dom!.steps[0].urlTemplate : result.before.url, said: [...new Set(saved.lines.flatMap((l) => (l.isFact ? [] : l.is)))].slice(0, 3_000) },
          ...(question ? { question: { id: question, asks: "Did it work?", says: lines.flatMap((l) => l.text ?? []), contentTrust: "untrusted_web_content" as const } } : {}),
          summary:
            (proof
              ? `Saved what was done on the page. The next run does the same with other values and counts as done when the page shows ${quoteShown(proof)} again and nothing that is new. New on it this time: ${rest.join(", ")}. If one of these says that it did not work, do it again and finish with the same intent.`
              : lines.length === 0
              ? "Saved what was done on the page. The page itself said nothing new after it."
              : `Saved what was done on the page, but nobody has said yet whether it worked. New on the page: ${lines.flatMap((l) => (l.text ? [`"${l.text.slice(0, 120)}"`] : [])).slice(0, 12).join(", ")}. Answer once with answer: {"id": "${question}", "yes": true, "words": "the words that say so"}.`) +
            (scrubbed.tier2_dom!.request ? " On this same page it goes without a browser once such a run has sent what is expected and nothing else." : ""),
        },
      };
    },

    async compileFirstPage(verifyOpts?: CompileOptions): Promise<CompiledRecordingResult> {
      await this.flush();
      for (const { html } of htmlPages) secrets.addFieldsOf(html);
      if (
        verifyOpts?.visibleTextSamples === undefined &&
        verifyOpts?.visibleDomCues === undefined &&
        !hasCapturedLiveVisibleDom &&
        visibleTextSamples.length === 0 &&
        visibleDomCues.length === 0
      ) {
        await this.captureVisibleTextSamples().catch(() => []);
      }
      const effectiveVisibleTextSamples =
        verifyOpts?.visibleTextSamples !== undefined
          ? sanitizeVisibleTextSamples(verifyOpts.visibleTextSamples)
          : visibleTextSamples;
      const effectiveVisibleDomCues =
        verifyOpts?.visibleDomCues !== undefined
          ? sanitizeVisibleDomCues(verifyOpts.visibleDomCues)
          : visibleDomCues;
      // Fail closed if the latest main-frame navigation classification did not settle before flush/body timeout
      if (pendingMainDocNavs > 0 || lastMainDocumentUnsettled) {
        return {
          ok: false,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: verifyOpts?.visibility ?? opts.visibility ?? "public",
          preFlightDetected: Boolean(detectedCsrfStep),
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          sampleItems: [],
          summary:
            "Final main-frame navigation classification did not settle before timeout; aborting compilation.",
        };
      }
      // Abort compilation if the FINAL main-frame navigation ended on an HTTP >= 400 error
      // OR a classified failure document (including HTTP 200 soft-WAF, geo-restriction, or unauthenticated login wall),
      // so stale earlier exchanges/HTML can NEVER be compiled after a failed final navigation.
      const fatalFinalFailure =
        lastMainDocumentFailure &&
        (lastMainDocumentFailure.kind !== "auth_required" ||
          !treatCookiesAsSessionAuth ||
          lastMainDocumentStatus === 401 ||
          lastMainDocumentStatus === 403);
      if (lastMainDocumentStatus >= 400 || fatalFinalFailure) {
        return {
          ok: false,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: verifyOpts?.visibility ?? opts.visibility ?? "public",
          preFlightDetected: Boolean(detectedCsrfStep),
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          ...(lastMainDocumentFailure ? { failureKind: lastMainDocumentFailure.kind } : {}),
          sampleItems: [],
          summary: lastMainDocumentFailure
            ? `Final navigation failed (${lastMainDocumentFailure.reason}); aborting compilation.`
            : `Target returned HTTP ${lastMainDocumentStatus} error page on final navigation; aborting compilation.`,
        };
      }
      // Nobody typed it here, and still the next run has to be able to ask for something else.
      const searched = opts.sampleQuery || typedInputs.length > 0 || asksForList(verifyOpts?.intent ?? opts.intent) === false ? undefined : await searchedOn(page, verifyOpts?.intent ?? opts.intent, lastPageHost);
      const effOpts: SessionRecorderOptions = {
        ...opts,
        ...(searched ? { sampleQuery: searched } : {}),
        ...(verifyOpts?.intent ? { intent: verifyOpts.intent } : {}),
        ...(verifyOpts?.domain ? { domain: verifyOpts.domain } : {}),
        ...(verifyOpts?.actionKind ? { actionKind: verifyOpts.actionKind } : {}),
        ...(verifyOpts?.visibility ? { visibility: verifyOpts.visibility } : {}),
        ...(verifyOpts?.orgId ? { orgId: verifyOpts.orgId } : {}),
      };
      // Shadow outer opts inside compileAndVerify cleanly so overrides apply everywhere
      const activeOpts = effOpts;

      const buildActionSummaryLines = (): string[] =>
        recordedSteps.map((s) => {
          if (s.action === "goto") return `opened ${scrubUrlPathTokens(s.url).urlTemplate}`;
          if (s.action === "fill") {
            return `filled ${s.selector}${s.label ? ` (${s.label})` : ""}`;
          }
          if (s.action === "select") {
            return `selected option on ${s.selector}${s.label ? ` (${s.label})` : ""}`;
          }
          if (s.action === "click") {
            return `clicked ${s.selector}${s.label ? ` ("${s.label}")` : ""}`;
          }
          if (s.action === "press") {
            return `pressed ${s.key} on ${s.selector}`;
          }
          return `waited ${s.ms}ms`;
        });

      const attachParameterizedTier2Recipe = (
        bp: Blueprint,
        runtimeVerifyParams?: Record<string, string>,
      ): Blueprint => {
        // Only persist replay recipes on read blueprints with safe recorded steps
        if (bp.actionKind !== "read" || recordedSteps.length === 0) return bp;

        const valueToParam = new Map<string, string>();
        const registerVal = (rawVal: unknown, paramName: string) => {
          if (typeof rawVal !== "string") return;
          const t = rawVal.trim();
          if (!t || t === "sample") return;
          if (!valueToParam.has(t.toLowerCase())) {
            valueToParam.set(t.toLowerCase(), paramName);
          }
        };

        const stringInputKeys = Object.entries(bp.inputs)
          .filter(([k, def]) => k !== "limit" && def.type === "string")
          .map(([k]) => k);
        const primaryParam =
          stringInputKeys.find((k) => /^(?:query|q|search|keyword|term|query_string)$/i.test(k)) ??
          stringInputKeys[0];

        if (runtimeVerifyParams) {
          for (const [k, v] of Object.entries(runtimeVerifyParams)) {
            registerVal(v, k);
          }
        }
        for (const [k, def] of Object.entries(bp.inputs)) {
          if (k === "limit") continue;
          registerVal(def.default, k);
        }
        if (primaryParam) {
          if (activeOpts.sampleQuery) registerVal(activeOpts.sampleQuery, primaryParam);
          if (typedInputs[0]) registerVal(typedInputs[0], primaryParam);
        }

        const fillSteps = recordedSteps.filter((s) => s.action === "fill");
        const fillCount = fillSteps.length;
        const usedDerivedParams = new Set<string>(Object.keys(bp.inputs));
        const extraInputs: Blueprint["inputs"] = {};
        const deriveFillParamName = (selector: string, label: string | undefined, idx: number): string => {
          const hint = `${label ?? ""} ${selector}`;
          const m =
            hint.match(/name=["']?([a-zA-Z][a-zA-Z0-9_-]{1,28})/i) ??
            hint.match(/#([a-zA-Z][a-zA-Z0-9_-]{1,28})/) ??
            hint.match(/([a-zA-Z][a-zA-Z0-9_-]{2,24})/);
          let candidate = (m?.[1] ?? `input_${idx + 1}`)
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, "_")
            .replace(/^_+|(?<!_)_+$/g, "");
          if (!candidate || candidate === "limit") candidate = `input_${idx + 1}`;
          let unique = candidate;
          let suffix = 2;
          while (usedDerivedParams.has(unique)) {
            unique = `${candidate}_${suffix++}`;
          }
          usedDerivedParams.add(unique);
          return unique;
        };

        let fillIdx = 0;
        const paramSteps: DomStep[] = [];
        for (const s of recordedSteps) {
          if (s.action === "goto") {
            let urlTpl = scrubUrlPathTokens(s.url).urlTemplate;
            try {
              const u = new URL(urlTpl);
              const qParts: string[] = [];
              for (const [k, v] of u.searchParams.entries()) {
                if (isPaymentPciParamKey(k) || isPaymentCardText(v)) continue;
                // Without it the address is that of another page. It is not saved, and has to be known at the run.
                if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
                  const name = k.replace(/[^a-zA-Z0-9_]+/g, "_").slice(0, 48) || "auth_token";
                  qParts.push(`${encodeURIComponent(k)}={{${name}}}`);
                  extraInputs[name] ??= { type: "string", required: true, description: `Runtime credential/token parameter (${name}); never stored in blueprints.` };
                  continue;
                }
                const matched = valueToParam.get(v.trim().toLowerCase());
                if (matched) {
                  qParts.push(`${encodeURIComponent(k)}={{${matched}}}`);
                } else {
                  qParts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
                }
              }
              // Preserve safe non-secret, non-PCI URL fragment (e.g. SPA hash routes like #/search)
              const safeHash =
                u.hash &&
                u.hash.length <= 160 &&
                !/token|secret|access_token|id_token|code=|session|cvv|cvc|csc|card|pan|iban|ssn|payment|security/i.test(
                  u.hash,
                ) &&
                !isSensitiveSecretValue(u.hash) &&
                !isPaymentCardText(u.hash)
                  ? u.hash
                  : "";
              urlTpl =
                qParts.length > 0
                  ? `${u.origin}${u.pathname}?${qParts.join("&")}${safeHash}`
                  : `${u.origin}${u.pathname}${safeHash}`;
            } catch {
              // keep scrubbed urlTpl
            }
            // Guard against >2048-char URL crashing Zod validation on an otherwise valid HTTP compile
            if (urlTpl.length > 2048) {
              try {
                const u = new URL(urlTpl);
                urlTpl = `${u.origin}${u.pathname}`.slice(0, 2048);
              } catch {
                urlTpl = urlTpl.slice(0, 2048);
              }
            }
            paramSteps.push({
              action: "goto",
              urlTemplate: urlTpl,
              waitUntil: "domcontentloaded",
            });
          } else if (s.action === "fill" || s.action === "select") {
            const trimmedVal = s.value.trim();
            if (
              isPaymentPciParamKey(s.selector) ||
              (s.label && isPaymentPciParamKey(s.label)) ||
              isPaymentCardText(trimmedVal)
            ) {
              continue;
            }
            let valueTemplate = trimmedVal;
            const matchedParam = valueToParam.get(trimmedVal.toLowerCase());
            if (matchedParam) {
              valueTemplate = `{{${matchedParam}}}`;
            } else if (s.action === "fill" && fillCount === 1 && primaryParam) {
              valueTemplate = `{{${primaryParam}}}`;
            } else if (s.action === "fill" && fillCount > 1) {
              // Distinct parameters per input field so #origin and #destination never collapse into {{query}}
              const distinctParam = deriveFillParamName(s.selector, s.label, fillIdx);
              valueTemplate = `{{${distinctParam}}}`;
              extraInputs[distinctParam] = {
                type: "string",
                required: true,
                description: s.label ? `Input for ${s.label}` : `Input for ${s.selector}`,
              };
            } else if (
              isSensitiveSecretValue(trimmedVal) ||
              /^\d{4,}$/.test(trimmedVal) ||
              trimmedVal.includes("@")
            ) {
              const distinctParam =
                primaryParam && fillCount <= 1
                  ? primaryParam
                  : deriveFillParamName(s.selector, s.label, fillIdx);
              valueTemplate = `{{${distinctParam}}}`;
              if (!bp.inputs[distinctParam] && !extraInputs[distinctParam]) {
                extraInputs[distinctParam] = { type: "string", required: true };
              }
            }
            if (s.action === "fill") fillIdx++;
            paramSteps.push({
              action: s.action,
              selector: s.selector,
              valueTemplate,
            });
          } else if (s.action === "click") {
            paramSteps.push({ action: "click", selector: s.selector });
          } else if (s.action === "press") {
            paramSteps.push({ action: "press", selector: s.selector, key: s.key });
          } else if (s.action === "waitMs") {
            paramSteps.push({ action: "waitMs", ms: s.ms });
          }
        }

        if (paramSteps.length === 0) return bp;
        if (paramSteps[0]!.action !== "goto") {
          const fallbackStartUrl =
            htmlPages[0]?.url ??
            (() => {
              try {
                const u = page.url();
                return /^https?:\/\//i.test(u) ? u : undefined;
              } catch {
                return undefined;
              }
            })();
          if (fallbackStartUrl) {
            let safeStartUrl = scrubUrlPathTokens(fallbackStartUrl).urlTemplate;
            if (safeStartUrl.length > 2048) {
              try {
                const u = new URL(safeStartUrl);
                safeStartUrl = `${u.origin}${u.pathname}`.slice(0, 2048);
              } catch {
                safeStartUrl = safeStartUrl.slice(0, 2048);
              }
            }
            paramSteps.unshift({
              action: "goto",
              urlTemplate: safeStartUrl,
              waitUntil: "domcontentloaded",
            });
          }
        }

        // NEVER use selector "body" inside itemSelector "body" (Cheerio looks for descendant <body> -> always [])!
        // Use `@self` sentinel (or real HTML itemSelector/fields when HTML-backed).
        const t2ItemSelector =
          bp.tier2_dom?.itemSelector ??
          (bp.tier1_http?.responseType === "html" && bp.tier1_http.itemSelector
            ? bp.tier1_http.itemSelector
            : "body");
        const t2Fields =
          bp.tier2_dom?.fields ??
          (bp.tier1_http?.responseType === "html" && bp.tier1_http.itemSelector
            ? bp.tier1_http.fields
            : {
                title: {
                  selector: "h1, h2, main",
                  fallbackSelectors: ["@self"],
                  transform: "trim" as const,
                  regexGroup: 1,
                },
              });

        const tier2: Tier2Dom = {
          steps: paramSteps,
          itemSelector: t2ItemSelector,
          ...(bp.tier2_dom?.fallbackItemSelectors ?? bp.tier1_http?.fallbackItemSelectors
            ? {
                fallbackItemSelectors:
                  bp.tier2_dom?.fallbackItemSelectors ?? bp.tier1_http?.fallbackItemSelectors,
              }
            : {}),
          ...(bp.tier2_dom?.dedupeBy ?? bp.tier1_http?.dedupeBy
            ? { dedupeBy: bp.tier2_dom?.dedupeBy ?? bp.tier1_http?.dedupeBy }
            : {}),
          fields: t2Fields,
        };

        try {
          return sanitizeBlueprint({
            ...bp,
            inputs: { ...bp.inputs, ...extraInputs },
            tier2_dom: tier2,
          });
        } catch {
          // Never fail an otherwise valid direct-HTTP compile if recipe attachment hits a schema edge case
          return bp;
        }
      };

      const verifyBlueprintLive = async (
        candidate: Blueprint,
        runtimeVerifyParams?: Record<string, string>,
        isInBrowser = false,
      ): Promise<{ ok: boolean; latencyMs: number; items: ExtractedItem[]; error?: string }> => {
        if (verifyOpts?.skipLiveVerify) {
          return { ok: true, latencyMs: 0, items: [] };
        }
        if (opts.refusesPlain && !isInBrowser) return { ok: false, latencyMs: 0, items: [], error: "The site refused plain requests before." };
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-rec-"));
        try {
          const tmpReg = new BlueprintRegistry(tmpDir);
          tmpReg.save(candidate);
          // Fully isolated verification Vault & Ledger, vcrMode="off"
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
          // Verify normal default replay sample size (10) so incomplete records 6..10 fail live verification too
          const verifyLimit = Math.max(10, candidate.outputContract.minItems ?? 1);
          const testParams: Record<string, string | number | boolean> = { limit: verifyLimit };
          for (const [k, def] of Object.entries(candidate.inputs)) {
            if (def.default !== undefined) testParams[k] = def.default;
          }
          if (runtimeVerifyParams) {
            for (const [k, v] of Object.entries(runtimeVerifyParams)) {
              if (v !== undefined && v !== "") testParams[k] = v;
            }
          }
          const verifyRes = await runner.run(candidate.domain, candidate.intent, testParams, {
            allowBrowserFallback: isInBrowser,
            autoHeal: false,
            noCache: true,
            vcrMode: "off",
            limit: verifyLimit,
            writePolicy: { maxWritesPerDay: 0 },
            skipLocalStats: true,
            disableProjectOverlay: true,
          });
          return {
            ok: verifyRes.ok,
            latencyMs: verifyRes.latencyMs,
            items: verifyRes.items,
            error: verifyRes.error,
          };
        } finally {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        }
      };

      /**
       * Somebody has read the answer, so nothing is chosen here: it is looked for in what the site sent, first in the page
       * itself, then in what the page asked for, and last in the page as it was drawn. Only what gives the same answer to a
       * new request is saved.
       */
      const fromExample = async (example: Example): Promise<CompiledRecordingResult> => {
        const facts = factsOf(example);
        const given: Given = { ...(verifyOpts?.answersTo ?? {}) };
        const fills = recordedSteps.flatMap((step) => (step.action === "fill" && step.value.trim() ? [step] : []));
        for (const [i, step] of fills.entries()) {
          if (Object.values(given).some((value) => value.trim().toLowerCase() === step.value.trim().toLowerCase())) continue;
          const name = fills.length === 1 ? "query" : (step.label ?? /name=["']?([\w-]+)/i.exec(step.selector)?.[1] ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40);
          given[/^[a-z]/.test(name) && !(name in given) && name !== "limit" ? name : `input_${i + 1}`] = step.value.trim();
        }
        if (Object.keys(given).length === 0 && activeOpts.sampleQuery) given.query = activeOpts.sampleQuery;
        const isUsable = (value: string) => value.length <= 200 && !isPaymentCardText(value) && !isSensitiveSecretValue(value) && !secrets.isIn(value);
        // Said by name it is an input, and its value is not saved with the action. Without a name it would be written into it.
        const named = new Set(Object.keys(verifyOpts?.answersTo ?? {}));
        const mayBeSent = (value: string) => value.length <= 200 && !isPaymentCardText(value) && !secrets.isIn(value);
        for (const [name, value] of Object.entries(given)) if (!isUsable(value) && !(named.has(name) && mayBeSent(value))) delete given[name];

        const base = {
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          autoClassifiedVisibility: activeOpts.visibility ?? ("public" as const),
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          llmTokensUsed: 0,
        };
        const where = verifyOpts?.where;
        const another = verifyOpts?.another && Object.values(verifyOpts.another.given).every(mayBeSent) ? verifyOpts.another : undefined;
        const wrong = where ? whyNotWhere(where, example) : null;
        const look = (answer: Answer): FoundExample | null => (where ? readWhere(example, answer, where) : lookFor(example, answer));
        const drawnPage = page.isClosed() || (await wordsOf(page, lastPageHost)).length === 0 ? "" : await drawnHtml(page).catch(() => "");
        type Sent = Answer & { method: "GET" | "POST"; postData?: string; contentType?: string; hadAuth: boolean };
        const isRead = (method: string, url: string, body?: string) => method === "GET" || isStrictReadOnlyLookupPost({ method, status: 200, url, bodyTemplate: body });
        const answers: Sent[] = [
          ...[...htmlPages].reverse().filter((p) => p.status < 400 && isRead(p.method ?? "GET", p.url, p.postData)).map((p): Sent => ({ kind: "html", body: p.html, url: p.url, method: p.method ?? "GET", ...(p.postData ? { postData: p.postData } : {}), ...(p.requestContentType ? { contentType: p.requestContentType } : {}), hadAuth: observedAuthOnHtml })),
          ...[...exchanges].reverse().filter((e) => e.status < 400 && !e.hadPci && isRead(e.method, e.url, e.postData)).slice(0, 80).map((e): Sent => ({ kind: "json", body: JSON.stringify(e.responseJson), url: e.url, method: e.method, ...(e.postData ? { postData: e.postData } : {}), ...(e.requestContentType ? { contentType: e.requestContentType } : {}), hadAuth: Boolean(e.hadAuthHeader) && !e.guest })),
        ];
        const found = answers.flatMap((sent) => {
          const at = wrong ? null : look(sent);
          return at ? [{ sent, at }] : [];
        });
        const whole = found.filter(({ at }) => at.missing.length === 0);
        const domain = normalizeDomain(activeOpts.domain ?? (lastPageHost || new URL(page.url()).hostname));
        const inputsFor = (used: string[]): Blueprint["inputs"] =>
          ({
            ...Object.fromEntries(used.map((name) => [name, { type: "string" as const, required: true, ...(isSafeRecordedDefaultValue(given[name]!) ? { default: given[name]! } : {}) }])),
            ...(example.length > 1 ? { limit: { type: "number" as const, required: false, default: 20 } } : {}),
          }) as Blueprint["inputs"];
        const make = (used: string[], hadAuth: boolean, host: string, ways: Pick<Blueprint, "tier1_http" | "tier2_dom">): Blueprint =>
          sanitizeBlueprint({
            id: `${domain}/${activeOpts.intent}`,
            domain,
            intent: activeOpts.intent,
            actionKind: "read",
            visibility: classifyRecordedVisibility({ explicitVisibility: activeOpts.visibility, hostname: host, hadAuthHeader: hadAuth }),
            orgId: activeOpts.orgId,
            description: `Reads ${facts.join(", ")} at ${host}`.slice(0, 300),
            version: 1,
            updatedAt: new Date().toISOString(),
            source: "learned",
            inputs: inputsFor(used),
            ...ways,
            outputContract: { minItems: 1, requiredFields: [facts[0]!], minFieldCoverage: 0.5 },
            telemetry: { runs: 0, tier1Hits: 0, tier2Fallbacks: 0, heals: 0, avgTier1Ms: 0, preferredMode: ways.tier1_http ? "direct" : "browser", directFailStreak: 0 },
          } as Parameters<typeof sanitizeBlueprint>[0]);
        const unused = (used: string[]) => Object.keys(given).filter((name) => !used.includes(name));
        const said = (bp: Blueprint, items: ExtractedItem[], used: string[], how: string, more: Partial<CompiledRecordingResult>, doubts?: Doubt[]): CompiledRecordingResult => ({
          ...base,
          ok: true,
          chainStepCount: 1,
          responseTypeUsed: "none",
          verifiedDirect: false,
          blueprint: bp,
          autoClassifiedVisibility: bp.visibility ?? "public",
          sampleItems: items.slice(0, 10),
          sampleParams: Object.fromEntries(used.filter((name) => isUsable(given[name]!)).map((name) => [name, given[name]!])),
          isConfirmed: true,
          ...(another && used.some((name) => another.given[name] !== undefined) ? { notTried: verifyOpts?.askLater ? "the site answers nothing for a while" : treatCookiesAsSessionAuth || observedAuthOnHtml ? "the page is behind a sign-in" : "the site lets only a browser in" } : {}),
          ...(used.length > 0 ? { rightFor: Object.fromEntries(used.map((name) => [name, given[name]!])) } : {}),
          summary: `Saved ${bp.id}: ${facts.join(", ")} ${how}.${unused(used).length > 0 ? ` What was given as ${unused(used).join(", ")} stands nowhere in the request, so it cannot be another one next time.` : ""}`,
          ...more,
          ...openOnes([...(more.unsure ?? inWords(doubts)), ...(isSaidByName(unused(used)) ? [`What was given as ${unused(used).join(", ")} has no place of its own in the request, so the answer would be the same for another one. When it holds a "/", give each part a name of its own.`] : [])]),
        });
        const openOnes = (unsure: string[]) => (unsure.length > 0 ? { unsure } : {});
        const isSaidByName = (names: string[]) => names.some((name) => name in (verifyOpts?.answersTo ?? {}));

        const first = recordedSteps.find((step) => step.action === "goto");
        const askedFor = first?.action === "goto" && URL.canParse(first.url) ? new URL(first.url) : null;
        /** The page as it is drawn, for the day when the direct way fails, or when there is none. */
        const inPage = drawnPage && !wrong ? look({ kind: "html", body: drawnPage, url: page.url() }) : null;
        const throughPage = (used: string[]): Blueprint["tier2_dom"] => {
          if (!inPage || inPage.missing.length > 0 || inPage.rules.responseType !== "html") return undefined;
          const recipe = attachParameterizedTier2Recipe({ actionKind: "read", inputs: inputsFor(used) } as Blueprint, Object.fromEntries(used.map((name) => [name, given[name]!])));
          const steps = recipe.tier2_dom?.steps ?? [{ action: "goto" as const, urlTemplate: withPlaces(recordedSteps.every((step) => step.action === "goto") && askedFor ? askedFor.href : page.url(), given).template, waitUntil: "domcontentloaded" as const }];
          // Each fact of one thing can be drawn at another moment, so each of them is waited for.
          const facts = [...new Set(Object.values(inPage.rules.fields).flatMap((rule) => (rule.selector && rule.selector !== "@self" && !rule.attr ? [rule.selector] : [])))];
          const shown = inPage.rules.itemSelector === "body" ? facts : [inPage.rules.itemSelector!];
          return { steps: [...steps.filter((step) => step.action !== "waitForSelector"), ...shown.slice(0, 8).map((selector, i) => ({ action: "waitForSelector" as const, selector, timeoutMs: i === 0 ? 8_000 : 3_000 }))], itemSelector: inPage.rules.itemSelector!, fields: inPage.rules.fields } as Blueprint["tier2_dom"];
        };

        let why = "";
        /** What was read for the other one, when that is not what its page says. */
        let notRight: { asked: string; names: string[]; read: ExtractedItem[] } | undefined;
        /**
         * Tried for the other one before it is saved, with every place that was right for the first. Null when no other one
         * was given.
         */
        const isEmptyValue = (value: unknown): boolean => value === null || value === undefined || String(value).trim() === "";
        const tryAnother = async (bp: Blueprint, at: FoundExample, way: "tier1_http" | "tier2_dom", all: string[], items: ExtractedItem[]): Promise<{ bp: Blueprint; items: ExtractedItem[]; more: Partial<CompiledRecordingResult> } | "not right" | null> => {
          const changed = another ? all.filter((name) => another.given[name] !== undefined && another.given[name] !== given[name]) : [];
          const ways = bp[way];
          if (all.length === 0 || !ways?.fields) return null;
          const isInBrowser = way === "tier2_dom";
          const saved = ways.fields;
          const withFields = (from: Blueprint, fields: typeof saved) => ({ ...from, [way]: { ...from[way], fields } }) as Blueprint;
          const withAll = withFields(bp, withOthers(saved, at.others));
          const values = Object.fromEntries(all.map((name) => [name, another?.given[name] ?? given[name]!]));
          const asked = JSON.stringify(Object.fromEntries(changed.map((name) => [name, values[name]])));
          const other = changed.length > 0 ? await verifyBlueprintLive(withAll, values, isInBrowser) : null;
          if (!other && isInBrowser) return null;
          if (other && !other.ok) return { bp, items, more: { unsure: [...inWords(at.doubts), `Asked for ${asked}, nothing came back: ${(other.error ?? "no entries").slice(0, 200)}`] } };
          // Asked for something that does not exist. What the site shows then is no answer to anything. A browser would wait long for it.
          const nobody = isInBrowser ? null : forNothing(bp, values, changed.length > 0 ? changed : undefined);
          const absent = nobody ? await verifyBlueprintLive(withAll, nobody as Record<string, string>).catch(() => null) : null;
          const nothing = absent?.ok ? absent.items : [];
          const { fields, wrong: notThere, open, alsoForNothing } = settle(saved, at.others, other?.items ?? items, { ...(changed.length > 0 && another ? { example: another.example, none: another.none } : { example }), nothing });
          if (notThere.length > 0 && other) {
            notRight = { asked, names: notThere, read: other.items.slice(0, 3).map((item) => Object.fromEntries(Object.entries(item).filter(([name]) => name in fields)) as ExtractedItem) };
            why = `for ${asked} it does not read what its page says about ${notThere.join(", ")}`;
            return "not right";
          }
          // What is empty for a thing that does not exist, and there for those that do, tells them apart in every later run.
          const isThere = (name: string) => !alsoForNothing.includes(name) && items.every((item) => !isEmptyValue(item[name])) && (other?.items ?? []).every((item) => !isEmptyValue(valueOf(item, name, saved, fields, at.others)));
          const tellsApart = nothing.length === 0 ? undefined : facts.find(isThere);
          const contract = tellsApart && !bp.outputContract.requiredFields.includes(tellsApart) ? { ...bp.outputContract, requiredFields: [tellsApart] } : bp.outputContract;
          const isElsewhere = Object.keys(fields).some((name) => fields[name] !== saved[name]);
          const isChanged = isElsewhere || contract !== bp.outputContract;
          // The place in the drawn page was chosen like the first one here, so it may be the wrong one as well.
          const { tier2_dom: drawn, ...rest } = withFields(bp, fields);
          const settled = isChanged ? sanitizeBlueprint({ ...rest, outputContract: contract, ...(drawn && (isInBrowser || !isElsewhere) ? { tier2_dom: drawn } : {}) } as Parameters<typeof sanitizeBlueprint>[0]) : bp;
          const now = isChanged ? await verifyBlueprintLive(settled, Object.fromEntries(all.map((name) => [name, given[name]!])), isInBrowser) : { ok: true, items };
          if (!now.ok || !stillHolds(now.items, example)) {
            why = "asked again, the site gave another answer";
            return "not right";
          }
          const plain = (from: ExtractedItem[]) => from.map((item) => Object.fromEntries(Object.keys(item).flatMap((name) => (name in fields || !name.startsWith("other_") ? [[name, valueOf(item, name, saved, fields, at.others)]] : []))) as ExtractedItem);
          // Read with the other places beside it, so each entry is what the settled ones give.
          const read = plain(other?.items ?? []);
          const unsure = [...inWords(at.doubts?.filter((doubt) => fields[doubt.fact] === saved[doubt.fact])), ...(other ? open.map(({ fact, either }) => `${fact}: the example fits two places. For ${asked} one says "${either[0]}" and the other "${either[1]}". The first one is taken now.`) : [])];
          let shownForNothing: string | undefined;
          if (nothing.length > 0 && !tellsApart) {
            const shown = JSON.stringify(Object.fromEntries(Object.entries(plain(nothing)[0]!).filter(([name]) => name in fields))).slice(0, 240);
            const askedFor = `Asked for ${JSON.stringify(nobody)}, which does not exist,`;
            const isSame = stillHolds(plain(nothing), example);
            const looksAtIt = Boolean(other && !stillHolds(read, example));
            if (isSame && !looksAtIt) unsure.push(`${askedFor} the site gives the same answer. Either it does not look at this value, or it shows this for whatever it does not find. Give another to tell them apart.`);
            else if (example.length === 1) unsure.push(`${askedFor} this reads ${shown}. So for a thing that is not there it would answer with something else. Say with where at a place that is empty then, such as the heading of the page itself.`);
            // A list has no place that is empty then: the site itself shows other entries. Whoever reads them has to know.
            else shownForNothing = `${askedFor} the site shows entries all the same, beginning with ${shown}. So look whether the entries belong to what was asked for.`;
          }
          const isWhole = facts.every((name) => another?.none?.includes(name) || another?.example?.every((entry) => entry[name] !== undefined));
          return { bp: settled, items: now.items, more: { ...(unsure.length > 0 ? { unsure } : {}), ...(shownForNothing ? { forNothing: shownForNothing } : {}), ...(other ? { another: { given: values, count: read.length, items: read.slice(0, 3), ...(isWhole ? { asItsPageSays: true } : {}) } } : {}) } };
        };
        /** A page can add a number of this visit to its address. The one that was asked for is the one to ask again. */
        const addressOf = (sent: Sent): string => {
          const at = new URL(sent.url);
          if (sent.method !== "GET" || !askedFor) return sent.url;
          if (sent.kind === "html" && askedFor.host === at.host && askedFor.pathname === at.pathname) return askedFor.href;
          // Sent on to another address, such as the one of today or of this visit. The one that was given leads there again. Only
          // the one with more of what was given in it is better, and after a press the page is another one.
          const isPage = sent.url.split("#")[0] === page.url().split("#")[0];
          const [here, asked] = [withPlaces(sent.url, given).used.length, withPlaces(askedFor.href, given).used.length];
          const isUnpressed = recordedSteps.every((step) => step.action === "goto");
          return isPage && (asked > here || (isUnpressed && asked === here)) ? askedFor.href : sent.url;
        };
        /** Something has to be given that nobody knows, such as the number of one visit. Then it cannot be asked again. */
        const lacks = (bp: Blueprint) => Object.entries(bp.inputs).flatMap(([name, input]) => (input.required && !(name in given) ? [name] : []));
        const looksLikeKey = (names: string[]) => `a part of its address looks like a key or the number of one visit, and that is never saved (${names.join(", ")}). When it is the name of something, give it a name in given as well, so that it is an input`;
        for (const { sent, at } of whole.slice(0, 5)) {
          const { template, used } = withPlaces(addressOf(sent), given);
          const body = sent.postData === undefined ? undefined : bodyWithPlaces(sent.postData, given);
          const all = [...new Set([...used, ...(body?.used ?? [])])];
          let bp: Blueprint;
          try {
            bp = make(all, sent.hadAuth, new URL(sent.url).hostname, {
              tier1_http: {
                method: sent.method,
                urlTemplate: template,
                headers: { accept: sent.kind === "json" ? "application/json" : "text/html,application/xhtml+xml", ...(body ? { "content-type": sent.contentType ?? "application/json" } : {}) },
                impersonate: "chrome",
                blockIndicators: [...DEFAULT_BLOCK_INDICATORS],
                ...(body ? { bodyTemplate: body.template } : {}),
                ...at.rules,
              },
              ...(throughPage(all) ? { tier2_dom: throughPage(all) } : {}),
            } as Pick<Blueprint, "tier1_http" | "tier2_dom">);
          } catch (err) {
            why = err instanceof Error ? err.message.slice(0, 160) : String(err).slice(0, 160);
            continue;
          }
          const scrubbed = scrubBlueprintCredentials(bp, secrets);
          bp = scrubbed.scrubbedCount > 0 ? sanitizeBlueprint({ ...scrubbed.blueprint, visibility: "private" }) : scrubbed.blueprint;
          if (lacks(bp).length > 0) {
            why = looksLikeKey(lacks(bp));
            continue;
          }
          const how = at.rules.responseType === "json" ? "from the data that the page asks for" : "from what the site sends for this address";
          // Behind a sign-in nothing is asked for a second time here. The first run after saving does that.
          if (verifyOpts?.askLater) return said(bp, at.items, all, `${how}. ${verifyOpts.askLater}`, { responseTypeUsed: at.rules.responseType }, at.doubts);
          if (treatCookiesAsSessionAuth || sent.hadAuth || verifyOpts?.skipLiveVerify) return said(bp, at.items, all, how, { responseTypeUsed: at.rules.responseType }, at.doubts);
          const again = await verifyBlueprintLive(bp, Object.fromEntries(all.map((name) => [name, given[name]!])));
          if (again.ok && stillHolds(again.items, example)) {
            const right = `${how}, read again in ${again.latencyMs} ms without a browser`;
            const more = { responseTypeUsed: at.rules.responseType, verifiedDirect: true };
            const tried = await tryAnother(bp, at, "tier1_http", all, again.items);
            if (tried === "not right") continue;
            return said(tried?.bp ?? bp, tried?.items ?? again.items, all, right, { ...more, ...(tried?.more ?? {}) }, tried?.more.unsure || tried?.more.another ? undefined : at.doubts);
          }
          // The site opened in this browser and refuses the same request without one. Each run goes in the way that worked.
          if (!again.ok && opts.door && sent.kind === "html" && REFUSED_RE.test(again.error ?? "")) {
            rememberDoor(bp.domain, opts.door, Date.now(), opts.isSlow === true);
            return said(bp, at.items, all, `${how}. ${bp.domain} ${/HTTP 5\d\d|time|did not answer/i.test(again.error ?? "") ? `did not answer the plain request (${/HTTP 5\d\d/i.exec(again.error ?? "")?.[0] ?? "no answer in time"})` : "refuses plain requests"}, so each run opens the page ${opts.door === "own" ? "in a tab of your own Chrome, signed in as you" : opts.door === "window" ? "in a window" : "in a hidden browser"}`, { responseTypeUsed: at.rules.responseType }, at.doubts);
          }
          why = again.ok ? "asked again, the site gave another answer" : (again.error ?? "asked again, the site gave no answer");
        }
        const { template: at, used } = withPlaces(page.url(), given);
        const steps = drawnPage && !opts.isStill && !notRight ? throughPage([...new Set([...used, ...fills.flatMap((step) => Object.keys(given).filter((name) => given[name] === step.value.trim()))])]) : undefined;
        if (steps && inPage) {
          const all = Object.keys(given).filter((name) => JSON.stringify(steps.steps).includes(`{{${name}}}`));
          const scrubbed = scrubBlueprintCredentials(make(all, observedAuthOnHtml, new URL(at.replace(/\{\{[^}]*\}\}/g, "x")).hostname, { tier2_dom: steps } as Pick<Blueprint, "tier1_http" | "tier2_dom">), secrets);
          if (lacks(scrubbed.blueprint).length === 0) {
            const bp = scrubbed.scrubbedCount > 0 ? sanitizeBlueprint({ ...scrubbed.blueprint, visibility: "private" }) : scrubbed.blueprint;
            const canTry = !treatCookiesAsSessionAuth && !observedAuthOnHtml && !verifyOpts?.skipLiveVerify && (opts.door === undefined || opts.door === "hidden");
            const tried = canTry ? await tryAnother(bp, inPage, "tier2_dom", all, inPage.items) : null;
            if (tried !== "not right") return said(tried?.bp ?? bp, tried?.items ?? inPage.items, all, "from the page as it is drawn, so each run opens it in a hidden browser", { responseTypeUsed: "html", ...(tried?.more ?? {}) }, tried?.more.unsure || tried?.more.another ? undefined : inPage.doubts);
          } else why = looksLikeKey(lacks(scrubbed.blueprint));
        }
        const most: FoundExample | null = [...found.map(({ at }) => at), ...(inPage ? [inPage] : [])].sort((a, b) => a.missing.length - b.missing.length || b.items.length - a.items.length)[0] ?? null;
        const valuesOf = (names: string[]) => names.map((name) => `${name} ("${example[0]![name]!.slice(0, 80)}")`).join(", ");
        return {
          ...base,
          ok: false,
          chainStepCount: 0,
          responseTypeUsed: "none",
          verifiedDirect: false,
          sampleItems: [],
          pageShows: await wordsOf(page, lastPageHost),
          source: sourceAround(
            example,
            [...answers.map((sent) => ({ ...sent, name: sent.kind === "json" ? "data that the page asked for" : "what the site sends" })), ...(drawnPage ? [{ name: "the page as it is drawn", kind: "html" as const, body: drawnPage, url: page.url() }] : [])],
            facts,
          ),
          ...(notRight ? { gave: notRight.read } : where && most && "got" in most ? { gave: (most as ReadWhere).got } : {}),
          summary: wrong
            ? `Nothing was saved: ${wrong}.`
            : notRight
              ? `Nothing was saved. The first example is right. For ${notRight.asked}, no place that fits the first one says what the other example says about ${notRight.names.join(", ")}.`
            : where && (!most || most.missing.length > 0)
              ? `Nothing was saved. ${most ? `What stands there for ${most.missing.join(", ")} is not what the example says${(most as ReadWhere).empty?.length ? ` (${(most as ReadWhere).empty.join("; ").slice(0, 500)})` : ""}` : "Nothing stands at these places"}.`
              : most && most.missing.length > 0
              ? `Nothing was saved. Found ${facts.filter((name) => !most.missing.includes(name)).join(", ")}. Not found beside it: ${valuesOf(most.missing)}. When source shows it, say with where at which place. Otherwise leave it out.`
              : most
                ? `Nothing was saved. The answer is there, and cannot be asked for again: ${why}`
                : `Nothing was saved. ${valuesOf(facts)} does not stand together in anything that the site sent.`,
        };
      };

      const desiredKind: "read" | "write" | undefined =
        activeOpts.actionKind ??
        // A page counts its visitors with requests that look like writes. Who asks for a list means the list.
        (isWriteIntentName(activeOpts.intent) ? "write" : asksForList(activeOpts.intent) ? "read" : undefined);
      const example = desiredKind === "write" ? null : tidyExample(verifyOpts?.example);
      if (example) return fromExample(example);
      let visitedPageHost = lastPageHost;
      if (!visitedPageHost) {
        try {
          const pu = new URL(page.url());
          if (pu.hostname) visitedPageHost = normalizeDomain(pu.hostname);
        } catch {
          // page may already be closed
        }
      }
      const targetRootDomains = new Set<string>(
        [
          activeOpts.domain ? rootSiteDomain(activeOpts.domain) : "",
          visitedPageHost && visitedPageHost !== "blank" ? rootSiteDomain(visitedPageHost) : "",
        ].filter(Boolean),
      );

      const tryLlmSynthesizerFallback = async (
        fallbackVis: "public" | "private",
      ): Promise<CompiledRecordingResult | null> => {
        // Explicit allowLlmAssist: false overrides env var
        const allowLlm =
          verifyOpts?.allowLlmAssist !== undefined
            ? verifyOpts.allowLlmAssist
            : process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true";
        // A recording with a password in it stays on this computer.
        if (!allowLlm || secrets.size > 0) return null;
        const resolvedDomain = normalizeDomain(
          activeOpts.domain ??
            (visitedPageHost && visitedPageHost !== "blank"
              ? visitedPageHost
              : htmlPages[htmlPages.length - 1]?.url
                ? new URL(htmlPages[htmlPages.length - 1]!.url).hostname
                : exchanges[exchanges.length - 1]?.url
                  ? new URL(exchanges[exchanges.length - 1]!.url).hostname
                  : ""),
        );
        if (!resolvedDomain) return null;
        const finalUrl =
          htmlPages[htmlPages.length - 1]?.url ??
          exchanges[exchanges.length - 1]?.url ??
          (() => {
            try {
              return page.url();
            } catch {
              return `https://${resolvedDomain}/`;
            }
          })();
        const anyAuth =
          observedAuthOnHtml ||
          exchanges.some((e) => Boolean(e.hadAuthHeader));
        const llmRes = await synthesizeBlueprintWithLlm({
          domain: resolvedDomain,
          intent: activeOpts.intent,
          actionKind: desiredKind ?? "read",
          visibility: anyAuth || activeOpts.visibility === "private" ? "private" : fallbackVis,
          orgId: activeOpts.orgId,
          finalUrl,
          exchanges,
          htmlPages,
          actionSummary: buildActionSummaryLines(),
          typedInputs,
          sampleQuery: activeOpts.sampleQuery,
          requiredFields: verifyOpts?.requiredFields,
          allowLlmAssist: true,
          skipLiveVerify: verifyOpts?.skipLiveVerify,
          isAuthenticatedSession: anyAuth,
          llmCall: verifyOpts?.llmCall,
        });
        if (!llmRes.ok || !llmRes.blueprint) {
          // Preserve NO_LLM_KEY / OFFLINE_BLOCKED skip summary instead of swallowing silently
          if (llmRes.skipped && llmRes.reason === "LLM_DISABLED") return null;
          return {
            ok: false,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount: 0,
            responseTypeUsed: "none",
            autoClassifiedVisibility: anyAuth ? "private" : fallbackVis,
            preFlightDetected: Boolean(detectedCsrfStep),
            twoQueryDiffUsed: false,
            verifiedDirect: false,
            llmTokensUsed: llmRes.llmTokensUsed,
            sampleItems: [],
            summary: llmRes.summary,
          };
        }
        const withRecipeRaw = attachParameterizedTier2Recipe(
          llmRes.blueprint,
          activeOpts.sampleQuery
            ? { query: activeOpts.sampleQuery }
            : typedInputs[0]
              ? { query: typedInputs[0] }
              : undefined,
        );
        const withRecipeScrubbed = scrubBlueprintCredentials(withRecipeRaw, secrets);
        const withRecipe = sanitizeBlueprint({
          ...withRecipeScrubbed.blueprint,
          visibility: withRecipeScrubbed.scrubbedCount > 0 ? "private" : withRecipeRaw.visibility,
        });
        // Enforce write-action isolation on the LLM fallback identically to deterministic compilers:
        // NEVER accept a GET or replay-safe read-only blueprint for a write intent.
        if (desiredKind === "write") {
          const llmT1 = withRecipe.tier1_http;
          const isReadOnlyLlm =
            !llmT1 ||
            llmT1.method === "GET" ||
            isReplaySafeHttpRequest({
              method: llmT1.method,
              actionKind: "read",
              urlTemplate: llmT1.urlTemplate,
              queryParams: llmT1.queryParams,
              bodyTemplate: llmT1.bodyTemplate,
            });
          if (isReadOnlyLlm) {
            return {
              ok: false,
              capturedExchanges: exchanges.length,
              capturedHtmlPages: htmlPages.length,
              chainStepCount: 0,
              responseTypeUsed: "none",
              autoClassifiedVisibility: withRecipe.visibility ?? fallbackVis,
              preFlightDetected: Boolean(detectedCsrfStep),
              twoQueryDiffUsed: false,
              verifiedDirect: false,
              llmTokensUsed: llmRes.llmTokensUsed,
              sampleItems: [],
              summary: "Rejected read-only/GET blueprint synthesized for write intent.",
            };
          }
          const llmNegAck = detectNegativeWriteAck(llmRes.items);
          if (llmNegAck) {
            return {
              ok: false,
              capturedExchanges: exchanges.length,
              capturedHtmlPages: htmlPages.length,
              chainStepCount: 0,
              responseTypeUsed: "none",
              autoClassifiedVisibility: withRecipe.visibility ?? fallbackVis,
              preFlightDetected: Boolean(detectedCsrfStep),
              twoQueryDiffUsed: false,
              verifiedDirect: false,
              llmTokensUsed: llmRes.llmTokensUsed,
              sampleItems: [],
              summary: `Rejected write blueprint from LLM fallback: ${llmNegAck}.`,
            };
          }
        }
        const rt = withRecipe.tier1_http?.responseType ?? "none";
        return {
          ok: true,
          blueprint: withRecipe,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: (withRecipe.tier1_http?.preFlight?.length ?? 0) + 1,
          responseTypeUsed: rt,
          autoClassifiedVisibility: withRecipe.visibility ?? fallbackVis,
          preFlightDetected: Boolean(withRecipe.tier1_http?.preFlight?.length),
          twoQueryDiffUsed: false,
          verifiedDirect: llmRes.verifiedDirect,
          llmTokensUsed: llmRes.llmTokensUsed,
          sampleItems: llmRes.items,
          summary: llmRes.summary,
        };
      };

      const tryHtmlAutoCompile = async (htmlCompileOpts?: {
        allowPageOverview?: boolean;
        onlyPageOverview?: boolean;
        filterGroupKey?: string;
        onScreen?: ScreenList;
      }): Promise<CompiledRecordingResult | null> => {
        const candidateHtmlPages = htmlCompileOpts?.filterGroupKey
          ? htmlPages.filter((p) => {
              try {
                const u = new URL(p.url);
                const method = p.method ?? "GET";
                const isMutHtml =
                  method !== "GET" &&
                  !isStrictReadOnlyLookupPost({
                    method,
                    status: p.status,
                    url: p.url,
                    bodyTemplate: p.postData,
                  });
                const gk = makeOperationGroupKey(
                  u.origin.toLowerCase(),
                  method,
                  p.pathname,
                  p.postData,
                  isMutHtml,
                ).groupKey;
                return gk === htmlCompileOpts.filterGroupKey;
              } catch {
                return false;
              }
            })
          : desiredKind === "write" ? htmlPages : htmlPages.filter((p) => !p.isAfterRedirect);
        // The page of the form is needed too: it says what was there before, and it hands out what is sent along.
        if (htmlCompileOpts?.filterGroupKey) candidateHtmlPages.unshift(...htmlPages.filter((p) => (p.method ?? "GET") === "GET"));
        if (candidateHtmlPages.every((p) => (p.method ?? "GET") === "GET") && htmlCompileOpts?.filterGroupKey) return null;
        if (candidateHtmlPages.length === 0) return null;
        const firstHost = new URL(candidateHtmlPages[candidateHtmlPages.length - 1].url).hostname;
        const vis = classifyRecordedVisibility({
          explicitVisibility: activeOpts.visibility,
          hostname: activeOpts.domain ?? (visitedPageHost || firstHost),
          hadAuthHeader: observedAuthOnHtml,
        });
        let inferred: ReturnType<typeof inferHtmlBlueprintFromPages> = null;
        try {
          inferred = inferHtmlBlueprintFromPages(candidateHtmlPages, {
            intent: activeOpts.intent,
            domain: activeOpts.domain ?? (visitedPageHost && visitedPageHost !== "blank" ? visitedPageHost : undefined),
            visibility: vis,
            orgId: activeOpts.orgId,
            actionKind: desiredKind,
            sampleQuery: activeOpts.sampleQuery,
            typedInputs,
            enteredValues,
            secrets,
            allowPageOverview: htmlCompileOpts?.allowPageOverview,
            onlyPageOverview: htmlCompileOpts?.onlyPageOverview,
            ...(htmlCompileOpts?.onScreen
              ? { onScreen: (p) => findOnScreen({ body: p.html, json: false }, htmlCompileOpts.onScreen!, p.url) }
              : {}),
          });
        } catch (err) {
          return {
            ok: false,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount: 0,
            responseTypeUsed: "none",
            autoClassifiedVisibility: vis,
            preFlightDetected: Boolean(detectedCsrfStep),
            twoQueryDiffUsed: false,
            verifiedDirect: false,
            llmTokensUsed: 0,
            sampleItems: [],
            summary: `HTML inference exceeded blueprint schema bounds: ${err instanceof Error ? err.message.slice(0, 140) : String(err).slice(0, 140)}`,
          };
        }
        if (!inferred) return null;
        const htmlWithRecipe = attachParameterizedTier2Recipe(
          inferred.blueprint,
          inferred.runtimeVerifyParams,
        );
        const scrubbedHtml = scrubBlueprintCredentials(htmlWithRecipe, secrets);
        const requestedHtmlReq = (verifyOpts?.requiredFields ?? []).filter(Boolean);
        if (
          requestedHtmlReq.length > 0 &&
          requestedHtmlReq.some((rf) => !(rf in (scrubbedHtml.blueprint.tier1_http?.fields ?? {})))
        ) {
          return null;
        }
        let cleanHtmlBp: Blueprint;
        try {
          cleanHtmlBp = sanitizeBlueprint({
            ...scrubbedHtml.blueprint,
            visibility: scrubbedHtml.scrubbedCount > 0 ? "private" : vis,
            ...(requestedHtmlReq.length > 0
              ? {
                  outputContract: {
                    ...scrubbedHtml.blueprint.outputContract,
                    requiredFields: Array.from(
                      new Set([...scrubbedHtml.blueprint.outputContract.requiredFields, ...requestedHtmlReq]),
                    ),
                  },
                }
              : {}),
          });
        } catch (err) {
          return {
            ok: false,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount: 0,
            responseTypeUsed: "none",
            autoClassifiedVisibility: vis,
            preFlightDetected: Boolean(detectedCsrfStep),
            twoQueryDiffUsed: false,
            verifiedDirect: false,
            llmTokensUsed: 0,
            sampleItems: [],
            summary: `HTML blueprint exceeded schema bounds: ${err instanceof Error ? err.message.slice(0, 140) : String(err).slice(0, 140)}`,
          };
        }
        // Unified replay safety on HTML path too: NEVER live-replay write, unsafe POST, PCI-bearing, or authenticated HTML captures
        // even when skipLiveVerify=false! Always inspect the EXACT capture selected by inferHtmlBlueprintFromPages!
        const selectedHtmlPage =
          inferred.selectedPage ??
          [...htmlPages].reverse().find((p) => (p.method ?? "GET") === cleanHtmlBp.tier1_http?.method) ??
          htmlPages[htmlPages.length - 1];
        const htmlReplaySafe = isReplaySafeHttpRequest({
          method: cleanHtmlBp.tier1_http?.method,
          actionKind: cleanHtmlBp.actionKind,
          urlTemplate: cleanHtmlBp.tier1_http?.urlTemplate,
          queryParams: cleanHtmlBp.tier1_http?.queryParams,
          bodyTemplate: cleanHtmlBp.tier1_http?.bodyTemplate,
        });
        const capturedHtmlReplaySafe = selectedHtmlPage
          ? isReplaySafeHttpRequest({
              method: selectedHtmlPage.method ?? "GET",
              actionKind: cleanHtmlBp.actionKind,
              urlTemplate: selectedHtmlPage.url,
              bodyTemplate: selectedHtmlPage.postData,
            })
          : true;
        const capturedHtmlHadPci = Boolean(selectedHtmlPage?.hadPci);
        const htmlEffectiveWrite = isEffectiveWriteBlueprint(
          cleanHtmlBp,
          inferred.runtimeVerifyParams,
        );
        // In fresh unauthenticated ephemeral sessions (`!treatCookiesAsSessionAuth`), background subresource
        // API-key headers (e.g. third-party widgets) must NOT skip live verification of a public GET HTML page.
        const htmlAuthRequiresSkip =
          observedAuthOnHtml ||
          (treatCookiesAsSessionAuth && observedPreExistingAuthHeaderOrCookie);
        const shouldSkipHtmlReplay =
          verifyOpts?.skipLiveVerify === true ||
          cleanHtmlBp.actionKind === "write" ||
          htmlEffectiveWrite ||
          !htmlReplaySafe ||
          !capturedHtmlReplaySafe ||
          capturedHtmlHadPci ||
          htmlAuthRequiresSkip;
        const latestPage = selectedHtmlPage ?? htmlPages[htmlPages.length - 1]!;
        const t1 = cleanHtmlBp.tier1_http!;
        // Never allow a write intent to compile from a passive GET HTML page without a captured write submission
        if (desiredKind === "write" && t1.method === "GET") {
          return null;
        }
        const readFrom = (html: string): ExtractedItem[] =>
          t1.responseType === "nextdata"
            ? extractFromNextData(
                html,
                t1.itemsPath,
                t1.fields,
                latestPage.url,
                10,
                t1.dedupeBy,
                { embeddedSource: t1.embeddedSource, isExactPath: t1.isExactPath },
              )
            : t1.responseType === "jsonld"
              ? extractFromJsonLd(
                  html,
                  t1.jsonLdType,
                  t1.itemsPath,
                  t1.fields,
                  latestPage.url,
                  10,
                  t1.dedupeBy,
                )
              : t1.responseType === "html" && t1.itemSelector
                ? extractFromHtml(
                    html,
                    t1.itemSelector,
                    t1.fallbackItemSelectors,
                    t1.fields,
                    latestPage.url,
                    10,
                    t1.dedupeBy,
                    { editorialFilter: t1.editorialFilter, pageUrl: latestPage.url },
                  )
                : [];
        const coldHtmlItems = readFrom(latestPage.html);
        if (shouldSkipHtmlReplay) {
          const capturedCheck = verifyOutput(coldHtmlItems, cleanHtmlBp.outputContract, 10);
          const negWriteAck =
            cleanHtmlBp.actionKind === "write" ? detectNegativeWriteAck(coldHtmlItems) : null;
          if (!capturedCheck.valid || coldHtmlItems.length === 0 || negWriteAck) {
            return null;
          }
          const capturedItems = coldHtmlItems.slice(0, 5);
          return {
            ok: true,
            blueprint: cleanHtmlBp,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount: 1,
            responseTypeUsed: inferred.responseType,
            autoClassifiedVisibility: cleanHtmlBp.visibility ?? vis,
            preFlightDetected: Boolean(detectedCsrfStep),
            twoQueryDiffUsed: inferred.twoUrlDiffUsed,
            verifiedDirect: false,
            llmTokensUsed: 0,
            sampleItems: capturedItems,
            ...(inferred.runtimeVerifyParams ? { sampleParams: inferred.runtimeVerifyParams } : {}),
            summary: `Compiled ${cleanHtmlBp.actionKind} HTML schema ${cleanHtmlBp.id} via ${inferred.selectorSummary} (verified from live session without duplicate replay, visibility=${cleanHtmlBp.visibility ?? vis}).`,
          };
        }
        const vr = await verifyBlueprintLive(cleanHtmlBp, inferred.runtimeVerifyParams);
        // The site opened in this browser and refuses the same request without one. The way to read it is right all the
        // same, so it is kept, and each run goes in the way that worked here.
        if (!vr.ok && opts.door && seen && (opts.door === "own" || cleanHtmlBp.visibility !== "private") && REFUSED_RE.test(vr.error ?? "")) {
          const shownPage = await page.content().catch(() => "");
          const isRight = (items: ExtractedItem[]) => verifyOutput(items, cleanHtmlBp.outputContract, 10).valid && isOnScreen(items, seen);
          let items = readFrom(shownPage);
          const { itemSelector, fallbackItemSelectors } = t1;
          const place = itemSelector ? withinItsPlace(shownPage, itemSelector, seen) : itemSelector;
          if (place !== itemSelector) {
            Object.assign(t1, { itemSelector: place, fallbackItemSelectors: undefined });
            const inPlace = readFrom(shownPage);
            if (isRight(inPlace)) {
              items = inPlace;
              // The way over the page reads the same list.
              const t2 = cleanHtmlBp.tier2_dom;
              if (t2 && place && t2.itemSelector === itemSelector) {
                t2.itemSelector = place;
                for (const step of t2.steps) if (step.action === "waitForSelector" && step.selector === itemSelector) step.selector = place;
              }
            }
            else Object.assign(t1, { itemSelector, fallbackItemSelectors });
          }
          // The first link of a row can be the series and not the book. What the screen calls it decides.
          const drawnRules = await readDrawn();
          if (drawnRules) {
            const before = { itemSelector: t1.itemSelector, fallbackItemSelectors: t1.fallbackItemSelectors, fields: t1.fields };
            Object.assign(t1, { itemSelector: drawnRules.itemSelector, fallbackItemSelectors: undefined, fields: drawnRules.fields });
            const asDrawn = readFrom(shownPage);
            if (isRight(asDrawn) && (!isRight(items) || rowsFound(asDrawn, seen) > rowsFound(items, seen))) items = asDrawn;
            else {
              Object.assign(t1, before);
              // Both read the same today. Where the site itself names the place of the title, that name also holds on a
              // day with other rows, and "the first link in it" may not.
              const { title, url } = drawnRules.fields;
              if (isNamedBySite(title?.selector) && (isNamedBySite(url?.selector) || url?.selector === `${title!.selector} a`) && t1.fields.title && t1.fields.url) {
                t1.fields = { ...t1.fields, title: title!, url: url! };
                const asNamed = readFrom(shownPage);
                if (isRight(asNamed) && rowsFound(asNamed, seen) >= rowsFound(items, seen)) items = asNamed;
                else t1.fields = before.fields;
              }
            }
          }
          if (isRight(items)) {
            rememberDoor(cleanHtmlBp.domain, opts.door, Date.now(), isLongPage);
            return {
              ok: true,
              blueprint: cleanHtmlBp,
              capturedExchanges: exchanges.length,
              capturedHtmlPages: htmlPages.length,
              chainStepCount: 1,
              responseTypeUsed: inferred.responseType,
              autoClassifiedVisibility: cleanHtmlBp.visibility ?? vis,
              preFlightDetected: false,
              twoQueryDiffUsed: inferred.twoUrlDiffUsed,
              verifiedDirect: false,
              llmTokensUsed: 0,
              sampleItems: items.slice(0, 10),
              ...(inferred.runtimeVerifyParams ? { sampleParams: inferred.runtimeVerifyParams } : {}),
              summary: `Compiled ${cleanHtmlBp.id} from the list on the page. ${cleanHtmlBp.domain} refuses plain requests, so each run opens the page in ${opts.door === "own" ? "a tab of your own Chrome, signed in as you" : opts.door === "window" ? "a browser window" : "a browser without a window"}.`,
            };
          }
        }
        // Strip all-null optional fields (e.g. JS-only `links` on Tier F page-overview) so Warm output has zero dead null keys
        let finalVerifiedBp = cleanHtmlBp;
        let finalVerifiedItems = vr.items;
        if (vr.ok && t1.responseType === "html" && t1.itemSelector === "html" && vr.items.length > 0) {
          const deadOptionalKeys = Object.keys(t1.fields).filter(
            (k) =>
              k !== "title" &&
              k !== "summary" &&
              vr.items.every((it) => it[k] === null || it[k] === undefined || String(it[k]).trim() === ""),
          );
          if (deadOptionalKeys.length > 0) {
            const prunedFields: Record<string, (typeof t1.fields)[string]> = {};
            for (const [k, v] of Object.entries(t1.fields)) {
              if (!deadOptionalKeys.includes(k)) prunedFields[k] = v;
            }
            finalVerifiedBp = sanitizeBlueprint({
              ...cleanHtmlBp,
              tier1_http: { ...t1, fields: prunedFields },
            });
            finalVerifiedItems = vr.items.map((it) => {
              const copy = { ...it };
              for (const dk of deadOptionalKeys) delete copy[dk];
              return copy;
            });
          }
        }
        // Enforce Cold-vs-Warm parity: reject HTML blueprints that extracted >= 3 items in rendered DOM
        // but collapse to a thin 1-item stub in Warm direct HTTP (e.g. SPA modal headings -> 1 footer blurb).
        if (
          vr.ok &&
          t1.responseType === "html" &&
          t1.itemSelector !== "html" &&
          coldHtmlItems.length >= 3 &&
          vr.items.length < Math.max(2, Math.floor(coldHtmlItems.length * 0.35))
        ) {
          return {
            ok: false,
            blueprint: cleanHtmlBp,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount: 1,
            responseTypeUsed: inferred.responseType,
            autoClassifiedVisibility: cleanHtmlBp.visibility ?? vis,
            preFlightDetected: Boolean(detectedCsrfStep),
            twoQueryDiffUsed: inferred.twoUrlDiffUsed,
            verifiedDirect: false,
            llmTokensUsed: 0,
            sampleItems: [],
            summary: `HTML blueprint ${cleanHtmlBp.id} collapsed from ${coldHtmlItems.length} rendered items to ${vr.items.length} in direct HTTP; rejecting low-parity selector.`,
          };
        }
        return {
          ok: vr.ok,
          blueprint: finalVerifiedBp,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 1,
          responseTypeUsed: inferred.responseType,
          autoClassifiedVisibility: finalVerifiedBp.visibility ?? vis,
          preFlightDetected: Boolean(detectedCsrfStep),
          twoQueryDiffUsed: inferred.twoUrlDiffUsed,
          verifiedDirect: verifyOpts?.skipLiveVerify ? false : vr.ok,
          llmTokensUsed: 0,
          sampleItems: finalVerifiedItems,
          summary: vr.ok
            ? `Compiled & verified ${finalVerifiedBp.id} via ${inferred.selectorSummary} in ${vr.latencyMs}ms direct HTTP (${finalVerifiedItems.length} items, diff=${inferred.twoUrlDiffUsed}, visibility=${finalVerifiedBp.visibility ?? vis}).`
            : `Compiled HTML blueprint ${cleanHtmlBp.id} (${inferred.selectorSummary}) but direct replay verification failed: ${vr.error}`,
        };
      };

      const tryHtmlWithOverviewFallback = async (): Promise<CompiledRecordingResult | null> => {
        const regular = await tryHtmlAutoCompile({ allowPageOverview: false });
        if (regular && regular.ok) return regular;
        // NEVER compile a Tier F GET page overview as a write action
        if (desiredKind === "write") return regular;
        const overview = await tryHtmlAutoCompile({ allowPageOverview: true, onlyPageOverview: true });
        if (overview && overview.ok) return overview;
        return regular ?? overview;
      };

      // Reconcile ALL recorded mutating attempts (JSON, HTML, HTTP 4xx/5xx, 204, dropped >600KB) in ONE
      // sequence-aware ledger BEFORE JSON/HTML scoring so failed/HTML/competing writes NEVER substitute
      // an earlier draft or get outscored by an earlier GET.
      const INTENT_STOP_WORDS = new Set([
        "api", "get", "set", "run", "put", "post", "patch", "delete", "write", "read",
        "action", "form", "data", "item", "items", "record", "entry", "entries",
        "create", "update", "submit", "send", "do", "new", "add", "make", "my", "the", "to",
      ]);
      const intentTokens = activeOpts.intent
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((t) => t.length >= 3 && !INTENT_STOP_WORDS.has(t));
      const leadingIntentToken = intentTokens[0] ?? "";
      const countIntentPathMatches = (pathname: string, opDiscriminator?: string): number => {
        if (intentTokens.length === 0) return 0;
        const combined = opDiscriminator ? `${pathname}/${opDiscriminator}` : pathname;
        const lowerCombined = combined.toLowerCase();
        const pathWords = new Set(lowerCombined.split(/[^a-z0-9]+/).filter(Boolean));
        let score = 0;
        for (const tok of intentTokens) {
          if (pathWords.has(tok) || lowerCombined.includes(tok)) {
            // Leading operation verb (e.g. `publish` in `publish_product`) breaks ties against
            // resource collection nouns (`/api/products`) cleanly.
            score += tok === leadingIntentToken ? 3 : 2;
          }
        }
        return score;
      };
      const failWriteCompilation = (summary: string): CompiledRecordingResult => ({
        ok: false,
        capturedExchanges: exchanges.length,
        capturedHtmlPages: htmlPages.length,
        chainStepCount: 0,
        responseTypeUsed: "none",
        autoClassifiedVisibility: activeOpts.visibility ?? "public",
        preFlightDetected: Boolean(detectedCsrfStep),
        twoQueryDiffUsed: false,
        verifiedDirect: false,
        llmTokensUsed: 0,
        sampleItems: [],
        summary,
      });

      type UnifiedMutatingGroup = {
        groupKey: string;
        pathname: string;
        opDiscriminator?: string;
        maxSeq: number;
        latestOutcome: MutatingAttemptRecord["outcome"];
        latestReason?: string;
        intentMatchCount: number;
      };
      const mutatingGroups = new Map<string, UnifiedMutatingGroup>();
      // One press can send several things: what was asked for, and beside it an event, a token, a discount, a chat.
      // Each of these questions is only asked while more than one is left, and only counts when it leaves one.
      const siteOf = (url: string) => (URL.canParse(url) ? getRegistrableDomain(new URL(url).hostname) ?? new URL(url).hostname : "");
      // The page can have gone on to another site since.
      const ownSite = siteOf(lastPageOrigin || page.url());
      // What a page sent by itself before anything was pressed is not what was done on it, also when it sends it again.
      const byItself = new Set(firstActAt > 0 ? recordedMutatingAttempts.filter((att) => att.timestamp < firstActAt).map((att) => att.groupKey) : []);
      const wishes = intentTokens.map((token) => (/^(?:cart|bag|basket|trolley)$/.test(token) ? "cart|bag|basket|trolley" : token.replace(/[^a-z0-9]/g, ""))).filter(Boolean);
      const isNamed = wishes.length > 0 ? new RegExp(wishes.join("|"), "i") : null;
      let attempts = recordedMutatingAttempts;
      for (const isIt of [
        (att: MutatingAttemptRecord) => !byItself.has(att.groupKey),
        (att: MutatingAttemptRecord) => isNamed?.test(`${new URL(att.url).hostname}${att.pathname} ${att.opDiscriminator ?? ""}`) ?? false,
        (att: MutatingAttemptRecord) => !/(?:event|token|discount|recommend|reward|consent|session|chat|survey|review|experiment|price)s?(?:\/|$|[A-Z_-])/i.test(att.pathname) && !/\/(?:get|list|search|query)(?:\/|$)/i.test(att.pathname),
        (att: MutatingAttemptRecord) => att.isAboutPage === true,
        (att: MutatingAttemptRecord) => siteOf(att.url) === ownSite,
      ]) {
        if (new Set(attempts.map((att) => att.groupKey)).size < 2) break;
        const left = attempts.filter(isIt);
        if (left.length > 0) attempts = left;
      }
      for (const att of attempts) {
        const gk = att.groupKey;
        const prev = mutatingGroups.get(gk);
        if (!prev || att.seq >= prev.maxSeq) {
          mutatingGroups.set(gk, {
            groupKey: gk,
            pathname: att.pathname,
            ...(att.opDiscriminator ? { opDiscriminator: att.opDiscriminator } : {}),
            maxSeq: att.seq,
            latestOutcome: att.outcome,
            latestReason: att.reason,
            intentMatchCount: countIntentPathMatches(att.pathname, att.opDiscriminator),
          });
        }
      }

      let restrictedWriteGroupKey: string | null = null;
      let selectedWriteGroupLabel: string | null = null;
      if (desiredKind === "write" || (desiredKind === undefined && mutatingGroups.size > 0)) {
        const groups = Array.from(mutatingGroups.values());
        const maxIntentHits = groups.reduce((m, g) => Math.max(m, g.intentMatchCount), 0);
        const topIntentGroups =
          maxIntentHits > 0 ? groups.filter((g) => g.intentMatchCount === maxIntentHits) : [];
        let selectedWriteGroup: UnifiedMutatingGroup | null = null;
        if (topIntentGroups.length === 1) {
          selectedWriteGroup = topIntentGroups[0]!;
        } else if (groups.length >= 2) {
          // Reject unresolved competing distinct mutating operations (even if one has a richer response)
          return failWriteCompilation(
            `Ambiguous multi-write session: multiple distinct mutating operations (${groups.map((g) => (g.opDiscriminator ? `${g.pathname}#${g.opDiscriminator}` : g.pathname)).join(", ")}) were recorded without a uniquely matching intent. If the page has not saved the change yet, do what saves it, such as pressing its button or leaving the field, and finish again.`,
          );
        } else if (groups.length === 1) {
          selectedWriteGroup = groups[0]!;
        }

        if (selectedWriteGroup) {
          selectedWriteGroupLabel = selectedWriteGroup.opDiscriminator
            ? `${selectedWriteGroup.pathname}#${selectedWriteGroup.opDiscriminator}`
            : selectedWriteGroup.pathname;
          if (selectedWriteGroup.latestOutcome === "html_ok") {
            const htmlWriteRes = await tryHtmlAutoCompile({
              allowPageOverview: false,
              filterGroupKey: selectedWriteGroup.groupKey,
            });
            if (htmlWriteRes && htmlWriteRes.ok) {
              return htmlWriteRes;
            }
            return failWriteCompilation(
              htmlWriteRes?.summary ??
                `Primary HTML write operation (${selectedWriteGroupLabel}) could not be compiled; refused to substitute another endpoint.`,
            );
          }
          if (selectedWriteGroup.latestOutcome !== "json_ok") {
            return failWriteCompilation(
              `Primary write operation (${selectedWriteGroupLabel}) failed or was not retained (${selectedWriteGroup.latestReason ?? selectedWriteGroup.latestOutcome}); refused to substitute another endpoint.`,
            );
          }
          restrictedWriteGroupKey = selectedWriteGroup.groupKey;
        }
      }

      /** Results can start with a row of paid places that is a list of its own and comes from nowhere. */
      async function firstReadable(all: ScreenList[]): Promise<ScreenList | undefined> {
        const main = all[0];
        const hasLinks = (l: ScreenList) => l.rows.filter((r) => r.url).length >= l.rows.length * 0.6;
        const others = all.slice(1).filter((l) => main && l.label === main.label && l.total >= main.total && hasLinks(l));
        if (!main || others.length === 0) return main;
        const html = await drawnHtml(page).catch(() => "");
        const isRead = (l: ScreenList) =>
          (html !== "" && findOnScreen({ body: html, json: false }, l, page.url()) !== null) ||
          exchanges.some((ex) => ex.method === "GET" && findOnScreen({ body: JSON.stringify(ex.responseJson), json: true }, l, page.url()) !== null);
        return isRead(main) ? main : (others.find(isRead) ?? main);
      }

      // What the person sees decides which list this is. Only a page that is still open can be asked.
      const wantsList = desiredKind === "write" || restrictedWriteGroupKey ? false : asksForList(activeOpts.intent);
      let isLongPage = opts.isSlow === true;
      let lists = wantsList === false || (verifyOpts?.requiredFields ?? []).length > 0 ? null : await readScreenLists(page, activeOpts.intent, lastPageHost);
      // A page that asks whether a person is there has links at its foot, and nothing of the site.
      if (lists && (await (await import("../engine/live-login-capture.js")).isHeldBack(page))) {
        return {
          ok: false,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: activeOpts.visibility ?? "public",
          preFlightDetected: Boolean(detectedCsrfStep),
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          failureKind: "bot_blocked",
          sampleItems: [],
          summary: "The site asks whether a person is there and shows none of its content, so nothing was saved.",
        };
      }
      if (opts.door && wantsList && lists && (lists[0]?.rows.length ?? 0) < 5) {
        // Nobody has scrolled here yet.
        await lookThrough(page);
        const more = await readScreenLists(page, activeOpts.intent, lastPageHost);
        if (more && (more[0]?.rows.length ?? 0) > (lists[0]?.rows.length ?? 0)) (lists = more), (isLongPage = true);
      }
      const seen: ScreenList | undefined = lists ? await firstReadable(lists) : undefined;
      shownNow = { pageShows: await wordsOf(page, lastPageHost) };
      const pageWords = wantsList && lists && !seen ? await readPageWords(page) : null;
      /** An answer that does not hold the list on the screen is something else, however good it looks. */
      const isSeen = (result: CompiledRecordingResult | null): boolean =>
        !wantsList ||
        !result?.ok ||
        (seen
          ? isOnScreen(result.sampleItems, seen)
          : !(lists && isOutline(result)) &&
            // A page opened by itself that shows no words at all is a door that stayed shut, and what was sent beside it is no list.
            (pageWords === null ? !(opts.door && lists) : areNamedIn(pageWords, result.sampleItems)));
      /**
       * A number that the page got for this one visit is no input: nobody can give it on the next run. The
       * same data then has to come from another answer, or from the page.
       */
      const canBeAskedAgain = ({ ok, blueprint: bp, sampleParams }: CompiledRecordingResult): boolean =>
        ok &&
        Object.entries(bp?.inputs ?? {}).every(
          ([name, input]) => !input.required || sampleParams?.[name] !== undefined || (input.default !== undefined && input.default !== "sample"),
        );
      /** Headings and sections of a page, which are no list when a list was asked for. */
      const isOutline = ({ blueprint: bp }: CompiledRecordingResult): boolean =>
        bp?.tier1_http?.responseType === "html" && (bp.tier1_http.editorialFilter === true || bp.tier1_http.itemSelector === "html");
      const notSeen = (): CompiledRecordingResult => ({
        ok: false,
        capturedExchanges: exchanges.length,
        capturedHtmlPages: htmlPages.length,
        chainStepCount: 0,
        responseTypeUsed: "none",
        autoClassifiedVisibility: activeOpts.visibility ?? "public",
        preFlightDetected: Boolean(detectedCsrfStep),
        twoQueryDiffUsed: false,
        verifiedDirect: false,
        llmTokensUsed: 0,
        sampleItems: [],
        summary: seen
          ? "The list on the page was not found in any answer of the site, so nothing was saved."
          : "The page shows no list now, so nothing was saved. Open the page where the list has entries and finish there.",
      });

      let drawn: ReturnType<typeof findOnScreen> | undefined;
      const readDrawn = async () => {
        if (drawn === undefined && seen) {
          const html = await drawnHtml(page).catch(() => "");
          drawn = html ? findOnScreen({ body: html, json: false }, seen, page.url()) : null;
        }
        return drawn?.responseType === "html" ? drawn : null;
      };
      /** When the direct way fails one day, the browser has to read the same list, not the headings of the page. */
      const withDrawnList = async (result: CompiledRecordingResult): Promise<CompiledRecordingResult> => {
        const bp = result.blueprint;
        if (!seen || !bp?.tier2_dom || !bp.tier1_http) return result;
        const found = await readDrawn();
        // "Invoice 4 - $120" is no other way to read "Invoice 4".
        const rules = found && isSameList(printRecords(result.sampleItems), found.items) ? found : null;
        const { tier2_dom: tier2, ...rest } = bp;
        if (!rules) return tier2.itemSelector === "body" ? { ...result, blueprint: sanitizeBlueprint(rest) } : result;
        const fields = Object.fromEntries(Object.entries(rules.fields).filter(([name]) => name !== "text" || bp.tier1_http!.fields.text));
        return {
          ...result,
          blueprint: sanitizeBlueprint({
            ...rest,
            tier2_dom: {
              steps: [...tier2.steps, { action: "waitForSelector", selector: rules.itemSelector!, timeoutMs: 8_000 }],
              itemSelector: rules.itemSelector!,
              fields,
            },
          }),
        };
      };
      /** The list is drawn by the page's own scripts from data that cannot be asked for again: open the page. */
      const compileRendered = async (): Promise<CompiledRecordingResult | null> => {
        // Nothing else speaks for this list, so it has to look like one or be called what was asked for.
        if (!seen || !(seen.isNamed || (seen.rows.length >= 3 && seen.rows.some((r) => r.url)))) return null;
        const found = await readDrawn();
        if (!found) return null;
        // The menu and what else is on offer can be made of the same rows, so it is bound to where the list stands.
        const shownHtml = await drawnHtml(page).catch(() => "");
        const rules = { ...found, itemSelector: inItsBox(shownHtml, withinItsPlace(shownHtml, found.itemSelector!, seen), found.fields.title?.selector, seen) };
        const asked = typedInputs[0] ?? activeOpts.sampleQuery ?? askedInAddress(page.url());
        const base = sanitizeBlueprint({
          id: `${normalizeDomain(activeOpts.domain ?? new URL(page.url()).hostname)}/${activeOpts.intent}`,
          domain: normalizeDomain(activeOpts.domain ?? new URL(page.url()).hostname),
          intent: activeOpts.intent,
          actionKind: "read",
          visibility: classifyRecordedVisibility({
            explicitVisibility: activeOpts.visibility,
            hostname: new URL(page.url()).hostname,
            hadAuthHeader: observedAuthOnHtml || exchanges.some((e) => Boolean(e.hadAuthHeader)),
          }),
          orgId: activeOpts.orgId,
          description: "Compiled from the list on the page, which needs a browser to be drawn",
          version: 1,
          updatedAt: new Date().toISOString(),
          source: "learned",
          inputs: asked ? { query: { type: "string", required: true, ...(isSafeRecordedDefaultValue(asked) ? { default: asked } : {}) } } : {},
          tier2_dom: {
            steps: [{ action: "goto", urlTemplate: page.url(), waitUntil: "domcontentloaded" }],
            itemSelector: rules.itemSelector!,
            fields: rules.fields,
          },
          outputContract: { minItems: 1, requiredFields: [rules.fields.title ? "title" : "url"], minFieldCoverage: 0.7 },
          telemetry: { runs: 0, tier1Hits: 0, tier2Fallbacks: 0, heals: 0, avgTier1Ms: 0, preferredMode: "browser", directFailStreak: 0 },
        });
        const withSteps = attachParameterizedTier2Recipe(base, asked ? { query: asked } : undefined);
        const steps = withSteps.tier2_dom!.steps;
        const scrubbed = scrubBlueprintCredentials(
          sanitizeBlueprint({
            ...withSteps,
            tier2_dom: { ...withSteps.tier2_dom!, steps: [...steps, { action: "waitForSelector", selector: rules.itemSelector!, timeoutMs: 8_000 }] },
          }),
          secrets,
        );
        // Read in the person's own Chrome, it has to be read there each time. A page of ours would be refused as before.
        // Only when its address says all of it: a word that was typed into the page would be lost, and any word would
        // get the same list.
        const [open, ...then] = scrubbed.blueprint.tier2_dom!.steps;
        const isAllInAddress = open?.action === "goto" && then.every((step) => step.action === "waitForSelector") && Object.keys(scrubbed.blueprint.inputs ?? {}).every((name) => open.urlTemplate.includes(`{{${name}}}`));
        if (opts.door === "own" && scrubbed.scrubbedCount === 0 && open?.action === "goto" && isAllInAddress) {
          scrubbed.blueprint = sanitizeBlueprint({
            ...scrubbed.blueprint,
            tier1_http: { method: "GET", urlTemplate: open.urlTemplate, headers: { accept: "text/html,application/xhtml+xml" }, impersonate: "chrome", responseType: "html", blockIndicators: [...DEFAULT_BLOCK_INDICATORS], itemSelector: rules.itemSelector!, fields: rules.fields },
            telemetry: { ...scrubbed.blueprint.telemetry, preferredMode: "direct" },
          });
          rememberDoor(scrubbed.blueprint.domain, "own", Date.now(), isLongPage);
        }
        return {
          ok: true,
          blueprint: scrubbed.scrubbedCount > 0 ? sanitizeBlueprint({ ...scrubbed.blueprint, visibility: "private" }) : scrubbed.blueprint,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 1,
          responseTypeUsed: "html",
          autoClassifiedVisibility: scrubbed.blueprint.visibility ?? "private",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          sampleItems: rules.items.slice(0, 10),
          ...(asked ? { sampleParams: { query: asked } } : {}),
          summary: `Compiled ${scrubbed.blueprint.id} from the list on the page. Its data cannot be asked for directly, so each run opens the page ${opts.door === "own" ? "in a tab of your own Chrome, signed in as you" : "without a window"}.`,
        };
      };
      /** The page's own markup. The usual rules know more fields, so they come first when they read the same list. */
      const fromHtml = async (list: ScreenList): Promise<CompiledRecordingResult | null> => {
        const usual = await tryHtmlAutoCompile({ allowPageOverview: false });
        if (usual && canBeAskedAgain(usual) && isSameAsScreen(usual.sampleItems, list)) return withDrawnList(usual);
        const onScreen = await tryHtmlAutoCompile({ onScreen: list });
        return onScreen && canBeAskedAgain(onScreen) ? withDrawnList(onScreen) : null;
      };
      /** After every direct way: a model when allowed, then the page itself. */
      const withoutDirectWay = async (failed: CompiledRecordingResult | null): Promise<CompiledRecordingResult> => {
        const llm = await tryLlmSynthesizerFallback(failed?.autoClassifiedVisibility ?? activeOpts.visibility ?? "public");
        if (llm?.ok && isSeen(llm)) return llm;
        const rendered = await compileRendered().catch(() => null);
        if (rendered) return rendered;
        return llm && !llm.ok ? llm : failed && !failed.ok ? failed : notSeen();
      };

      if (exchanges.length === 0) {
        if (restrictedWriteGroupKey) {
          return failWriteCompilation(
            `Primary write operation (${selectedWriteGroupLabel ?? restrictedWriteGroupKey}) was not retained in JSON exchanges; refused unrestricted fallback.`,
          );
        }
        const fromPage = seen ? await fromHtml(seen) : null;
        if (fromPage) return fromPage;
        const htmlResult = await tryHtmlWithOverviewFallback();
        if (htmlResult?.ok && isSeen(htmlResult) && (!seen || canBeAskedAgain(htmlResult))) return htmlResult;
        if (lists && wantsList) return withoutDirectWay(htmlResult);
        const llmFallback = await tryLlmSynthesizerFallback(activeOpts.visibility ?? "public");
        if (llmFallback) return llmFallback;
        if (htmlResult) return htmlResult;
        return {
          ok: false,
          capturedExchanges: 0,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: opts.visibility ?? "public",
          preFlightDetected: Boolean(detectedCsrfStep),
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          sampleItems: [],
          summary: "No usable JSON/GraphQL or repeating-card HTML pages were captured during the session.",
        };
      }

      // Separate mutating write candidates from strictly verified read-only search/GraphQL POSTs
      // (NEVER misclassifying HTTP 201 creations or `POST /api/products` as read-only).
      const isMutatingExchange = (ex: RecordedExchange): boolean =>
        ex.method !== "GET" &&
        !isStrictReadOnlyLookupPost({
          method: ex.method,
          status: ex.status,
          url: ex.url,
          bodyTemplate: ex.postData,
        });

      // Preserve ALL chronological non-noise exchanges (including 1-ID GET dependency lookups such as
      // `GET /lookup -> {"id": 42}`) for multi-step chain inference, independently of primary-response richness filtering.
      const chainExchanges = [...exchanges]
        .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0) || a.timestamp - b.timestamp)
        .filter((ex) => {
          const u = new URL(ex.url);
          if (NOISE_PATH_REGEX.test(u.pathname)) return false;
          // Reject static asset JSON bundles (e.g. static.*.com/bubbles.json, animations, lottie)
          if (
            /^static\./i.test(u.hostname) &&
            /\.json$/i.test(u.pathname) &&
            !/\/(?:products|catalog|items|posts|articles|search)\.json$/i.test(u.pathname)
          ) {
            return false;
          }
          return ex.responseJson !== null && ex.responseJson !== undefined;
        });

      // Pre-index exchanges AND distinct request signatures per (origin, method, pathname[, opDiscriminator])
      // so separate RPC operations sharing one endpoint are NEVER merged as siblings.
      const endpointGroupMap = new Map<string, RecordedExchange[]>();
      const groupFirstSignature = new Map<string, string>();
      const groupHasDistinctSiblings = new Set<string>();
      for (const ex of chainExchanges) {
        try {
          const u = new URL(ex.url);
          const groupKey = makeOperationGroupKey(
            u.origin.toLowerCase(),
            ex.method,
            ex.pathname,
            ex.postData,
            isMutatingExchange(ex),
          ).groupKey;
          const list = endpointGroupMap.get(groupKey);
          if (list) list.push(ex);
          else endpointGroupMap.set(groupKey, [ex]);
          const sig = `${ex.url}\0${ex.postData ?? ""}`;
          const prevSig = groupFirstSignature.get(groupKey);
          if (prevSig === undefined) {
            groupFirstSignature.set(groupKey, sig);
          } else if (prevSig !== sig) {
            groupHasDistinctSiblings.add(groupKey);
          }
        } catch {
          // ignore malformed url
        }
      }

      // Prefer same-site, non-noise, chained, diffable, item-rich endpoints over third-party widgets/configs
      const scored = chainExchanges
        .map((ex, idx) => {
          const isMut = isMutatingExchange(ex);
          // Resolve per-candidate write classification BEFORE read-only noise filtering and compact
          // acknowledgement preservation so omitted-`actionKind` writes compile cleanly.
          const candidateIsWrite =
            desiredKind === "write" || (desiredKind === undefined && isMut);
          if (desiredKind === "write" && !isMut) {
            return { ex, idx, found: null, fields: {}, score: -999, chainHops: 0, isWrite: false, groupKey: "" };
          }
          let exGroupKey = "";
          try {
            const u = new URL(ex.url);
            exGroupKey = makeOperationGroupKey(
              u.origin.toLowerCase(),
              ex.method,
              ex.pathname,
              ex.postData,
              isMut,
            ).groupKey;
          } catch {
            // ignore
          }
          // When a single intended write operation was uniquely established above, restrict ALL primary
          // candidates (including earlier GET searches!) strictly to that operation.
          if (restrictedWriteGroupKey && exGroupKey !== restrictedWriteGroupKey) {
            return { ex, idx, found: null, fields: {}, score: -999, chainHops: 0, isWrite: candidateIsWrite, groupKey: exGroupKey };
          }
          if (candidateIsWrite) {
            if (detectNegativeWriteAck([], JSON.stringify(ex.responseJson))) {
              return { ex, idx, found: null, fields: {}, score: -999, chainHops: 0, isWrite: true, groupKey: exGroupKey };
            }
          } else if (looksLikeNonContentReadJsonPayload(ex.responseJson)) {
            return { ex, idx, found: null, fields: {}, score: -999, chainHops: 0, isWrite: false, groupKey: exGroupKey };
          }
          const urlObj = new URL(ex.url);
          const found = findBestArrayOrObject(ex.responseJson, {
            visibleTextSamples: effectiveVisibleTextSamples,
            visibleDomCues: effectiveVisibleDomCues,
          });
          const isRootObj =
            !found &&
            ex.responseJson &&
            typeof ex.responseJson === "object" &&
            !Array.isArray(ex.responseJson);
          const itemSample = found
            ? found.items[0]
            : isRootObj
              ? (ex.responseJson as Record<string, unknown>)
              : null;
          // When a JSON feed is hosted on a CDN/API subdomain of the same root site (e.g. mws.cdn.site.jp),
          // resolve relative article paths (e.g. "/news/...") against the visited website origin instead of the CDN host.
          const isApiOrCdnSubdomain = /^(?:api\d*|cdn|[a-z0-9-]+\.cdn|static|data|feeds?)\./i.test(urlObj.hostname);
          const effectiveLinkOrigin =
            isApiOrCdnSubdomain &&
            lastPageOrigin &&
            rootSiteDomain(urlObj.hostname) === rootSiteDomain(new URL(lastPageOrigin).hostname)
              ? lastPageOrigin
              : undefined;
          const fields = itemSample
            ? alignSemanticFields(itemSample, effectiveLinkOrigin, {
                preserveScalarFields: Boolean(isRootObj),
                visibleTextSamples: effectiveVisibleTextSamples,
                visibleDomCues: effectiveVisibleDomCues,
                sampleItems: found?.items.slice(0, 12),
              })
            : {};
          // For write actions (both explicit AND auto-inferred!) returning compact acknowledgements
          // (e.g. {"status":"ok"}, {"ok":true,"id":42}), preserve status/id fields cleanly.
          if (candidateIsWrite && isRootObj && Object.keys(fields).length === 0 && itemSample) {
            for (const [rk, rv] of Object.entries(itemSample)) {
              if (rk === "__proto__" || rk === "constructor" || rk === "prototype") continue;
              if (typeof rv === "boolean") {
                fields[rk] = { path: encodeJsonKeySegment(rk), transform: "boolean", regexGroup: 1 };
              } else if (typeof rv === "string" && rv.trim()) {
                fields[rk] = { path: encodeJsonKeySegment(rk), transform: "trim", regexGroup: 1 };
              } else if (typeof rv === "number" && Number.isFinite(rv)) {
                fields[rk] = { path: encodeJsonKeySegment(rk), transform: "number", regexGroup: 1 };
              }
              if (Object.keys(fields).length >= 4) break;
            }
          }
          // Reject single-object read utility stubs with < 2 fields or only bare URL/status without title
          // (while allowing legitimate 2-measurement numeric records such as { temperature, humidity }).
          const numericFieldCount = Object.values(fields).filter((r) => r.transform === "number").length;
          if (
            !candidateIsWrite &&
            isRootObj &&
            (Object.keys(fields).length < 2 ||
              (!fields.title && Object.keys(fields).length <= 2 && numericFieldCount < 2))
          ) {
            return { ex, idx, found, fields, score: -999, chainHops: 0, isWrite: false, groupKey: exGroupKey };
          }
          const exRoot = rootSiteDomain(urlObj.hostname);
          const exOrigin = urlObj.origin.toLowerCase();
          const isFirstParty =
            targetRootDomains.size === 0 || targetRootDomains.has(exRoot);
          // For third-party / sibling-CDN API hosts on read actions, require a genuine multi-item structured array
          // with >= 3 unique human-readable titles (rejects single-object pings & low-entropy configs).
          if (!isFirstParty && !candidateIsWrite) {
            const titleKey = fields.title?.path;
            const uniqueTitles =
              found && titleKey
                ? new Set(
                    found.items
                      .slice(0, 12)
                      .map((r) => String(getByPath(r, titleKey) ?? "").trim().toLowerCase())
                      .filter((t) => t.length >= 2),
                  ).size
                : 0;
            const hasRichPayload = Boolean(fields.url || fields.price || fields.summary);
            if (!found || found.items.length < 3 || (!hasRichPayload && uniqueTitles < 3)) {
              return { ex, idx, found, fields, score: -999, chainHops: 0, isWrite: false, groupKey: exGroupKey };
            }
          }
          const groupKey = exGroupKey || `${exOrigin}|${ex.method}|${ex.pathname}`;
          const hasSiblings = groupHasDistinctSiblings.has(groupKey);
          // Probe whether this exchange consumes dynamic IDs/tokens from earlier steps (multi-step chain!)
          const chainProbe =
            idx > 0
              ? compileMultiStepChain(chainExchanges, idx, {
                  urlTemplate: `${urlObj.origin}${urlObj.pathname}`,
                  queryParams: Object.fromEntries(urlObj.searchParams.entries()),
                  bodyTemplate: ex.postData,
                  headers:
                    ex.method === "POST"
                      ? { "content-type": "application/json", accept: "application/json" }
                      : { accept: "application/json" },
                })
              : null;
          const chainHops = chainProbe ? chainProbe.chainStepCount - 1 : 0;

          let score = Object.keys(fields).length * 10;
          if (found) score += Math.min(found.items.length, 20);
          if (!candidateIsWrite && found && (found.domMatchCount ?? 0) > 0) {
            score += Math.min((found.domMatchCount ?? 0) * 15, 90);
            score += Math.round((found.domMatchRatio ?? 0) * 40);
          }
          if (candidateIsWrite && isMut) score += 100;
          if (desiredKind === "read" && ex.method === "GET") score += 20;
          if (fields.title) score += 25;
          if (fields.url) score += 20;
          if (fields.summary || fields.price) score += 15;
          if (hasSiblings) score += 150;
          if (chainHops > 0) score += isFirstParty ? 140 * chainHops : -45;
          if (DATA_ENDPOINT_HINT_REGEX.test(urlObj.pathname)) score += 60;
          if (/\/(?:recommended|related|similar)\b/i.test(urlObj.pathname)) score -= 35;
          if (NICHE_SIDEBAR_PATH_REGEX.test(urlObj.pathname)) score -= 90;
          if (
            urlObj.searchParams.has("q") ||
            urlObj.searchParams.has("query") ||
            urlObj.searchParams.has("search")
          ) {
            score += 50;
          }
          if (targetRootDomains.size > 0 && isFirstParty) {
            score += 80;
          } else if (targetRootDomains.size > 0 && !isFirstParty) {
            score -= 55;
          }
          return { ex, idx, found, fields, score, chainHops, isWrite: candidateIsWrite, groupKey };
        })
        .filter((s) => Object.keys(s.fields).length > 0 && s.score > 0)
        .sort((a, b) => b.score - a.score);

      // Reject unresolved multi-write ambiguity when >=2 distinct mutating endpoints tie at the top score
      if (scored.length >= 2 && scored[0]!.isWrite) {
        const topScore = scored[0]!.score;
        const topGroup = scored[0]!.groupKey;
        const tiedDistinctWrite = scored.find(
          (s) => s.isWrite && s.score === topScore && s.groupKey !== topGroup,
        );
        if (tiedDistinctWrite) {
          return failWriteCompilation(
            `Ambiguous multi-write session: multiple distinct write endpoints (${scored[0]!.ex.pathname}, ${tiedDistinctWrite.ex.pathname}) tied; specify an explicit intent matching the target operation.`,
          );
        }
      }

      const listsOnScreen = seen
        ? chainExchanges
            .map((ex, idx) => ({ ex, idx }))
            .filter(({ ex }) => !isMutatingExchange(ex))
            .reverse()
            .flatMap(({ ex, idx }): typeof scored => {
              const rules = findOnScreen({ body: JSON.stringify(ex.responseJson), json: true }, seen, page.url());
              const rows = rules && getByPath(ex.responseJson, rules.itemsPath!);
              if (!rules || !Array.isArray(rows)) return [];
              const records = rows.filter((r): r is Record<string, unknown> => Boolean(r) && typeof r === "object");
              const u = new URL(ex.url);
              const { groupKey } = makeOperationGroupKey(u.origin.toLowerCase(), ex.method, ex.pathname, ex.postData, false);
              const others = alignSemanticFields(records[0]!, undefined, {
                visibleTextSamples: effectiveVisibleTextSamples,
                visibleDomCues: effectiveVisibleDomCues,
                sampleItems: records.slice(0, 12),
              });
              return [{ ex, idx, found: { path: rules.itemsPath!, items: records }, fields: { ...others, ...rules.fields }, score: 1_000, chainHops: 0, isWrite: false, groupKey }];
            })
        : [];

      if (scored.length === 0 && listsOnScreen.length === 0) {
        // When a primary write operation was already selected, NEVER fall back to unrestricted HTML or LLM
        // (which could restore an unrelated earlier draft confirmation).
        if (restrictedWriteGroupKey) {
          return failWriteCompilation(
            `Primary write operation (${selectedWriteGroupLabel ?? restrictedWriteGroupKey}) returned no extractable JSON schema; refused to substitute another endpoint.`,
          );
        }
        const fromPage = seen ? await fromHtml(seen) : null;
        if (fromPage) return fromPage;
        const htmlResult = await tryHtmlWithOverviewFallback();
        if (htmlResult?.ok && isSeen(htmlResult) && (!seen || canBeAskedAgain(htmlResult))) return htmlResult;
        if (lists && wantsList) return withoutDirectWay(htmlResult);
        const llmFallback = await tryLlmSynthesizerFallback(activeOpts.visibility ?? "public");
        if (llmFallback) return llmFallback;
        if (htmlResult) return htmlResult;
        return {
          ok: false,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: opts.visibility ?? "public",
          preFlightDetected: Boolean(detectedCsrfStep),
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          sampleItems: [],
          summary: `Captured ${exchanges.length} JSON exchanges but none mapped to recognizable first-party action data.`,
        };
      }

      const compileJsonCandidate = async (
        best: (typeof scored)[number],
      ): Promise<{ result: CompiledRecordingResult; retryNextCandidate: boolean; terminalFailure?: boolean }> => {
      const primary = best.ex;
      const urlObj = new URL(primary.url);
      const domain = normalizeDomain(
        activeOpts.domain ?? (visitedPageHost && visitedPageHost !== "blank" ? visitedPageHost : urlObj.hostname),
      );
      const actionKind: "read" | "write" =
        desiredKind ?? (isMutatingExchange(primary) ? "write" : "read");

      // Check if the user triggered the same operation (origin + method + pathname [+ opDiscriminator]) twice with different inputs -> run 2-Query Diff!
      const primaryOrigin = urlObj.origin.toLowerCase();
      const primaryGroupKey = makeOperationGroupKey(
        primaryOrigin,
        primary.method,
        primary.pathname,
        primary.postData,
        isMutatingExchange(primary),
      ).groupKey;
      const rawSiblings = (endpointGroupMap.get(primaryGroupKey) ?? []).filter(
        (e) => e.url !== primary.url || e.postData !== primary.postData,
      );
      const areWriteJsonShapesCompatible = (bodyA?: string, bodyB?: string): boolean => {
        if (!bodyA || !bodyB) return true;
        const trimA = bodyA.trim();
        const trimB = bodyB.trim();
        if (!trimA.startsWith("{") || !trimB.startsWith("{")) return true;
        try {
          const objA = JSON.parse(trimA) as unknown;
          const objB = JSON.parse(trimB) as unknown;
          if (
            !objA ||
            !objB ||
            typeof objA !== "object" ||
            typeof objB !== "object" ||
            Array.isArray(objA) ||
            Array.isArray(objB)
          ) {
            return true;
          }
          const keysA = Object.keys(objA as Record<string, unknown>);
          const keysB = Object.keys(objB as Record<string, unknown>);
          if (keysA.length === 0 || keysB.length === 0) return true;
          const setB = new Set(keysB);
          let shared = 0;
          for (const k of keysA) if (setB.has(k)) shared++;
          const unionSize = new Set([...keysA, ...keysB]).size;
          return unionSize > 0 && shared / unionSize >= 0.5;
        } catch {
          return true;
        }
      };
      if (
        actionKind === "write" &&
        rawSiblings.some((e) => !areWriteJsonShapesCompatible(primary.postData, e.postData))
      ) {
        return {
          retryNextCandidate: false,
          terminalFailure: true,
          result: failWriteCompilation(
            `Ambiguous write request shapes recorded on ${primary.pathname}; refused to merge incompatible write operations into one template.`,
          ),
        };
      }
      const siblings = rawSiblings;

      let urlTemplate = `${urlObj.origin}${urlObj.pathname}`;
      let queryParams: Record<string, string> = {};
      let bodyTemplate = primary.postData;
      const explicitJsonCt = /(?:application\/json|\+json)/i.test(primary.requestContentType ?? "");
      const isFormUrlEncodedPost =
        primary.method === "POST" &&
        !explicitJsonCt &&
        (/application\/x-www-form-urlencoded/i.test(primary.requestContentType ?? "") ||
          Boolean(
            primary.postData &&
              primary.postData.includes("=") &&
              !primary.postData.trimStart().startsWith("{") &&
              !primary.postData.trimStart().startsWith("[") &&
              !primary.postData.trimStart().startsWith('"') &&
              !primary.postData.trimStart().startsWith("<"),
          ));
      let requestHeaders: Record<string, string> =
        primary.method === "POST"
          ? {
              "content-type": isFormUrlEncodedPost
                ? "application/x-www-form-urlencoded"
                : "application/json",
              accept: "application/json",
            }
          : { accept: "application/json" };
      Object.assign(requestHeaders, wordsInHeaders(primary.requestHeaders));
      const inputs: Blueprint["inputs"] = {};
      let twoQueryDiffUsed = false;
      let inlineScrubbedCount = 0;

      const isWriteCandidate = actionKind === "write";
      const singleSampleSearchValToParam = new Map<string, string>();
      const compilerTemplatedJsonPaths = new Set<string>();
      const compilerTypedJsonParamNames = new Set<string>();
      const compilerTemplatedFormKeys = new Set<string>();
      const compilerExactBodyPlaceholders = new Set<string>();
      if (siblings.length > 0) {
        const diff = inferDynamicParameters(
          { method: primary.method, url: primary.url, body: primary.postData },
          { method: siblings[0].method, url: siblings[0].url, body: siblings[0].postData },
          "query",
        );
        urlTemplate = diff.urlTemplate;
        queryParams = diff.queryParams;
        bodyTemplate = diff.bodyTemplate;
        twoQueryDiffUsed = true;
        for (const p of diff.inferredBodyJsonPaths ?? []) compilerTemplatedJsonPaths.add(p);
        for (const fk of diff.inferredBodyFormKeys ?? []) compilerTemplatedFormKeys.add(fk);
        for (const pName of diff.inferredParams) {
          const origKey = diff.inferredOriginalKeys?.[pName] ?? pName;
          const inferredType = diff.inferredParamTypes?.[pName] ?? "string";
          if (inferredType === "number" || inferredType === "boolean") {
            compilerTypedJsonParamNames.add(pName);
          }
          const explicitSample = pName === "query" ? opts.sampleQuery : undefined;
          const recordedVal =
            diff.inferredSampleValues?.[pName] ??
            urlObj.searchParams.get(origKey) ??
            urlObj.searchParams.get(pName) ??
            (pName === "query" ? (urlObj.searchParams.get("q") ?? urlObj.searchParams.get("query")) : null) ??
            "";
          if (
            isPaymentPciParamKey(pName) ||
            isPaymentPciParamKey(origKey) ||
            isPaymentCardText(recordedVal)
          ) {
            inlineScrubbedCount++;
            delete queryParams[origKey];
            delete queryParams[pName];
            continue;
          }
          const sampleVal = explicitSample ?? (recordedVal || "sample");
          const resolved = resolveSafeRecordedDefault({
            paramName: pName,
            origKey,
            sampleVal,
            recordedVal,
            hasExplicitSampleQuery: Boolean(explicitSample),
          });
          if (resolved.isSecret) inlineScrubbedCount++;
          const typedSample =
            resolved.isSecret
              ? undefined
              : inferredType === "number"
                ? Number.isFinite(Number(recordedVal))
                  ? Number(recordedVal)
                  : undefined
                : inferredType === "boolean"
                  ? recordedVal === "true"
                  : resolved.defaultValue;
          // Never store fallback defaults on required write inputs across diff-inferred paths,
          // while preserving safe read-sync defaults (e.g. Todoist `POST /api/sync` with omitted actionKind).
          const omitDiffWriteDefault =
            desiredKind === "write" ||
            (isWriteCandidate && !/\/sync(?:\/|$)/i.test(primary.pathname));
          inputs[pName] = {
            type: inferredType,
            required: true,
            ...(!omitDiffWriteDefault && typedSample !== undefined ? { default: typedSample } : {}),
          };
        }
      } else {
        for (const [k, v] of urlObj.searchParams.entries()) {
          if (isPaymentPciParamKey(k) || isPaymentCardText(v)) {
            inlineScrubbedCount++;
            continue;
          }
          if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
            inlineScrubbedCount++;
            const safeParam = k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "token";
            queryParams[k] = `{{${safeParam}}}`;
            inputs[safeParam] = {
              type: "string",
              required: true,
              description: `Runtime credential/token parameter (${safeParam}); never stored in blueprints.`,
            };
          } else if (
            /^(?:q|query|search|search_?query|search_?term|search_?text|keyword|keywords|term|terms|s|k|kw)$/i.test(k) &&
            v.trim()
          ) {
            // Share `{{query}}` ONLY across mirrored search aliases carrying the EXACT same value
            // (preserving case-sensitive distinct values like `q=US&k=us`).
            const exactV = v.trim();
            const existingP = singleSampleSearchValToParam.get(exactV);
            if (existingP) {
              queryParams[k] = `{{${existingP}}}`;
            } else {
              let pName = !inputs.query
                ? "query"
                : k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "query";
              if (inputs[pName]) {
                let n = 2;
                while (inputs[`${pName}_${n}`]) n++;
                pName = `${pName}_${n}`;
              }
              singleSampleSearchValToParam.set(exactV, pName);
              queryParams[k] = `{{${pName}}}`;
              inputs[pName] = {
                type: "string",
                required: true,
                default: isSafeRecordedDefaultValue(v) ? v : "sample",
              };
            }
          } else if (enteredIn(enteredValues, primary.url)(v)) {
            const base = k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|(?<!_)_+$/g, "") || "value";
            let name = base;
            for (let n = 2; inputs[name]; n++) name = `${base}_${n}`;
            queryParams[k] = `{{${name}}}`;
            inputs[name] = { type: "string", required: true, ...(!isWriteCandidate && isSafeRecordedDefaultValue(v) ? { default: v } : {}) };
          } else {
            queryParams[k] = v;
          }
        }
      }

      // The number of the thing whose page is open is what the caller has to say, wherever else it was seen.
      const openPage = lastMainDocumentUrl || page.url();
      const pageNumbers = isWriteCandidate ? numbersOfPage(openPage, primary.postData) : [];
      const said: ReadonlySet<string> = pageNumbers.length > 0 ? new Set([...enteredValues, ...pageNumbers]) : enteredValues;

      // Trace multi-step upstream JSON data-flow dependencies (up to 4 upstream hops = 5-step chain!)
      const chain = compileMultiStepChain(chainExchanges, best.idx, {
        urlTemplate,
        queryParams,
        bodyTemplate,
        headers: requestHeaders,
      }, undefined, said);
      const preFlightSteps: PreFlightStep[] = [...chain.preFlight];
      if (chain.chainStepCount > 1) {
        urlTemplate = chain.rewrittenUrlTemplate;
        queryParams = chain.rewrittenQueryParams;
        bodyTemplate = chain.rewrittenBodyTemplate;
        requestHeaders = chain.rewrittenHeaders;
        for (const ph of chain.boundBodyPlaceholders ?? []) {
          compilerExactBodyPlaceholders.add(ph);
        }
        for (const [k, def] of Object.entries(chain.extraInputs)) {
          if (!inputs[k]) inputs[k] = def;
        }
        if (chain.twoQueryDiffUsedOnChain) twoQueryDiffUsed = true;
      }

      // Wire HTML Pre-Flight CSRF step if the recorded POST body contained the page's CSRF token
      let preFlightDetected = preFlightSteps.length > 0;
      let usedDetectedCsrfStep = false;
      if (primary.guest) {
        preFlightSteps.unshift(primary.guest.step);
        requestHeaders = { ...requestHeaders, [primary.guest.header]: primary.guest.value };
        preFlightDetected = true;
      }
      const pageTokens = findPageTokens(htmlPages, {
        url: primary.url,
        body: primary.postData,
        contentType: primary.requestContentType,
        headers: primary.requestHeaders,
      });
      if (pageTokens && isWriteCandidate) {
        if (bodyTemplate) bodyTemplate = withPageTokens(bodyTemplate, primary.requestContentType, pageTokens.tokens);
        for (const t of pageTokens.tokens) compilerExactBodyPlaceholders.add(`{{${t.asParam}}}`);
        requestHeaders = { ...requestHeaders, ...pageTokens.headers };
        preFlightSteps.unshift(pageTokens.step);
        preFlightDetected = true;
        usedDetectedCsrfStep = true;
      } else if (
        detectedCsrfStep &&
        detectedCsrfValue &&
        bodyTemplate &&
        bodyTemplate.includes(detectedCsrfValue)
      ) {
        bodyTemplate = bodyTemplate.split(detectedCsrfValue).join("{{csrfToken}}");
        compilerExactBodyPlaceholders.add("{{csrfToken}}");
        preFlightSteps.unshift(detectedCsrfStep);
        preFlightDetected = true;
        usedDetectedCsrfStep = true;
      }

      // Unified provenance-safe POST body generalization shared with HTML inference
      //.
      if (primary.method === "POST" && bodyTemplate) {
        const gen = generalizeRecordedRequestBody({
          bodyTemplate,
          isWriteCandidate,
          requestContentType: primary.requestContentType,
          inputs,
          compilerTemplatedJsonPaths,
          compilerTypedJsonParamNames,
          compilerExactBodyPlaceholders,
          compilerTemplatedFormKeys,
          sharedSearchValToParam: singleSampleSearchValToParam,
          allowWriteIdParams: !twoQueryDiffUsed,
          enteredValues: said,
          secrets,
        });
        inlineScrubbedCount += gen.inlineScrubbedCount;
        if (gen.writeFailed) {
          return {
            result: {
              ok: false,
              capturedExchanges: exchanges.length,
              capturedHtmlPages: htmlPages.length,
              chainStepCount: 0,
              responseTypeUsed: "none",
              autoClassifiedVisibility: activeOpts.visibility ?? "public",
              preFlightDetected: Boolean(detectedCsrfStep),
              twoQueryDiffUsed,
              verifiedDirect: false,
              llmTokensUsed: 0,
              sampleItems: [],
              summary:
                gen.failureReason ??
                "Recorded write payload exceeded safe generalization limits; refused to compile literal write body.",
            },
            retryNextCandidate: false,
            terminalFailure: true,
          };
        }
        bodyTemplate = gen.bodyTemplate;
        // Align request content-type with the shared helper's detected encoding
        if (gen.detectedEncoding === "json") {
          requestHeaders["content-type"] = "application/json";
        } else if (gen.detectedEncoding === "form") {
          requestHeaders["content-type"] = "application/x-www-form-urlencoded";
        }
      }

      // Remove fallback defaults from ALL required write inputs after URL, body, and chain inputs
      // have been assembled (preserving safe `/api/sync` read-sync defaults).
      if (
        isWriteCandidate &&
        (desiredKind === "write" || !/\/sync(?:\/|$)/i.test(primary.pathname))
      ) {
        for (const def of Object.values(inputs)) {
          if (def.required && def.default !== undefined) {
            delete def.default;
          }
        }
      }

      if (pageTokens && isWriteCandidate) Object.assign(inputs, inputsOfForm(pageTokens, inputs));
      explainPageNumbers(inputs, primary.postData, pageNumbers, openPage);
      // One of a thing whose page is open, unless somebody says otherwise. Everywhere else a number has to be said.
      for (const [name, input] of pageNumbers.length > 0 && siblings.length === 0 ? Object.entries(inputs) : []) {
        if (/^(?:qty|quantity|count)$/i.test(name) && new RegExp(`"${name}"\\s*:\\s*"?1"?\\s*[,}]|(?:^|&)${name}=1(?:&|$)`).test(primary.postData ?? "")) inputs[name] = { ...input, required: false, default: input.type === "number" ? 1 : "1" };
      }

      const requestedJsonReq = (verifyOpts?.requiredFields ?? []).filter(Boolean);
      if (requestedJsonReq.length > 0 && requestedJsonReq.some((rf) => !(rf in best.fields))) {
        return {
          retryNextCandidate: true,
          result: {
            ok: false,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount: preFlightSteps.length + 1,
            responseTypeUsed: "none",
            autoClassifiedVisibility: activeOpts.visibility ?? "public",
            preFlightDetected,
            twoQueryDiffUsed,
            verifiedDirect: false,
            llmTokensUsed: 0,
            sampleItems: [],
            summary: `Candidate JSON payload is missing requested required fields (${requestedJsonReq.filter((rf) => !(rf in best.fields)).join(", ")}).`,
          },
        };
      }
      const requiredFields =
        requestedJsonReq.length > 0
          ? Array.from(new Set(requestedJsonReq))
          : best.fields.title
            ? ["title"]
            : [Object.keys(best.fields)[0]];

      const anyAuthInChain =
        Boolean(primary.hadAuthHeader) ||
        (usedDetectedCsrfStep && detectedCsrfStepHadAuth) ||
        (chain.chainStepCount > 1 && chainExchanges.slice(0, best.idx + 1).some((e) => e.hadAuthHeader));
      const visibility = classifyRecordedVisibility({
        explicitVisibility: activeOpts.visibility,
        hostname: domain,
        hadAuthHeader: anyAuthInChain,
      });

      const chainStepCount = preFlightSteps.length + 1;
      const safePathForDesc = (() => {
        try {
          const scrubbed = scrubUrlPathTokens(urlTemplate).urlTemplate;
          return new URL(scrubbed.replace(/\{\{[^}]+\}\}/g, "param")).pathname;
        } catch {
          return "/action";
        }
      })();

      let rawCandidate: Blueprint;
      try {
        rawCandidate = sanitizeBlueprint({
          id: `${domain}/${activeOpts.intent}`,
          domain,
          intent: activeOpts.intent,
          actionKind,
          visibility,
          orgId: activeOpts.orgId,
          description:
            chainStepCount > 1
              ? `Compiled ${chainStepCount}-step HTTP chain via webrail compile (${primary.method} ${safePathForDesc})`
              : `Compiled via webrail compile (${primary.method} ${safePathForDesc})`,
          version: 1,
          updatedAt: new Date().toISOString(),
          source: "learned",
          inputs,
          tier1_http: {
            method: primary.method,
            urlTemplate,
            queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
            headers: requestHeaders,
            bodyTemplate,
            preFlight: preFlightSteps.length > 0 ? preFlightSteps : undefined,
            impersonate:
              urlObj.hostname === "127.0.0.1" || urlObj.hostname === "localhost"
                ? "none"
                : "chrome",
            responseType: "json",
            itemsPath: best.found?.path || undefined,
            fields: best.fields,
          },
          outputContract: {
            minItems: 1,
            requiredFields,
            minFieldCoverage: 0.7,
          },
        });
      } catch (err) {
        // Write schema-bound failures (e.g. expanded bodyTemplate > 16KB) MUST fail terminally
        // and NEVER substitute another write endpoint such as `/api/save-draft`.
        return {
          retryNextCandidate: !isWriteCandidate,
          ...(isWriteCandidate ? { terminalFailure: true } : {}),
          result: {
            ok: false,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount,
            responseTypeUsed: "none",
            autoClassifiedVisibility: visibility,
            preFlightDetected,
            twoQueryDiffUsed,
            verifiedDirect: false,
            llmTokensUsed: 0,
            sampleItems: [],
            summary: `Captured JSON candidate (${primary.method} ${safePathForDesc}) exceeded blueprint schema bounds: ${err instanceof Error ? err.message.slice(0, 140) : String(err).slice(0, 140)}`,
          },
        };
      }
      const rawWithRecipe = attachParameterizedTier2Recipe(rawCandidate);
      const scrubbedResult = scrubBlueprintCredentials(rawWithRecipe, secrets);
      const scrubbedTokenCount = inlineScrubbedCount + scrubbedResult.scrubbedCount;
      const effectiveVisibility: "public" | "private" =
        scrubbedTokenCount > 0 ? "private" : visibility;
      const candidate = sanitizeBlueprint({
        ...scrubbedResult.blueprint,
        visibility: effectiveVisibility,
      });

      // Unified replay policy: NEVER replay recorded writes or non-replay-safe POST/PUT/PATCH/DELETE live,
      // while allowing verified read-only search/query POST endpoints (when actionKind='read') to live-verify cleanly.
      const hasUnsafePreFlight = preFlightSteps.some(
        (s) =>
          s.method &&
          !isReplaySafeHttpRequest({
            method: s.method,
            actionKind,
            urlTemplate: s.urlTemplate,
            queryParams: s.queryParams,
            bodyTemplate: s.bodyTemplate,
          }),
      );
      const primaryReplaySafe = isReplaySafeHttpRequest({
        method: primary.method,
        actionKind,
        urlTemplate: candidate.tier1_http?.urlTemplate,
        queryParams: candidate.tier1_http?.queryParams,
        bodyTemplate: candidate.tier1_http?.bodyTemplate,
      });
      const capturedPrimaryReplaySafe = isReplaySafeHttpRequest({
        method: primary.method,
        actionKind,
        urlTemplate: primary.url,
        bodyTemplate: primary.postData,
      });
      const upstreamSourceExchanges = chain.sourceIndices
        .map((idx) => chainExchanges[idx])
        .filter((ex): ex is RecordedExchange => Boolean(ex));
      const siblingSource = twoQueryDiffUsed ? siblings[0] : undefined;
      const allSourceExchanges = siblingSource
        ? [...upstreamSourceExchanges, siblingSource]
        : upstreamSourceExchanges;
      const hasUnsafeUpstreamCapture = allSourceExchanges.some(
        (ex) =>
          Boolean(ex.hadPci) ||
          !isReplaySafeHttpRequest({
            method: ex.method,
            actionKind,
            urlTemplate: ex.url,
            bodyTemplate: ex.postData,
          }),
      );
      const capturedPrimaryHadPci =
        Boolean(primary.hadPci) ||
        (usedDetectedCsrfStep && detectedCsrfStepHadPci) ||
        (preFlightSteps.length > 0 && exchanges.some((e) => Boolean(e.hadPci)));
      // Never allow verifyOpts.skipLiveVerify=false to override write/unsafe-POST/PCI/auth replay protection
      const shouldSkipReplay =
        verifyOpts?.skipLiveVerify === true ||
        actionKind === "write" ||
        isEffectiveWriteBlueprint(candidate) ||
        hasUnsafePreFlight ||
        hasUnsafeUpstreamCapture ||
        !primaryReplaySafe ||
        !capturedPrimaryReplaySafe ||
        capturedPrimaryHadPci ||
        anyAuthInChain;

      if (shouldSkipReplay) {
        // In unauthenticated public read sessions (`!treatCookiesAsSessionAuth`), never return an unreplayable
        // background JSON endpoint that requires scrubbed runtime tokens or unprovided params; try next candidate or HTML!
        const hasMissingRequiredParam = Object.values(candidate.inputs).some(
          (def) => def.required && def.default === undefined,
        );
        if (
          !treatCookiesAsSessionAuth &&
          actionKind === "read" &&
          verifyOpts?.skipLiveVerify !== true &&
          (hasMissingRequiredParam || !primaryReplaySafe || anyAuthInChain || scrubbedTokenCount > 0)
        ) {
          // If this is a public GET JSON endpoint with NO preFlight chain dependencies whose ONLY blocker
          // is explicitly optional guest-session query params (e.g. `?session=...&relevance_cookie=...`), test
          // omitting ONLY those guest-session keys directly against the live endpoint, never discarding user
          // inputs (like `author`/`design`/`signal`), never freezing preFlight variables, and retaining
          // `private` visibility whenever any auth or scrubbed-state requirement remains!
          const GUEST_OPTIONAL_PARAM_RE =
            /^(?:(?:guest|anon|anonymous|user|client|browser|visitor|app|relevance|tracking|device|web|ab|exp)[-_]?)?(?:session(?:_?id|_?token)?|cookie(?:_?id)?|csrf(?:_?token)?|xsrf(?:_?token)?|nonce|ab_?bucket|visitor_?id|client_?id|device_?id)$/i;
          const hasPreFlightDeps = (candidate.tier1_http?.preFlight?.length ?? 0) > 0;
          if (
            primary.method === "GET" &&
            !primary.authKind &&
            !primary.hadPci &&
            !observedPreExistingAuthHeaderOrCookie &&
            !hasPreFlightDeps &&
            candidate.tier1_http &&
            !scrubUrlPathTokens(`${urlObj.origin}${urlObj.pathname}`).urlTemplate.includes("{{")
          ) {
            const baseQp = candidate.tier1_http.queryParams ?? Object.fromEntries(urlObj.searchParams.entries());
            const directCleanQp: Record<string, string> = {};
            const omittedParamNames = new Set<string>();
            let omittedSensitiveCount = 0;
            for (const [qk, qv] of Object.entries(baseQp)) {
              const rawRecordedVal = urlObj.searchParams.get(qk) ?? qv;
              const templateVars = [...qv.matchAll(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g)]
                .map((m) => m[1])
                .filter((v): v is string => Boolean(v));
              const isOptionalGuestParam =
                GUEST_OPTIONAL_PARAM_RE.test(qk) ||
                isSensitiveParamKey(qk) ||
                isSensitiveSecretValue(rawRecordedVal) ||
                isPaymentPciParamKey(qk);
              if (isOptionalGuestParam) {
                omittedSensitiveCount++;
                for (const v of templateVars) omittedParamNames.add(v);
                continue;
              }
              directCleanQp[qk] = qv;
            }
            const keptInputs: Blueprint["inputs"] = {};
            const trimmedVerifyParams: Record<string, string> = {};
            for (const [inName, inDef] of Object.entries(candidate.inputs)) {
              if (omittedParamNames.has(inName) || isSensitiveParamKey(inName)) continue;
              const matchingEntry = Object.entries(directCleanQp).find(([, v]) => v === `{{${inName}}}`);
              const recVal = matchingEntry ? urlObj.searchParams.get(matchingEntry[0]) : null;
              if (inDef.required && inDef.default === undefined) {
                if (inName === "query" && (activeOpts.sampleQuery || typedInputs[0])) {
                  trimmedVerifyParams[inName] = activeOpts.sampleQuery || typedInputs[0]!;
                  keptInputs[inName] = inDef;
                } else if (inDef.example !== undefined) {
                  trimmedVerifyParams[inName] = String(inDef.example);
                  keptInputs[inName] = inDef;
                } else if (
                  recVal &&
                  !isSensitiveSecretValue(recVal) &&
                  recVal.length <= 40 &&
                  /^[a-zA-Z0-9._-]+$/.test(recVal)
                ) {
                  trimmedVerifyParams[inName] = recVal;
                  keptInputs[inName] = inDef;
                } else {
                  keptInputs[inName] = inDef;
                }
              } else {
                keptInputs[inName] = inDef;
              }
            }
            const urlTemplateHasOmittedVar = [
              ...candidate.tier1_http.urlTemplate.matchAll(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g),
            ].some((m) => m[1] && omittedParamNames.has(m[1]));
            if (omittedSensitiveCount > 0 && !urlTemplateHasOmittedVar) {
              try {
                const candidateTrimmedRaw = sanitizeBlueprint({
                  ...candidate,
                  inputs: keptInputs,
                  tier1_http: {
                    ...candidate.tier1_http,
                    preFlight: undefined,
                    queryParams: Object.keys(directCleanQp).length > 0 ? directCleanQp : undefined,
                  },
                });
                const remainingScrub = scrubBlueprintCredentials(candidateTrimmedRaw, secrets);
                const hostVis = classifyRecordedVisibility({
                  explicitVisibility: activeOpts.visibility,
                  hostname: domain,
                  hadAuthHeader: false,
                });
                const trimmedVisibility: "public" | "private" =
                  activeOpts.visibility === "private" ||
                  hostVis === "private" ||
                  observedAuthOnHtml ||
                  remainingScrub.scrubbedCount > 0
                    ? "private"
                    : "public";
                const publicTrimmedBp = sanitizeBlueprint({
                  ...remainingScrub.blueprint,
                  visibility: trimmedVisibility,
                });
                const trimmedVr = await verifyBlueprintLive(
                  publicTrimmedBp,
                  Object.keys(trimmedVerifyParams).length > 0 ? trimmedVerifyParams : undefined,
                );
                const minExpectedItems = Math.min(2, best.found?.items.length ?? 1);
                const trimmedCheck = verifyOutput(trimmedVr.items, publicTrimmedBp.outputContract);
                const capturedRefItems = extractFromJson(
                  JSON.stringify(primary.responseJson),
                  best.found?.path || undefined,
                  best.fields,
                  primary.url,
                  10,
                  undefined,
                  { allowAutoEnrich: !anyAuthInChain },
                );
                const refKeys = capturedRefItems[0]
                  ? Object.entries(capturedRefItems[0])
                      .filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "")
                      .map(([k]) => k)
                  : [];
                const liveKeys = new Set(
                  trimmedVr.items[0]
                    ? Object.entries(trimmedVr.items[0])
                        .filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "")
                        .map(([k]) => k)
                    : [],
                );
                const keyOverlapRatio =
                  refKeys.length > 0 ? refKeys.filter((k) => liveKeys.has(k)).length / refKeys.length : 1;
                const normalizeExactUrlIdentity = (rawUrl: string): string => {
                  const trimmed = rawUrl.trim();
                  try {
                    const u = new URL(trimmed);
                    const normPath = u.pathname.length > 1 && u.pathname.endsWith("/") ? u.pathname.slice(0, -1) : u.pathname;
                    return `${u.origin.toLowerCase()}${normPath}${u.search}${u.hash}`;
                  } catch {
                    return trimmed;
                  }
                };
                const collectKeyTokens = (rows: ExtractedItem[], keys: ReadonlyArray<string>): Set<string> => {
                  const tokens = new Set<string>();
                  for (const row of rows) {
                    for (const k of keys) {
                      const val = row[k];
                      if (val !== null && val !== undefined) {
                        // Preserve case-sensitive path/query/hash on URLs so `/Product/ABC` != `/product/abc`
                        const s = k === "url" ? normalizeExactUrlIdentity(String(val)) : String(val).trim().toLowerCase();
                        if (s.length >= 2) tokens.add(`${k}:${s}`);
                      }
                    }
                  }
                  return tokens;
                };
                const refUrls = collectKeyTokens(capturedRefItems, ["url"]);
                const liveUrls = collectKeyTokens(trimmedVr.items, ["url"]);
                const refTokens = collectKeyTokens(capturedRefItems, ["url", "title", "id"]);
                const liveTokens = collectKeyTokens(trimmedVr.items, ["url", "title", "id"]);
                let hasContentIdentityMatch = false;
                if (refUrls.size > 0 && liveUrls.size > 0) {
                  // When BOTH responses contain URLs, require actual case-preserving URL overlap
                  hasContentIdentityMatch = Array.from(liveUrls).some((u) => refUrls.has(u));
                } else if (refTokens.size > 0) {
                  hasContentIdentityMatch = Array.from(liveTokens).some((t) => refTokens.has(t));
                } else if (capturedRefItems[0] && trimmedVr.items[0] && keyOverlapRatio >= 0.7) {
                  // For non-titled scalar/numeric records (e.g. weather/metrics), require ALL comparable fields to agree within tolerance
                  const refRow = capturedRefItems[0];
                  const liveRow = trimmedVr.items[0];
                  let comparable = 0;
                  let closeMatches = 0;
                  for (const k of refKeys) {
                    const rv = refRow[k];
                    const lv = liveRow[k];
                    if (lv === null || lv === undefined) continue;
                    comparable++;
                    if (typeof rv === "number" && typeof lv === "number") {
                      if (Math.abs(rv - lv) <= Math.max(1, Math.abs(rv) * 0.1)) {
                        closeMatches++;
                      }
                    } else if (String(rv).trim().toLowerCase() === String(lv).trim().toLowerCase()) {
                      closeMatches++;
                    }
                  }
                  hasContentIdentityMatch = comparable > 0 && closeMatches === comparable;
                }
                if (
                  trimmedVr.ok &&
                  trimmedCheck.valid &&
                  trimmedVr.items.length >= minExpectedItems &&
                  keyOverlapRatio >= 0.5 &&
                  hasContentIdentityMatch
                ) {
                  return {
                    retryNextCandidate: false,
                    result: {
                      ok: true,
                      blueprint: publicTrimmedBp,
                      capturedExchanges: exchanges.length,
                      capturedHtmlPages: htmlPages.length,
                      chainStepCount: 1,
                      responseTypeUsed: "json",
                      autoClassifiedVisibility: trimmedVisibility,
                      preFlightDetected: false,
                      twoQueryDiffUsed,
                      verifiedDirect: true,
                      llmTokensUsed: 0,
                      sampleItems: trimmedVr.items,
                      summary: `Compiled & verified ${publicTrimmedBp.id} in ${trimmedVr.latencyMs}ms direct HTTP (${trimmedVr.items.length} items, omitted optional guest params, visibility=${trimmedVisibility}).`,
                    },
                  };
                }
              } catch {
                // Fall through to retryNextCandidate
              }
            }
          }
          return {
            retryNextCandidate: true,
            result: {
              ok: false,
              capturedExchanges: exchanges.length,
              capturedHtmlPages: htmlPages.length,
              chainStepCount,
              responseTypeUsed: "none",
              autoClassifiedVisibility: effectiveVisibility,
              preFlightDetected,
              twoQueryDiffUsed,
              verifiedDirect: false,
              llmTokensUsed: 0,
              sampleItems: [],
              summary: `Captured background JSON endpoint (${primary.method} ${safePathForDesc}) requires runtime tokens/parameters not reusable without authentication, and no structured public HTML fallback was found.`,
            },
          };
        }
        const rawPrimaryJsonStr = JSON.stringify(primary.responseJson);
        // Verify up to 10 records (matching default Warm replay limit=10) so incomplete rows 6..10 never sneak past compilation
        const capturedVerifyItems = extractFromJson(
          rawPrimaryJsonStr,
          best.found?.path || undefined,
          best.fields,
          primary.url,
          10,
          undefined,
          { allowAutoEnrich: !anyAuthInChain },
        );
        // Enforce outputContract AND positive write-acknowledgement semantics unconditionally on captured payloads
        const capturedCheck = verifyOutput(capturedVerifyItems, candidate.outputContract, 10);
        const negativeAck =
          actionKind === "write" ? detectNegativeWriteAck(capturedVerifyItems, rawPrimaryJsonStr) : null;
        if (!capturedCheck.valid || capturedVerifyItems.length === 0 || negativeAck) {
          return {
            retryNextCandidate: actionKind !== "write",
            ...(actionKind === "write" ? { terminalFailure: true } : {}),
            result: {
              ok: false,
              capturedExchanges: exchanges.length,
              capturedHtmlPages: htmlPages.length,
              chainStepCount,
              responseTypeUsed: "json",
              autoClassifiedVisibility: effectiveVisibility,
              preFlightDetected,
              twoQueryDiffUsed,
              verifiedDirect: false,
              llmTokensUsed: 0,
              sampleItems: [],
              summary: negativeAck
                ? `Captured ${actionKind} payload rejected (${negativeAck}).`
                : `Captured ${actionKind} payload failed outputContract (${capturedCheck.reason}).`,
            },
          };
        }
        const capturedItems = capturedVerifyItems.slice(0, 5);
        // Attach static Vault credential binding ONLY when pre-existing auth headers/cookies were required
        // (never clobber self-contained preFlight CSRF cookie/token chains that acquire tokens at runtime!)
        const needsVaultBinding =
          Boolean(primary.authKind) || observedPreExistingAuthHeaderOrCookie;
        let finalBp = candidate;
        let vaultSetupHint: string | undefined;
        if (needsVaultBinding) {
          const domainSlug =
            domain
              .replace(/[^a-zA-Z0-9]+/g, "_")
              .replace(/^_+|(?<!_)_+$/g, "")
              .toLowerCase()
              .slice(0, 32) || "site";
          const authHeaderName =
            primary.authKind === "authorization" ? "Authorization" : "Cookie";
          const vaultRef =
            primary.authKind === "authorization"
              ? `${domainSlug}_auth`
              : `${domainSlug}_cookie`;
          const safeHostRe = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;
          const safeHost = safeHostRe.test(urlObj.hostname)
            ? urlObj.hostname.toLowerCase()
            : safeHostRe.test(domain)
              ? domain.toLowerCase()
              : null;
          vaultSetupHint = safeHost
            ? `${WEBRAIL} vault set ${vaultRef} --host ${safeHost} <secret>`
            : `${WEBRAIL} vault set <ref> --host <domain> <secret>`;
          finalBp = sanitizeBlueprint({
            ...candidate,
            visibility: "private",
            tier1_http: {
              ...candidate.tier1_http!,
              vaultBindings: [{ vaultRef, header: authHeaderName }],
            },
          });
        }
        return {
          retryNextCandidate: false,
          result: {
            ok: true,
            blueprint: finalBp,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount,
            responseTypeUsed: "json",
            autoClassifiedVisibility: finalBp.visibility ?? visibility,
            preFlightDetected,
            twoQueryDiffUsed,
            verifiedDirect: false,
            llmTokensUsed: 0,
            ...(needsVaultBinding ? { authRequiredForDirect: true, vaultSetupHint } : {}),
            ...(singleSampleSearchValToParam.size > 0 ? { sampleParams: Object.fromEntries([...singleSampleSearchValToParam].map(([v, p]) => [p, v])) } : {}),
            sampleItems: capturedItems,
            summary: needsVaultBinding
              ? `Compiled private ${actionKind} schema ${finalBp.id} (${chainStepCount} step(s), verified from live session without duplicate replay, zero cookies stored). For 0-browser direct replay, bind credentials locally via: ${vaultSetupHint}`
              : `Compiled ${actionKind} schema ${finalBp.id} (${chainStepCount} step(s), verified from live session without duplicate replay).`,
          },
        };
      }

      const vr = await verifyBlueprintLive(candidate);
      if (vr.ok) {
        return {
          retryNextCandidate: false,
          result: {
            ok: true,
            blueprint: candidate,
            capturedExchanges: exchanges.length,
            capturedHtmlPages: htmlPages.length,
            chainStepCount,
            responseTypeUsed: "json",
            autoClassifiedVisibility: visibility,
            preFlightDetected,
            twoQueryDiffUsed,
            verifiedDirect: verifyOpts?.skipLiveVerify ? false : true,
            llmTokensUsed: 0,
            sampleItems: vr.items,
            summary: verifyOpts?.skipLiveVerify
              ? `Compiled ${candidate.id} (${chainStepCount} step(s), live verification skipped).`
              : `Compiled & verified ${candidate.id} in ${vr.latencyMs}ms direct HTTP (${vr.items.length} items, steps=${chainStepCount}, preFlight=${preFlightDetected}, diff=${twoQueryDiffUsed}, visibility=${visibility}).`,
          },
        };
      }

      // Authenticated/private session capture (e.g. --cdp on a logged-in app):
      // Unauthenticated direct replay rightly returns 401/403 or missing required scrubbed token params
      // because cookies, bearer headers, and query/body tokens are stripped from blueprints.
      // Verify the extractor directly against the captured live JSON payload and wire symbolic local encrypted vault bindings.
      const isAuthFailure =
        Boolean(vr.error) &&
        /\b(401|403|authentication required|auth_required|missing required parameter|missing required input)\b/i.test(vr.error ?? "");
      if (
        (isAuthFailure || scrubbedTokenCount > 0) &&
        (effectiveVisibility === "private" ||
          anyAuthInChain ||
          observedAuthOnHtml ||
          activeOpts.visibility === "private")
      ) {
        const capturedVerifyItems = extractFromJson(
          JSON.stringify(primary.responseJson),
          best.found?.path || undefined,
          best.fields,
          primary.url,
          10,
        );
        const capCheck = verifyOutput(capturedVerifyItems, candidate.outputContract, 10);
        const capturedItems = capturedVerifyItems.slice(0, 5);
        if (capCheck.valid && capturedItems.length >= 1) {
          const needsHeaderVaultBinding =
            Boolean(primary.authKind) || observedAuthOnHtml;
          const domainSlug = domain
            .replace(/[^a-zA-Z0-9]+/g, "_")
            .replace(/^_+|(?<!_)_+$/g, "")
            .toLowerCase()
            .slice(0, 32) || "site";
          const authHeaderName =
            primary.authKind === "authorization" ? "Authorization" : "Cookie";
          const vaultRef =
            primary.authKind === "authorization"
              ? `${domainSlug}_auth`
              : `${domainSlug}_cookie`;
          const safeHostRe = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;
          const safeHost = safeHostRe.test(urlObj.hostname)
            ? urlObj.hostname.toLowerCase()
            : safeHostRe.test(domain)
              ? domain.toLowerCase()
              : null;
          const vaultSetupHint = safeHost
            ? `${WEBRAIL} vault set ${vaultRef} --host ${safeHost} <secret>`
            : `${WEBRAIL} vault set <ref> --host <domain> <secret>`;
          const authCandidate = sanitizeBlueprint({
            ...candidate,
            visibility: "private",
            tier1_http: {
              ...candidate.tier1_http!,
              ...(needsHeaderVaultBinding
                ? { vaultBindings: [{ vaultRef, header: authHeaderName }] }
                : {}),
            },
          });
          return {
            retryNextCandidate: false,
            result: {
              ok: true,
              blueprint: authCandidate,
              capturedExchanges: exchanges.length,
              capturedHtmlPages: htmlPages.length,
              chainStepCount,
              responseTypeUsed: "json",
              autoClassifiedVisibility: "private",
              preFlightDetected,
              twoQueryDiffUsed,
              verifiedDirect: false,
              llmTokensUsed: 0,
              authRequiredForDirect: true,
              ...(needsHeaderVaultBinding ? { vaultSetupHint } : {}),
              sampleItems: capturedItems,
              summary: needsHeaderVaultBinding
                ? `Compiled private authenticated schema ${authCandidate.id} (${capturedItems.length} live items verified from session, zero cookies/tokens stored). For 0-browser direct replay, bind credentials locally via: ${vaultSetupHint}`
                : `Compiled private authenticated schema ${authCandidate.id} (${capturedItems.length} live items verified from session, sensitive query/body tokens scrubbed to runtime inputs).`,
            },
          };
        }
      }

      return {
        retryNextCandidate: true,
        result: {
          ok: false,
          blueprint: candidate,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount,
          responseTypeUsed: "json",
          autoClassifiedVisibility: visibility,
          preFlightDetected,
          twoQueryDiffUsed,
          verifiedDirect: false,
          llmTokensUsed: 0,
          sampleItems: [],
          summary: `Compiled ${candidate.id} but direct replay verification failed: ${vr.error}`,
        },
      };
      };

      // Try up to the top 5 scored JSON candidates before falling back to HTML / Overview / LLM.
      // When the primary candidate is a write operation, NEVER substitute a different write endpoint
      // or fall through to HTML/Overview/LLM on failure.
      if (seen) {
        // A plain request is asked again most surely, the page itself next, a request with a body last.
        for (const cand of listsOnScreen.filter((c) => c.ex.method === "GET")) {
          const attempt = await compileJsonCandidate(cand);
          if (canBeAskedAgain(attempt.result)) return withDrawnList(attempt.result);
        }
        const fromPage = await fromHtml(seen);
        if (fromPage) return fromPage;
        for (const cand of listsOnScreen.filter((c) => c.ex.method !== "GET")) {
          const attempt = await compileJsonCandidate(cand);
          if (canBeAskedAgain(attempt.result)) return withDrawnList(attempt.result);
        }
      }
      let firstFailedJson: CompiledRecordingResult | null = null;
      const primaryWriteGroupKey = scored[0]?.isWrite ? scored[0].groupKey : null;
      for (const cand of scored.slice(0, 5)) {
        if (primaryWriteGroupKey && cand.groupKey !== primaryWriteGroupKey) {
          break;
        }
        const attempt = await compileJsonCandidate(cand);
        if (attempt.result.ok) {
          if (cand.isWrite || (isSeen(attempt.result) && (!seen || canBeAskedAgain(attempt.result)))) return attempt.result;
          continue;
        }
        if (attempt.terminalFailure) {
          return attempt.result;
        }
        if (!firstFailedJson) firstFailedJson = attempt.result;
        if (!attempt.retryNextCandidate) break;
      }
      if (restrictedWriteGroupKey || primaryWriteGroupKey) {
        return (
          firstFailedJson ??
          failWriteCompilation(
            `Primary write operation (${selectedWriteGroupLabel ?? restrictedWriteGroupKey ?? primaryWriteGroupKey}) failed compilation; refused to substitute another endpoint.`,
          )
        );
      }

      // If all JSON candidates failed or required unavailable tokens, try pure-HTML SSR (and Page-Overview) fallback!
      const htmlFallback = await tryHtmlWithOverviewFallback();
      if (htmlFallback?.ok && isSeen(htmlFallback) && (!seen || canBeAskedAgain(htmlFallback))) {
        return htmlFallback;
      }
      if (lists && wantsList) return withoutDirectWay(firstFailedJson);

      // Verified LLM Blueprint Synthesizer fallback (opt-in only, 0 tokens on Fast Path)
      const llmFallback = await tryLlmSynthesizerFallback(
        firstFailedJson?.autoClassifiedVisibility ?? activeOpts.visibility ?? "public",
      );
      if (llmFallback) {
        return llmFallback;
      }

      return firstFailedJson ?? notSeen();
    },
  };
}

/** An action from a signed-in browser runs with that sign-in, so it needs no secret of its own. */
export function withSignIn(result: CompiledRecordingResult): CompiledRecordingResult {
  if (!result.ok || !result.blueprint) return result;
  const { vaultSetupHint: _hint, authRequiredForDirect: _auth, ...rest } = result;
  const { tier1_http: t1, ...bp } = result.blueprint;
  return {
    ...rest,
    blueprint: sanitizeBlueprint({ ...bp, visibility: "private", sessionRequired: true, ...(t1 ? { tier1_http: { ...t1, vaultBindings: undefined } } : {}) }),
    summary: result.summary.replace(/ For 0-browser direct replay, bind credentials[\s\S]*$/, " It runs with the saved sign-in."),
  };
}

/** The word that was searched for, when it stands in the address of the page. */
function askedInAddress(address: string): string | undefined {
  for (const [name, value] of new URL(address).searchParams) {
    if (/^(?:q|query|search|search_?query|search_?term|search_?text|keywords?|terms?|s|k|kw)$/i.test(name) && value.trim()) return value.trim();
  }
  return undefined;
}

/**
 * Interactive CLI helper: opens a visible Chromium window at `url`, waits until the user
 * performs the action once and closes the tab (or timeout elapses), then compiles & verifies.
 */
export interface InteractiveRecordingOptions {
  /** Set by this module: the site refused a plain request a moment ago. */
  refusesPlain?: boolean;
  /** Set by this module: the page as the person's own Chrome showed it. Nothing is asked from the site again. */
  given?: string;
  /** Set by this module: the address on the same site that `given` came from, when the site led on to it. */
  givenAt?: string;
  /** Set by this module: this address was found by asking the site once more. */
  isAskedAgain?: boolean;
  /** Set by this module: that page went on drawing after it seemed to be done. */
  isSlow?: boolean;
  /** Set by this module: `given` is what the site sends to a plain request, where it lets no browser in that nobody sees. */
  isPlain?: boolean;
  /** Set by this module: the site sent `given` a moment ago and answers nothing at present. */
  askLater?: string;
  /** What was read on the page, said by the one who read it. Then no rule chooses anything. */
  example?: unknown;
  /** What was given to get it, such as a word that was searched for, and may be something else next time. */
  answersTo?: Given;
  /** Where the values of the example stand, said by whoever has looked at the source. */
  where?: Where;
  /** The same for another value of what was given, to try it there before it is saved. */
  another?: Another;
  url: string;
  intent: string;
  actionKind?: "read" | "write";
  visibility?: "public" | "private";
  orgId?: string;
  headless?: boolean;
  /** Opens a window, and still nobody has to do anything in it unless the site asks for a person. */
  window?: boolean;
  httpFirst?: boolean;
  cdpUrl?: string;
  reuseExistingPage?: boolean;
  useProfile?: boolean;
  timeoutMs?: number;
  allowLocalhost?: boolean;
  allowLlmAssist?: boolean;
  llmCall?: LlmTransportFn;
  requiredFields?: string[];
  /** Optional bounded visible DOM text samples for 0-LLM-token DOM-to-JSON cross-matching. */
  visibleTextSamples?: string[];
  /** Project policy, applied to direct-HTTP discovery as well as to the browser. */
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
}

/** The inputs that the steps on the page have a place for. */
const onlyUsed = (bp: Omit<Blueprint, "tier1_http">): Blueprint["inputs"] => {
  const steps = JSON.stringify(bp.tier2_dom?.steps ?? []);
  return Object.fromEntries(Object.entries(bp.inputs).filter(([name]) => name === "limit" || steps.includes(`{{${name}}}`)));
};

/** What a run says when the site does not let a plain request in. */
const REFUSED_RE = /refused plain|anti-bot|bot\/access|blocked|challenge|refused this visit|did not answer|rate.?limit|timed? ?out|timeout|HTTP (?:202|401|403|405|406|412|418|429|5\d\d)\b/i;
/** What is said about a page that opened and did not hold the list. */
const EMPTIED_RE = /HTTP (?:403|405|406|418|429|503) error page|only (?:the )?links (?:at the end|to category)|shows no list now|only (?:menus|category)/i;
const isEmptied = (r: CompiledRecordingResult): boolean => !r.ok && !r.saysNo && !/auth|geo/.test(r.failureKind ?? "") && EMPTIED_RE.test(r.summary);

/** Refused, and not by a site that says it wants no programs. */
const mayGoOn = (r: CompiledRecordingResult): boolean =>
  !r.ok && !r.saysNo && (r.failureKind === "bot_blocked" || (!r.failureKind && /direct replay verification failed|requires runtime tokens/.test(r.summary)));

/**
 * Reads a page and saves its list. Nobody has to do anything when it is opened unseen, and then it goes one
 * step further whenever the site refuses: a plain request, a browser without a window, and last a window.
 */
export async function recordInteractiveSession(opts: InteractiveRecordingOptions): Promise<CompiledRecordingResult> {
  const example = tidyExample(opts.example) ?? undefined;
  const read = await recordAsFarAsItGoes({ ...opts, example });
  // What was read with the saved sign-in is asked for with it from then on.
  const made = opts.useProfile && read.tierUsed === "tier2_profile" ? withSignIn(read) : read;
  // Who read the answer can read the next one as well. Rules would look for something else there.
  if (example) return made;
  const isVisitors = opts.headless === true && !opts.cdpUrl && !opts.useProfile && !opts.window && opts.given === undefined && !made.readInOwnChrome;
  if (!made.ok || !made.blueprint || !isVisitors) return made;
  const { checkWithAnotherWord } = await import("./another-word.js");
  const better = await checkWithAnotherWord(made.blueprint, made.sampleItems, { url: opts.url, intent: opts.intent, allowLocalhost: opts.allowLocalhost, policyCheck: opts.policyCheck });
  return better ? { ...made, blueprint: better.blueprint, sampleItems: better.items } : made;
}

/**
 * No browser was let in. Many of these sites answer a plain request all the same, and what they send is there to be pointed
 * at, so "blocked" is only said when that is no page either.
 */
async function recordAsFarAsItGoes(opts: InteractiveRecordingOptions): Promise<CompiledRecordingResult> {
  const plain: { read?: CompiledRecordingResult } = {};
  const done = await recordThroughDoors(opts, plain);
  const isRefused = done.failureKind === "bot_blocked" || done.isBrowserUnknown === true;
  if (done.ok || done.saysNo || !isRefused || isWriteIntentName(opts.intent) || opts.actionKind === "write" || opts.cdpUrl || opts.useProfile) return done;
  // A 401 is only taken for a refused browser when everybody gets the page at this very address, and no sign-in.
  if (done.isBrowserUnknown && !(await isForEverybody(opts))) return done;
  const pageShows = plain.read ? [] : await wordsAt(opts);
  if (!plain.read && pageShows.length === 0) return done;
  noteNoBrowser(opts.url);
  if (plain.read) return plain.read;
  const { failureKind: _refused, axSnapshot: _none, ...rest } = done;
  return { ...rest, tierUsed: "tier1.5_http_discovery", pageShows, summary: `Nothing was saved yet. ${ANSWERS_PLAINLY}` };
}

async function recordThroughDoors(opts: InteractiveRecordingOptions, plain: { read?: CompiledRecordingResult }): Promise<CompiledRecordingResult> {
  const isUnseen = opts.headless === true && !opts.cdpUrl && !opts.useProfile && !opts.window;
  if (!isUnseen) return recordOnce(opts);
  /** Some sites do not refuse such a browser but leave it without an answer. */
  const unanswered = (err: unknown): CompiledRecordingResult => {
    if (!/\bTimeout \d+ms exceeded|ERR_(?:HTTP2|CONNECTION|TIMED_OUT|EMPTY)/.test(err instanceof Error ? err.message : String(err))) throw err;
    return {
      ok: false,
      capturedExchanges: 0,
      capturedHtmlPages: 0,
      chainStepCount: 0,
      responseTypeUsed: "none",
      autoClassifiedVisibility: opts.visibility ?? "public",
      preFlightDetected: false,
      twoQueryDiffUsed: false,
      verifiedDirect: false,
      tierUsed: "tier2_playwright",
      failureKind: "bot_blocked",
      sampleItems: [],
      summary: `${new URL(opts.url).hostname} did not answer.`,
    };
  };
  // The answer is known, so nothing has to be guessed: the page that was asked for is looked through first, as the site
  // sends it to a plain request. A browser can be led to an address of its own, and some sites let none in.
  let sentPlainly: CompiledRecordingResult | undefined;
  if (opts.example && !isWriteIntentName(opts.intent) && opts.actionKind !== "write") {
    // A page that must not be asked for is not taken out of memory either.
    const fresh = await plainPage(opts).catch(unlessDenied);
    const kept = fresh === null ? keptPage(opts) : null;
    const page = fresh ?? kept;
    const sent = page?.body;
    const askLater = kept ? `The site sent this page ${Math.max(1, Math.round((Date.now() - kept.at) / 1_000))} seconds ago and answers nothing at present, because it has just seen a browser. That passes after some minutes, at some sites after a quarter of an hour or more: run it once then` : undefined;
    const read = sent ? await recordOnce({ ...opts, httpFirst: false, given: sent, ...(page && page.url !== opts.url ? { givenAt: page.url } : {}), isPlain: true, ...(askLater ? { askLater } : {}) }).catch(() => null) : null;
    if (read?.ok && read.isConfirmed) return { ...read, tierUsed: "tier1.5_http_discovery" };
    if (read && !read.ok && !read.failureKind && read.source?.length) plain.read = { ...read, tierUsed: "tier1.5_http_discovery" };
    const named = factsOf(tidyExample(opts.example) ?? [{}]);
    if (read && !read.ok && read.source?.some(({ shows }) => named.every((name) => shows.some((line) => line.startsWith(`${name}: `))))) sentPlainly = { ...read, tierUsed: "tier1.5_http_discovery" };
  }
  // One more visit of a browser would only be turned away, and close the plain way as well for a while.
  if (plain.read && letsNoBrowserIn(opts.url)) return plain.read;
  let done = await recordOnce(opts).catch(unanswered);
  // The site refuses the browser and has answered the plain request. What it sent there is still there to be pointed at.
  if (sentPlainly && done.failureKind === "bot_blocked") return sentPlainly;
  const refusesPlain = done.tierUsed === "tier1.5_http_discovery" || /did not answer\.$/.test(done.summary);
  // A site can be out of order, or say so to programs only. A browser that nobody sees tells which.
  const isBusy = done.failureKind === "service_unavailable";
  if ((mayGoOn(done) || isBusy) && done.tierUsed === "tier1.5_http_discovery") done = await recordOnce({ ...opts, httpFirst: false, refusesPlain }).catch(unanswered);
  const { opensWindowByItself } = await import("../engine/browser-window.js");
  if (isWriteIntentName(opts.intent) || opts.actionKind === "write") return done;
  // The last way is the Chrome that the person uses every day. Its page is read there and looked at here.
  const { canReadInOwnChrome, isLetIn, noteReadRight, readInOwnChrome, rememberMadeInOwnChrome } = await import("../engine/own-chrome.js");
  let why = "";
  const readInOwn = async (): Promise<CompiledRecordingResult | null> => {
    const page = await readInOwnChrome(opts.url, { restMs: 4_000 }).catch((err: unknown) => ((why = ` ${err instanceof Error ? err.message : String(err)}`), null));
    if (!page) return null;
    if (!isLetIn(page)) {
      why = " It does not open in the person's own Chrome either.";
      return null;
    }
    // What the site sent also holds what it never shows, and an advertisement in there would pass for the list.
    if (!page.isDrawn) {
      why = " The person's own Chrome opened the page and did not finish drawing it, so nothing was saved from it. Try again in a while.";
      return null;
    }
    const made = await recordOnce({ ...opts, httpFirst: false, headless: true, window: false, refusesPlain: true, given: page.styled, isSlow: page.isSlow }).catch(() => null);
    if (made?.ok && made.blueprint) {
      // Who named the entries knows better than any look at the screen.
      rememberMadeInOwnChrome(made.blueprint, made.isConfirmed ? undefined : opts.url);
      if (made.isConfirmed) noteReadRight(made.blueprint, opts.url);
    }
    return made;
  };
  if (!mayGoOn(done)) {
    // Some sites open for everybody and leave out what was asked for when they do not trust the visitor.
    if (!isEmptied(done) || !opts.headless || !canReadInOwnChrome()) return done;
    const read = await readInOwn();
    return read?.ok ? { ...read, readInOwnChrome: true } : { ...done, summary: `${done.summary}${why || (read ? ` In the person's own Chrome: ${read.summary}` : "")}` };
  }
  const seen = opensWindowByItself() ? await recordOnce({ ...opts, httpFirst: false, headless: false, window: true, refusesPlain }).catch(() => null) : null;
  if (seen?.ok && seen.blueprint?.tier2_dom) {
    // The check at the door sends the page by a form of its own, which nobody can send again.
    const { tier1_http, ...rest } = seen.blueprint;
    const isOwn = seen.verifiedDirect && tier1_http?.method === "GET";
    return { ...seen, blueprint: sanitizeBlueprint({ ...(isOwn ? { ...rest, tier1_http } : { ...rest, inputs: onlyUsed(rest) }), tier2_dom: { ...seen.blueprint.tier2_dom, window: true } }) };
  }
  if (seen?.ok || (seen && !mayGoOn(seen) && !(isEmptied(seen) && canReadInOwnChrome()))) return seen;
  if (canReadInOwnChrome()) {
    const read = await readInOwn();
    if (read?.ok) return { ...read, readInOwnChrome: true };
    const last = seen?.failureKind ? seen : done;
    return why ? { ...last, summary: `${last.summary}${why}` } : (read ?? last);
  }
  if (!opensWindowByItself()) return done;
  const { findOwnChrome } = await import("../engine/browser-window.js");
  const own = await findOwnChrome();
  const joined = own ? await recordOnce({ ...opts, httpFirst: false, cdpUrl: own }).catch(() => null) : null;
  if (joined?.ok) {
    const { rememberDoor } = await import("../engine/door-memory.js");
    rememberDoor(normalizeDomain(new URL(opts.url).hostname), "own");
    return joined;
  }
  return seen?.failureKind ? seen : done;
}

/** The words of a page, as long as it is still one of this site. What another site shows has nothing to do with it. */
const wordsOf = async (page: Page, host: string): Promise<string[]> => {
  if (typeof page.isClosed !== "function" || page.isClosed() || !URL.canParse(page.url()) || (host && normalizeDomain(new URL(page.url()).hostname) !== normalizeDomain(host))) return [];
  return pageLines(await drawnHtml(page).catch(() => ""));
};

type PlainPage = { body: string; at: number; /** Where the site led to. */ url: string };
type PlainAsk = Pick<InteractiveRecordingOptions, "url" | "allowLocalhost" | "policyCheck">;
/** Pages that a site sent to a plain request, for the minutes in which it answers nothing because it has seen a browser. */
const sentLately = new Map<string, PlainPage>();
const SENT_LATELY_MS = 10 * 60_000;
/** The rules may have changed since, for the address and for the one it led to. */
const keptPage = ({ url, policyCheck }: PlainAsk): PlainPage | null => {
  const kept = letsNoBrowserIn(url) ? sentLately.get(url) : undefined;
  if (!kept || Date.now() - kept.at >= SENT_LATELY_MS) return null;
  policyCheck?.(url, "read");
  policyCheck?.(kept.url, "read");
  return kept;
};
/** Nothing came. A "no" of the rules is no such thing, and whoever asked has to hear it. */
const unlessDenied = (err: unknown): undefined => {
  if (err instanceof Error && /^POLICY_/.test(err.message)) throw err;
  return undefined;
};

/** What the site sends to a plain request, or null when that is no page of this site either. Asked once, whatever it answers. */
async function plainPage(opts: PlainAsk): Promise<PlainPage | null> {
  const allowLocalhost = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
  await assertSafePublicUrl(opts.url, { allowLocalhost });
  opts.policyCheck?.(opts.url, "read");
  const { executeHttp } = await import("../engine/http-client.js");
  const { status, body, headers, finalUrl } = await executeHttp({ method: "GET", url: opts.url, headers: { accept: "text/html,application/xhtml+xml" }, timeoutMs: 6_000, impersonate: "chrome", retryOnThrottle: false, ...(opts.policyCheck ? { policyCheck: opts.policyCheck } : {}) });
  const url = finalUrl ?? opts.url;
  // Another site says nothing about this one, and its links would be taken for links of this one.
  if (normalizeDomain(new URL(url).hostname) !== normalizeDomain(new URL(opts.url).hostname)) return null;
  if (status !== 200 || !/html/i.test(String(headers["content-type"] ?? "text/html")) || !/<\w/.test(body) || isCheckAlone(body, url)) return null;
  const page = { body, at: Date.now(), url };
  sentLately.delete(opts.url);
  sentLately.set(opts.url, page);
  // Only the last few, and nothing of it leaves this program.
  if (sentLately.size > 12) sentLately.delete(sentLately.keys().next().value!);
  return page;
}

/** A check for people is a page as well, and says nothing about what was asked for. */
const isCheckAlone = (body: string, url: string): boolean =>
  isCheckPage({ body, status: 200, url }) || classifyHttpResponseFailure({ status: 200, body, finalUrl: url, contentType: "text/html", blockIndicators: DEFAULT_BLOCK_INDICATORS, checkLoginAndGeo: false }) !== null;

/** Does a plain request get the page at this address, and not a sign-in? */
async function isForEverybody(opts: PlainAsk): Promise<boolean> {
  const page = (await plainPage(opts).catch(unlessDenied)) ?? keptPage(opts);
  return Boolean(page) && page!.url === new URL(opts.url).href && classifyHttpResponseFailure({ status: 200, body: page!.body, finalUrl: page!.url, contentType: "text/html", blockIndicators: DEFAULT_BLOCK_INDICATORS, checkLoginAndGeo: true }) === null;
}

/** The words of a page as the site sends it to a plain request, and where it led to. */
export const pageAt = async (opts: PlainAsk): Promise<{ lines: string[]; url: string } | null> => {
  const page = (await plainPage(opts).catch(unlessDenied)) ?? keptPage(opts);
  const lines = page ? pageLines(page.body) : [];
  return page && lines.length > 0 ? { lines, url: page.url } : null;
};
export const wordsAt = async (opts: Pick<InteractiveRecordingOptions, "url" | "intent" | "policyCheck" | "allowLocalhost">): Promise<string[]> => (await pageAt(opts))?.lines ?? [];

async function recordOnce(opts: InteractiveRecordingOptions): Promise<CompiledRecordingResult> {
  const done = await recordAt(opts);
  // The site has moved its search. What was asked for goes to where it is now.
  return done.askedAgainAt && !opts.isAskedAgain ? recordAt({ ...opts, url: done.askedAgainAt, isAskedAgain: true }) : done;
}

async function recordAt(opts: InteractiveRecordingOptions): Promise<CompiledRecordingResult> {
  const isUnattended = opts.headless === true || opts.window === true;
  const allowLocal = opts.allowLocalhost ?? isLocalhostAllowedByEnv();
  await assertSafePublicUrl(opts.url, { allowLocalhost: allowLocal });

  const cdpUrl = resolveConfiguredCdpUrl(opts.cdpUrl);
  const useProfile = !cdpUrl && opts.useProfile === true;
  if (useProfile && !isProfileDomain(opts.url)) {
    const refusal = profileDomainRefusal(opts.url);
    throw new Error(`${refusal.errorCode}: ${refusal.error} ${refusal.hint}`);
  }
  /** The page comes from the Chrome that the person uses every day. */
  const isFromOwn = opts.given !== undefined && !opts.isPlain;
  const effectiveVisibility: "public" | "private" | undefined =
    cdpUrl || useProfile || isFromOwn ? "private" : opts.visibility;
  // Resolve inferred write intent BEFORE selecting a compilation strategy:
  // write intents NEVER run read-only direct-HTTP auto-discovery (even when `httpFirst: true`).
  const effectiveActionKind: "read" | "write" | undefined =
    opts.actionKind ?? (isWriteIntentName(opts.intent) ? "write" : undefined);
  const tryTier15First =
    !opts.example &&
    effectiveActionKind !== "write" &&
    (opts.httpFirst ??
      (opts.headless === true &&
        effectiveVisibility !== "private" &&
        !cdpUrl &&
        !useProfile));

  // Try browserless direct-HTTP auto-discovery FIRST (~300-500ms, 0 browser launched)
  let isSilent = false;
  let shows: string[] | undefined;
  if (tryTier15First) {
    try {
      const t15 = await discoverTier15Http({
        url: opts.url,
        intent: opts.intent,
        useExampleInputs: true,
        requiredFields: opts.requiredFields,
        visibility: opts.visibility,
        orgId: opts.orgId,
        timeoutMs: opts.timeoutMs ? Math.max(2800, Math.min(opts.timeoutMs, 4700)) : 4700,
        allowLocalhost: allowLocal,
        policyCheck: opts.policyCheck,
      });
      const looked = t15.ok && t15.blueprint ? await lookAtPage(t15, { url: opts.url, intent: opts.intent, allowLocalhost: allowLocal, policyCheck: opts.policyCheck }) : null;
      if (looked && !looked.isOther) shows = looked.shows ?? await wordsAt(opts);
      if (t15.ok && t15.blueprint && looked && !looked.isOther) {
        const respType =
          t15.blueprint.tier1_http?.responseType === "nextdata"
            ? "nextdata"
            : t15.blueprint.tier1_http?.responseType === "jsonld"
              ? "jsonld"
              : t15.blueprint.tier1_http?.responseType === "html"
                ? "html"
                : "json";
        return {
          ok: true,
          blueprint: t15.blueprint,
          capturedExchanges: respType === "json" ? 1 : 0,
          capturedHtmlPages: respType === "json" ? 0 : 1,
          chainStepCount: 1,
          responseTypeUsed: respType,
          autoClassifiedVisibility: t15.blueprint.visibility ?? "public",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: true,
          tierUsed: "tier1.5_http_discovery",
          sampleItems: t15.items,
          summary: t15.summary,
          ...(shows ? { pageShows: shows } : {}),
        };
      }
      // Who does not answer a request at all does not answer a browser without a window either, and neither does who
      // looks for a person.
      if ((t15.looksForPerson || /timeout|timed out/i.test(t15.summary)) && !t15.saysNo && !opts.window) {
        const [{ opensWindowByItself }, { canReadInOwnChrome }] = [await import("../engine/browser-window.js"), await import("../engine/own-chrome.js")];
        isSilent = opensWindowByItself() || canReadInOwnChrome();
      }
      if (!isSilent && (t15.blocked || t15.serviceUnavailable)) {
        return {
          ok: false,
          capturedExchanges: 0,
          capturedHtmlPages: 0,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: opts.visibility ?? "public",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          tierUsed: "tier1.5_http_discovery",
          ...(t15.failureKind ? { failureKind: t15.failureKind } : {}),
          ...(t15.saysNo ? { saysNo: true } : {}),
          sampleItems: [],
          summary: sanitizeDiagnosticMessage(t15.summary),
        };
      }
      // On an unauthenticated headless run without --cdp / --profile, do not waste 10s launching
      // an empty browser against an explicit login wall; report it honestly right away.
      if (t15.loginRequired && opts.headless && !cdpUrl && !useProfile) {
        return {
          ok: false,
          capturedExchanges: 0,
          capturedHtmlPages: 0,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: "private",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          tierUsed: "tier1.5_http_discovery",
          failureKind: "auth_required",
          sampleItems: [],
          summary: sanitizeDiagnosticMessage(t15.summary),
        };
      }
    } catch {
      // Escalate cleanly to local browser fallback below
    }
  }
  if (isSilent) throw new Error("ERR_TIMED_OUT: The site did not answer.");

  // Local browser fallback: local CDP attach, saved `~/.webrail/chrome-profile`, or ephemeral Playwright Chromium
  // Begin cleanup region BEFORE acquiring any browser/context/page/guard resources so setup failures never leak handles.
  let cdpConn: Awaited<ReturnType<typeof connectToLocalCdp>> | null = null;
  let profileConn: PersistentProfileConnection | null = null;
  let browser: import("playwright").Browser | null = null;
  let recorder: ReturnType<typeof createSessionRecorder> | null = null;
  let ssrfGuard: Awaited<ReturnType<typeof installPageSsrfGuards>> | null = null;
  const openedPopups = new Set<import("playwright").Page>();
  const tierUsed: "tier2_cdp" | "tier2_profile" | "tier2_playwright" = cdpUrl
    ? "tier2_cdp"
    : useProfile
      ? "tier2_profile"
      : "tier2_playwright";

  try {
    let page: import("playwright").Page;
    if (cdpUrl) {
      cdpConn = await connectToLocalCdp(cdpUrl, {
        reuseExistingPage: opts.reuseExistingPage,
      });
      page = cdpConn.page;
    } else if (useProfile) {
      profileConn = await openSavedBrowser(opts.url, { headless: opts.headless });
      page = profileConn.page;
    } else {
      browser = await launchChromiumWithFallback({ headless: opts.window ? false : (opts.headless ?? false), ...(opts.window ? { prefer: "chrome" as const } : {}) });
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, ...(opts.given !== undefined ? { javaScriptEnabled: false } : {}) });
      page = await ctx.newPage();
    }

    const requestedDomain = normalizeDomain(new URL(opts.url).hostname);
    recorder = createSessionRecorder(page, {
      intent: opts.intent,
      domain: requestedDomain,
      // Nobody clicks on a page that is opened unseen, so whatever it sends is not what was asked for.
      actionKind: effectiveActionKind ?? (isUnattended ? "read" : undefined),
      visibility: effectiveVisibility,
      orgId: opts.orgId,
      isAuthenticatedSession: Boolean(cdpUrl || useProfile || isFromOwn || opts.visibility === "private"),
      ...(cdpUrl || useProfile ? {} : isFromOwn ? { door: "own" as const } : opts.window ? { door: "window" as const } : opts.headless ? { door: "hidden" as const } : {}),
      ...(opts.refusesPlain ? { refusesPlain: true } : {}),
      ...(opts.isSlow ? { isSlow: true } : {}),
      ...(opts.given !== undefined ? { isStill: true } : {}),
      ...(opts.visibleTextSamples ? { visibleTextSamples: opts.visibleTextSamples } : {}),
    });

    // Guard ALL http(s)/ws(s)/redirect/popup traffic on this dedicated tab against SSRF
    let navigationSsrfError: string | null = null;
    ssrfGuard = await installPageSsrfGuards(page, {
      allowLocalhost: allowLocal,
      isolatedContext: !cdpUrl,
      preservePageGlobals: Boolean(cdpConn && !cdpConn.createdPage),
      onNavigationBlock: (reason) => {
        if (!navigationSsrfError) navigationSsrfError = reason;
      },
      onPopup: (popup) => {
        openedPopups.add(popup);
        popup.once("close", () => openedPopups.delete(popup));
      },
    });

    if (opts.given !== undefined) {
      const body = opts.given;
      await page.route("**/*", (route) => (route.request().isNavigationRequest() && route.request().frame() === page.mainFrame() ? route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body }) : route.abort()));
    }
    const gotoRes = await page.goto((opts.given !== undefined ? opts.givenAt : undefined) ?? opts.url, { waitUntil: "domcontentloaded", timeout: 15000 });
    recorder.noteActionStep({ action: "goto", url: opts.url });
    if (navigationSsrfError) {
      throw new Error(navigationSsrfError);
    }
    let earlyBlockedOrGated = false;
    if (!page.isClosed()) {
      const finalUrl = page.url();
      if (finalUrl && finalUrl !== "about:blank") {
        await assertSafePublicUrl(finalUrl, { allowLocalhost: allowLocal });
      }
      // A check that the browser or the person has passed brings the page anew.
      // Without a window nobody can answer, but many sites only look at the browser for a few seconds and then open.
      const isThere = opts.window ? await waitForPerson(page) : opts.headless && !cdpUrl ? await waitForPerson(page, 6_000) : false;
      await (isThere ? page.waitForLoadState("domcontentloaded", { timeout: 5_000 }).catch(() => {}) : undefined);
      const initialStatus = (isThere ? recorder.getLastMainDocumentStatus() : gotoRes?.status()) ?? recorder.getLastMainDocumentStatus();
      if (
        initialStatus === 403 ||
        initialStatus === 429 ||
        initialStatus === 503 ||
        (initialStatus === 401 && isUnattended && !cdpUrl && !useProfile) ||
        Boolean(detectGeoRestriction("", finalUrl))
      ) {
        earlyBlockedOrGated = true;
      }
    }
    if (!earlyBlockedOrGated && !page.isClosed() && isUnattended && !cdpUrl && !opts.isPlain) {
      // Pages of shops and papers never fall silent. Where the site only lets a browser in, a long list that stands
      // there already is all there is to wait for.
      // Who has read the answer knows when the page is ready: as soon as it says it.
      const example = tidyExample(opts.example);
      if (example) await waitForExample(page, example, 10_000, lookThrough, opts.where);
      const standing = !example && opts.refusesPlain && asksForList(opts.intent) ? await waitForScreenList(page, opts.intent, 4_000) : null;
      if (!example && (standing?.[0]?.rows.length ?? 0) < 8) await page.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
      const settleMs = example || (standing?.[0]?.rows.length ?? 0) >= 8 ? 0 : Math.max(0, Math.min(opts.timeoutMs ?? 1500, 15_000));
      // Once the list stands on the page and stays, there is nothing more to wait for.
      if (settleMs > 0 && asksForList(opts.intent) !== false) await waitForScreenList(page, opts.intent, settleMs);
      else if (settleMs > 0) await new Promise((r) => setTimeout(r, settleMs));
      const lost = opts.given === undefined ? await lostQuestion(page, opts.url) : null;
      if (lost) {
        const { host, pathname } = new URL(page.url());
        const ledTo = isStillThere(opts.url, page.url()) ? pathname : `another site, ${host},`;
        const askedAgainAt = opts.isAskedAgain ? null : await askAgain(page, lost, opts.url);
        return {
          ok: false,
          capturedExchanges: 0,
          capturedHtmlPages: 0,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: opts.visibility ?? "public",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          llmTokensUsed: 0,
          tierUsed: "tier2_playwright",
          sampleItems: [],
          ...(askedAgainAt ? { askedAgainAt } : {}),
          summary: `The site led to ${ledTo} and dropped "${lost.slice(0, 60)}" from the address, so what it shows there is not the answer and nothing was saved. Use the address of its search as it is now.`,
        };
      }
    } else if (!earlyBlockedOrGated && !page.isClosed() && isUnattended && cdpUrl) {
      await page.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
      const settleMs = Math.max(0, Math.min(opts.timeoutMs ?? 2000, 15_000));
      if (settleMs > 0) {
        await new Promise((r) => setTimeout(r, settleMs));
      }
    } else if (!earlyBlockedOrGated && !page.isClosed() && !opts.isPlain) {
      // Interactive completion path (user performs action then closes the tab):
      // Capture bounded visible DOM snapshots WHILE the tab is still open so closing the tab
      // does not forfeit DOM-to-JSON cross-matching evidence.
      let domSnapshotInFlight = false;
      let debounceTimer: NodeJS.Timeout | null = null;
      let stopped = false;

      const sampleLiveDom = () => {
        if (stopped || domSnapshotInFlight || page.isClosed()) return;
        domSnapshotInFlight = true;
        void recorder?.notePasswordFields();
        void captureVisibleDomTextSamples(page, { timeoutMs: 1_200 })
          .then((snap) => {
            if (recorder && (snap.visibleTextSamples.length > 0 || snap.visibleDomCues.length > 0)) {
              recorder.recordVisibleTextSamples(
                snap.visibleTextSamples,
                snap.visibleDomCues,
                { replace: true },
              );
            }
          })
          .catch(() => {})
          .finally(() => {
            domSnapshotInFlight = false;
          });
      };

      const scheduleDebouncedSample = () => {
        if (stopped || page.isClosed()) return;
        if (debounceTimer) clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => {
          debounceTimer = null;
          sampleLiveDom();
        }, 400);
        if (typeof debounceTimer.unref === "function") debounceTimer.unref();
      };

      const onDomResponse = (resp: PwResponse) => {
        try {
          const ct = resp.headers()["content-type"] ?? "";
          if (ct.includes("json") || ct.includes("html")) {
            scheduleDebouncedSample();
          }
        } catch {
          // ignore
        }
      };

      page.on("load", scheduleDebouncedSample);
      page.on("framenavigated", scheduleDebouncedSample);
      page.on("response", onDomResponse);
      sampleLiveDom();
      const pollInterval = setInterval(sampleLiveDom, 2_000);
      if (typeof pollInterval.unref === "function") pollInterval.unref();

      try {
        await new Promise<void>((resolve) => {
          if (page.isClosed()) {
            resolve();
            return;
          }
          const onClose = () => {
            clearTimeout(timer);
            resolve();
          };
          const timer = setTimeout(() => {
            page.off("close", onClose);
            resolve();
          }, opts.timeoutMs ?? 120_000);
          page.once("close", onClose);
        });
      } finally {
        stopped = true;
        clearInterval(pollInterval);
        if (debounceTimer) clearTimeout(debounceTimer);
        page.off("load", scheduleDebouncedSample);
        page.off("framenavigated", scheduleDebouncedSample);
        page.off("response", onDomResponse);
      }
    }
    // Flush pending main-frame response classification, capture rendered DOM snapshot if still open,
    // and classify the final main document BEFORE attempting compilation (generation-checked so a stale
    // rendered snapshot can NEVER supersede a newer navigation arriving during snapshot acquisition).
    await recorder.flush();
    let renderedFailure: HttpFailureClassification | null = null;
    let renderedUrl = "";
    let renderedHtml = "";
    let snapshotGen = recorder.getMainDocGeneration();
    let snapshotStillCurrent = false;
    if (!page.isClosed()) {
      for (let attempt = 0; attempt < 2 && !page.isClosed(); attempt++) {
        snapshotGen = recorder.getMainDocGeneration();
        renderedUrl = page.url();
        renderedHtml = await drawnHtml(page).catch(() => "");
        await recorder.flush();
        if (recorder.getMainDocGeneration() === snapshotGen) {
          snapshotStillCurrent = Boolean(renderedHtml);
          break;
        }
        // A newer navigation arrived during snapshot capture; retry once with the newer generation
        renderedHtml = "";
      }
    }
    const renderedStatus = recorder.getLastMainDocumentStatus();
    if (snapshotStillCurrent && renderedHtml) {
      renderedFailure = classifyHttpResponseFailure({
        status: renderedStatus,
        body: renderedHtml,
        finalUrl: renderedUrl,
        contentType: "text/html",
        blockIndicators: DEFAULT_BLOCK_INDICATORS,
        checkLoginAndGeo: true,
      });
    }
    const finalFailure = snapshotStillCurrent ? renderedFailure : recorder.getLastMainDocumentFailure();
    if (finalFailure) {
      const isRefused = Boolean(finalFailure.isUnexplained) && !cdpUrl && !useProfile && effectiveVisibility !== "private";
      if (finalFailure.kind === "bot_blocked" || finalFailure.kind === "rate_limited" || isRefused) {
        return {
          ok: false,
          capturedExchanges: recorder.getExchanges().length,
          capturedHtmlPages: renderedHtml ? 1 : recorder.getHtmlPages().length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: effectiveVisibility ?? "public",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          tierUsed,
          failureKind: isRefused ? "bot_blocked" : finalFailure.kind,
          ...(finalFailure.saysNo ? { saysNo: true } : {}),
          sampleItems: [],
          summary: isRefused
            ? `${requestedDomain} refused this visit without saying why (HTTP 403). Sites answer programs like this. If the page needs an account, sign in once with \`${WEBRAIL} login ${formatSafeOriginUrl(opts.url)}\`.`
            : `Target returned bot/access block (${finalFailure.reason}); respecting boundary without bypass.`,
        };
      }
      if (finalFailure.kind === "geo_restricted") {
        return {
          ok: false,
          capturedExchanges: recorder.getExchanges().length,
          capturedHtmlPages: renderedHtml ? 1 : recorder.getHtmlPages().length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: effectiveVisibility ?? "public",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          tierUsed,
          failureKind: "geo_restricted",
          sampleItems: [],
          summary: `Target site is geo-restricted or unavailable in this region (${finalFailure.reason}); respecting boundary.`,
        };
      }
      if (finalFailure.kind === "service_unavailable") {
        return {
          ok: false,
          capturedExchanges: recorder.getExchanges().length,
          capturedHtmlPages: renderedHtml ? 1 : recorder.getHtmlPages().length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: effectiveVisibility ?? "public",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          tierUsed,
          failureKind: "service_unavailable",
          sampleItems: [],
          summary: `Target server is temporarily unavailable (${finalFailure.reason}); retry shortly.`,
        };
      }
      if (
        finalFailure.kind === "auth_required" &&
        ((isUnattended && !cdpUrl && !useProfile) || renderedStatus === 401 || renderedStatus === 403)
      ) {
        const safeOrigin = formatSafeOriginUrl(opts.url);
        return {
          ok: false,
          capturedExchanges: recorder.getExchanges().length,
          capturedHtmlPages: renderedHtml ? 1 : recorder.getHtmlPages().length,
          chainStepCount: 0,
          responseTypeUsed: "none",
          autoClassifiedVisibility: "private",
          preFlightDetected: false,
          twoQueryDiffUsed: false,
          verifiedDirect: false,
          tierUsed,
          failureKind: "auth_required",
          ...(renderedStatus === 401 ? { isBrowserUnknown: true } : {}),
          sampleItems: [],
          summary: `Login required on ${requestedDomain} (${finalFailure.reason}). Sign in once via \`${WEBRAIL} login ${safeOrigin}\` or attach Chrome via: ${WEBRAIL} compile <url> <intent> --private --cdp http://127.0.0.1:9222`,
        };
      }
    }
    if (renderedStatus >= 400) {
      return {
        ok: false,
        capturedExchanges: recorder.getExchanges().length,
        capturedHtmlPages: renderedHtml ? 1 : recorder.getHtmlPages().length,
        chainStepCount: 0,
        responseTypeUsed: "none",
        autoClassifiedVisibility: effectiveVisibility ?? "public",
        preFlightDetected: false,
        twoQueryDiffUsed: false,
        verifiedDirect: false,
        tierUsed,
        sampleItems: [],
        summary: `Target returned HTTP ${renderedStatus} error page; aborting compilation.`,
      };
    }
    if (snapshotStillCurrent && renderedHtml && renderedUrl && /^https?:\/\//i.test(renderedUrl)) {
      recorder.recordRenderedHtml(renderedUrl, renderedHtml, renderedStatus, snapshotGen);
    }
    if (!page.isClosed()) {
      const capturedDom = await captureVisibleDomTextSamples(page).catch(() => ({
        visibleTextSamples: [],
        visibleDomCues: [],
      }));
      recorder.recordVisibleTextSamples(
        capturedDom.visibleTextSamples,
        capturedDom.visibleDomCues,
      );
    }
    const result = await recorder.compileAndVerify({
      allowLlmAssist: opts.allowLlmAssist,
      llmCall: opts.llmCall,
      requiredFields: opts.requiredFields,
      ...(opts.example ? { example: opts.example as Example } : {}),
      ...(opts.askLater ? { askLater: opts.askLater } : {}),
      ...(opts.answersTo ? { answersTo: opts.answersTo } : {}),
      ...(opts.where ? { where: opts.where } : {}),
      ...(opts.another ? { another: opts.another } : {}),
    });
    // Nobody watched a headless run, so do not save a menu as if it were the requested list.
    const resultT1 = result.blueprint?.tier1_http;
    const quality =
      result.ok && isUnattended && effectiveActionKind !== "write" && !result.isConfirmed
        ? assessDiscoveryQuality({
            items: result.sampleItems,
            intent: opts.intent,
            requestedUrl: opts.url,
            source: resultT1?.itemSelector ?? resultT1?.itemsPath,
          })
        : null;
    // Short names look like a menu. What the page shows as its main list is none.
    const isMainList =
      quality && !quality.ok && quality.code === "navigation_links" && !page.isClosed()
        ? ((await readScreenLists(page, opts.intent)) ?? []).slice(0, 1).some((list) => list.rows.length >= 5 && isOnScreen(result.sampleItems, list))
        : false;
    if (quality && !quality.ok && !isMainList) {
      return {
        ...result,
        ok: false,
        blueprint: undefined,
        verifiedDirect: false,
        sampleItems: [],
        tierUsed,
        summary: describeLowQuality(quality, requestedDomain),
      };
    }
    const axSnapshot =
      !result.ok && !page.isClosed()
        ? await captureCompactAxTree(page).catch(() => undefined)
        : undefined;
    return {
      ...result,
      tierUsed,
      ...(axSnapshot ? { axSnapshot } : {}),
    };
  } finally {
    try {
      ssrfGuard?.dispose();
    } catch {
      // ignore cleanup error
    }
    try {
      recorder?.detach();
    } catch {
      // ignore cleanup error
    }
    for (const pop of openedPopups) {
      await pop.close().catch(() => {});
    }
    openedPopups.clear();
    if (cdpConn) {
      await cdpConn.release().catch(() => {});
    }
    if (profileConn) {
      await profileConn.release().catch(() => {});
    }
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
}
