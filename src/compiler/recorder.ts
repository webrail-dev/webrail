import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { type Page, type Response as PwResponse } from "playwright";
import { launchChromiumWithFallback } from "../engine/dom-runner.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  installPageSsrfGuards,
  launchPersistentProfilePage,
  resolveConfiguredCdpUrl,
  type CompactAxSnapshot,
  type PersistentProfileConnection,
} from "../engine/cdp-fallback.js";
import { discoverTier15Http } from "./tier15-discovery.js";
import {
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  scrubBlueprintForPublicShare,
  scrubUrlPathTokens,
  type Blueprint,
  type PreFlightStep,
} from "../schema/blueprint.js";
export { scrubBlueprintForPublicShare };
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { WebRailRunner } from "../engine/runner.js";
import {
  alignSemanticFields,
  inferDynamicParameters,
  isSafeRecordedDefaultValue,
  resolveSafeRecordedDefault,
  SAFE_RECORDED_DEFAULT_KEY_RE,
  synthesizePreFlightCsrfStep,
} from "./diff-infer.js";
import {
  inferHtmlBlueprintFromPages,
  type RecordedHtmlPage,
} from "./html-infer.js";
import { compileMultiStepChain } from "./chain-compiler.js";
import { assertSafePublicUrl, isPrivateOrReservedIp } from "../engine/net-guard.js";
import {
  extractFromJson,
  verifyOutput,
  type ExtractedItem,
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

const NOISE_PATH_REGEX =
  /\/(feature[-_]?flags?|config|metrics|telemetry|analytics|translations?|settings|context|consent|cookies?|browsing_context|ravenconfig|revenuesourcemaps|envelope|session|health|ping|_assets\/|tags\/|header-lazy|country_regions|manifest\.json|site\.webmanifest|asset-manifest\.json|browserconfig\.xml)/i;

const DATA_ENDPOINT_HINT_REGEX =
  /\/(search|suggest|products?|jobs?|items?|catalog|listings?|repos?|repositories|packages?|mods?|projects?|articles?|stories|papers?|books?|issues?|graphql|query)\b/i;

function rootSiteDomain(hostname: string): string {
  const parts = normalizeDomain(hostname).split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  return parts.slice(-2).join(".");
}

export interface RecordedExchange {
  timestamp: number;
  method: "GET" | "POST";
  url: string;
  pathname: string;
  postData?: string;
  requestHeaders?: Record<string, string>;
  hadAuthHeader?: boolean;
  /** Strictly non-secret auth mechanism observed (never stores secret values). */
  authKind?: "authorization" | "cookie";
  status: number;
  responseJson: unknown;
}

export interface SessionRecorderOptions {
  intent: string;
  domain?: string;
  actionKind?: "read" | "write";
  visibility?: "public" | "private";
  orgId?: string;
  sampleQuery?: string;
}

export interface CompiledRecordingResult {
  ok: boolean;
  blueprint?: Blueprint;
  capturedExchanges: number;
  capturedHtmlPages: number;
  chainStepCount: number;
  responseTypeUsed: "json" | "html" | "jsonld" | "nextdata" | "none";
  autoClassifiedVisibility: "public" | "private";
  preFlightDetected: boolean;
  twoQueryDiffUsed: boolean;
  verifiedDirect: boolean;
  /** True when the action succeeded in an authenticated session (e.g. --cdp) and requires Blind Local Vault credentials for direct HTTP replay. */
  authRequiredForDirect?: boolean;
  /** Safe local CLI command to bind credentials in Blind Local Vault for 0-browser direct replay. */
  vaultSetupHint?: string;
  tierUsed?: "tier1.5_http_discovery" | "tier2_cdp" | "tier2_profile" | "tier2_playwright";
  axSnapshot?: CompactAxSnapshot;
  sampleItems: ExtractedItem[];
  summary: string;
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

function hasSensitiveAuthSignal(opts: {
  pathname: string;
  searchParams?: URLSearchParams;
  cookieHeader?: string;
  setCookieHeader?: string;
  authorization?: string;
  postData?: string;
}): boolean {
  if (opts.authorization) return true;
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
  return opts.explicitVisibility ?? "public";
}

function isAnalyticsHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return ANALYTICS_BLOCKLIST.some((blocked) => h === blocked || h.endsWith(`.${blocked}`));
}

function findBestArrayOrObject(
  obj: unknown,
  prefix = "",
  depth = 0,
): { path: string; items: Record<string, unknown>[] } | null {
  if (depth > 4 || !obj || typeof obj !== "object") return null;
  if (Array.isArray(obj)) {
    const records = obj.filter(
      (x): x is Record<string, unknown> =>
        Boolean(x) && typeof x === "object" && !Array.isArray(x),
    );
    if (records.length >= 1) {
      return { path: prefix, items: records };
    }
    return null;
  }
  let best: { path: string; items: Record<string, unknown>[] } | null = null;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const nextPath = prefix ? `${prefix}.${k}` : k;
    const candidate = findBestArrayOrObject(v, nextPath, depth + 1);
    if (candidate && (!best || candidate.items.length > best.items.length)) {
      best = candidate;
    }
  }
  return best;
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
export function createSessionRecorder(
  page: Page,
  opts: SessionRecorderOptions,
) {
  const exchanges: RecordedExchange[] = [];
  const htmlPages: RecordedHtmlPage[] = [];
  const pendingReads = new Set<Promise<void>>();
  let detectedCsrfStep: PreFlightStep | null = null;
  let detectedCsrfValue: string | null = null;
  let observedAuthOnHtml = false;

  let lastPageHost = "";
  const trackPageHost = () => {
    try {
      const pu = new URL(page.url());
      if (pu.hostname) lastPageHost = normalizeDomain(pu.hostname);
    } catch {
      // ignore about:blank
    }
  };
  page.on("framenavigated", trackPageHost);
  trackPageHost();

  const readResponseTextBounded = async (
    response: PwResponse,
    timeoutMs = 2500,
  ): Promise<string> => {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        response.text().catch(() => ""),
        new Promise<string>((resolve) => {
          timer = setTimeout(() => resolve(""), timeoutMs);
          if (typeof timer.unref === "function") timer.unref();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  const onResponse = (response: PwResponse) => {
    trackPageHost();
    const task = (async () => {
      try {
        const status = response.status();
        if (status < 200 || status >= 400) return;
        const urlObj = new URL(response.url());
        if (isAnalyticsHost(urlObj.hostname)) return;

        const req = response.request();
        const method = req.method();
        const [rawReqHeaders, rawResHeaders] = await Promise.all([
          req.allHeaders().catch(() => req.headers()),
          response.allHeaders().catch(() => response.headers()),
        ]);
        const ct = (rawResHeaders["content-type"] ?? "").toLowerCase();
        const postData = method === "POST" || method === "PUT" || method === "PATCH"
          ? (req.postData() ?? undefined)
          : undefined;

        // Fail-closed auth/session/login detection across EVERY response (2xx + 3xx redirects, Set-Cookie via allHeaders)
        if (
          hasSensitiveAuthSignal({
            pathname: urlObj.pathname,
            searchParams: urlObj.searchParams,
            cookieHeader: rawReqHeaders.cookie,
            setCookieHeader: rawResHeaders["set-cookie"],
            authorization: rawReqHeaders.authorization,
            postData,
          })
        ) {
          observedAuthOnHtml = true;
        }
        if (status >= 300) return;

        // Capture HTML pages for both CSRF pre-flight tokens AND pure-SSR HTML auto-compilation
        if (ct.includes("text/html") && method === "GET") {
          const html = await readResponseTextBounded(response, 2500);
          if (html && html.length < 3_500_000) {
            if (!detectedCsrfStep && html.length < 500_000) {
              const step = synthesizePreFlightCsrfStep(html, response.url());
              if (step) {
                detectedCsrfStep = step;
                detectedCsrfValue = extractFirstCsrfTokenValue(html);
              }
            }
            if (htmlPages.length < 8) {
              htmlPages.push({
                timestamp: Date.now(),
                url: response.url(),
                pathname: urlObj.pathname,
                status,
                html,
              });
            }
          }
          return;
        }

        if (!ct.includes("application/json")) return;
        if (method !== "GET" && method !== "POST") return;

        const text = await readResponseTextBounded(response, 2500);
        if (!text || text.length > 600_000) return;
        const parsed = JSON.parse(text) as unknown;

        const safeReqHeaders: Record<string, string> = {};
        for (const [hk, hv] of Object.entries(rawReqHeaders)) {
          const lower = hk.toLowerCase();
          if (lower.startsWith("x-") && lower !== "x-forwarded-for") {
            safeReqHeaders[hk] = hv;
          }
        }

        exchanges.push({
          timestamp: Date.now(),
          method,
          url: response.url(),
          pathname: urlObj.pathname,
          postData: method === "POST" ? postData : undefined,
          requestHeaders: Object.keys(safeReqHeaders).length > 0 ? safeReqHeaders : undefined,
          hadAuthHeader:
            Boolean(rawReqHeaders.authorization) ||
            hasSessionAuthCookie(rawReqHeaders.cookie) ||
            hasSensitiveAuthSignal({
              pathname: urlObj.pathname,
              searchParams: urlObj.searchParams,
              setCookieHeader: rawResHeaders["set-cookie"],
              postData,
            }),
          authKind: rawReqHeaders.authorization
            ? "authorization"
            : hasSessionAuthCookie(rawReqHeaders.cookie)
              ? "cookie"
              : undefined,
          status,
          responseJson: parsed,
        });
      } catch {
        // Never disrupt the user's browser session
      }
    })();
    pendingReads.add(task);
    void task.finally(() => pendingReads.delete(task));
  };

  page.on("response", onResponse);

  return {
    getExchanges: () => [...exchanges],

    async flush(timeoutMs = 3000): Promise<void> {
      const tasks = Array.from(pendingReads);
      if (tasks.length === 0) return;
      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([
          Promise.allSettled(tasks),
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, timeoutMs);
            if (typeof timer.unref === "function") timer.unref();
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    },

    detach(): void {
      page.off("response", onResponse);
      page.off("framenavigated", trackPageHost);
    },

    async compileAndVerify(verifyOpts?: {
      skipLiveVerify?: boolean;
      intent?: string;
      domain?: string;
      actionKind?: "read" | "write";
      visibility?: "public" | "private";
      orgId?: string;
    }): Promise<CompiledRecordingResult> {
      await this.flush();
      const effOpts: SessionRecorderOptions = {
        ...opts,
        ...(verifyOpts?.intent ? { intent: verifyOpts.intent } : {}),
        ...(verifyOpts?.domain ? { domain: verifyOpts.domain } : {}),
        ...(verifyOpts?.actionKind ? { actionKind: verifyOpts.actionKind } : {}),
        ...(verifyOpts?.visibility ? { visibility: verifyOpts.visibility } : {}),
        ...(verifyOpts?.orgId ? { orgId: verifyOpts.orgId } : {}),
      };
      // Shadow outer opts inside compileAndVerify cleanly so overrides apply everywhere
      const activeOpts = effOpts;

      const verifyBlueprintLive = async (
        candidate: Blueprint,
      ): Promise<{ ok: boolean; latencyMs: number; items: ExtractedItem[]; error?: string }> => {
        if (verifyOpts?.skipLiveVerify) {
          return { ok: true, latencyMs: 0, items: [] };
        }
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-rec-"));
        try {
          const tmpReg = new BlueprintRegistry(tmpDir);
          tmpReg.save(candidate);
          const runner = new WebRailRunner(tmpReg);
          const testParams: Record<string, string | number | boolean> = { limit: 3 };
          for (const [k, def] of Object.entries(candidate.inputs)) {
            if (def.default !== undefined) testParams[k] = def.default;
          }
          const verifyRes = await runner.run(candidate.domain, candidate.intent, testParams, {
            allowBrowserFallback: false,
            autoHeal: false,
            noCache: true,
            limit: 3,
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

      const isWriteIntentName =
        /^(?:add|create|update|delete|remove|submit|post|save|rename|edit|set|send|star|follow|archive|publish|invite|assign)_/i.test(
          activeOpts.intent,
        );
      const desiredKind: "read" | "write" | undefined =
        activeOpts.actionKind ?? (isWriteIntentName ? "write" : undefined);
      let visitedPageHost = lastPageHost;
      if (!visitedPageHost) {
        try {
          const pu = new URL(page.url());
          if (pu.hostname) visitedPageHost = normalizeDomain(pu.hostname);
        } catch {
          // page may already be closed
        }
      }
      const targetRootDomain = rootSiteDomain(activeOpts.domain ?? visitedPageHost);

      const tryHtmlAutoCompile = async (): Promise<CompiledRecordingResult | null> => {
        if (htmlPages.length === 0) return null;
        const firstHost = new URL(htmlPages[htmlPages.length - 1].url).hostname;
        const vis = classifyRecordedVisibility({
          explicitVisibility: activeOpts.visibility,
          hostname: activeOpts.domain ?? (visitedPageHost || firstHost),
          hadAuthHeader: observedAuthOnHtml,
        });
        const inferred = inferHtmlBlueprintFromPages(htmlPages, {
          intent: activeOpts.intent,
          domain: activeOpts.domain ?? (visitedPageHost && visitedPageHost !== "blank" ? visitedPageHost : undefined),
          visibility: vis,
          orgId: activeOpts.orgId,
        });
        if (!inferred) return null;
        const scrubbedHtml = scrubBlueprintCredentials(inferred.blueprint);
        const cleanHtmlBp = sanitizeBlueprint({
          ...scrubbedHtml.blueprint,
          visibility: scrubbedHtml.scrubbedCount > 0 ? "private" : vis,
        });
        const vr = await verifyBlueprintLive(cleanHtmlBp);
        return {
          ok: vr.ok,
          blueprint: cleanHtmlBp,
          capturedExchanges: exchanges.length,
          capturedHtmlPages: htmlPages.length,
          chainStepCount: 1,
          responseTypeUsed: inferred.responseType,
          autoClassifiedVisibility: cleanHtmlBp.visibility ?? vis,
          preFlightDetected: Boolean(detectedCsrfStep),
          twoQueryDiffUsed: inferred.twoUrlDiffUsed,
          verifiedDirect: verifyOpts?.skipLiveVerify ? false : vr.ok,
          sampleItems: vr.items,
          summary: vr.ok
            ? `Compiled & verified ${cleanHtmlBp.id} via ${inferred.selectorSummary} in ${vr.latencyMs}ms direct HTTP (${vr.items.length} items, diff=${inferred.twoUrlDiffUsed}, visibility=${cleanHtmlBp.visibility ?? vis}).`
            : `Compiled HTML blueprint ${cleanHtmlBp.id} (${inferred.selectorSummary}) but direct replay verification failed: ${vr.error}`,
        };
      };

      if (exchanges.length === 0) {
        const htmlResult = await tryHtmlAutoCompile();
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
          sampleItems: [],
          summary: "No usable JSON/GraphQL or repeating-card HTML pages were captured during the session.",
        };
      }

      // Filter clean first-party / non-noise JSON exchanges for scoring and multi-step chain tracing
      const cleanExchanges = exchanges.filter((ex) => {
        const u = new URL(ex.url);
        return !NOISE_PATH_REGEX.test(u.pathname);
      });

      // Prefer same-site, non-noise, chained, diffable, item-rich endpoints over third-party widgets/configs
      const scored = cleanExchanges
        .map((ex, idx) => {
          const urlObj = new URL(ex.url);
          const found = findBestArrayOrObject(ex.responseJson);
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
          const fields = itemSample
            ? alignSemanticFields(itemSample, urlObj.origin)
            : {};
          const exRoot = rootSiteDomain(urlObj.hostname);
          const hasSiblings = cleanExchanges.some(
            (other) =>
              other.method === ex.method &&
              other.pathname === ex.pathname &&
              (other.url !== ex.url || other.postData !== ex.postData),
          );
          // Probe whether this exchange consumes dynamic IDs/tokens from earlier steps (multi-step chain!)
          const chainProbe =
            idx > 0
              ? compileMultiStepChain(cleanExchanges, idx, {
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
          if (desiredKind === "write" && ex.method === "POST") score += 100;
          if (desiredKind === "read" && ex.method === "GET") score += 20;
          if (fields.title) score += 25;
          if (hasSiblings) score += 150;
          if (chainHops > 0) score += 140 * chainHops;
          if (DATA_ENDPOINT_HINT_REGEX.test(urlObj.pathname)) score += 60;
          if (
            urlObj.searchParams.has("q") ||
            urlObj.searchParams.has("query") ||
            urlObj.searchParams.has("search")
          ) {
            score += 50;
          }
          if (targetRootDomain && exRoot === targetRootDomain) {
            score += 80;
          } else if (targetRootDomain && exRoot !== targetRootDomain) {
            score -= 100;
          }
          return { ex, idx, found, fields, score, chainHops };
        })
        .filter((s) => Object.keys(s.fields).length > 0 && s.score > 0)
        .sort((a, b) => b.score - a.score);

      const best = scored[0];
      if (!best) {
        const htmlResult = await tryHtmlAutoCompile();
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
          sampleItems: [],
          summary: `Captured ${exchanges.length} JSON exchanges but none mapped to recognizable first-party action data.`,
        };
      }

      const primary = best.ex;
      const urlObj = new URL(primary.url);
      const domain = normalizeDomain(
        activeOpts.domain ?? (visitedPageHost && visitedPageHost !== "blank" ? visitedPageHost : urlObj.hostname),
      );
      const actionKind: "read" | "write" =
        desiredKind ?? (primary.method === "POST" ? "write" : "read");

      // Check if the user triggered the same endpoint twice with different inputs -> run 2-Query Diff!
      const siblings = cleanExchanges.filter(
        (e) =>
          e.method === primary.method &&
          e.pathname === primary.pathname &&
          (e.url !== primary.url || e.postData !== primary.postData),
      );

      let urlTemplate = `${urlObj.origin}${urlObj.pathname}`;
      let queryParams: Record<string, string> = {};
      let bodyTemplate = primary.postData;
      let requestHeaders: Record<string, string> =
        primary.method === "POST"
          ? { "content-type": "application/json", accept: "application/json" }
          : { accept: "application/json" };
      const inputs: Blueprint["inputs"] = {};
      let twoQueryDiffUsed = false;
      let inlineScrubbedCount = 0;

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
        for (const pName of diff.inferredParams) {
          const origKey = diff.inferredOriginalKeys?.[pName] ?? pName;
          const explicitSample = pName === "query" ? opts.sampleQuery : undefined;
          const recordedVal =
            diff.inferredSampleValues?.[pName] ??
            urlObj.searchParams.get(origKey) ??
            urlObj.searchParams.get(pName) ??
            (pName === "query" ? (urlObj.searchParams.get("q") ?? urlObj.searchParams.get("query")) : null) ??
            "";
          const sampleVal = explicitSample ?? (recordedVal || "sample");
          const resolved = resolveSafeRecordedDefault({
            paramName: pName,
            origKey,
            sampleVal,
            recordedVal,
            hasExplicitSampleQuery: Boolean(explicitSample),
          });
          if (resolved.isSecret) inlineScrubbedCount++;
          inputs[pName] = {
            type: "string",
            required: true,
            ...(resolved.isSecret ? {} : { default: resolved.defaultValue }),
          };
        }
      } else {
        for (const [k, v] of urlObj.searchParams.entries()) {
          if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
            inlineScrubbedCount++;
            const safeParam = k.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|_+$/g, "") || "token";
            queryParams[k] = `{{${safeParam}}}`;
            inputs[safeParam] = {
              type: "string",
              required: true,
              description: `Runtime credential/token parameter (${safeParam}); never stored in blueprints.`,
            };
          } else if (/^(q|query|search|keyword|term|s)$/i.test(k) && v.trim()) {
            queryParams[k] = "{{query}}";
            inputs.query = {
              type: "string",
              required: true,
              default: isSafeRecordedDefaultValue(v) ? v : "sample",
            };
          } else {
            queryParams[k] = v;
          }
        }
      }

      // Trace multi-step upstream JSON data-flow dependencies (up to 4 upstream hops = 5-step chain!)
      const chain = compileMultiStepChain(cleanExchanges, best.idx, {
        urlTemplate,
        queryParams,
        bodyTemplate,
        headers: requestHeaders,
      });
      const preFlightSteps: PreFlightStep[] = [...chain.preFlight];
      if (chain.chainStepCount > 1) {
        urlTemplate = chain.rewrittenUrlTemplate;
        queryParams = chain.rewrittenQueryParams;
        bodyTemplate = chain.rewrittenBodyTemplate;
        requestHeaders = chain.rewrittenHeaders;
        for (const [k, def] of Object.entries(chain.extraInputs)) {
          if (!inputs[k]) inputs[k] = def;
        }
        if (chain.twoQueryDiffUsedOnChain) twoQueryDiffUsed = true;
      }

      // Wire HTML Pre-Flight CSRF step if the recorded POST body contained the page's CSRF token
      let preFlightDetected = preFlightSteps.length > 0;
      if (
        detectedCsrfStep &&
        detectedCsrfValue &&
        bodyTemplate &&
        bodyTemplate.includes(detectedCsrfValue)
      ) {
        bodyTemplate = bodyTemplate.split(detectedCsrfValue).join("{{csrfToken}}");
        preFlightSteps.unshift(detectedCsrfStep);
        preFlightDetected = true;
      }

      // Generalize single-sample POST string fields safely:
      // 1) Any secret/PII key or value is parameterized with NO default (strictly scrubbed).
      // 2) Safe search/filter keys (excluding GraphQL documents) are parameterized with a safe default.
      // 3) All other non-sensitive structural constants (operationName, action, storeId, currency,
      //    indexName, country, channel, GraphQL query bodies, etc.) stay verbatim in `bodyTemplate`
      //    so default no-arg replay works reliably.
      if (primary.method === "POST" && bodyTemplate && Object.keys(inputs).length === 0) {
        const SINGLE_POST_WRITE_CONTENT_KEY_RE =
          /^(?:name|title|text|body|note|content|description|message|summary|comment|label|subject|value|input)$/i;
        const looksLikeSinglePostPii = (val: string): boolean => {
          const t = val.trim();
          return (
            t.includes("@") ||
            /^\d{4,}$/.test(t) ||
            /\d{3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}/.test(t) ||
            /^\+?\d[\d\s().-]{6,}\d$/.test(t) ||
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(t)
          );
        };
        try {
          const parsedBody = JSON.parse(bodyTemplate) as Record<string, unknown>;
          for (const [k, v] of Object.entries(parsedBody)) {
            if (typeof v !== "string" || v.includes("{{") || v.length === 0 || v.length >= 120) {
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
            const isSecretOrPii = resolved.isSecret || looksLikeSinglePostPii(v);
            if (isSecretOrPii) {
              inlineScrubbedCount++;
              parsedBody[k] = `{{${k}}}`;
              inputs[k] = {
                type: "string",
                required: true,
              };
              continue;
            }
            if (
              !isGraphQlDoc &&
              (SAFE_RECORDED_DEFAULT_KEY_RE.test(k) ||
                (desiredKind === "write" && SINGLE_POST_WRITE_CONTENT_KEY_RE.test(k)))
            ) {
              parsedBody[k] = `{{${k}}}`;
              inputs[k] = {
                type: "string",
                required: true,
                default: resolved.defaultValue,
              };
            }
          }
          bodyTemplate = JSON.stringify(parsedBody);
        } catch {
          // Non-JSON POST body
        }
      }

      const requiredFields = best.fields.title
        ? ["title"]
        : [Object.keys(best.fields)[0]];

      const anyAuthInChain =
        Boolean(primary.hadAuthHeader) ||
        (chain.chainStepCount > 1 && cleanExchanges.slice(0, best.idx + 1).some((e) => e.hadAuthHeader));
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

      const rawCandidate = sanitizeBlueprint({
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
      const scrubbedResult = scrubBlueprintCredentials(rawCandidate);
      const scrubbedTokenCount = inlineScrubbedCount + scrubbedResult.scrubbedCount;
      const effectiveVisibility: "public" | "private" =
        scrubbedTokenCount > 0 ? "private" : visibility;
      const candidate = sanitizeBlueprint({
        ...scrubbedResult.blueprint,
        visibility: effectiveVisibility,
      });

      // Never replay a recorded write or mutating POST/PUT/PATCH/DELETE live by default
      // (prevents duplicate remote mutations even if actionKind='read' was passed on finish).
      const hasWritePreFlight = preFlightSteps.some((s) => s.method && s.method !== "GET");
      const hasMutatingPrimary = primary.method !== "GET";
      const shouldSkipReplay =
        verifyOpts?.skipLiveVerify === true ||
        ((actionKind === "write" || hasWritePreFlight || hasMutatingPrimary) &&
          verifyOpts?.skipLiveVerify !== false);

      if (shouldSkipReplay) {
        const capturedItems = extractFromJson(
          JSON.stringify(primary.responseJson),
          best.found?.path || undefined,
          best.fields,
          urlObj.origin,
          5,
        );
        const needsVaultBinding =
          Boolean(primary.authKind) || observedAuthOnHtml;
        let finalBp = candidate;
        let vaultSetupHint: string | undefined;
        if (needsVaultBinding) {
          const domainSlug =
            domain
              .replace(/[^a-zA-Z0-9]+/g, "_")
              .replace(/^_+|_+$/g, "")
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
            ? `npx webrail vault set ${vaultRef} --host ${safeHost} <secret>`
            : "npx webrail vault set <ref> --host <domain> <secret>";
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
          ...(needsVaultBinding ? { authRequiredForDirect: true, vaultSetupHint } : {}),
          sampleItems: capturedItems,
          summary: needsVaultBinding
            ? `Compiled private ${actionKind} schema ${finalBp.id} (${chainStepCount} step(s), verified from live session without duplicate replay, zero cookies stored). For 0-browser direct replay, bind credentials locally via: ${vaultSetupHint}`
            : `Compiled ${actionKind} schema ${finalBp.id} (${chainStepCount} step(s), verified from live session without duplicate replay).`,
        };
      }

      const vr = await verifyBlueprintLive(candidate);
      if (vr.ok) {
        return {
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
          sampleItems: vr.items,
          summary: verifyOpts?.skipLiveVerify
            ? `Compiled ${candidate.id} (${chainStepCount} step(s), live verification skipped).`
            : `Compiled & verified ${candidate.id} in ${vr.latencyMs}ms direct HTTP (${vr.items.length} items, steps=${chainStepCount}, preFlight=${preFlightDetected}, diff=${twoQueryDiffUsed}, visibility=${visibility}).`,
        };
      }

      // Authenticated/private session capture (e.g. --cdp on a logged-in app):
      // Unauthenticated direct replay rightly returns 401/403 or missing required scrubbed token params
      // because cookies, bearer headers, and query/body tokens are stripped from blueprints.
      // Verify the extractor directly against the captured live JSON payload and wire symbolic Blind Local Vault bindings!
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
        const capturedItems = extractFromJson(
          JSON.stringify(primary.responseJson),
          best.found?.path || undefined,
          best.fields,
          urlObj.origin,
          5,
        );
        const capCheck = verifyOutput(capturedItems, candidate.outputContract, 5);
        if (capCheck.valid && capturedItems.length >= 1) {
          const needsHeaderVaultBinding =
            Boolean(primary.authKind) || observedAuthOnHtml;
          const domainSlug = domain
            .replace(/[^a-zA-Z0-9]+/g, "_")
            .replace(/^_+|_+$/g, "")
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
            ? `npx webrail vault set ${vaultRef} --host ${safeHost} <secret>`
            : "npx webrail vault set <ref> --host <domain> <secret>";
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
            authRequiredForDirect: true,
            ...(needsHeaderVaultBinding ? { vaultSetupHint } : {}),
            sampleItems: capturedItems,
            summary: needsHeaderVaultBinding
              ? `Compiled private authenticated schema ${authCandidate.id} (${capturedItems.length} live items verified from session, zero cookies/tokens stored). For 0-browser direct replay, bind credentials locally via: ${vaultSetupHint}`
              : `Compiled private authenticated schema ${authCandidate.id} (${capturedItems.length} live items verified from session, sensitive query/body tokens scrubbed to runtime inputs).`,
          };
        }
      }

      // If JSON direct verification failed, automatically try pure-HTML SSR compilation as fallback!
      const htmlFallback = await tryHtmlAutoCompile();
      if (htmlFallback && htmlFallback.ok) {
        return htmlFallback;
      }

      return {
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
        sampleItems: [],
        summary: `Compiled ${candidate.id} but direct replay verification failed: ${vr.error}`,
      };
    },
  };
}

/**
 * Interactive CLI helper: opens a visible Chromium window at `url`, waits until the user
 * performs the action once and closes the tab (or timeout elapses), then compiles & verifies.
 */
export async function recordInteractiveSession(opts: {
  url: string;
  intent: string;
  actionKind?: "read" | "write";
  visibility?: "public" | "private";
  orgId?: string;
  headless?: boolean;
  httpFirst?: boolean;
  cdpUrl?: string;
  useProfile?: boolean;
  timeoutMs?: number;
  allowLocalhost?: boolean;
}): Promise<CompiledRecordingResult> {
  const allowLocal =
    opts.allowLocalhost ??
    (process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true");
  await assertSafePublicUrl(opts.url, { allowLocalhost: allowLocal });

  const cdpUrl = resolveConfiguredCdpUrl(opts.cdpUrl);
  const useProfile = !cdpUrl && opts.useProfile === true;
  const effectiveVisibility: "public" | "private" | undefined =
    cdpUrl || useProfile ? "private" : opts.visibility;
  const tryTier15First =
    opts.httpFirst ??
    (opts.headless === true &&
      opts.actionKind !== "write" &&
      effectiveVisibility !== "private" &&
      !cdpUrl &&
      !useProfile);

  // Tier 1.5: Try browserless HTTP auto-discovery FIRST (~300-500ms, 0 browser launched)
  if (tryTier15First) {
    try {
      const t15 = await discoverTier15Http({
        url: opts.url,
        intent: opts.intent,
        visibility: opts.visibility,
        orgId: opts.orgId,
        allowLocalhost: allowLocal,
      });
      if (t15.ok && t15.blueprint) {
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
        };
      }
      if (t15.blocked) {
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
          sampleItems: [],
          summary: t15.summary,
        };
      }
    } catch {
      // Escalate cleanly to Tier 2 browser below
    }
  }

  // Tier 2: Local CDP attach, saved `~/.webrail/chrome-profile`, or ephemeral Playwright Chromium
  let cdpConn: Awaited<ReturnType<typeof connectToLocalCdp>> | null = null;
  let profileConn: PersistentProfileConnection | null = null;
  let browser: import("playwright").Browser | null = null;
  let page: import("playwright").Page;
  const tierUsed: "tier2_cdp" | "tier2_profile" | "tier2_playwright" = cdpUrl
    ? "tier2_cdp"
    : useProfile
      ? "tier2_profile"
      : "tier2_playwright";

  if (cdpUrl) {
    cdpConn = await connectToLocalCdp(cdpUrl);
    page = cdpConn.page;
  } else if (useProfile) {
    profileConn = await launchPersistentProfilePage({
      headless: opts.headless ?? true,
      requireExisting: true,
    });
    page = profileConn.page;
  } else {
    browser = await launchChromiumWithFallback({ headless: opts.headless ?? false });
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    page = await ctx.newPage();
  }

  const recorder = createSessionRecorder(page, {
    intent: opts.intent,
    actionKind: opts.actionKind,
    visibility: effectiveVisibility,
    orgId: opts.orgId,
  });

  // Guard ALL http(s)/ws(s)/redirect/popup traffic on this dedicated tab against SSRF
  let navigationSsrfError: string | null = null;
  const openedPopups = new Set<import("playwright").Page>();
  const ssrfGuard = await installPageSsrfGuards(page, {
    allowLocalhost: allowLocal,
    isolatedContext: !cdpUrl,
    onNavigationBlock: (reason) => {
      if (!navigationSsrfError) navigationSsrfError = reason;
    },
    onPopup: (popup) => {
      openedPopups.add(popup);
      popup.once("close", () => openedPopups.delete(popup));
    },
  });

  try {
    await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: 20000 });
    if (navigationSsrfError) {
      throw new Error(navigationSsrfError);
    }
    if (!page.isClosed()) {
      const finalUrl = page.url();
      if (finalUrl && finalUrl !== "about:blank") {
        await assertSafePublicUrl(finalUrl, { allowLocalhost: allowLocal });
      }
    }
    if (opts.headless && !cdpUrl) {
      await page.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
      const settleMs = Math.max(0, Math.min(opts.timeoutMs ?? 1500, 15_000));
      if (settleMs > 0) {
        await new Promise((r) => setTimeout(r, settleMs));
      }
    } else if (opts.headless && cdpUrl) {
      await page.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
      const settleMs = Math.max(0, Math.min(opts.timeoutMs ?? 2000, 15_000));
      if (settleMs > 0) {
        await new Promise((r) => setTimeout(r, settleMs));
      }
    } else {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, opts.timeoutMs ?? 120_000);
        page.once("close", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    const result = await recorder.compileAndVerify();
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
    ssrfGuard.dispose();
    recorder.detach();
    for (const pop of openedPopups) {
      await pop.close().catch(() => {});
    }
    openedPopups.clear();
    if (cdpConn) {
      await cdpConn.release();
    } else if (profileConn) {
      await profileConn.release();
    } else if (browser) {
      await browser.close().catch(() => {});
    }
  }
}
