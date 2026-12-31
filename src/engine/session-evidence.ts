import crypto from "node:crypto";
import { loadPage } from "./bounded-dom.js";

/**
 * Cookies set by load balancers, bot filters, and analytics on every visitor. They never prove
 * that someone is signed in, so they must not make a login look successful or a session look live.
 */
const NON_AUTH_COOKIE_RE =
  /^(?:AWSALB(?:CORS|TG|TGCORS)?|AWSELB(?:CORS)?|ARRAffinity(?:SameSite)?|ApplicationGatewayAffinity(?:CORS)?|BIGipServer.*|NSC_.*|__cf_bm|__cflb|__cfruid|_cfuvid|cf_clearance|__cfwaitingroom|incap_ses_.*|visid_incap_.*|nlbi_.*|ak_bmsc|bm_(?:sv|sz|mi|s|so|lso|ss)|_abck|datadome|_px\d?|_pxhd|_pxvid|pxcts|_ga(?:_.*)?|_gid|_gat(?:_.*)?|_gcl_.*|_gac_.*|__utm[a-z]|_fbp|_fbc|_hj.*|_clck|_clsk|_uet(?:sid|vid)|_pk_(?:id|ses|ref|cvar|hsr).*|mp_.*_mixpanel|amplitude_id.*|AMP_.*|ajs_(?:anonymous_id|user_id|group_id)|__hs(?:tc|sc|src|fp)|hubspotutk|_mkto_trk|OptanonConsent|OptanonAlertBoxClosed|CookieConsent|cookieyes-consent|intercom-(?:id|device-id)-.*|_dd_s|_vwo_.*|_vis_opt_.*|optimizely.*|IDE|NID|1P_JAR|AEC|MUID|_tt_.*|_ttp|_pin_unauth|_scid|__stripe_mid|__stripe_sid|li_gc|lidc|bcookie|bscookie)$/i;

export function isNonAuthCookieName(name: string): boolean {
  return NON_AUTH_COOKIE_RE.test(name.trim());
}

const FALSE_MEANS_REJECTED_KEYS = new Set([
  "success",
  "succeeded",
  "ok",
  "authenticated",
  "isauthenticated",
  "is_authenticated",
  "loggedin",
  "logged_in",
  "isloggedin",
  "is_logged_in",
  "signedin",
  "signed_in",
  "valid",
]);

const REJECTED_STATUS_VALUE_RE =
  /^(?:error|err|fail|failed|failure|unauthorized|unauthenticated|forbidden|denied|invalid|invalid_credentials|invalid_grant|rejected|locked|account_locked)$/i;

const LOGIN_ERROR_TEXT_RE =
  /\b(?:(?:invalid|incorrect|wrong|unknown|unrecognized)\s+(?:user\s*name|username|user|e-?mail|password|login|credentials?|account|pin|passcode)|(?:user\s*name|username|e-?mail|password|credentials?)(?:\s+(?:or|and|\/)\s+\w+)?\s+(?:is|are|was|were|you\s+entered\s+(?:is|was))\s+(?:invalid|incorrect|wrong|not\s+(?:recognized|valid|correct))|(?:login|sign[- ]?in|authentication)\s+(?:has\s+)?failed|account\s+(?:is\s+|has\s+been\s+)?(?:locked|disabled|suspended)|too\s+many\s+(?:failed\s+)?(?:login\s+|sign[- ]?in\s+)?attempts)\b/i;

/** True when a site says that the name or the password is wrong. */
export function saysWrongPassword(text: string): boolean {
  return LOGIN_ERROR_TEXT_RE.test(text) || /(?:\uBE44\uBC00\uBC88\uD638|\uC544\uC774\uB514|\uC774\uBA54\uC77C|\uACC4\uC815)[^.\n]{0,40}(?:\uC77C\uCE58\uD558\uC9C0|\uC62C\uBC14\uB974\uC9C0|\uC798\uBABB|\uD2C0)|(?:\u30D1\u30B9\u30EF\u30FC\u30C9|\u30E1\u30FC\u30EB\u30A2\u30C9\u30EC\u30B9|\u30ED\u30B0\u30A4\u30F3)[^。\n]{0,40}(?:\u6B63\u3057\u304F\u3042\u308A\u307E\u305B\u3093|\u9055\u3044\u307E\u3059|\u4E00\u81F4\u3057\u307E\u305B\u3093|\u9593\u9055)|(?:\u5BC6\u7801|\u5BC6\u78BC|\u7528\u6237\u540D|\u5E33\u865F|\u8D26\u53F7)[^。\n]{0,20}(?:\u9519\u8BEF|\u932F\u8AA4|\u4E0D\u6B63\u786E|\u4E0D\u6B63\u78BA)/.test(text);
}

function parseJsonObject(body: string, contentType?: string): Record<string, unknown> | null {
  const trimmed = body.trim();
  if (!/json/i.test(contentType ?? "") && !trimmed.startsWith("{")) return null;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function envelopes(root: Record<string, unknown>): Record<string, unknown>[] {
  const out = [root];
  for (const key of ["data", "result", "response", "session", "auth"]) {
    const v = root[key];
    if (v && typeof v === "object" && !Array.isArray(v)) out.push(v as Record<string, unknown>);
  }
  return out;
}

function isNonEmptyErrorValue(v: unknown): boolean {
  if (v === null || v === undefined || v === false || v === 0 || v === "") return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v as object).length > 0;
  return true;
}

function isHtml(body: string, contentType?: string): boolean {
  return (
    /text\/html|application\/xhtml/i.test(contentType ?? "") ||
    /^\s*(?:<!doctype\s+html|<html\b)/i.test(body)
  );
}

function pathOf(url: string | undefined, base?: string): string | null {
  if (url === undefined) return null;
  try {
    const u = new URL(url, base);
    return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
  } catch {
    return null;
  }
}

/**
 * Decides whether a 2xx/3xx login response actually rejected the credentials. Many portals answer
 * HTTP 200 with `{"success":false}` or re-render the login form instead of returning 401.
 */
export function detectLoginRejection(opts: {
  body: string;
  contentType?: string;
  loginUrl: string;
  finalUrl?: string;
}): string | null {
  const json = parseJsonObject(opts.body, opts.contentType);
  if (json) {
    for (const env of envelopes(json)) {
      for (const [k, v] of Object.entries(env)) {
        const lk = k.toLowerCase();
        if (FALSE_MEANS_REJECTED_KEYS.has(lk) && v === false) {
          return `login response set ${k}=false`;
        }
        if ((lk === "error" || lk === "errors") && isNonEmptyErrorValue(v)) {
          return `login response returned a non-empty "${k}"`;
        }
        if (
          (lk === "status" || lk === "result" || lk === "state") &&
          typeof v === "string" &&
          REJECTED_STATUS_VALUE_RE.test(v.trim())
        ) {
          return `login response set ${k}="${v.trim().slice(0, 40)}"`;
        }
      }
    }
    return null;
  }

  if (!isHtml(opts.body, opts.contentType)) return null;
  const $ = loadPage(opts.body);
  const loginPath = pathOf(opts.loginUrl);
  const landedOnLogin = pathOf(opts.finalUrl ?? opts.loginUrl) === loginPath;
  let loginFormPresent = false;
  $("form").each((_, form) => {
    if ($(form).find('input[type="password"]').length !== 1) return;
    const action = $(form).attr("action");
    const actionPath = action ? pathOf(action, opts.finalUrl ?? opts.loginUrl) : null;
    if (landedOnLogin || actionPath === loginPath) loginFormPresent = true;
  });
  if (!loginFormPresent && landedOnLogin && $('input[type="password"]').length === 1) {
    loginFormPresent = true;
  }
  if (loginFormPresent) return "login form was returned again";

  $("script, style, noscript, template").remove();
  const text = $("body").text().replace(/\s+/g, " ").trim();
  if (text.length < 2000 && LOGIN_ERROR_TEXT_RE.test(text)) {
    return "login response showed a sign-in error message";
  }
  return null;
}

/** Detects "you are signed out" JSON returned with HTTP 200, e.g. `{"authenticated":false}`. */
export function detectSignedOutJson(body: string, contentType?: string): string | null {
  const json = parseJsonObject(body, contentType);
  if (!json) return null;
  for (const env of envelopes(json)) {
    for (const [k, v] of Object.entries(env)) {
      const lk = k.toLowerCase();
      if (
        v === false &&
        lk !== "ok" &&
        lk !== "success" &&
        lk !== "succeeded" &&
        lk !== "valid" &&
        FALSE_MEANS_REJECTED_KEYS.has(lk)
      ) {
        return `response set ${k}=false`;
      }
      if (
        (lk === "status" || lk === "error" || lk === "code" || lk === "errorcode") &&
        typeof v === "string" &&
        /^(?:unauthorized|unauthenticated|not_authenticated|login_required|session_expired|token_expired)$/i.test(
          v.trim(),
        )
      ) {
        return `response set ${k}="${v.trim()}"`;
      }
    }
  }
  return null;
}

export function isHtmlResponse(body: string, contentType?: string): boolean {
  return isHtml(body, contentType);
}

/**
 * Hash of what a visitor would read on the page (scripts, styles, and per-request digits removed),
 * so a signed-in response can be compared with an anonymous one.
 */
export function visibleTextHash(body: string): string {
  const $ = loadPage(body.slice(0, 1_000_000));
  $("script, style, noscript, template, svg").remove();
  const text = `${$("title").first().text()} ${$("body").text()}`
    .replace(/\d+/g, "0")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  return crypto.createHash("sha256").update(text).digest("hex").slice(0, 32);
}
