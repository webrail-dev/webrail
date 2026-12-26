import http2 from "node:http2";
import { loadPage } from "./bounded-dom.js";
import { pinnedLookup } from "./net-guard.js";
import type { VerifiedPublicUrl } from "./net-guard.js";

/**
 * Proof that a site holds programs back, and not somebody who lacks a right to see a page. Words prove nothing here:
 * "Access denied" is said to both. What counts is the program of such a check: how its script begins and where it is
 * loaded from. A stranger can put a word, a name or a frame into a page, and an address comes back in the data of a page;
 * none of them can put a program there, or they would not need this one.
 *
 * Several of these services put a small script on every page of a site as well, also on one about rights. Those begin
 * otherwise and are not in here.
 */
const PROGRAMS: Array<{ begins: RegExp; from?: RegExp; /** Or from the site itself, in a folder that only this service makes. Then its own box has to be all there is. */ fromOwn?: RegExp; box?: string }> = [
  { begins: /^\s*\(function\(\)\s*\{\s*window\._cf_chl_opt\s*=\s*\{/ },
  { begins: /^\s*var dd\s*=\s*\{\s*'rt'\s*:/, from: /^https:\/\/ct\.captcha-delivery\.com\/[a-z]\.js$/ },
  { begins: /^\s*window\.awsWafCookieDomainList\s*=\s*\[[^\]]{0,300}\];\s*window\.gokuProps\s*=\s*\{/, from: /^https:\/\/[\w.-]{1,120}\.token\.awswaf\.com\/[\w/]{1,120}\/challenge\.js$/ },
  { begins: /^\s*window\.awsWafCookieDomainList\s*=\s*\[[^\]]{0,300}\];\s*$/, fromOwn: /^\/__challenge_[A-Za-z0-9]{16,60}\/[0-9a-f]{6,20}\/[0-9a-f]{6,20}\/challenge\.js$/, box: "#challenge-container" },
];
/** One service answers with 200. Its page is known by the folder its script is loaded from, on the site itself. */
const OWN_FOLDER_RE = /^\/_fs-ch-[A-Za-z0-9]{8,40}\/script\.js$/;
/** It can also fetch that script later. Then its page is known by the style from the same folder, and by its own box. */
const OWN_STYLE_RE = /^\/_fs-ch-[A-Za-z0-9]{8,40}\/assets\/styles\.css$/;
const REFUSING = new Set([202, 403, 405, 429, 503]);

/** A page with something to read, or with a place for a password, is no check. */
function openBare(body: string) {
  if (!body || body.length > 2_000_000) return null;
  const $ = loadPage(body);
  return $("a[href]").length < 15 && $("input[type=password]").length === 0 ? $ : null;
}

/**
 * Whether the box of the service is there and nothing beside it can be read. A site can put the scripts and the style of
 * such a service on its ordinary pages as well, also on one that says that somebody lacks a right.
 */
function holdsOnly($: ReturnType<typeof loadPage>, box: string): boolean {
  if ($(box).length === 0) return false;
  const rest = $("body").clone();
  rest.find("script, style, noscript, template").remove();
  rest.find(box).remove();
  return rest.text().trim() === "" && rest.find("img, svg, iframe, input, button, video, canvas").length === 0;
}

/** Whether this is the page of a check itself. `status` is what the page was answered with. */
export function isCheckPage({ body, status, url }: { body: string; status: number; url: string }): boolean {
  const $ = openBare(body);
  if (!$ || !URL.canParse(url)) return false;
  // What a script of another kind holds is data, and data can come from anybody.
  const scripts = $("script").toArray().slice(0, 40).filter((el) => /^(?:|module|(?:text|application)\/javascript)$/i.test(($(el).attr("type") ?? "").trim()));
  const sources = scripts.flatMap((el) => ($(el).attr("src") && URL.canParse($(el).attr("src")!, url) ? [new URL($(el).attr("src")!, url)] : []));
  const isOwn = (src: URL, path: RegExp) => src.origin === new URL(url).origin && path.test(src.pathname);
  const styles = $("head link[rel=stylesheet][href]").toArray().slice(0, 40).flatMap((el) => (URL.canParse($(el).attr("href")!, url) ? [new URL($(el).attr("href")!, url)] : []));
  if (sources.some((src) => isOwn(src, OWN_FOLDER_RE)) || (styles.some((src) => isOwn(src, OWN_STYLE_RE)) && holdsOnly($, "#loading-error"))) return $("a[href]").length === 0;
  if (!REFUSING.has(status)) return false;
  const texts = scripts.filter((el) => !$(el).attr("src")).map((el) => $(el).text().slice(0, 1_000));
  return PROGRAMS.some(({ begins, from, fromOwn, box }) => texts.some((text) => begins.test(text)) && (!(from || fromOwn) || sources.some((src) => from?.test(src.href) || (fromOwn !== undefined && isOwn(src, fromOwn)))) && (!box || holdsOnly($, box)));
}

/**
 * A page with nothing but a form that its script fills in and sends back to the same address, for a riddle that a browser
 * solves by itself. A hop to a sign-in looks the same and leads elsewhere.
 */
export function sendsItself(body: string, url: string): boolean {
  const $ = openBare(body);
  if (!$ || $("form").length !== 1 || $("script").length === 0) return false;
  const to = $("form").attr("action") || url;
  if (!URL.canParse(to, url) || new URL(to, url).origin !== new URL(url).origin || new URL(to, url).pathname !== new URL(url).pathname) return false;
  const fields = $("form").find("input,select,textarea,button").toArray();
  return fields.length > 0 && fields.every((el) => $(el).attr("type") === "hidden") && fields.some((el) => /challenge|captcha/i.test($(el).attr("name") ?? "")) && !fields.some((el) => /^(?:login|code|consent)_challenge/i.test($(el).attr("name") ?? ""));
}

/** The refusal comes from a service in front of the site that holds programs back, and the service says so itself. */
export function isFromBlocker(status: number, headers: Record<string, string>): boolean {
  if (status !== 403 && status !== 405 && status !== 429) return false;
  return /^(?:AkamaiGHost|DataDome)$/i.test(headers.server ?? "") || headers["cf-mitigated"] === "challenge" || /^(?:captcha|challenge|block)$/i.test(headers["x-amzn-waf-action"] ?? "");
}

/**
 * The service in front of the site has put its check before this one page, and says so itself. Unlike a refusal that only
 * names the server, that is never about a right to see the page, so it counts for a single page as well.
 */
export function isCheckedByService(status: number, headers: Record<string, string>): boolean {
  if (!REFUSING.has(status)) return false;
  return headers["cf-mitigated"] === "challenge" || /^(?:captcha|challenge)$/i.test(headers["x-amzn-waf-action"] ?? "");
}

/**
 * Whether a site takes the connection and then cuts off the question. Only a cut inside the encrypted connection counts:
 * that can come from nobody but the site, unlike silence or a line that breaks.
 */
export function isCutOff(at: VerifiedPublicUrl, opts: { timeoutMs?: number; ca?: string } = {}): Promise<boolean> {
  if (at.url.protocol !== "https:") return Promise.resolve(false);
  const lookup = pinnedLookup(at.resolvedIps) as (...args: unknown[]) => void;
  // An answer in the same moment would come before anybody listens for errors.
  const later = (...args: unknown[]) => process.nextTick(() => lookup(...args));
  return new Promise((resolve) => {
    const session = http2.connect(at.url.origin, { lookup: later as never, ...(opts.ca ? { ca: opts.ca } : {}) });
    const done = (answer: boolean) => {
      clearTimeout(timer);
      session.destroy();
      resolve(answer);
    };
    const timer = setTimeout(() => done(false), opts.timeoutMs ?? 8_000);
    session.on("error", () => done(false));
    session.once("connect", () => {
      const asked = session.request({ ":method": "GET", ":path": "/", accept: "text/html" });
      const { NGHTTP2_INTERNAL_ERROR, NGHTTP2_PROTOCOL_ERROR, NGHTTP2_ENHANCE_YOUR_CALM } = http2.constants;
      asked.once("response", () => done(false));
      asked.on("error", () => {});
      // When the line itself has ended, by a reset for example, what was asked on it closes with the same mark. That can be anybody.
      asked.once("close", () => done(!session.destroyed && [NGHTTP2_INTERNAL_ERROR, NGHTTP2_PROTOCOL_ERROR, NGHTTP2_ENHANCE_YOUR_CALM].includes(asked.rstCode ?? 0)));
      asked.end();
    });
  });
}
