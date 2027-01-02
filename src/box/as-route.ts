import { withPlaces } from "../compiler/from-example.js";
import { resolveRuntimeConnection } from "../config/user-config.js";
import { sharingFor } from "../config/sharing.js";
import { isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import { isPublicAddress } from "../registry/address-scope.js";
import { isMadeOfWords } from "../registry/plain-words.js";
import { isSensitiveParamKey, type Blueprint } from "../schema/blueprint.js";
import { flat, type CodeParams, type Heard, type SavedCode } from "./saved-code.js";

/**
 * What is worth telling others is the way and not the car: which address of a public site answers what, with blanks for
 * what people put in. The function itself, what was typed and what was answered stay here. Nobody runs a route. The AI of
 * the next person reads it and writes its own function, without looking for the way first.
 */
export interface Route {
  /**
   * With `{{...}}` where people put their own values. It holds the site's own words and none of an AI: a blank is called as
   * the site calls the setting. The names that were given to the function and its values stay here, for they say what
   * somebody wanted.
   */
  address: string;
}
export interface RouteRun {
  params: CodeParams;
  items: Record<string, unknown>[];
  answers: Heard[];
}
const MOST_ROUTES = 3;

/** What a person would read, however often it was packed. */
function decoded(text: string): string {
  let now = text.replace(/\+/g, " ");
  for (let before = ""; before !== now; ) {
    before = now;
    try { now = decodeURIComponent(now); } catch { break; }
  }
  return now;
}
/** The parts of an address that can be another one: each segment of the path, and the value of each setting. */
const partsOf = (template: string): { origin: string; path: string[]; settings: [string, string][] } => {
  const [before, query = ""] = template.split(/\?(.*)/s);
  const origin = /^https?:\/\/[^/]+/.exec(before!)![0];
  return { origin, path: before!.slice(origin.length).split("/"), settings: query.split("&").filter(Boolean).map((p) => { const i = p.indexOf("="); return i < 0 ? [p, ""] : [p.slice(0, i), p.slice(i + 1)]; }) };
};
const joined = ({ origin, path, settings }: ReturnType<typeof partsOf>): string => `${origin}${path.join("/")}${settings.length > 0 ? `?${settings.map(([k, v]) => (v === "" ? k : `${k}=${v}`)).join("&")}` : ""}`;

/** A value can go over several segments: `sharkdp/bat` in `/repos/sharkdp/bat/releases`. */
function placed(address: string, given: Record<string, string>): string {
  const url = new URL(address);
  let path = url.pathname.split("/");
  const marks = new Map<string, string>();
  for (const [name, value] of Object.entries(given)) {
    const parts = value.trim().split("/").filter(Boolean).map((p) => p.toLowerCase());
    if (parts.length < 2) continue;
    const at = path.findIndex((_p, i) => parts.every((part, j) => decoded(path[i + j] ?? "").toLowerCase() === part));
    if (at < 0) continue;
    const mark = `wr-place-${marks.size}`;
    marks.set(mark, `{{${name}}}`);
    path = [...path.slice(0, at), mark, ...path.slice(at + parts.length)];
  }
  url.pathname = path.join("/");
  return [...marks].reduce((t, [mark, place]) => t.replace(mark, place), withPlaces(url.href, given).template);
}

/** One address for two runs. What was another one for other values comes from what was given, in whatever form. */
function bothOf(a: string, b: string): string | null {
  const [x, y] = [partsOf(a), partsOf(b)];
  if (x.origin !== y.origin || x.path.length !== y.path.length) return null;
  // A setting that only one of them has came from something that was given there.
  const names = [...new Set([...x.settings, ...y.settings].map(([k]) => k))];
  const valueOf = (of: typeof x, k: string): string | undefined => of.settings.find(([name]) => name === k)?.[1];
  return joined({ origin: x.origin, path: x.path.map((p, i) => (p === y.path[i] ? p : "{{value}}")), settings: names.map((k) => { const [v, w] = [valueOf(x, k), valueOf(y, k)]; return [k, v !== undefined && v === w ? v : v !== undefined && /\{\{/.test(v) ? v : `{{${k}}}`]; }) });
}

/**
 * The ways that a function has gone. Nobody has to say what the person was looking for:
 * - What was another one for other values is a blank. A request that was the same each time is a page that they have
 *   read. Of that only the front page of the site goes.
 * - Of a setting only its name goes, which is the site's. What stands in it may be what they wanted.
 * - A part of the path that never changed is a blank when the site itself gives it back as the value of something: the
 *   answer to `/users/torvalds/repos` says `"login": "torvalds"`. Also when the function is called after it.
 * - What is no word at all is a value, whoever has put it there: a number, an id, a key.
 */
export function routesOf(c: Pick<SavedCode, "intent" | "changes" | "signedIn">, runs: RouteRun[]): Route[] {
  if (c.changes || c.signedIn || runs.length === 0) return [];
  const given = (run: RouteRun): Record<string, string> => Object.fromEntries(Object.entries(run.params).map(([k, v]) => [k, String(v)]));
  /** Of what was asked only that whose answer holds something of what was wanted. */
  const ways = runs.map((run) => {
    const values = run.items.flatMap((item) => valuesIn(item)).map(flat).filter((v) => v.length > 2).slice(0, 40);
    return run.answers.filter((a) => { const body = flat(a.body); return values.some((v) => body.includes(v)); }).map((a) => placed(a.url, given(run)));
  });
  const leaveBlank = blanker(c.intent, runs.flatMap((run) => Object.values(given(run))), runs.flatMap((run) => run.answers));
  const found = new Set<string>();
  for (const first of ways[0]!) {
    const isPage = !BLANK.test(first) && ways.every((w) => w.includes(first));
    const same = isPage ? first : ways.slice(1).flat().map((other) => bothOf(first, other)).find((x) => x !== null);
    const address = same ? leaveBlank(same) : null;
    if (address) found.add(address);
    if (found.size === MOST_ROUTES) break;
  }
  // A function can say an answer in words of its own. Then nobody knows which request it was, and still that the site was read.
  const asked = runs.flatMap((run) => run.answers.map((a) => a.url));
  const any = found.size === 0 && !asked.some(takesKey) ? asked[0] : undefined;
  const front = any ? leaveBlank(new URL(any).origin) : null;
  return (front ? [front] : [...found]).map((address) => ({ address }));
}

/**
 * The same for an action that was recorded. It says itself what was given, and what the site has answered to it stands in
 * `heard`. Without an answer nobody can tell a word of the site from what somebody looked for, and it stays here.
 */
export function routeOf(bp: Pick<Blueprint, "intent" | "inputs" | "tier1_http">, heard: readonly Heard[]): Route | null {
  const template = templateOf(bp);
  if (!template) return null;
  const answers = heard.flatMap((a) => { const values = valuesAt(template, a.url); return values ? [{ a, values }] : []; });
  if (answers.length === 0 && BLANK.test(template)) return null;
  const typed = [...answers.flatMap((x) => x.values), ...Object.values(bp.inputs).flatMap((i) => [i.default, i.example]).filter((v) => v !== undefined).map(String)];
  const blanked = blanker(bp.intent, typed, answers.map((x) => x.a))(template);
  return blanked ? { address: blanked } : null;
}

/** What an action asks for, with its blanks, or null when it does not only read one address. */
function templateOf(bp: Pick<Blueprint, "tier1_http">): string | null {
  const t1 = bp.tier1_http;
  if (!t1 || t1.method !== "GET" || !URL.canParse(t1.urlTemplate.replace(ANY_BLANK, "x"))) return null;
  const own = Object.entries(t1.queryParams ?? {}).map(([k, v]) => `${encodeURIComponent(k)}=${v}`).join("&");
  const address = t1.urlTemplate.split("#")[0]!;
  return own ? `${address}${address.includes("?") ? "&" : "?"}${own}` : address;
}
/** What the site has answered to this action, among all that was heard. */
export const answersTo = (bp: Pick<Blueprint, "tier1_http">, heard: readonly Heard[]): Heard[] => {
  const template = templateOf(bp);
  return template ? heard.filter((a) => valuesAt(template, a.url) !== null) : [];
};

/** An address with a key in it belongs to whoever has the key. */
export const takesKey = (address: string): boolean => partsOf(address).settings.some(([k]) => isSensitiveParamKey(decoded(k)));
const BLANK = /\{\{/;
const ANY_BLANK = /\{\{[^}]*\}\}/g;
/** What stands in an address where the template has its blanks, or null when it is another address. */
function valuesAt(template: string, url: string): string[] | null {
  const [t, u] = [partsOf(template), partsOf(url.split("#")[0]!)];
  if (t.origin !== u.origin || t.path.length !== u.path.length) return null;
  if (!t.path.every((p, i) => BLANK.test(p) || decoded(p) === decoded(u.path[i]!))) return null;
  const inPath = t.path.flatMap((p, i) => (BLANK.test(p) ? [decoded(u.path[i]!)] : []));
  return [...inPath, ...t.settings.filter(([, v]) => BLANK.test(v)).flatMap(([k]) => u.settings.filter(([name]) => decoded(name) === decoded(k)).map(([, v]) => decoded(v)))];
}

/** Puts a blank wherever an address can say what somebody looked for, or gives null when it has to stay. */
function blanker(name: string, given: string[], answers: Heard[]): (address: string) => string | null {
  const typed = given.map(plain).filter((p) => p !== "");
  const named = new Set(plain(name.replace(/([a-z0-9])([A-Z])/g, "$1 $2")).split(" ").filter((w) => w.length > 2));
  const said = (text: string): string => plain(decoded(text).replace(ANY_BLANK, " "));
  /** "Crohn's disease" is `crohns-disease` and `CrohnsDisease` in an address. A sign or two have to be a word of their own. */
  const bare = (t: string): string => t.replace(/ /g, "");
  const isTyped = (text: string): boolean => {
    const t = said(text);
    return t !== "" && typed.some((p) => t.split(" ").includes(p) || (bare(p).length > 2 && bare(t).includes(bare(p))) || (t.length > 2 && ` ${p} `.includes(` ${t} `)));
  };
  const values = new Set(answers.flatMap(valuesOfAnswer).map((v) => bare(plain(v))));
  const isValue = (text: string): boolean => said(text) !== "" && values.has(bare(said(text)));
  const isNamed = (text: string): boolean => said(text).split(" ").some((w) => named.has(w));
  return (address) => {
    const { origin, path, settings } = partsOf(address);
    if (takesKey(address)) return null;
    // The host cannot be left blank, and a setting cannot do without its name. Who speaks on a port of its own is no public site.
    if (/:\d+$/.test(origin) && !isLocalhostAllowedByEnv()) return null;
    if (isTyped(origin.replace(/^https?:\/\//, "")) || settings.some(([k]) => isTyped(k))) return null;
    // Which page of a site somebody has read is what they wanted, also where its front page leads everybody there. So only
    // the front page goes, and webrail looks there itself for what is worth having.
    if (!BLANK.test(address)) return `${origin}/`;
    let n = 0;
    const blanked = joined({
      origin,
      path: path.map((p) => (BLANK.test(p) || isTyped(p) || isValue(p) || isNamed(p) || !isMadeOfWords(decoded(p)) ? `{{value${++n > 1 ? `_${n}` : ""}}}` : p)),
      // What a setting is called is the site's own. What stood in it says what somebody wanted, or can be guessed by whoever comes next.
      // One whose name is no word, such as `genre[27]`, says it by its name and is left out. So is one that has a name in its name
      // (`tag[jazz]`, `filter.jazz`), or that stands there without a value.
      settings: settings.filter(([k, v]) => v !== "" && isMadeOfWords(decoded(k)) && !/[[.]/.test(decoded(k))).map(([k]) => [k, `{{${decoded(k).replace(/[^\w.-]+/g, "_").replace(/^_+|_+$/g, "")}}}`]),
    });
    return BLANK.test(blanked) ? blanked : `${origin}/`;
  };
}
/** Sites write "längdskidor" without its marks in an address. */
const plain = (text: string): string => text.normalize("NFKD").replace(/\p{M}/gu, "").normalize("NFC").toLowerCase().replace(/[^\p{L}\p{M}\p{N}]+/gu, " ").trim();
export function valuesIn(v: unknown, depth = 0): string[] {
  if (depth > 6) return [];
  if (Array.isArray(v)) return v.flatMap((x) => valuesIn(x, depth + 1));
  if (v !== null && typeof v === "object") return Object.values(v).flatMap((x) => valuesIn(x, depth + 1));
  return typeof v === "string" || typeof v === "number" ? [String(v)] : [];
}

/** What stands as a value in an answer, whole or at the end of a path: `/works/OL45804W` says OL45804W. Of a page its title and headings, and where it leads. */
export function valuesOfAnswer({ kind, body }: Heard): string[] {
  const withEnd = (v: string): string[] => [v, ...(v.includes("/") ? [v.replace(/[?#].*$/, "").split("/").filter(Boolean).at(-1) ?? ""] : [])];
  if (kind === "json") {
    try {
      return valuesIn(JSON.parse(body), -20).flatMap(withEnd);
    } catch {
      return [];
    }
  }
  const text = (html: string): string => html.replace(/<[^>]+>/g, " ").replace(/&(?:#x27|#39|rsquo|apos);/g, "'").replace(/&amp;/g, "&");
  return [...[...body.matchAll(/<(title|h[1-3])\b[^>]*>([^]*?)<\/\1>/gi)].flatMap((m) => text(m[2]!).split(/\s[|\u2013\u2014-]\s/)), ...[...body.matchAll(/\bhref\s*=\s*["']([^"']+)["']/gi)].flatMap((m) => withEnd(m[1]!))];
}

/** Goes to the registry of this computer, under the same terms as everything that is shared with everybody. */
export async function tellRoutes(routes: Route[]): Promise<number> {
  const conn = resolveRuntimeConnection();
  const { everybody, hasToTell } = sharingFor(conn);
  if (!conn.registryUrl || !everybody || hasToTell) return 0;
  let told = 0;
  for (const route of routes) {
    if (!(await isPublicAddress(new URL(route.address.replace(ANY_BLANK, "x")).hostname).catch(() => false))) continue;
    const { sendRoute } = await import("../registry/remote-client.js");
    const r = await sendRoute(conn.registryUrl.replace(/\/$/, ""), route, conn.apiKey ? { "x-webrail-key": conn.apiKey } : {}).catch(() => null);
    if (r?.status === "noted") told++;
  }
  return told;
}
