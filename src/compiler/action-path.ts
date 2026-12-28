import crypto from "node:crypto";
import type { Choice, KnownCover, NamedControl } from "../engine/named-control.js";
import type { PressResult, SentRequest, ShownLines } from "../engine/press-watch.js";
import { isSameSiteHost } from "../engine/public-suffix.js";
import { buildRequestUrl, interpolateBodyTemplate } from "../engine/extractor.js";
import { loadPage } from "../engine/bounded-dom.js";
import { isSensitiveSecretValue, type Blueprint, type DomStep, type InputParam, type PreFlightStep, type Tier1Http, type Tier2Dom } from "../schema/blueprint.js";
import { enteredFrom, isMadeUp, learnAnswer, linesToJudge, markLines, markOfHost, marksOfSent, proofOf, tellsIt, type MarkedLine } from "./judging.js";
import { addressNamesChange, isStateChangingGetUrl, namesChange } from "../engine/safety-policy.js";
import { findPageTokens, TOKEN_NAME, withPageTokens } from "./sent-form.js";

/**
 * An action is what was done on the page. It is saved as the steps and as what the page showed then, because both are
 * known. The request behind it is only a guess until another run has sent exactly what it predicts.
 */

export type DoneStep =
  | { action: "goto"; url: string }
  | { action: "fill" | "select"; selector: string; value: string; label?: string; control?: NamedControl; /** Left as the page had it. */ isUntouched?: boolean }
  | { action: "click"; selector: string; label?: string; control?: NamedControl; choice?: Choice; /** In a box over the page, before anything else was pressed. */ maybe?: boolean }
  | { action: "press"; selector: string; key: string; label?: string; control?: NamedControl }
  | { action: "waitMs"; ms: number };

export const PAGE_INPUT = "page_url";
const TAKEN = new Set(["limit", "page", "offset", "query", PAGE_INPUT, "constructor", "prototype", "__proto__"]);

interface Entered {
  input: string;
  field: string;
  value: string;
  isUntouched?: boolean;
}

const mark = (value: string) => crypto.createHash("sha256").update(`webrail:${value.trim()}`).digest("hex").slice(0, 16);
const slug = (text: string) => text.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "").toLowerCase().slice(0, 40).replace(/_+$/, "");
const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/** What the field is called where it is sent, or on the page. */
function fieldOf(step: { selector: string; label?: string; control?: NamedControl }): string {
  return /\[name="([^"]+)"\]/.exec(step.selector)?.[1] ?? /^#([\w-]+)$/.exec(step.selector)?.[1] ?? step.control?.name ?? step.label ?? "";
}

function nameInputs(steps: DoneStep[]): Entered[] {
  const used = new Set<string>();
  const all: Entered[] = [];
  for (const step of steps) {
    if (step.action !== "fill" && step.action !== "select") continue;
    const field = fieldOf(step);
    const again = all.find((e) => e.field === field);
    if (again) {
      // Typed a second time into the same field: the last value was the one that counted.
      again.value = step.value;
      continue;
    }
    // What the page calls the field is what an agent understands. Its technical name is the second choice.
    // "name@example.com" in an empty field is an example, and no name for it.
    const said = slug(step.control?.name.includes("@") ? "" : (step.control?.name ?? ""));
    let input = (said.length > 1 && said.split("_").length <= 3 ? said : slug(field)) || said || `value_${all.length + 1}`;
    if (!/^[a-z]/.test(input) || TAKEN.has(input)) input = `value_${input}`.slice(0, 48);
    for (let base = input, n = 2; used.has(input); n++) input = `${base}_${n}`;
    used.add(input);
    all.push({ input, field, value: step.value, ...(step.isUntouched ? { isUntouched: true } : {}) });
  }
  return all;
}

// ---- what the page showed

const EMAIL_RE = /[\w.+-]+@[\w-]+\.\w/;
const PHONE_RE = /\+\p{N}[\p{N}\s().-]{7,}|\(\p{N}{3}\)\s?\p{N}{3}/u;
/** Somebody's address, number or key. Such a thing is never kept in plain words, wherever the page shows it. */
export const isPersonal = (text: string): boolean => EMAIL_RE.test(text) || PHONE_RE.test(text) || text.split(/[\s"'<>()]+/).some((word) => word.length >= 8 && isSensitiveSecretValue(word));

/** What the page has to say, for a person to read. */
export const quoteShown = (pattern: string, params?: Record<string, unknown>): string =>
  `"${pattern.replace(/<@>/g, "the name of the product").replace(/#/g, "…").replace(/<(\w+)>/g, (all, input: string) => (params ? String(params[input] ?? "") : all))}"`;

// ---- which page it is

const decoded = (part: string): string => {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
};
/** The parts of an address, however it is written: "/c//ann/" and "/c/%61nn" are "/c/ann". */
const segmentsOf = (url: URL): string[] => url.pathname.split("/").map(decoded).filter(Boolean);
const queryOf = (url: URL): Map<string, string> => new Map([...new Set(url.searchParams.keys())].map((name) => [name, url.searchParams.getAll(name).join("\n")]));
const isEqual = (a: string[], b: string[]) => a.length === b.length && a.every((part, i) => part === b[i]);
const lower = (parts: string[]) => parts.map((part) => part.toLowerCase());

/** Apps that never load another page name it behind the "#". */
const routeOf = (url: URL) => (/^#!?\//.test(url.hash) ? url.hash : "");

/** The very same address, only written another way. */
function isSameAddress(a: string, b: string): boolean {
  const [one, two] = [new URL(a), new URL(b)];
  const [q, r] = [queryOf(one), queryOf(two)];
  return one.origin === two.origin && one.hash === two.hash && isEqual(segmentsOf(one), segmentsOf(two)) && q.size === r.size && [...q].every(([name, value]) => r.get(name) === value);
}

/**
 * Whether two addresses can be the same page. What stands on it is compared then, so this says yes when in doubt: with
 * other capitals, and with something more or less in the query.
 */
export function mayBeSamePage(a: string, b: string): boolean {
  const [one, two] = [new URL(a), new URL(b)];
  if (one.origin !== two.origin || routeOf(one) !== routeOf(two) || !isEqual(lower(segmentsOf(one)), lower(segmentsOf(two)))) return false;
  const [q, r] = [queryOf(one), queryOf(two)];
  const [fewer, more] = q.size <= r.size ? [q, r] : [r, q];
  return [...fewer].every(([name, value]) => more.get(name) === value);
}

const LANGUAGES = new Intl.DisplayNames(["en"], { type: "language", fallback: "none" });
const isLanguageCode = (part: string): boolean => {
  if (!/^[a-z]{2}(?:[-_][a-z0-9]{2,4})?$/.test(part)) return false;
  try {
    return LANGUAGES.of(part.slice(0, 2)) !== undefined;
  } catch {
    return false;
  }
};

/**
 * Whether the page that came is the one that was asked for. A site can lead to another person, to its front page or back
 * to where it was done first. It may write the same page in its own way: with a language in front, with the name after
 * the number, or without the way that led there when it is then written like the page it was saved on.
 */
export function isPageAskedFor(asked: string, landed: string, saved: string): boolean {
  const [from, to, first] = [asked, landed, saved].map((address) => new URL(address)) as [URL, URL, URL];
  // In a number of the site's own, such as "Xk29", a capital makes it another one.
  const [a, l, s] = [from, to, first].map((url) => segmentsOf(url).map((part) => (/\d/.test(part) ? part : part.toLowerCase()))) as [string[], string[], string[]];
  const isNumber = (part: string) => /^\d+$/.test(part) || isMadeUp(part);
  // "/p/123" is "/p/123-lamp", and "/p/12" is not "/p/12-3".
  const goesOn = (one: string, two: string) => isNumber(one) && two.startsWith(`${one}-`) && /^\p{L}/u.test(two.slice(one.length + 1));
  const isSamePart = (one: string, two: string) => one === two || goesOn(one, two) || goesOn(two, one);
  const isLanguage = l.length === a.length + 1 && isLanguageCode(l[0]!);
  // Another name in front of the site can be another customer of it.
  const hostOf = (url: URL) => url.host.replace(/^www\./, "");
  if (hostOf(from) !== hostOf(to)) return false;
  const isSamePath = (l.length === a.length || isLanguage) && a.every((part, i) => isSamePart(part, l[i + (isLanguage ? 1 : 0)]!));
  const isShorter = l.length > 0 && l.length < a.length && l.length === s.length && isEqual(l, a.slice(-l.length)) && isEqual(l.slice(0, -1), s.slice(0, -1)) && l.at(-1) !== s.at(-1);
  if (!isSamePath && !isShorter) return false;
  // Anything in the query can be what the page was named by, so it has to be there still.
  const [q, r] = [queryOf(from), queryOf(to)];
  return [...q].every(([name, value]) => r.get(name) === value) && (routeOf(from) === "" || routeOf(from) === routeOf(to));
}

// ---- the request behind it

/** Every value that a request carries, by the place it stands in. */
function partsOf(url: string, body: string | undefined, contentType: string | undefined): Map<string, string> | null {
  const parts = new Map<string, string>();
  const add = (place: string, value: string): void => {
    let at = place;
    for (let n = 2; parts.has(at); n++) at = `${place}#${n}`;
    parts.set(at, value);
  };
  const u = new URL(url);
  u.pathname.split("/").forEach((part, i) => add(`path:${i}`, decodeURIComponent(part)));
  for (const [name, value] of u.searchParams) add(`query:${name}`, value);
  if (!body) return parts;
  if (isJson(body, contentType)) {
    const walk = (node: unknown, at: string): void => {
      if (node && typeof node === "object") for (const [key, value] of Object.entries(node)) walk(value, `${at}/${key}`);
      else add(`json:${at}`, String(node));
    };
    try {
      walk(JSON.parse(body), "");
    } catch {
      return null;
    }
  } else if (isForm(body, contentType)) for (const [name, value] of new URLSearchParams(body)) add(`form:${name}`, value);
  else add("body", body);
  return parts;
}

/** Plain text that a page sends is no form, and all of it is one value: "approve bill 8". */
const isForm = (body: string, contentType?: string) => (contentType ? /form-urlencoded/i.test(contentType) : body.includes("="));
const isJson = (body: string, contentType?: string) => /json/i.test(contentType ?? "") || /^\s*[[{]/.test(body);
const typeOf = (r: SentRequest) => r.headers["content-type"];

/** Whatever else may have changed something belongs to it, and so does what the page asked for before: it can hold a place. */
const isOnlyChange = (sent: SentRequest, { changes, asked, hasEarlier }: Pick<PressResult, "changes" | "asked" | "hasEarlier">): boolean => {
  const isIt = (r: Pick<SentRequest, "method" | "url"> | undefined) => r === undefined || (r.method === sent.method && r.url === sent.url);
  return !hasEarlier && changes.length <= 1 && changes.every(isIt) && isIt(asked[0]);
};
/** How the site answered, to compare the next answer with. */
const answeredAs = (sent: SentRequest) => ({ status: sent.status, url: sent.answeredBy });

export type PredictedRequest = NonNullable<Tier2Dom["request"]>;

const isGoodAnswer = (sent: SentRequest) => sent.answer !== undefined && sent.status !== undefined && sent.status >= 200 && sent.status < 300;

/**
 * Whether a request says itself what it is about: by a number, or by what the address of its page says. Without that the
 * site has to remember which page is open, and the request alone would be about the one that was opened last.
 */
function saysWhatItIsAbout(parts: Map<string, string>, isEntered: (value: string) => boolean, page: string): boolean {
  const at = new URL(page);
  const named = new Set([...segmentsOf(at), ...at.searchParams.values()].map((part) => part.toLowerCase()));
  const isNumber = (value: string) => !/^v\d[\d.]*$/i.test(value) && !/^\d{4}-\d{2}(?:-\d{2})?$/.test(value) && (isMadeUp(value) || (value.match(/\d/g)?.length ?? 0) >= 3);
  return [...parts].some(([place, said]) => {
    const value = said.trim();
    return value !== "" && !isEntered(value) && (isNumber(value) || (!place.startsWith("path:") && named.has(value.toLowerCase())));
  });
}

/** The one request that carried everything that was entered, written with inputs. Undefined when that is not clear. */
export function requestOf(result: PressResult, entered: Entered[], isSecret: (node: unknown) => boolean): PredictedRequest | undefined {
  const site = new URL(result.before.url).hostname;
  const isPlain = (r: SentRequest) =>
    isSameSiteHost(new URL(r.url).hostname, site) && !/multipart/i.test(typeOf(r) ?? "") && (!r.body || isJson(r.body, typeOf(r)) || isForm(r.body, typeOf(r))) && (r.body?.length ?? 0) <= 16_000 && r.url.length <= 2_000 && r.status !== undefined && r.status < 400;
  const values = entered.filter((e) => !e.isUntouched).map((e) => e.value.trim()).filter(Boolean);
  const carries = result.sent.filter(isPlain).flatMap((sent) => {
    const parts = partsOf(sent.url, sent.body, typeOf(sent));
    const all = parts ? [...parts.values()].map((v) => v.trim()) : [];
    return parts && values.every((v) => all.includes(v)) && (values.length > 0 || sent.method !== "GET") ? [{ sent, parts }] : [];
  });
  const changing = carries.filter(({ sent }) => sent.method !== "GET");
  const from = changing.length > 0 ? changing : carries;
  if (from.length !== 1 || !isOnlyChange(from[0]!.sent, result) || !/^(?:GET|POST|PUT|PATCH|DELETE)$/.test(from[0]!.sent.method)) return undefined;
  const { sent } = from[0]!;

  const left = entered.filter((e) => e.value.trim());
  // Two fields can hold the same word. The one that is called like the place comes first.
  const inputFor = (place: string, value: string): string | undefined => {
    const same = left.filter((e) => e.value.trim() === value.trim());
    // "1" stands for many things. A number that nobody typed is only the one that is called like its field.
    return (same.find((e) => slug(e.field) === slug(place)) ?? same.find((e) => !e.isUntouched))?.input;
  };
  const url = new URL(sent.url);
  const path = url.pathname.split("/").map((part) => {
    const input = part ? inputFor(part, decodeURIComponent(part)) : undefined;
    return input ? `{{${input}}}` : part;
  });
  const asForm = (pairs: Iterable<[string, string]>) =>
    [...pairs].map(([name, value]) => `${encodeURIComponent(name)}=${inputFor(name, value) ? `{{${inputFor(name, value)}}}` : encodeURIComponent(value)}`).join("&");
  const query = asForm(url.searchParams);
  let bodyTemplate = sent.body;
  if (sent.body && isJson(sent.body, typeOf(sent))) {
    const numbers = new Set<string>();
    const walk = (node: unknown, key: string): unknown => {
      if (Array.isArray(node)) return node.map((item) => walk(item, key));
      if (node && typeof node === "object") return Object.fromEntries(Object.entries(node).map(([name, value]) => [name, walk(value, name)]));
      const input = typeof node === "string" || typeof node === "number" ? inputFor(key, String(node)) : undefined;
      if (input && typeof node === "number") numbers.add(input);
      return input ? `{{${typeof node === "number" ? "number:" : ""}${input}}}` : node;
    };
    bodyTemplate = JSON.stringify(walk(JSON.parse(sent.body), "")).replace(/"\{\{number:(\w+)\}\}"/g, "{{$1}}");
  } else if (sent.body) bodyTemplate = asForm(new URLSearchParams(sent.body));
  const tokens = findPageTokens([result.before], { url: sent.url, body: sent.body, contentType: typeOf(sent), headers: sent.headers });
  const kept: Record<string, string> = {};
  for (const [name, value] of Object.entries(sent.headers)) {
    if (tokens?.headers[name]) kept[name] = tokens.headers[name];
    else if (/^(?:content-type|x-requested-with)$/i.test(name)) kept[name] = value;
    // A header of the page's own that nothing explains: only the page knows what goes into it.
    else return undefined;
  }
  const http: PredictedRequest["http"] = {
    method: sent.method as Tier1Http["method"],
    urlTemplate: `${url.origin}${path.join("/")}${query ? `?${query}` : ""}`,
    ...(Object.keys(kept).length > 0 ? { headers: kept } : {}),
    ...(bodyTemplate ? { bodyTemplate: tokens ? withPageTokens(bodyTemplate, typeOf(sent), tokens.tokens) : bodyTemplate } : {}),
    // The page that is read for them is the one it was done on.
    ...(tokens ? { preFlight: [{ ...tokens.step, urlTemplate: result.before.url }] } : {}),
  };
  if (isSecret(http) || http.urlTemplate.length > 2_048 || [decodeURIComponent(http.urlTemplate), http.bodyTemplate ?? ""].some((text) => EMAIL_RE.test(text) || PHONE_RE.test(text))) return undefined;
  const { seen: answer } = isGoodAnswer(sent) ? learnAnswer(undefined, sent.answer!, entered.filter((e) => !e.isUntouched), answeredAs(sent), linesToJudge(result.news)) : { seen: undefined };
  return { http, ...(answer ? { answer } : {}), unseen: Object.fromEntries(left.map((e) => [e.input, mark(e.value)])), failed: 0 };
}

/** The request of this run that is exactly the predicted one. */
export function findPredicted(request: PredictedRequest, result: PressResult, params: Record<string, string | number | boolean>): SentRequest | null {
  const all = { ...params };
  const $ = request.http.preFlight ? loadPage(result.before.html) : null;
  for (const { source, selectorOrPath, asParam } of request.http.preFlight?.[0]?.extract ?? []) {
    const value = $!(selectorOrPath).first().attr(source === "html_meta" ? "content" : "value");
    if (value === undefined) return null;
    all[asParam] = value;
  }
  const type = request.http.headers?.["content-type"];
  let want: Map<string, string> | null;
  try {
    want = partsOf(buildRequestUrl(request.http.urlTemplate, request.http.queryParams, all), request.http.bodyTemplate ? interpolateBodyTemplate(request.http.bodyTemplate, all, type) : undefined, type);
  } catch {
    return null;
  }
  const { host } = new URL(request.http.urlTemplate.replace(/\{\{\w+\}\}/g, "x"));
  return (
    result.sent.find((sent) => {
      if (sent.method !== request.http.method || new URL(sent.url).host !== host) return false;
      const got = partsOf(sent.url, sent.body, typeOf(sent));
      // A value that was left empty is not sent by the direct way, and stands there empty on the page.
      const filled = (parts: Map<string, string>) => [...parts].filter(([, v]) => v !== "").map(([k, v]) => `${k}=${v.trim()}`).sort().join("\n");
      return Boolean(want && got) && filled(want!) === filled(got!);
    }) ?? null
  );
}

/** The result of an action, as the page or the site said it. */
export function toItem(lines: string[]): Record<string, string> {
  const [title, ...more] = lines;
  return { title: title!, ...(more.length > 0 ? { text: more.join(" · ").slice(0, 600) } : {}) };
}

// ---- saving and going on

export interface PathOptions {
  intent: string;
  domain: string;
  steps: DoneStep[];
  result: PressResult;
  orgId?: string;
  /** Numbers beside the last button that were left as they were, such as how many. */
  untouched?: Array<{ selector: string; value: string; control?: NamedControl }>;
  /** An earlier step changed something too. Then the last request alone is not the action. */
  hasEarlierChange?: boolean;
  /** Where something was typed or pressed. */
  hosts?: string[];
  /** Words on the page that say that it worked, as somebody who can read pointed at them. */
  proof?: string;
  /** A reading action is named that shows it, so the page itself does not have to say anything. */
  isReadBack?: boolean;
  /** Another page of the site that was opened after the last press, to see whether it was done. */
  elsewhere?: { url: string; news: ShownLines };
  /** Boxes over the page that were answered before anything was done. */
  covers?: KnownCover[];
  isSecret: (node: unknown) => boolean;
}

/** Why a page cannot be opened before and after every run to see whether it was done, or null. */
function whyNotToOpen(address: string): string | null {
  const url = new URL(address);
  // "/cart/clear" as well as "/cart?do=clear", and anywhere in the address: there is always a plain page that shows it.
  if (isStateChangingGetUrl(address) || addressNamesChange(address, "GET") || url.pathname.split("/").slice(2).some((part) => part && namesChange(part))) return `${url.pathname} may change something when it is opened, so it cannot be opened after every run. Open a page that only shows it, such as the cart`;
  const parts = [...url.pathname.split("/"), ...[...url.searchParams].flat()].map((part) => decodeURIComponent(part));
  // The page of one order says the same whatever was done later, and a key in an address belongs to somebody.
  if (parts.some((part) => /^\d+$/.test(part) || isMadeUp(part) || isPersonal(part) || (part.length >= 8 && isSensitiveSecretValue(part)))) return `the address ${url.pathname} belongs to one thing only. Open a page that has the same address each time, such as the cart or the list of all orders`;
  return null;
}

/** The action as it was done, or why it cannot be saved that way. */
export function saveAsSteps(opts: PathOptions): { blueprint: Blueprint; lines: MarkedLine[]; entered: Entered[] } | { why: string } {
  const { steps, result } = opts;
  if (steps[0]?.action !== "goto") return { why: "it is not known on which page it began" };
  const personal = steps.find((s) => ("url" in s && EMAIL_RE.test(decodeURIComponent(s.url))) || ((s.action === "click" || s.action === "press") && s.control && isPersonal(s.control.name)));
  // What a field is called comes from the site: "name@example.com" is an example.
  if (personal) return { why: "the address of the page or the name of a button holds somebody's address or number" };
  const last = steps.map((s) => s.action === "click" || s.action === "press").lastIndexOf(true);
  if (last < 0) return { why: "nothing was pressed" };
  const untouched = (opts.untouched ?? []).filter((f) => !steps.some((s) => (s.action === "fill" || s.action === "select") && fieldOf(s) === fieldOf(f)));
  const done: DoneStep[] = [...steps.slice(0, last), ...untouched.map((f) => ({ action: "fill" as const, ...f, isUntouched: true })), steps[last]!];
  const entered = nameInputs(done);
  const byField = new Map(entered.map((e) => [e.field, e.input]));
  const inputs: Record<string, InputParam> = {};
  /** The option that was pressed is one of several, so another one can be asked for. The last press is what is done. */
  const chosenBy = new Map<DoneStep, string>();
  const chosen: Entered[] = [];
  for (const step of done.slice(0, -1)) {
    if (step.action !== "click" || !step.choice || !step.control?.name.includes(step.choice.picked)) continue;
    const { picked, among, of } = step.choice;
    const base = slug(of.replace(/\b(?:select|choose|pick|your|an?|the)\b/gi, " ")).split("_").slice(0, 3).join("_");
    let input = base && !TAKEN.has(base) && /^[a-z]/.test(base) ? base : "choice";
    for (let n = 2, first = input; input in inputs || entered.some((e) => e.input === input); n++) input = `${first}_${n}`;
    chosenBy.set(step, input);
    chosen.push({ input, field: input, value: picked });
    inputs[input] = { type: "string", required: false, default: picked, description: `One of: ${among.join(", ")}`.slice(0, 300) } as InputParam;
  }
  const open = [...entered.filter((e) => !e.isUntouched), ...chosen];
  const { news } = result;
  const words = opts.proof?.trim();
  const here = markLines(news, open);
  const saidIn = (all: MarkedLine[]) => all.flatMap((l) => (l.isFact ? [] : [l.text]));
  const isHere = words ? proofOf(saidIn(here), words, open, news.heading) !== undefined : saidIn(here).length > 0;
  // The page of the press says nothing, and the one that was opened to see it does.
  const there = !isHere && opts.elsewhere ? opts.elsewhere : undefined;
  const lines = there ? [...here, ...markLines(there.news, open)] : here;
  const unfit = there && whyNotToOpen(there.url);
  if (unfit) return { why: unfit };
  // A page that stays as it is says nothing, and nobody could tell later whether it worked.
  if (saidIn(lines).length === 0 && !opts.isReadBack) return { why: "nothing new stood on the page after the last press, so a later run could not tell whether it worked" };
  const proof = words ? proofOf(saidIn(lines), words, open, news.heading) : undefined;
  if (words && (!proof || isPersonal(words) || opts.isSecret(words))) return { why: `"${words.slice(0, 120)}" cannot be used as proof. Take words that are new on the page and the same for everybody. New on it: ${saidIn(lines).slice(0, 12).map((text) => `"${text.slice(0, 120)}"`).join(", ")}` };
  const start = new URL(steps[0].url);
  const canBeOther = start.pathname !== "/" || start.search !== "";
  const domSteps: DomStep[] = done.map((step, i): DomStep => {
    if (step.action === "goto") return { action: "goto", urlTemplate: step.url, waitUntil: "domcontentloaded", ...(i === 0 && canBeOther ? { pageInput: PAGE_INPUT } : {}) };
    if (step.action === "waitMs") return step;
    const control = step.control ? { control: step.control } : {};
    if (step.action === "fill" || step.action === "select") {
      const asIs = step.action === "fill" && step.isUntouched ? { asIs: step.value } : {};
      return { action: step.action, selector: step.selector, valueTemplate: `{{${byField.get(fieldOf(step))}}}`, ...control, ...asIs } as DomStep;
    }
    if (step.action === "press") return { action: "press", selector: step.selector, key: step.key, ...control };
    const choice = chosenBy.get(step);
    if (choice) {
      const { picked, control: asChosen } = (step as { choice: Choice }).choice;
      const is = asChosen ?? step.control!;
      return { action: "click", selector: step.selector, choice, control: { ...is, name: is.name.replace(picked, `{{${choice}}}`) } };
    }
    return { action: "click", selector: step.selector, ...control, ...("maybe" in step && step.maybe && i < done.length - 1 ? { maybe: true } : {}) };
  });
  const called = new Map(done.flatMap((s) => (s.action === "fill" || s.action === "select" ? [[fieldOf(s), s.control?.name ?? s.label ?? fieldOf(s)] as const] : [])));
  for (const e of entered) {
    const what = `What goes into "${called.get(e.field)}"`.slice(0, 200);
    inputs[e.input] = (e.isUntouched ? { type: "string", required: false, default: e.value, description: what } : { type: "string", required: true, description: what }) as InputParam;
  }
  if (canBeOther) {
    inputs[PAGE_INPUT] = { type: "string", required: false, description: `Another page of ${start.hostname} to do this on, for example of another product. Left out, it is ${start.pathname}${start.search}`.slice(0, 300) } as InputParam;
  }
  // What a box was answered with can be part of it, such as the store that was chosen there.
  const request = opts.hasEarlierChange || (opts.covers?.length ?? 0) > 0 ? undefined : requestOf(result, entered, opts.isSecret);
  const others = (opts.hosts ?? []).filter((host) => !isSameSiteHost(host, start.hostname)).slice(0, 5);
  const button = done.at(-1) as { control?: NamedControl };
  return {
    blueprint: {
      id: `${opts.domain}/${opts.intent}`,
      domain: opts.domain,
      intent: opts.intent,
      actionKind: "write",
      // The lines of the page and the names of its buttons can be about one person.
      visibility: "private",
      ...(opts.orgId ? { orgId: opts.orgId } : {}),
      description: `${entered.length > 0 ? `Fills in ${entered.slice(0, 5).map((e) => e.input).join(", ")} and presses` : "Presses"} ${button.control ? `"${button.control.name}"` : "the last button"} on ${start.hostname}`.slice(0, 300),
      version: 1,
      updatedAt: new Date().toISOString(),
      source: "learned",
      inputs,
      tier2_dom: { steps: domSteps, itemSelector: "body", fields: { title: { selector: "@self", transform: "trim", regexGroup: 1 } }, ...(there ? { check: there.url } : {}), shows: proof ? [proof] : [], seen: { worked: [...new Set(lines.flatMap((l) => (l.isFact ? [] : l.is)))].slice(0, 3_000), failed: [], /* What a press sends first is what it is for. Later ones can be counters. */ sends: marksOfSent(news).slice(0, 1), later: marksOfSent(news).slice(1), hosts: (news.hosts ?? []).map(markOfHost), covers: (opts.covers ?? []).slice(-20) }, ...(others.length > 0 ? { hosts: others } : {}), ...(request ? { request } : {}) },
      outputContract: { minItems: 1, requiredFields: ["title"], minFieldCoverage: 0.7 },
    } as unknown as Blueprint,
    lines,
    entered: open,
  };
}

export const withDefaults = (bp: Pick<Blueprint, "inputs">, params: Record<string, unknown>) =>
  ({ ...Object.fromEntries(Object.entries(bp.inputs).flatMap(([name, def]) => (def.default === undefined ? [] : [[name, def.default]]))), ...params }) as Record<string, string | number | boolean>;

/** Another size or color was asked for than the one that was seen. */
function isOtherChoice(bp: Pick<Blueprint, "inputs" | "tier2_dom">, params: Record<string, unknown>): boolean {
  const all = withDefaults(bp, params);
  return bp.tier2_dom?.steps.some((s) => s.action === "click" && s.choice && String(all[s.choice]) !== String(bp.inputs[s.choice]?.default)) ?? false;
}

/**
 * Whether the saved request can be right for these values. It is good for what it was seen with; another product or
 * another size has other numbers.
 */
export function isAsRecorded(bp: Pick<Blueprint, "inputs" | "tier2_dom">, params: Record<string, unknown>): boolean {
  const { request } = bp.tier2_dom ?? {};
  // Another page was not looked at when the request was proven.
  if (isOtherChoice(bp, params) || otherPage(bp, params)) return false;
  const all = withDefaults(bp, params);
  return Object.entries(request?.unseen ?? {}).every(([input, first]) => mark(String(all[input] ?? "")) === first);
}

/** The page that was asked for, when it is not the one the action was saved on. */
function otherPage(bp: Pick<Blueprint, "tier2_dom">, params: Record<string, unknown>): string | null {
  const start = bp.tier2_dom?.steps[0];
  if (start?.action !== "goto" || !start.pageInput) return null;
  const asked = String(params[start.pageInput] ?? "").trim();
  if (!asked || !URL.canParse(asked, start.urlTemplate)) return asked || null;
  const url = new URL(asked, start.urlTemplate);
  return isSameAddress(url.href, start.urlTemplate) ? null : url.href;
}

const startOf = (bp: Pick<Blueprint, "tier2_dom">): string | undefined => {
  const start = bp.tier2_dom?.steps[0];
  return start?.action === "goto" ? start.urlTemplate : undefined;
};

/** What a run with these values will do, for the person who has to say yes. */
export function describeRun(bp: Pick<Blueprint, "inputs" | "tier2_dom">, params: Record<string, unknown>): { page: string; fillsIn: string; presses: string } | null {
  const steps = bp.tier2_dom?.steps ?? [];
  const start = steps[0];
  if (!bp.tier2_dom?.shows || start?.action !== "goto") return null;
  const all = withDefaults(bp, params);
  const say = (template: string) => template.replace(/\{\{(\w+)\}\}/g, (_, input: string) => String(all[input] ?? "")).slice(0, 200);
  return {
    page: otherPage(bp, params) ?? start.urlTemplate,
    fillsIn: steps.flatMap((s) => (s.action === "fill" || s.action === "select" ? [`${s.control?.name ?? s.selector}: ${say(s.valueTemplate)}`] : [])).join("; "),
    presses: steps.flatMap((s) => (s.action === "click" ? [say(s.control?.name ?? s.selector)] : s.action === "press" ? [`${s.key} in ${s.control?.name ?? s.selector}`] : [])).join(", then "),
  };
}

/** Why the page that was asked for cannot be used, or null. */
export function wrongPage(bp: Pick<Blueprint, "tier2_dom">, params: Record<string, unknown>): string | null {
  const page = otherPage(bp, params);
  const start = bp.tier2_dom?.steps[0];
  if (!page || start?.action !== "goto") return null;
  const { origin } = new URL(start.urlTemplate);
  return URL.canParse(page) && new URL(page).origin === origin ? null : `${start.pageInput} has to be a page of ${origin}, so nothing was sent.`;
}

/** A key that a page hands out for one visit, and the name of the field that holds it. */
export interface PageKey {
  name: string;
  value: string;
}
/**
 * The keys among what a request takes from its page. Only the name of a field says that it is one: a value that looks
 * made up can just as well be the number of an order.
 */
export const keysAmong = (extract: PreFlightStep["extract"], valueOf: (ext: PreFlightStep["extract"][number], i: number) => unknown): PageKey[] =>
  extract.flatMap((ext, i) => {
    const name = /\[name="([^"]+)"\]$/.exec(ext.selectorOrPath)?.[1];
    const value = String(valueOf(ext, i) ?? "");
    return name && TOKEN_NAME.test(name) && value.length >= 6 ? [{ name, value }] : [];
  });

/**
 * A mark of a page as the site sent it, letter for letter. Only the keys that it hands out for one visit are left out,
 * and only in their own fields. Whoever stands on it, how much it is about and what its scripts will show: when
 * anything of that is another today, the mark is another one, and the action is done on the page, where it is compared.
 */
export function markOfPage(html: string, keys: readonly PageKey[]): string {
  // A tag ends at the next "<" at the latest, so a page that is made to be slow is still read only once. What is
  // written in another way is not left out, and then the mark is another one.
  const plainHtml = html.replace(/(<[a-z][^<>]{0,2000}?\snonce=)(?:"[^"<>]{0,300}"|'[^'<>]{0,300}'|[^\s<>"']{1,300})/gi, "$1");
  if (keys.length === 0) return mark(plainHtml);
  return mark(
    plainHtml.replace(/<(?:input|meta)\b[^<>]{0,2000}>/gi, (tag) => {
      const name = /\sname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i.exec(tag);
      return keys.filter((key) => key.name === (name?.[1] ?? name?.[2] ?? name?.[3])).reduce((text, key) => text.split(key.value).join("<key>"), tag);
    }),
  );
}

/** What can be seen of a page as the site sent it. What it only has at hand, for its scripts or in a hidden list, says nothing. */
export function visibleHtml(html: string): string {
  const $ = loadPage(html);
  $("script, style, template, noscript, [hidden], [style*='display:none'], [style*='display: none'], [style*='visibility:hidden'], [style*='visibility: hidden'], input[type=hidden], dialog:not([open])").remove();
  $("details:not([open])").children().not("summary").remove();
  $("select").each((_i, el) => {
    const options = $(el).find("option");
    const chosen = options.filter("[selected]");
    options.not(chosen.length > 0 ? chosen : options.first()).remove();
  });
  return $.html();
}
/** Whether all of this can be seen in a page as the site sent it. What a script puts there later is not in it. */
export function standsIn(html: string, said: string[]): boolean {
  const clean = (text: string) => text.replace(/\s+/g, " ");
  const $ = loadPage(visibleHtml(html));
  const all = [clean($.root().text())];
  // Only what an attribute shows. A name in data-name is for the scripts.
  $("*").each((_i, el) => void all.push(...Object.entries((el as { attribs?: Record<string, string> }).attribs ?? {}).flatMap(([name, value]) => (/^(?:alt|aria-label|title|value|placeholder|src|srcset|href|xlink:href|poster|data|style)$/.test(name) ? [clean(value).trim()] : []))));
  return said.every((piece) => all.some((text) => text.includes(piece)));
}

/** What the page hands out for this visit, by the places where the request takes it from. Null when one is not there. */
function handedOutBy(request: PredictedRequest, html: string): string[] | null {
  const from = request.http.preFlight?.[0]?.extract ?? [];
  if (from.length === 0) return [];
  const $ = loadPage(html);
  const values = from.map(({ source, selectorOrPath }) => $(selectorOrPath).first().attr(source === "html_meta" ? "content" : "value"));
  return values.every((value) => value !== undefined) ? (values as string[]) : null;
}

/**
 * What is known after a run through the page that worked. Once every input was seen with another value, the page sent
 * what was predicted each time, and the site answered nothing that it had not answered before, the request takes over.
 */
export function learnFromRun(bp: Blueprint, result: PressResult, params: Record<string, string | number | boolean>): Blueprint | null {
  const { tier2_dom: path } = bp;
  if (!path?.request || !path.shows || isOtherChoice(bp, params)) return null;
  const { request, ...rest } = path;
  // What another page sends says nothing about this one.
  if (otherPage(bp, params) !== null) return null;
  const all = withDefaults(bp, params);
  const sent = findPredicted(request, result, all);
  if (!sent || !isGoodAnswer(sent) || !isOnlyChange(sent, result)) {
    // It sent something else: a number of the page's own is in it. The steps go on working, so nothing is lost.
    return bp.tier1_http ? null : { ...bp, tier2_dom: rest };
  }
  const { seen: answer, isSame } = learnAnswer(request.answer, sent.answer!, enteredFrom(params), answeredAs(sent), linesToJudge(result.news));
  const unseen = Object.fromEntries(Object.entries(request.unseen).filter(([input, first]) => mark(String(all[input] ?? "")) === first));
  const kept = { ...bp, tier2_dom: { ...path, request: { ...request, answer, unseen } } };
  if (bp.tier1_http || !isSame || !tellsIt(sent.answer!, path.shows.filter((words) => !words.includes("<@>")), enteredFrom(params)) || Object.keys(unseen).some((input) => bp.inputs[input]?.required)) return kept;
  // Before it is sent alone, the page is looked at. For that it has to say by itself what stands with the button.
  const { sentPage } = result;
  const handedOut = sentPage ? handedOutBy(request, sentPage.html) : null;
  if (!sentPage || !handedOut) return kept;
  const keys = keysAmong(request.http.preFlight?.[0]?.extract ?? [], (_, i) => handedOut[i]);
  const isEntered = (value: string) => keys.some((key) => key.value === value) || enteredFrom(params).some((e) => String(e.value).trim() === value);
  if (sentPage.hasAsked && !saysWhatItIsAbout(partsOf(sent.url, sent.body, typeOf(sent)) ?? new Map(), isEntered, result.before.url)) return kept;
  const look = { method: "GET" as const, extract: [], ...request.http.preFlight?.[0], urlTemplate: startOf(bp)!, same: markOfPage(sentPage.html, keys) };
  return {
    ...kept,
    tier1_http: { ...request.http, preFlight: [look], impersonate: "chrome", responseType: /json/i.test(sent.answerType ?? "") ? "json" : "html", blockIndicators: [], fields: {}, answer } as Tier1Http,
  };
}

/** The page is not the one where the request had worked, so nothing was sent that way. */
export const PAGE_CHANGED = "PAGE_CHANGED";

/** The direct request did not do the same this time, or it was not sent. The next run goes through the page again. */
export function backToSteps(bp: Blueprint, { hasFailed = true }: { hasFailed?: boolean } = {}): Blueprint {
  const { request, ...rest } = bp.tier2_dom!;
  const { tier1_http: _gone, ...without } = bp;
  const failed = (request?.failed ?? 0) + (hasFailed ? 1 : 0);
  return { ...without, tier2_dom: { ...rest, ...(request && failed < 2 ? { request: { ...request, failed } } : {}) } } as Blueprint;
}
