import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { APIRequestContext, Browser, BrowserContext, ElementHandle, Locator, Page, Request, Response, Route } from "playwright";
import { WEBRAIL } from "../config/own-command.js";
import { fileToAttach } from "../engine/attach-file.js";
import { getEgressProxy, startEgressProxy, type EgressProxy } from "../engine/egress-proxy.js";
import { chromeProfileDirFor, hasSavedChromeProfile } from "../engine/cdp-fallback.js";
import { isProfileDomain, listLeftDomains, listProfileDomains, profileDomainRefusal } from "../engine/profile-domains.js";
import { HONEST_BOT_UA } from "../engine/public-fetch.js";
import { isSameSiteHost } from "../engine/public-suffix.js";
import { SessionManager } from "../engine/session-manager.js";
import { normalizeDomain } from "../registry/store.js";
import { namesPassword } from "../schema/blueprint.js";
import { readyToRun, runInBox, type Asking, type BoxOptions, type BoxResult, type BoxStep } from "./outside.js";
import { holdBack, nameOfControl, readsTheRequest, saidWithoutGiven, saysWhenItSends, watchRecord, wishOf, withoutButton, withoutGiven, workedOn, type Pressed } from "./right-record.js";

/**
 * Actions kept as the code that an agent wrote, on this computer only. Code that needs nothing but `fetch`
 * runs without a browser; a browser is started when the code first touches `page`.
 */

export interface CodeInput {
  about?: string;
  /** The value is the path of a file to attach. */
  file?: boolean;
  optional?: boolean;
}
export type CodeParams = Record<string, string | number | boolean>;
export interface SavedCode {
  schemaVersion: 1;
  domain: string;
  intent: string;
  version: number;
  changes: boolean;
  inputs: Record<string, CodeInput>;
  /** The fields that every answer has to have. A name with "?" may be missing. */
  returns: string[];
  code: string;
  /** The same through `page`, for the day on which the way without a browser stops working. */
  browserCode?: string;
  /** What says which record is touched: names of inputs, or the words themselves behind "=". Only for changes. */
  record?: string[];
  /**
   * A function that is shown the page and the control right before that is pressed, or the request right before that
   * leaves, and reads which record they belong to. It is not told which one was meant. Nothing is sent before it has
   * read the same as was meant.
   */
  whose?: string;
  /**
   * A function that only looks. For something that is set (a status, a field) it gives back the answer when it is so and
   * null when it is not; for something that is added each time (a comment, an order, a file) a list of every entry that
   * fits. It throws when it cannot read that. It is asked before anything is sent and afterwards, and decides
   * whether a run went well.
   */
  check?: string;
  /** Inputs for which it stood on the site already when this was written: the proof that `check` can say yes. */
  stands?: CodeParams;
  /** Why nobody can look afterwards whether it was done, such as for a message. Then the code reads the answer of the page itself. */
  unseen?: string;
  /** Requests of the pages that only read although they are sent like a change, such as "POST /web/search_read". */
  reads?: string[];
  /** They are named with what was pressed. Before 1.5.1 the address was all. */
  byButton?: true;
  /** What was kept back when a read was tried, and it was right all the same: statistics, for example. */
  heldBack?: string[];
  needsBrowser: boolean;
  signedIn: boolean;
  /** A list that can have no entries, such as the orders of a day. Then an empty one is a right answer. */
  mayBeEmpty?: true;
  tries: { params: CodeParams; answer: unknown }[];
  /** The page that asked for a sign-in the last time. Forgotten when a run goes well again. */
  signedOutAt?: string;
  /** Why it is right although two different inputs gave one answer. */
  sure?: string;
  /** Who wrote it: the agent of the person, or the compiler from a recording. */
  by?: string;
  /** What requests looked like that the site has accepted from this action. */
  accepted?: string[];
  /** Where everything goes that it sends, learnt from the jobs that were right. */
  sends?: string[];
  /** A rehearsal has shown that this change goes out by a link, a plain request or on an open line. */
  goesPlainly?: true;
  /** The pages of this site need a moment before a script may run in them. It was seen once. */
  isPatient?: true;
  /** How many jobs of the person it has done since the first one. While it is new somebody looks again afterwards. */
  proven?: number;
  savedAt: string;
  history: { version: number; until: string; why: string; code: string; browserCode?: string }[];
}
export type CodeDraft = Pick<SavedCode, "domain" | "changes" | "inputs" | "returns" | "code" | "browserCode" | "signedIn" | "record" | "whose" | "unseen" | "check" | "reads" | "stands" | "isPatient"> & { intent?: string };

export interface CodeRun {
  ok: boolean;
  items: Record<string, unknown>[];
  errorCode?: string;
  error?: string;
  line?: number;
  logs: string[];
  files: BoxResult["files"];
  steps: BoxResult["steps"];
  ms: number;
  usedBrowser: boolean;
  /** The way without a browser failed and the one through a browser was right. */
  fellBack?: string;
  /** What the page showed when it ended, for whoever repairs the code. */
  page?: { url: string; title: string; shows: string };
  /** Addresses that carry every value of the answer without a browser. */
  plainSources?: string[];
  refused?: BoxResult["refused"];
  empty?: string[];
  rehearsed?: boolean;
  /** Nothing was sent, because it stands there already as asked. */
  alreadySo?: boolean;
  /** How many requests that change something were let go. */
  sent?: number;
  /** What stood in the requests of send(). In a rehearsal: what would have been sent. */
  carried?: string[];
  /** What the first of them looks like without its values (`shapeOf`), read from the whole of it. */
  form?: string;
  /** Where everything went that it has sent. */
  left?: string[];
  /** Requests before the moment of sending that nobody had called reading. They were kept back. */
  heldBack?: string[];
  /** Something was pressed on a page that sounds like paying, and nothing there is certain. */
  mayPay?: string;
  /** The first thing that was done on the page was a script, and it did not wait for the page. */
  hurried?: true;
  /** It went well only after the pages had been given a moment. */
  neededAMoment?: true;
  /** It ended because something that it waited for did not come, and it had not begun to send yet. */
  ranOut?: true;
  /** The code had come to its send(). After that nothing is begun anew, also when nothing was seen leaving. */
  began?: true;
  /** Why the first try ended, when it was begun again (`runAgain`). */
  first?: string;
  /** The site had signed the person out, and webrail had signed in again before this run. */
  signedInAgain?: true;
  /** What the pages asked for to have something to show, for whoever writes the code. */
  pageAsked?: string[];
}

const NAME = /^[a-z0-9][a-z0-9_.-]{0,119}$/i;
const elsewhere = new AsyncLocalStorage<string>();
const dir = (): string => elsewhere.getStore() ?? path.join(os.homedir(), ".webrail", "code");
/** Everything that `work` finds, changes and keeps here lies in another folder than what the person's agent has saved (`stand-in.ts`). */
export const keptAt = <T>(at: string, work: () => Promise<T>): Promise<T> => elsewhere.run(at, work);
/** The site by its name. A port belongs to the addresses inside the code. */
export const siteOf = (domain: string): string => normalizeDomain(domain).replace(/:\d+$/, "");
/** Where an AI of webrail puts what it writes anew: beside the others, until it has proven itself. Nobody runs it from there. */
const trialDir = (): string | undefined => process.env.WEBRAIL_CODE_TRIAL?.trim() || undefined;
const fileOf = (domain: string, intent: string, at = dir()): string => {
  const d = siteOf(domain);
  if (!d || !NAME.test(d) || !NAME.test(intent)) throw new Error(`Invalid name "${intent}" for ${domain}. Use letters, digits, "_", "-" or ".".`);
  return path.join(at, `${d}__${intent}.json`);
};

/** `at`: another folder than that of the person. */
export function findCode(domain: string, intent: string, at = dir()): SavedCode | null {
  try {
    const c = JSON.parse(fs.readFileSync(fileOf(domain, intent, at), "utf8")) as SavedCode;
    return c.schemaVersion === 1 && typeof c.code === "string" ? store(c) : null;
  } catch {
    return null;
  }
}

export function listCode(domain?: string): SavedCode[] {
  let names: string[] = [];
  try {
    names = fs.readdirSync(dir());
  } catch {
    return [];
  }
  const d = domain ? siteOf(domain) : null;
  return names
    .filter((n) => n.endsWith(".json") && n.includes("__") && (!d || n.startsWith(`${d}__`)))
    .flatMap((n) => {
      const [on, rest] = [n.slice(0, n.indexOf("__")), n.slice(n.indexOf("__") + 2, -5)];
      const c = findCode(on, rest);
      return c ? [c] : [];
    });
}

/** A password or a key is asked for each time. It stands in no file and in no example. */
const keepable = (params: CodeParams): CodeParams => Object.fromEntries(Object.entries(params).filter(([k]) => !namesPassword(k) && !/(?:^|[_-])(?:secret|token|otp|cvv|cvc|(?:api|access|private|secret)[_-]?key)$/i.test(k)));
/** Whether everything that has to be given is still known of an earlier job. */
export const isWhole = (t: { params: CodeParams }, inputs: SavedCode["inputs"]): boolean => Object.entries(inputs).every(([k, v]) => v.optional || t.params[k] !== undefined);
const store = (saved: SavedCode): SavedCode => ({ ...saved, tries: saved.tries.map((t) => ({ ...t, params: keepable(t.params) })) });

export function saveCode(draft: CodeDraft & { intent: string; needsBrowser: boolean; tries: SavedCode["tries"]; sure?: string; by?: string; heldBack?: string[] }, why = "saved again"): SavedCode {
  const file = fileOf(draft.domain, draft.intent, trialDir());
  const before = findCode(draft.domain, draft.intent);
  const now = new Date().toISOString();
  const saved: SavedCode = {
    schemaVersion: 1,
    domain: siteOf(draft.domain),
    intent: draft.intent,
    version: (before?.version ?? 0) + 1,
    changes: draft.changes,
    inputs: draft.inputs,
    returns: draft.returns,
    code: draft.code,
    ...(draft.browserCode ? { browserCode: draft.browserCode } : {}),
    ...(draft.record ? { record: draft.record } : {}),
    ...(draft.whose ? { whose: draft.whose } : {}),
    ...(draft.check ? { check: draft.check } : {}),
    ...(draft.unseen ? { unseen: draft.unseen } : {}),
    ...(draft.stands ? { stands: draft.stands } : {}),
    ...(draft.reads?.length ? { reads: draft.reads, byButton: true as const } : {}),
    ...(draft.heldBack ? { heldBack: draft.heldBack } : {}),
    needsBrowser: draft.needsBrowser,
    signedIn: draft.signedIn,
    tries: draft.tries,
    ...(draft.sure ? { sure: draft.sure } : {}),
    ...(draft.by ? { by: draft.by } : {}),
    savedAt: now,
    history: before ? [{ version: before.version, until: now, why, code: before.code, ...(before.browserCode ? { browserCode: before.browserCode } : {}) }, ...before.history].slice(0, 5) : [],
  };
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(store(saved), null, 1)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
  return store(saved);
}

export function removeCode(domain: string, intent: string): void {
  fs.rmSync(fileOf(domain, intent), { force: true });
}

/** The code as it was before a repair that could not be proven. */
export function putBack(saved: SavedCode): void {
  const file = fileOf(saved.domain, saved.intent, trialDir());
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(`${file}.${process.pid}.tmp`, `${JSON.stringify(store(saved), null, 1)}\n`, { mode: 0o600 });
  fs.renameSync(`${file}.${process.pid}.tmp`, file);
}

/** One browser stays open for a while, so that the next run does not wait for it. */
let warm: { browser: Promise<Browser>; timer?: NodeJS.Timeout; usedAt?: number } | null = null;
const WARM_MS = 90_000;
/**
 * On some computers Chrome dies a moment after one of its pages was closed. The first time it is seen whether it lives
 * on; where it does not, each run gets a browser of its own.
 */
let livesOn: boolean | null = null;
const DIES_WITHIN_MS = 800;
async function warmBrowser(): Promise<Browser> {
  if (warm?.usedAt && livesOn === null) {
    const b = await warm.browser.catch(() => null);
    const left = warm.usedAt + DIES_WITHIN_MS - Date.now();
    if (left > 0 && b?.isConnected()) await new Promise<void>((ok) => { const t = setTimeout(ok, left); b.once("disconnected", () => (clearTimeout(t), ok())); });
    livesOn = b?.isConnected() ?? false;
  }
  if (warm?.usedAt && livesOn === false) await closeWarmBrowser();
  if (warm) {
    clearTimeout(warm.timer);
    const b = await warm.browser.catch(() => null);
    if (b?.isConnected()) return b;
    warm = null;
  }
  const { launchChromiumWithFallback } = await import("../engine/dom-runner.js");
  // The browser that people have on their computer: some sites answer it and nothing else.
  warm = { browser: launchChromiumWithFallback({ headless: true, prefer: "chrome" }) };
  return warm.browser;
}
/** How many runs are in it at this moment. Somebody else may be at work when one is through. */
let guests = 0;
let isToEnd = false;
const rest = (): void => {
  guests--;
  if (isToEnd && guests === 0) return void closeWarmBrowser();
  if (!warm) return;
  clearTimeout(warm.timer);
  warm.usedAt = Date.now();
  warm.timer = setTimeout(() => void closeWarmBrowser(), WARM_MS);
  warm.timer.unref();
};
export async function closeWarmBrowser(): Promise<void> {
  isToEnd = guests > 0;
  if (isToEnd) return;
  const b = warm;
  warm = null;
  clearTimeout(b?.timer);
  await b?.browser.then((x) => x.close()).catch(() => {});
}

/** What is not there after this time does not come any more. */
const WAITS_MS = 10_000;
let plain: { egress: EgressProxy | null } | null = null;
export async function plainContext(): Promise<APIRequestContext> {
  const { request } = await import("playwright");
  plain ??= { egress: await startEgressProxy() };
  return request.newContext({ userAgent: HONEST_BOT_UA, extraHTTPHeaders: { "accept-language": "en-US,en;q=0.9" }, ...(plain.egress ? { proxy: plain.egress.proxy } : {}) });
}

export function checkParams(inputs: SavedCode["inputs"], params: CodeParams): { error?: string; files: Record<string, string> } {
  const files: Record<string, string> = {};
  const missing = Object.entries(inputs).filter(([k, v]) => !v.optional && params[k] === undefined).map(([k]) => k);
  if (missing.length > 0) return { error: `Missing: ${missing.join(", ")}. The inputs are ${Object.keys(inputs).join(", ")}.`, files };
  const unknown = Object.keys(params).filter((k) => !Object.hasOwn(inputs, k));
  if (unknown.length > 0) return { error: `Unknown: ${unknown.join(", ")}. The inputs are ${Object.keys(inputs).join(", ") || "none"}.`, files };
  for (const [k, v] of Object.entries(inputs)) {
    if (!v.file || params[k] === undefined) continue;
    const file = fileToAttach(String(params[k]));
    if ("error" in file) return { error: file.error, files };
    files[k] = file.path;
  }
  return { files };
}

const SIGNED_OUT = "AUTH_REQUIRED";
/** What is said beside an answer for which webrail had to sign in again. */
export const signedInAgainSays = (run: Pick<CodeRun, "ok" | "signedInAgain">): { signedInAgain?: string } =>
  run.signedInAgain ? { signedInAgain: run.ok ? "The site had signed the user out. webrail signed in again and then did it." : "The site had signed the user out. webrail signed in again, and then it failed for another reason or the site led to its sign-in page once more." } : {};
/** The site has led to its own sign-in and not back. */
export const wasLedToSignIn = (run: Pick<CodeRun, "error">): boolean => run.error?.includes(`${SIGNED_OUT}: `) === true;
/**
 * The browser in which the person is signed in has the sign-ins of all their sites. A function uses the one of its own site.
 * Where a page leads by itself, such as to the company's sign-in and back, is not its business; it only cannot work there.
 */
function otherSignIn(action: Pick<CodeDraft, "domain" | "signedIn">, profile?: string): (url: string, isLed?: boolean) => string | null {
  if (!action.signedIn) return () => null;
  const own = siteOf(action.domain);
  // Also the one with which they came into a site, such as the account at a provider, and a site that they have signed out of.
  const signIns = new SessionManager().list().filter((m) => m.profile === (profile ?? "default"));
  // Some services have a second address, and only the person can say that it is one of theirs.
  const ofOwn = signIns.filter((m) => isSameSiteHost(m.domain, own)).map((m) => m.config);
  const also = ofOwn.flatMap((c) => c.alsoAt ?? []);
  /** Where the person signs in to this site, by its exact name: the other addresses of Google are no sign-in page. Whoever is led there and not back is most likely signed out. */
  const waysIn = ofOwn.flatMap((c) => [...(c.ssoHosts ?? []), c.ssoParentDomain, ...[c.ssoRefreshUrl, c.reauthUrl].map((url) => (url && URL.canParse(url) ? new URL(url).hostname : undefined))]).filter((d) => d !== undefined);
  const others = [...new Set([...listProfileDomains(profile), ...listLeftDomains(profile), ...signIns.flatMap((m) => [m.domain, ...(m.config.ssoHosts ?? [])])])].filter((d) => ![own, ...also].some((mine) => isSameSiteHost(d, mine)));
  return (url, isLed = false) => {
    const host = URL.canParse(url) ? new URL(url).hostname : "";
    const other = host && !isSameSiteHost(host, own) ? others.find((d) => isSameSiteHost(d, host)) : undefined;
    if (other && isLed && waysIn.includes(host)) return `${SIGNED_OUT}: ${own} has led to ${host}, where the user signs in to it, and not back. So the user is most likely signed out. They sign in again with: ${WEBRAIL} login https://${own}${profile && profile !== "default" ? ` --profile ${profile}` : ""}`;
    return other ? `OTHER_SIGN_IN: this function is for ${own} and uses the person's sign-in there. They are signed in to ${other} as well, and that is another site. Write a function of its own for it. When it is a second address of the same service, the user can allow it once: ${WEBRAIL} session configure ${own} --also ${host}` : null;
  };
}

/** Code in which nothing of this stands can only open pages and read them. */
const MAY_PRESS = /\.(?:click|dblclick|tap|press|pressSequentially|type|fill|check|uncheck|setChecked|selectOption|setInputFiles|dispatchEvent|dragTo|drop|hover|focus|evaluate\w*|\$\$?eval|down|up|move|wheel)\s*\(/;
const PRESSES = new Set(["click", "dblclick", "tap", "press", "dispatchEvent"]);
const cannotSend = async (): Promise<never> => { throw new Error("This function only looks. It cannot press, type or send anything."); };
/** What somebody has named as reading may leave here as it may from a page. */
const onlyLooks = (isNamed: (wish: string) => boolean = () => false) => ({
  whyNotByFetch: ({ method, url, body }) => {
    const wish = wishOf({ method: () => method, url: () => url, postData: () => body });
    return isNamed(wish) ? null : `This function only looks. It cannot send anything. When this request changes no record, name it in reads: ${JSON.stringify(wish)}`;
  },
  onSend: cannotSend,
  beforeStep: cannotSend,
}) satisfies Partial<BoxOptions>;
/** Money is paid by the person. Only what is certain stops the code: a card field, the frame of a payment service, a button that says it pays. */
async function leavePayingToThePerson({ page, locator, method, values }: BoxStep): Promise<string | undefined> {
  const { checkPaymentClick, checkPaymentKeyPress } = await import("../engine/act-session.js");
  let pays: Awaited<ReturnType<typeof checkPaymentClick>> = null;
  if (/^(?:keyboard\.)?press$/.test(method)) {
    const key = values?.at(-1) ?? "";
    // The other keys only write or move.
    if (!/^(?:Enter|NumpadEnter|Space| )$/.test(key)) return undefined;
    if (locator) await locator.focus({ timeout: 5000 }).catch(() => {});
    pays = await checkPaymentKeyPress(page, key);
  } else {
    if (!locator || !PRESSES.has(method) || (await locator.count().catch(() => 0)) !== 1) return undefined;
    pays = await checkPaymentClick(page, locator);
  }
  if (pays?.errorCode === "PAYMENT_HANDOFF_REQUIRED" && !pays.isByPlace) throw Object.assign(new Error(`PAYMENT_LEFT_TO_THE_PERSON: ${pays.error}`), { name: "PaymentError", endsRun: true });
  // Only words on the page or in the address sound like it. Whoever writes the function has seen the page and can tell.
  return pays ? page.url() : undefined;
}

const isEmpty = (v: unknown): boolean => v === undefined || v === null || v === "" || (typeof v === "number" && !Number.isFinite(v)) || (typeof v === "string" && v.trim() === "") || (Array.isArray(v) && v.length === 0);

/** The answer as a list of entries, or why it is none. An answer without what was promised is a failure, never a success. */
export function readAnswer(value: unknown, returns: string[], params: CodeParams = {}, mayBeEmpty = false): { items: Record<string, unknown>[] } | { error: string } {
  const list = Array.isArray(value) ? value : [value];
  if (list.length === 0) return mayBeEmpty ? { items: [] } : { error: "the answer is an empty list" };
  const needed = returns.filter((r) => !r.endsWith("?"));
  const items: Record<string, unknown>[] = [];
  for (const [i, one] of list.entries()) {
    if (one === null || typeof one !== "object" || Array.isArray(one)) return { error: `the answer has to be an object with ${returns.join(", ")}, or a list of such objects` };
    // Where the caller asked for an empty field, an empty field is the answer.
    const isAsked = (v: unknown): boolean => v === "" && Object.values(params).includes("");
    const gone = needed.filter((k) => isEmpty((one as Record<string, unknown>)[k]) && !isAsked((one as Record<string, unknown>)[k]));
    const none = gone.filter((k) => Array.isArray((one as Record<string, unknown>)[k]));
    if (gone.length > 0) return { error: `${gone.join(", ")} ${gone.length > 1 ? "are" : "is"} missing${list.length > 1 ? ` in entry ${i + 1}` : ""}${none.length > 0 ? `: an empty list looks the same as a page that was read wrongly. Where there may be none, call it "${none[0]}?" in returns, and return beside it what the site itself says, such as its count of 0` : ""}` };
    items.push(one as Record<string, unknown>);
  }
  return { items };
}

/** What a function that only looks has seen: that it is so, that it is not, or every entry that fits when one more can be added each time. */
interface Look {
  is?: Record<string, unknown>;
  all?: Record<string, unknown>[];
  error?: string;
}
function lookOf(r: BoxResult, returns: string[], params: CodeParams): Look {
  if (!r.ok) return { error: r.error ?? "no answer" };
  if (r.value === null || r.value === undefined) return {};
  if (Array.isArray(r.value) && r.value.length === 0) return { all: [] };
  const read = readAnswer(r.value, returns, params);
  if ("error" in read) return { error: read.error };
  return Array.isArray(r.value) ? { all: read.items } : { is: read.items[0]! };
}

/** Cookies and stored secrets never leave in an answer, a message or a log. */
async function secretsOf(context: BrowserContext | undefined, signed: Set<string>): Promise<string[]> {
  if (!context) return [...signed];
  const all = await context.cookies().catch(() => []);
  // Many sites keep the sign-in of a page there and not in a cookie, also inside of something larger.
  const kept = await Promise.race([
    Promise.all(context.pages().map((p) => p.evaluate(() => [localStorage, sessionStorage].flatMap((s) => Object.values(s).map(String)).join(" ").slice(0, 2_000_000)).catch(() => ""))),
    new Promise<string[]>((ok) => setTimeout(() => ok([]), 1000).unref()),
  ]);
  return [...signed, ...all.map((c) => c.value).filter((v) => v.length >= 16 && /\d/.test(v) && /[a-z]/i.test(v)), ...new Set(kept.flatMap((t) => t.match(/[\w.~+=-]{40,}/g) ?? []).filter((v) => /\d/.test(v) && /[a-z]/.test(v) && /[A-Z]/.test(v)))];
}
/** What a page signs its requests with, wherever it keeps that. */
const SIGNS = /^(?:(?:proxy-)?authorization|x-.*(?:token|key|auth|session|csrf|xsrf).*|(?:csrf|xsrf|access|auth|session)[-_]?token|api[-_]?key)$/i;
const signedWith = (headers: Record<string, string>): string[] => Object.entries(headers).filter(([k]) => SIGNS.test(k)).flatMap(([, v]) => v.split(/[\s,;=]+/)).filter((v) => v.length >= 16);
function without<T>(v: T, secrets: string[]): T {
  if (secrets.length === 0) return v;
  const clean = (s: string): string => secrets.reduce((t, x) => t.split(x).join("[secret]"), s);
  const walk = (x: unknown): unknown => (typeof x === "string" ? clean(x) : Array.isArray(x) ? x.map(walk) : x !== null && typeof x === "object" ? Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)])) : x);
  return walk(v) as T;
}

export const flat = (s: string): string => s.toLowerCase().replace(/&#x27;|&#39;|&rsquo;|\\u2019|’/g, "'").replace(/&amp;/g, "&").replace(/\\"/g, '"').replace(/\s+/g, " ");
/** The values of an answer as they would stand in what a site sends. */
const valuesOf = (items: Record<string, unknown>[], returns: string[]): string[] => items.slice(0, 3).flatMap((x) => returns.map((r) => x[r.replace(/\?$/, "")]).filter((v) => typeof v === "string" || typeof v === "number").map((v) => flat(String(v)).slice(0, 160)).filter((v) => v.length > 0));

export interface Heard {
  kind: "json" | "html";
  body: string;
  url: string;
}
const MOST_HEARD = 2_000_000;
export const asHeard = (url: string, body: string): Heard => ({ kind: /^\s*[[{]/.test(body) ? "json" : "html", body, url });

export interface RunCodeOptions {
  timeoutMs?: number;
  /** While an agent is trying the code: also say what the page showed and where the values stand without a browser. */
  teaching?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  beforeStep?: BoxOptions["beforeStep"];
  /** For a change: do everything up to the moment of sending, and send nothing. */
  rehearse?: boolean;
  /** Somebody looks around before a change is written: nothing that he does may change the site. */
  lookOnly?: boolean;
  /** For a change: only its second function, which looks whether the change stands on the site. */
  checkOnly?: boolean;
  /** The very same was begun before, and its program was ended before anybody knew how it went. */
  wasCutOff?: boolean;
  signal?: AbortSignal;
  /** Which of the person's sign-ins, when they have more than one for the site. */
  profile?: string;
  /** This change goes out as a plain request or on an open line, as was seen before. */
  isPlain?: boolean;
  /** What the change looked like when it was shown to the agent, or when the site has accepted it (SavedCode.accepted). */
  accepted?: string[];
  /** What this job has sent when it was right (SavedCode.sends). */
  sends?: string[];
  /** Is given what the site sent to a plain request, when the code read its answer out of such. */
  heard?: (answer: Heard) => void;
  /** Is shown what a change is about to send, once, and says why it may not leave. */
  beforeSending?: (carried: string, page: Page | null, form: string) => Promise<string | null>;
}

export async function runCode(action: CodeDraft, params: CodeParams, opts: RunCodeOptions = {}): Promise<CodeRun> {
  const t0 = Date.now();
  const bad = (errorCode: string, error: string): CodeRun => ({ ok: false, items: [], errorCode, error, logs: [], files: [], steps: [], ms: Date.now() - t0, usedBrowser: false });
  if (opts.rehearse && !(action.changes && saysWhenItSends(action.code))) return bad("NO_REHEARSAL", "Only a change can be rehearsed whose code says when it sends, with send().");
  const missing = action.changes && !opts.checkOnly ? missingOfAChange(action) : null;
  if (missing) return bad("CHANGE_NOT_COMPLETE", missing);
  if (opts.checkOnly && !action.check) return bad("NO_CHECK", "This action has no function that only looks.");
  const { error, files } = checkParams(action.inputs, params);
  if (error) return bad("WRONG_INPUTS", error);
  try {
    readyToRun(action.code);
    if (action.browserCode) readyToRun(action.browserCode);
    if (action.check) readyToRun(action.check);
    if (action.whose) readyToRun(action.whose);
  } catch (err) {
    return bad("CODE_NOT_READABLE", (err as Error).message);
  }
  const code = opts.checkOnly ? action.check! : action.code;
  let first = await once(action, code, params, files, opts);
  // A script that runs in a page too early comes before the page has renewed its sign-in.
  if (!first.ok && first.hurried && !first.sent) {
    const again = await once({ ...action, isPatient: true }, code, params, files, opts);
    if (again.ok || again.sent) first = { ...again, ...(again.ok ? { neededAMoment: true as const } : {}) };
  }
  if (opts.checkOnly) return { ...first, ms: Date.now() - t0 };
  // A change is never tried a second time in another way: the first may have gone through.
  if (first.ok || !action.browserCode || (action.changes && (first.steps.length > 0 || Boolean(first.sent)))) return { ...first, ms: Date.now() - t0 };
  const second = await once(action, action.browserCode, params, files, opts);
  return { ...second, ms: Date.now() - t0, ...(second.ok ? { fellBack: first.error ?? "no answer" } : {}) };
}

/**
 * Runs what is saved for somebody who waits for it. What was not there in time may only have been slow. Before the moment of
 * sending, beginning anew does no harm, and nobody has to be asked or to write anything for it. After it nothing is begun
 * anew, also when nothing was seen leaving: a page can send later, when it is left, or in a way that nobody counts.
 */
export async function runAgain(run: () => Promise<CodeRun>, until = Infinity): Promise<CodeRun> {
  const first = await run();
  if (first.ok || !first.ranOut || first.sent) return first;
  // Whoever waits gets an answer in time. A site that does not answer at all does not do so in twice the time either.
  if (Date.now() + first.ms > until) return first;
  const second = await run();
  return { ...second, ms: first.ms + second.ms, first: first.error ?? "no answer" };
}

/** What a change still needs before it may be run at all. */
export function missingOfAChange(c: Pick<CodeDraft, "code" | "check" | "whose" | "record" | "unseen">): string | null {
  if (!saysWhenItSends(c.code)) return "A change says itself when it sends: do everything that sends inside `await send(() => button.click())`, with send among the things that the function is handed.";
  if (c.record?.length && !c.whose) return "A change of a record needs whose: a function ({ page, pressed }) that reads from the page, right before the press, which record it belongs to.";
  if (!c.check && (c.record?.length || !c.unseen)) return "A change needs check: a function that only looks whether it stands on the site. Only for something new that the site shows nowhere afterwards, such as a message that was sent, say in unseen why there is none.";
  return null;
}

const isMainFrame = (r: Request): boolean => { try { return r.frame().parentFrame() === null; } catch { return true; } };
async function once(action: CodeDraft, code: string, params: CodeParams, files: Record<string, string>, opts: RunCodeOptions): Promise<CodeRun> {
  const home = `https://${action.domain}/`;
  let context: BrowserContext | undefined;
  let page: Page | undefined;
  let release: (() => Promise<void>) | undefined;
  let fetching: APIRequestContext | undefined;
  const isMarked = action.changes && !opts.checkOnly && saysWhenItSends(code);
  const record = isMarked ? (action.record ?? []) : [];
  const meant = Object.fromEntries(record.filter((r) => r.startsWith("=") || params[r] !== undefined).map((r) => [r, r.startsWith("=") ? r.slice(1) : String(params[r])]));
  if (record.length > 0 && !Object.values(meant).some((v) => v.trim())) return { ok: false, items: [], errorCode: "WRONG_INPUTS", error: `Nothing says which record is meant. Give ${record.join(" or ")}.`, logs: [], files: [], steps: [], ms: 0, usedBrowser: false };
  const other = otherSignIn(action, opts.profile);
  const ruled = (url: string): string | null => {
    try {
      opts.policyCheck?.(url, action.changes ? "write" : "read");
      return null;
    } catch (err) {
      return (err as Error).message;
    }
  };
  const mayAsk = (url: string, isLed?: boolean): string | null => ruled(url) ?? other(url, isLed);
  /** A page that came there by itself is not read or used either. Nothing stands on an empty one. */
  const farFrom = (url: string): string | null => (/^https?:/i.test(url) ? mayAsk(url, true) : null);
  const signed = new Set<string>();
  /** Reads the page and the control without being told which record was meant. */
  const whose = async (on: Page, pressed: ElementHandle | null, request?: Asking, isQuick = false): Promise<{ said: Record<string, unknown> | null } | { error: string }> => {
    // What stands there stands there at once. An element that this page does not have is not waited for.
    if (isQuick) on.setDefaultTimeout(400);
    const r = await runInBox(action.whose!, { page: on, pressed, checkAddress: mayAsk, checkPlace: farFrom, ...(request ? { request, beforeLeaving: async () => { throw new Error("whose opens no page while a request is waiting to leave. Ask the site with fetch."); } } : {}), input: {}, timeoutMs: isQuick ? 2000 : 20_000, ...onlyLooks(), whyNotByFetch: "This function only looks. It cannot send anything." }).finally(() => void (isQuick && on.setDefaultTimeout(WAITS_MS)));
    if (!r.ok) return { error: r.error ?? "no answer" };
    if (request && r.value == null) return { said: null };
    return r.value !== null && typeof r.value === "object" && !Array.isArray(r.value) ? { said: r.value as Record<string, unknown> } : { error: `it has to return an object with ${record.join(", ")}` };
  };
  /**
   * As long as nothing was pressed, typed or run, what leaves is what the site does for everybody who opens it, such as
   * renewing a sign-in. Kept back, the site would show its door to somebody who has the key.
   */
  let isTouched = false;
  /** The code has come to its send(). */
  let isSending = false;
  let mayPay: string | undefined;
  let hurried: true | false = false;
  /** Where nothing may leave at any time. What is saved as reading was tried like this, and it runs like this ever after. */
  const onlyReads = opts.checkOnly === true || opts.lookOnly === true || !action.changes;
  const touch = async (on: Page, locator?: Locator, timeout?: number): Promise<void> => {
    if (isTouched) return;
    // Not sooner: a page that is only opened loads faster when nobody stands between.
    if (onlyReads && !action.check) await context?.route("**/*", (route) => void onlyLook(route));
    // What is there to be touched is there because the page has done all that.
    if (locator) await locator.first().waitFor({ state: "attached", ...(timeout !== undefined ? { timeout } : {}) });
    else if (opts.teaching || action.isPatient) await on.waitForLoadState("networkidle", { timeout: 3000 }).catch(() => {});
    else hurried = action.signedIn;
    isTouched = true;
  };
  if (action.signedIn && hasSavedChromeProfile(chromeProfileDirFor(opts.profile)) && !isProfileDomain(home, opts.profile)) {
    const no = profileDomainRefusal(home);
    return { ok: false, items: [], errorCode: no.errorCode, error: `${no.error} ${no.hint}`, logs: [], files: [], steps: [], ms: 0, usedBrowser: false };
  }
  /** Named in `reads`, for the record of a try or for this one. What was named before the button stood in a name goes on as it was. */
  const isOld = !opts.teaching && !(action as Partial<SavedCode>).byButton;
  const named = new Set((action.reads ?? []).flatMap((r) => [r, ...((action as Partial<SavedCode>).tries ?? []).map((t) => withoutGiven(r, t.params))]));
  const isNamed = (wish: string): boolean => [wish, withoutGiven(wish, params)].some((w) => named.has(w) || (isOld && named.has(withoutButton(w))));
  /** What was pressed or filled in last. */
  let pressed: Pressed = { said: "", marks: "" };
  const words = (text: string): string => text.toLowerCase().replace(/\s+/g, " ");
  const written = words([action.code, action.browserCode, action.check].filter(Boolean).join(" "));
  const isWritten = (text: string): boolean => text.length > 1 && written.includes(words(text));
  /** Where the code says it stands. */
  let place = "";
  /**
   * A button is called by what it says, and so is everything whose name the code was given or says itself. What it does not
   * say, such as the first one that was found, is another one the next time. That is called by the line that presses it.
   */
  const nameOf = (r: Request): string => {
    const said = wishOf(r, pressed.said.replace(/\d+/g, "#"));
    if (isNamed(said)) return said;
    const plain = saidWithoutGiven(pressed, params);
    return wishOf(r, !place || pressed.isButton || plain !== pressed.said || isWritten(pressed.said) ? plain.replace(/\d+/g, "#") : saidWithoutGiven({ said: place, marks: "" }, params));
  };
  const notePressed = async (step: BoxStep): Promise<void> => {
    // What is not there in time cannot be pressed either.
    if (step.locator) await step.locator.first().waitFor({ state: "attached", ...(step.timeoutMs !== undefined ? { timeout: step.timeoutMs } : {}) });
    const on = await workedOn(step.locator ? { ...step, locator: step.locator.first() } : step).catch(() => null);
    const now = await on?.evaluate(nameOfControl).catch(() => null);
    pressed = now?.said ? now : { said: step.method, marks: "" };
    place = step.target ?? "";
  };
  const noteScript = (onlyWaits?: boolean, script?: { words: string; given: unknown[] }): void => {
    if (onlyWaits || !script) return;
    // One helper presses whatever it is told. What the code tells it stands in the code, and the rest comes from the site.
    const told: string[] = [];
    JSON.stringify(script.given, (_key, v: unknown) => (typeof v === "string" && told.push(isWritten(v) ? v : "#"), v));
    pressed = { said: [...told, script.words.replace(/\s+/g, " ").trim()].join(" "), marks: "" };
    place = "";
  };
  const guard = isMarked ? watchRecord({ meant, whose, byRequest: readsTheRequest(action.whose), isUntouched: () => !isTouched, rehearse: opts.rehearse === true, isNamed, nameOf, mustSend: !action.check, isPlain: opts.isPlain === true, given: params, ...(opts.sends ? { sends: opts.sends } : {}), ...(opts.accepted ? { accepted: opts.accepted } : {}), pays: (url) => {
    const p = paysAt?.(url);
    if (p === "may pay") mayPay ??= url;
    return p === "pays" ? `PAYMENT_LEFT_TO_THE_PERSON: a request to ${url.split("?")[0]} spends money, and that is done by the person. Nothing was sent` : null;
  }, ...(opts.beforeSending ? { beforeSending: opts.beforeSending } : {}) }) : null;
  const { paysAt, offersPaying } = isMarked ? await import("../engine/act-session.js") : { paysAt: undefined, offersPaying: undefined };
  /** From when on nothing may change the site any more, because it is only looked at. */
  let isLooking = onlyReads;
  const heldBack: string[] = [];
  const keepBack = (wish: string): void => void (heldBack.length < 20 && !heldBack.includes(wish) && heldBack.push(wish));
  /** Requests that are being refused at this moment. */
  const refusing = new Set<Promise<void>>();
  /** A page that the code wanted to open, and that nobody has seen being kept back when it was saved. What is read afterwards stands on the page before. */
  let notOpened: string | undefined;
  const onlyLook = async (route: Route): Promise<void> => {
    const r = route.request();
    if (!isLooking || !isTouched || /^(?:GET|HEAD|OPTIONS)$/.test(r.method()) || isNamed(nameOf(r))) return route.fallback().catch(() => {});
    keepBack(nameOf(r));
    if (r.isNavigationRequest() && !opts.teaching && !opts.lookOnly && !(action as Partial<SavedCode>).heldBack?.includes(nameOf(r)) && isMainFrame(r)) notOpened ??= nameOf(r);
    const refused = holdBack(route);
    refusing.add(refused);
    await refused;
    refusing.delete(refused);
  };
  const answers: Promise<{ url: string; text: string } | null>[] = [];
  const hearing: Promise<void>[] = [];
  const hear = (url: string, body: string): void => void (body.length > 0 && body.length < MOST_HEARD && opts.heard?.(asHeard(url, body)));
  const pageAsked: string[] = [];
  const note = (r: Response): void => {
    if (/json/.test(r.headers()["content-type"] ?? "") && pageAsked.length < 30) {
      const line = `${r.request().method()} ${r.url().slice(0, 300)} ${r.status()}`;
      if (!pageAsked.includes(line)) pageAsked.push(line);
    }
    if (answers.length >= 60 || r.request().method() !== "GET" || !/json|html|xml/.test(r.headers()["content-type"] ?? "")) return;
    answers.push(r.text().then((text) => ({ url: r.url(), text: text.length < 4_000_000 ? text : "" }), () => null));
  };
  /** Where a redirect or a link may not lead. Pictures and scripts of other hosts are not asked about when only some sites are allowed. */
  const refused = (url: string): void => {
    const no = ruled(url);
    if (no && !no.startsWith("POLICY_DOMAIN_NOT_ALLOWED")) throw new Error(no);
  };
  let unguard: (() => void) | undefined;
  let unguardPlain: (() => void) | undefined;
  /**
   * Where nothing was to leave, nothing leaves at the end either. When a page is closed, Chrome lets go what is held of it and
   * was not refused yet. So the page is made to stop asking, what it has asked is refused, and only then it is closed, and
   * the way out of a browser of its own with it. An empty page keeps the browser open until its sign-ins are written down.
   */
  const goQuiet = async (): Promise<void> => {
    if (!context || !(guard ? guard.sent() === 0 || guard.stopped() : isLooking && isTouched)) return;
    const pages = context.pages();
    const inTime = (p: Promise<unknown>): Promise<unknown> => Promise.race([p.catch(() => {}), new Promise((r) => setTimeout(r, 1000))]);
    await inTime(context.newPage());
    const mute = (): void => {
      navigator.sendBeacon = () => true;
      window.fetch = () => new Promise(() => {});
      XMLHttpRequest.prototype.send = () => {};
    };
    await Promise.all(pages.flatMap((p) => p.frames().map((f) => inTime(f.evaluate(mute)))));
    await inTime(Promise.all(refusing));
    // From here on no script of the page runs, also none that has kept a way of asking for itself.
    await Promise.all(pages.map((p) => inTime(context!.newCDPSession(p).then((cdp) => cdp.send("Emulation.setScriptExecutionDisabled", { value: true })))));
    await inTime(context.setOffline(true));
    await Promise.all(pages.map((p) => inTime(p.close())));
    // After the pages: one that waits for news would take a broken connection for the end of its sign-in.
    if (action.signedIn) getEgressProxy(context)?.close();
  };
  const open = async (): Promise<Page> => {
    if (action.signedIn) {
      const { openSavedBrowser } = await import("../engine/session-browser.js");
      const conn = await openSavedBrowser(home, { headless: true, brief: true, canTakeBack: isMarked || opts.checkOnly === true || opts.lookOnly === true || (isLooking && MAY_PRESS.test(code)), ...(opts.profile ? { profile: opts.profile } : {}) });
      ({ context, page } = conn);
      release = async () => {
        // A page can have kept a change that did not leave, to send it when it is opened the next time. Whether it has done so
        // nobody sees, so only a change that was meant and has left leaves anything behind.
        // A read that is done every day leaves what the site keeps for itself, unless something was kept back.
        if (guard ? guard.sent() === 0 || guard.stopped() : isTouched && (opts.checkOnly || opts.lookOnly || heldBack.length > 0)) conn.takeBack();
        await conn.beforePagesClose?.();
        await goQuiet();
        await conn.release();
      };
    } else {
      context = await (await warmBrowser()).newContext({ viewport: { width: 1280, height: 900 }, acceptDownloads: true });
      guests++;
      release = async () => {
        await goQuiet();
        await context!.close().catch(() => {});
        rest();
      };
      page = await context.newPage();
    }
    if (opts.teaching) context.on("response", note);
    context.on("request", (r) => void (signed.size < 50 && signedWith(r.headers()).forEach((v) => signed.add(v))));
    unguard = opts.policyCheck ? getEgressProxy(context)?.addGuard(refused) : undefined;
    // What is not there after this time does not come any more, and whoever waits hears it sooner.
    page.setDefaultTimeout(WAITS_MS);
    page.setDefaultNavigationTimeout(30_000);
    await guard?.watch(context);
    if (action.check) await context.route("**/*", (route) => void onlyLook(route));
    // A page can also say it on a line that it keeps open. In a rehearsal the guard sees to that.
    if (!guard && isLooking) await context.routeWebSocket(/.*/, (line) => {
      const site = line.connectToServer();
      line.onMessage((said) => {
        const wish = wishOf({ method: () => "WEBSOCKET", url: () => line.url(), postData: () => String(said) });
        if (!isTouched || isNamed(wish)) return site.send(said);
        keepBack(wish);
      });
    });
    return page;
  };
  try {
    const input = Object.fromEntries(Object.entries(params).map(([k, v]) => [k, files[k] ? path.basename(files[k]) : v]));
    const box: BoxOptions = {
      page: () => (page ? Promise.resolve(page) : open()),
      // What is changed is changed by one visitor: whatever the code asks goes through his browser.
      ...(action.signedIn || isMarked ? {} : { plainFetch: async () => {
        fetching ??= await plainContext();
        if (opts.policyCheck) unguardPlain ??= plain?.egress?.addGuard(refused);
        return fetching;
      } }),
      input,
      timeoutMs: opts.timeoutMs ?? 90_000,
      givenFiles: files,
      downloads: { downloadDir: path.join(os.homedir(), ".webrail", "downloads", siteOf(action.domain) || "site") },
      checkAddress: mayAsk,
      checkPlace: farFrom,
      beforeStep: async (step) => {
        await opts.beforeStep?.(step);
        await touch(step.page, step.locator, step.timeoutMs);
        await notePressed(step);
        await guard?.beforeStep(step);
        mayPay = (await leavePayingToThePerson(step)) ?? mayPay;
      },
      ...(isMarked ? { onSend: async (when: "begin" | "end", on: Page) => {
        isSending = true;
        if (when === "begin" && (await offersPaying?.(on))) mayPay ??= on.url();
        await guard!.onSend(when, on);
      } } : { onSend: async () => { throw new Error("send() belongs to code that is saved with changes: true"); } }),
      beforeScript: async (on, onlyWaits, script) => {
        await touch(on);
        noteScript(onlyWaits, script);
        await guard?.beforeScript(on, onlyWaits);
      },
      ...(guard ? { afterStep: guard.afterStep, beforeLeaving: guard.beforeLeaving, beforeAsking: guard.beforeAsking } : {}),
      ...(onlyReads ? { whyNotByFetch: (asked) => {
        const no = onlyLooks(isNamed).whyNotByFetch(asked);
        // The code can go on as if it had been sent. So it is named like what a page wanted to send.
        if (no) keepBack(wishOf({ method: () => asked.method, url: () => asked.url, postData: () => asked.body }));
        return no;
      } } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      ...(opts.heard ? { heard: (url, r) => void hearing.push(r.text().then((body) => hear(url, body), () => {})) } : {}),
    };
    /** For the function that only looks: the same box without anything that could send. */
    const lookingAt = (on: Page): BoxOptions => {
      const { afterStep: _a, beforeLeaving: _l, beforeAsking: _q, ...plain } = box;
      return { ...plain, page: on, timeoutMs: 45_000, whyNotByFetch: onlyLooks(isNamed).whyNotByFetch, onSend: cannotSend, beforeScript: async (p, onlyWaits, script) => { await touch(p); noteScript(onlyWaits, script); }, beforeStep: async (step) => { await touch(step.page, step.locator, step.timeoutMs); await notePressed(step); await leavePayingToThePerson(step); } };
    };
    // Looked at before as well. What is set already need not be set again. What is added may be wished for as often as somebody
    // likes, such as the same note every day: then it is counted, and one more has to be there afterwards.
    let before: Look | null = null;
    /** Not when the time for the whole run was over: that is not had twice. */
    const ranOut = (r: BoxResult): { ranOut?: true } => (r.errorName === "TimeoutError" && r.ms < box.timeoutMs! && !isSending ? { ranOut: true } : {});
    if (isMarked && action.check) {
      isLooking = true;
      const first = await runInBox(action.check, lookingAt(page ?? (await open())));
      isLooking = false;
      before = lookOf(first, action.returns, params);
      const now = { logs: first.logs, files: [], steps: [], ms: first.ms, usedBrowser: true, sent: 0, ...(heldBack.length > 0 ? { heldBack } : {}), ...(hurried ? { hurried } : {}) };
      if (before.is) return without({ ok: true, items: opts.rehearse ? [] : [before.is], ...(opts.rehearse ? { rehearsed: true } : {}), alreadySo: true, ...now }, await secretsOf(context, signed));
      if (opts.wasCutOff && before.all?.length) return without({ ok: false, items: before.all, errorCode: "WRITE_OUTCOME_UNCERTAIN", error: "webrail had begun this very task a moment ago, and its program was ended before it had an answer. One like it stands on the site, so it may be done. Ask for it again only when it is to be there once more. Nothing was sent now.", ...now }, await secretsOf(context, signed));
      // Who cannot read it before could not say afterwards whether it was done. So nothing is sent, and it can be put right first.
      if (before.error) return without({ ok: false, items: [], errorCode: "CHECK_FAILED", error: `NOT_SENT: before anything was sent, check could not read the site: ${before.error}`, ...now, ...ranOut(first), page: await seen(page!) }, await secretsOf(context, signed));
    }
    let r = await runInBox(code, box);
    const back = (): Partial<CodeRun> => { const all = [...(guard?.heldBack() ?? []), ...heldBack]; return { ...(all.length > 0 ? { heldBack: all } : {}), ...(hurried ? { hurried } : {}), ...(mayPay ? { mayPay } : {}) }; };
    // The code may have caught the error of a request that was held back, and gone on as if it were done.
    const held = guard?.stopped();
    if (opts.rehearse && held?.message.startsWith("NOTHING_SENT") && action.check && page) {
      // Many forms send nothing when nothing in them has changed.
      isLooking = true;
      guard!.letGo();
      const now = await runInBox(action.check, lookingAt(page));
      if (now.ok && now.value != null && "items" in readAnswer(now.value, action.returns, params)) return without({ ok: true, items: [], rehearsed: true, alreadySo: true, logs: r.logs, files: [], steps: r.steps, ms: r.ms + now.ms, usedBrowser: true, sent: 0, ...back() }, await secretsOf(context, signed));
    }
    if (guard?.rehearsed()) return without({ ok: true, items: [], rehearsed: true, logs: r.logs, files: [], steps: r.steps, ms: r.ms, usedBrowser: true, sent: guard.sent(), carried: guard.carried(), ...(guard.form() ? { form: guard.form()! } : {}), ...back() }, await secretsOf(context, signed));
    if (held) Object.assign(r, { ok: false, error: held.message, errorName: held.name });
    // Whether it went well is not left to the part that sends. Whatever that says, it is looked at apart from it.
    if (action.check && !opts.checkOnly && !held && page && (r.ok || (guard?.sent() ?? 0) > 0)) {
      isLooking = true;
      const until = Date.now() + 12_000;
      for (;;) {
        // What was meant to leave has left. The page is opened anew, as by anybody who comes to look.
        isTouched = false;
        const seenNow = await runInBox(action.check, lookingAt(page));
        const all = { logs: [...r.logs, ...seenNow.logs], files: [...r.files, ...seenNow.files], steps: r.steps, ms: r.ms + seenNow.ms, usedPage: true };
        const look = lookOf(seenNow, action.returns, params);
        const added = look.all && before?.all && look.all.length > before.all.length ? (look.all.find((x) => !before!.all!.some((y) => JSON.stringify(y) === JSON.stringify(x))) ?? look.all.at(-1)) : undefined;
        const done = look.is ?? added;
        if (done) { r = { ...seenNow, ...all, value: done }; break; }
        if (Date.now() > until) { r = { ...r, ...all, ok: false, value: undefined, errorName: "SentNotSeen", error: `${r.ok ? "" : `${r.error}. `}It was sent, and afterwards the site did not show it: ${look.error ?? "it is not there"}. Look there before it is done again.` }; break; }
        await new Promise((ok) => setTimeout(ok, 700));
      }
    }
    const secrets = await secretsOf(context, signed);
    if (r.ok && notOpened && !action.changes) Object.assign(r, { ok: false, error: `KEPT_BACK: ${notOpened} was to open the next page and was kept back, so nothing of it could be read. When it only reads, name it in reads. When it changes something, save that as a change of its own.` });
    const read = !r.ok ? { error: r.error ?? "no answer" } : opts.checkOnly && (r.value == null || (Array.isArray(r.value) && r.value.length === 0)) ? { error: "it is not so there" } : readAnswer(r.value, action.returns, params, (action as Partial<SavedCode>).mayBeEmpty === true);
    const run: CodeRun = {
      ok: "items" in read,
      items: "items" in read ? read.items : [],
      ...("error" in read ? { errorCode: r.ok ? "ANSWER_INCOMPLETE" : r.errorName === "RecordNotSure" ? "RECORD_NOT_SURE" : r.errorName === "SentNotSeen" ? "SENT_NOT_SEEN" : r.errorName === "SyntaxError" ? "CODE_NOT_READABLE" : "CODE_FAILED", error: read.error } : {}),
      ...(r.line ? { line: r.line } : {}),
      ...("error" in read ? ranOut(r) : {}),
      ...(isSending ? { began: true as const } : {}),
      logs: r.logs,
      files: r.files,
      steps: r.steps,
      ms: r.ms,
      usedBrowser: r.usedPage,
      ...(r.refused.length > 0 ? { refused: r.refused } : {}),
      ...(r.empty.length > 0 && !r.usedPage ? { empty: r.empty } : {}),
      ...back(),
      ...(guard ? { sent: guard.sent(), carried: guard.carried(), ...(guard.form() ? { form: guard.form()! } : {}), left: guard.left() } : {}),
      ...(opts.teaching && pageAsked.length > 0 ? { pageAsked } : {}),
    };
    if (page && !run.ok) run.page = farFrom(page.url()) ? { url: page.url(), title: "", shows: "" } : await seen(page);
    if (page && run.ok && opts.teaching && !action.changes && !action.signedIn) run.plainSources = await plainSources(run, action.returns, page, answers, async () => (fetching ??= await plainContext()), hear);
    await Promise.all(hearing);
    return without(run, secrets);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, items: [], errorCode: /^([A-Z][A-Z_]{4,}):/.exec(message)?.[1] ?? "RUN_FAILED", error: message.slice(0, 1500), logs: [], files: [], steps: [], ms: 0, usedBrowser: page !== undefined };
  } finally {
    unguard?.();
    unguardPlain?.();
    await fetching?.dispose().catch(() => {});
    await release?.().catch(() => {});
  }
}

async function seen(page: Page): Promise<CodeRun["page"]> {
  try {
    const shows = await page.locator("body").ariaSnapshot({ timeout: 3000 }).catch(() => "");
    return { url: page.url(), title: await page.title(), shows: shows.slice(0, 6000) };
  } catch {
    return undefined;
  }
}

/** Where every value of the answer also stands when nothing but the address is asked for. Looked up, not guessed. */
async function plainSources(run: CodeRun, returns: string[], page: Page, answers: Promise<{ url: string; text: string } | null>[], http: () => Promise<APIRequestContext>, hear: (url: string, body: string) => void): Promise<string[]> {
  const values = valuesOf(run.items, returns);
  if (values.length === 0) return [];
  const all = await Promise.race([Promise.all(answers), new Promise<null[]>((r) => setTimeout(() => r([]), 2000).unref())]);
  const carrying = [...new Set([page.url(), ...all.flatMap((a) => (a && values.every((v) => flat(a.text).includes(v)) ? [a.url] : []))])].filter((u) => /^https?:/.test(u)).slice(0, 5);
  const ask = await http();
  const found = await Promise.all(
    carrying.map(async (url) => {
      const text = await ask.get(url, { timeout: 5000 }).then((r) => (r.ok() ? r.text() : ""), () => "");
      if (!values.every((v) => flat(text).includes(v))) return [];
      hear(url, text);
      return [url];
    }),
  );
  return found.flat();
}
