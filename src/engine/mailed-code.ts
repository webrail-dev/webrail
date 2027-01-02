import fs from "node:fs";
import path from "node:path";
import type { Frame, Page } from "playwright";
import { getDefaultChromeProfileDir, hasSavedChromeProfile, launchPersistentProfilePage, wipeSavedChromeProfile } from "./cdp-fallback.js";
import { runInPage, type DeepAll } from "./deep-dom.js";
import { getRegistrableDomain, isSameSiteHost } from "./public-suffix.js";

/**
 * Takes the code that a site sends by mail out of the mailbox of the person, so that signing in again does not have to
 * wait for them.
 *
 * It is off until they turn it on at a terminal and sign in to the mailbox themselves. The mailbox has a browser folder of
 * its own that no profile name leads to, so webrail opens it for no agent and no action. It is opened only while a site asks for a
 * code, on this computer. The code goes into the page that asked and nowhere else: not to an agent, an AI, a log or a
 * server. Every use is written down without the code, and `webrail codes` shows them.
 */

interface CodesFile {
  /** The page with the list of messages. */
  mailbox?: string;
  /** The person's own address, so that it is not taken for the one of a sender. */
  address?: string;
  since?: string;
  /** Senders that the person named for a site, because the site writes from another domain than its own. */
  senders?: Record<string, string[]>;
  uses?: CodeUse[];
}

export interface CodeUse {
  at: string;
  site: string;
  /** What came of it, in words for the person. Never the code. */
  result: string;
}

export interface CodeAsk {
  /** The host of the page that shows the field. The code is typed there, so it has to come from there as well. */
  site: string;
  /** When the site can have sent it, at the earliest. */
  since: number;
  until: number;
  /** How many letters the field takes, when it says so. */
  length?: number;
  digitsOnly?: boolean;
  /** The name that signs in, which is often a mail address and can stand in the message. */
  name?: string;
  /** Codes that the site has turned down. Of two messages of one minute the first one looked at can be the older one. */
  refused?: string[];
}

/** Years of it. The person is promised to see every time. */
const KEPT_USES = 5000;
const base = () => path.dirname(getDefaultChromeProfileDir());
const file = () => path.join(base(), "codes.json");
export const codesFolder = (): string => path.join(base(), "codes-browser");

function read(): CodesFile {
  try {
    const found = JSON.parse(fs.readFileSync(file(), "utf-8")) as CodesFile;
    return found && typeof found === "object" ? found : {};
  } catch {
    return {};
  }
}

function write(next: CodesFile): void {
  fs.mkdirSync(base(), { recursive: true, mode: 0o700 });
  const beside = `${file()}.${process.pid}`;
  fs.writeFileSync(beside, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(beside, file());
}

export const areCodesOn = (): boolean => Boolean(read().mailbox) && hasSavedChromeProfile(codesFolder());

export const wereCodesTurnedOnAfter = (time: string): boolean => areCodesOn() && Date.parse(read().since ?? "") > Date.parse(time);

export const codesState = (): { isOn: boolean; mailbox?: string; address?: string; since?: string; senders: Record<string, string[]>; uses: CodeUse[] } => {
  const { mailbox, address, since, senders, uses } = read();
  return { isOn: areCodesOn(), mailbox, address, since, senders: senders ?? {}, uses: uses ?? [] };
};

/** Only for the command that a person types, after they signed in to the mailbox. */
export function turnCodesOn(mailbox: string, address: string): void {
  write({ ...read(), mailbox, address: address.toLowerCase(), since: new Date().toISOString() });
}

/** Signs out of the mailbox on this computer and forgets everything about it. */
export function turnCodesOff(): void {
  fs.rmSync(file(), { force: true });
  // While it is open its browser would write into the folder once more. Then this fails, and the command tries it again.
  wipeSavedChromeProfile(codesFolder());
}

/** Only for the command that a person types. */
export function allowSender(site: string, sender: string): { site: string; sender: string } {
  const [at, from] = [site, sender].map((name) => {
    const host = (name.split("@").pop() ?? "").replace(/^https?:\/\//i, "").split(/[/?#]/)[0]!.toLowerCase();
    const domain = /^[a-z0-9.-]+$/.test(host) ? getRegistrableDomain(host) : null;
    if (!domain?.includes(".")) throw new Error(`INVALID_PARAM: "${name}" is no domain. Use one such as example.com.`);
    return domain;
  }) as [string, string];
  const now = read();
  write({ ...now, senders: { ...now.senders, [at]: [...new Set([...(now.senders?.[at] ?? []), from])] } });
  return { site: at, sender: from };
}

/** A browser keeps copies of the pages that it has shown, and here those are messages. The sign-in is kept elsewhere. */
function forgetPages(): void {
  // The title of a message is what the browser remembers of a page, and the code can stand in it.
  for (const kept of ["Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage", "History", "History-journal", "Sessions", "Sessions_Encrypted", "Favicons", "Favicons-journal", "Top Sites", "Top Sites-journal", "Shortcuts", "Shortcuts-journal"]) fs.rmSync(path.join(codesFolder(), "Default", kept), { recursive: true, force: true, maxRetries: 3 });
}

function noteUse(site: string, result: string): void {
  const now = read();
  if (!now.mailbox) return;
  write({ ...now, uses: [...(now.uses ?? []), { at: new Date().toISOString(), site, result }].slice(-KEPT_USES) });
}

const ADDRESS = "[a-z0-9._%+-]+@[a-z0-9-]+(?:\\.[a-z0-9-]+)+";
const hostOfAddress = (address: string): string => address.split("@").pop()!.toLowerCase();

/** One line as it stands on the page, with the mail addresses in it or in the attributes of what it is made of. */
interface Line {
  text: string;
  addresses: string[];
  /** Those that somebody is named with: "Desk <no-reply@desk.example>", an address alone, or one that the mailbox keeps beside a name. */
  named?: string[];
}

/** An address inside of a sentence names nobody. Whoever writes the message can put any into it. */
const namedIn = ({ text, addresses, named }: Line): string[] => named ?? addresses.filter((a) => !text.toLowerCase().includes(a) || new RegExp(`(?:^|[<(\\[]\\s*)${a.replace(/[.+]/g, "\\$&")}\\s*(?:$|[>)\\]])`, "i").test(text));

/** The times of day a message can show that came between two moments, as clocks write them anywhere. */
export function clocksBetween(since: number, now: number): string {
  const all = new Set<string>();
  for (let t = Math.floor(since / 60_000) * 60_000; t <= now; t += 60_000) {
    const at = new Date(t);
    const minutes = String(at.getMinutes()).padStart(2, "0");
    for (const hour of [at.getHours(), at.getHours() % 12 || 12]) all.add(`0?${hour}[:.]${minutes}`);
  }
  return `(?<![\\d:.])(?:${[...all].join("|")})(?!\\d)`;
}

/** What can be the code in a line: digits in one piece or in two halves, or capitals with digits. */
function codesIn(text: string, ask: CodeAsk): string[] {
  const shapes = /(?<![\p{L}\p{N}.,:/#$€£¥₩+-])(?:\p{Lu}-)?(\d{4,10}|\d{3}[- ]\d{3}|\d{4}[- ]\d{4}|[A-Z0-9]{3,5}-[A-Z0-9]{3,5}|[A-Z0-9]{5,10})(?![\p{L}\p{N}/:-]|[.,]\d)/gu;
  return [...text.matchAll(shapes)]
    .map((hit) => hit[1]!)
    .filter((code) => {
      const plain = code.replace(/[- ]/g, "");
      if (!/^\d+$/.test(plain) && (ask.digitsOnly || !(/\d/.test(plain) || code.includes("-")))) return false;
      return ask.length ? plain.length === ask.length || code.length === ask.length : plain.length >= 4 && plain.length <= 8;
    })
    .map((code) => (ask.length === code.length || !/^[\d -]+$/.test(code) ? code : code.replace(/[- ]/g, "")))
    .filter((code) => !ask.refused?.includes(code));
}

const only = <T>(all: T[]): T | undefined => (new Set(all).size === 1 ? all[0] : undefined);

/** Finds the one code in what is shown of a message, and whether it is the site that asks who sent it. */
export function judge(lines: Line[], ask: CodeAsk, own: string[], senders: string[]): { code: string } | { from: string } | "unsure" | "nothing" {
  const found = lines.flatMap(({ text }, at) => codesIn(text, ask).map((code) => ({ code, at, isAlone: text.replace(/[\s-]/g, "") === code.replace(/[\s-]/g, "") })));
  if (found.length === 0) return "nothing";
  const code = only(found.map((f) => f.code)) ?? only(found.filter((f) => f.isAlone).map((f) => f.code));
  if (!code) return "unsure";
  // The sender stands on top. What a stranger got into the subject or the text stands before the code as well, so all
  // of them have to be the site's: a code that one site sent never goes to another one.
  // With the code in the subject already, the sender stands below it.
  const isSender = (line: Line) => (codesIn(line.text, ask).length > 0 ? [] : namedIn(line));
  const isOwn = (address: string) => own.includes(address.replace(/\+[^@]*@/, "@"));
  const last = Math.max(...found.filter((f) => f.code === code).map((f) => f.at), lines.findIndex((line) => isSender(line).some((a) => !isOwn(a))));
  const upTo = lines.slice(0, last + 1);
  const other = upTo.flatMap((line) => line.addresses).find((address) => !isOwn(address) && !fits(address, ask.site, senders));
  if (other) return { from: hostOfAddress(other) };
  return upTo.some((line) => isSender(line).some((address) => !isOwn(address))) ? { code } : "unsure";
}

const fits = (address: string, site: string, senders: string[]): boolean => {
  const host = hostOfAddress(address);
  return isSameSiteHost(host, site) || senders.some((sender) => isSameSiteHost(host, sender));
};

/** Everything that can be read below an element, line by line. With `seen`, only what was not there before. */
function linesIn(deepAll: DeepAll, how: { address: string; row?: string; isBefore?: boolean }): Line[] {
  const addressRe = new RegExp(how.address, "gi");
  const store = globalThis as { __seenBefore?: WeakMap<Node, string> };
  const seen = how.isBefore ? (store.__seenBefore = new WeakMap()) : how.row ? undefined : store.__seenBefore;
  const lines: Line[] = [];
  let text = "";
  let addresses: string[] = [];
  let beside: string[] = [];
  const end = () => {
    const said = text.replace(/\s+/g, " ").trim();
    // An address can be made of several pieces on the page.
    const all = [...new Set([...addresses, ...(said.toLowerCase().match(addressRe) ?? [])])];
    const isNamed = (a: string) => beside.includes(a) || said.toLowerCase() === a || ["<>", "()", "[]"].some(([open, close]) => { const [, after] = said.toLowerCase().replace(/\s/g, "").split(open + a + close); return after !== undefined && /^(?:[\d:.,/-]|[ap]m)*$/.test(after); });
    if (said || all.length > 0) lines.push({ text: said, addresses: all, named: all.filter(isNamed) });
    text = "";
    addresses = [];
    beside = [];
  };
  const isNew = (node: Node, now: string) => {
    if (how.isBefore) return void seen!.set(node, now);
    return seen?.get(node) !== now;
  };
  const walk = (node: Node): void => {
    if (lines.length > 5000) return;
    if (node.nodeType === Node.TEXT_NODE) {
      const said = (node as Text).data;
      if (!said.trim() || !isNew(node, said)) return void (/\s/.test(said) && (text += " "));
      text += said;
      addresses.push(...(said.toLowerCase().match(addressRe) ?? []));
      return;
    }
    if (!(node instanceof HTMLElement)) return;
    const style = getComputedStyle(node);
    if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) return;
    const isBlock = !/^(?:inline|contents)/.test(style.display) || node.tagName === "BR";
    if (isBlock) end();
    const said = [...node.attributes].map((a) => a.value).join(" ").toLowerCase().match(addressRe) ?? [];
    if (said.length > 0 && isNew(node, said.join(" "))) {
      addresses.push(...said);
      if (!node.closest("a[href]")) beside.push(...said);
    }
    if (node.shadowRoot) node.shadowRoot.childNodes.forEach(walk);
    node.childNodes.forEach(walk);
    if (isBlock) end();
  };
  const from = how.row ? deepAll(`[data-wr-row="${how.row}"]`)[0] : document.body;
  if (from) walk(from);
  end();
  return lines;
}

/** Marks the messages in a list that show one of the given times, and the words in them to press on. The newest stand on top. */
function markRows(deepAll: DeepAll, clocks: string): string[] {
  const time = new RegExp(clocks);
  const own = "tr, li, article, [role=row], [role=option], [role=listitem], [role=article]";
  deepAll("[data-wr-row], [data-wr-open]").forEach((el) => ["data-wr-row", "data-wr-open"].forEach((name) => el.removeAttribute(name)));
  const rows: HTMLElement[] = [];
  for (const el of deepAll("*")) {
    const said = [...el.childNodes].filter((n) => n.nodeType === Node.TEXT_NODE).map((n) => (n as Text).data).join("").trim();
    if (!said || said.length > 40 || !time.test(said) || !deepAll.isShown(el)) continue;
    let row = el.closest<HTMLElement>(own);
    // A list without the usual names: the first box around the time that has others like it beside it.
    for (let at: HTMLElement | null = el; !row && at && at !== document.body; at = at.parentElement) {
      const alike = [...(at.parentElement?.children ?? [])].filter((o) => o.tagName === at!.tagName && o.className === at!.className);
      if (alike.length > 1 && at.innerText.length > said.length) row = at;
    }
    if (row && !rows.some((r) => r === row || r.contains(row) || row!.contains(r))) rows.push(row);
  }
  return rows.slice(0, 20).map((row, i) => {
    row.setAttribute("data-wr-row", String(i));
    // The words of the message, and not a button for deleting it that shows up under the pointer.
    const words = [row, ...row.querySelectorAll<HTMLElement>("*")]
      .filter((el) => el.closest("button, input, [role=button], [role=checkbox]") === null || el === row)
      .map((el) => ({ el, length: [...el.childNodes].filter((n) => n.nodeType === Node.TEXT_NODE).reduce((sum, n) => sum + (n as Text).data.trim().length, 0) }))
      .sort((a, b) => b.length - a.length)[0];
    (words && words.length > 0 ? words.el : row).setAttribute("data-wr-open", String(i));
    return String(i);
  });
}

/** Whether the mailbox asks who is there instead of showing messages. */
async function isSignedOut(page: Page, mailbox: string): Promise<boolean> {
  // Without a sign-in some mailboxes lead to a page about themselves that asks for nothing.
  if (new URL(page.url()).hostname !== new URL(mailbox).hostname) return true;
  return runInPage(page, (deepAll) => (deepAll('input[type="password"], input[autocomplete~="username"]') as HTMLInputElement[]).some((el) => deepAll.isShown(el))).catch(() => false);
}

/** Where the list of messages is, after somebody has signed in there. `seen` is where they were last. Null while nobody is signed in. */
export async function findMailbox(address: string, seen: string): Promise<string | null> {
  const conn = await launchPersistentProfilePage({ headless: true, requireExisting: true, profileDir: codesFolder() });
  try {
    await conn.page.goto(address, { waitUntil: "domcontentloaded", timeout: 30_000 });
    await conn.page.waitForLoadState("networkidle", { timeout: 6000 }).catch(() => {});
    return (await isSignedOut(conn.page, seen)) ? null : conn.page.url();
  } finally {
    await conn.release();
    forgetPages();
  }
}

/** The code that the site has just sent, or null. Why there is none is written down for the person and told nobody else. */
export async function codeFromMailbox(ask: CodeAsk): Promise<string | null> {
  const { mailbox, address, senders = {} } = read();
  if (!mailbox || !areCodesOn()) return null;
  const own = [address, ask.name].filter((name) => name !== undefined).map((name) => name.toLowerCase());
  const allowed = senders[getRegistrableDomain(ask.site) ?? ask.site] ?? [];
  const names = [ask.site, ...allowed].map((host) => (getRegistrableDomain(host) ?? host).split(".")[0]!).filter((name) => name.length > 2);
  // "Stack Overflow" is stackoverflow, and "delivered" is not live.
  const isNamedIn = (said: string) => names.some((name) => new RegExp(`(?<![a-z0-9])${[...name].map((c) => c.replace(/[^a-z0-9]/g, "\\$&")).join("\\s?")}(?![a-z0-9])`, "i").test(said));
  let result = `No new message from ${ask.site} came in time.`;
  const conn = await launchPersistentProfilePage({ headless: true, requireExisting: true, brief: true, profileDir: codesFolder() }).catch(() => null);
  if (!conn) {
    noteUse(ask.site, "The mailbox could not be opened, because its browser was in use.");
    return null;
  }
  const { page } = conn;
  const left = () => ask.until - Date.now();
  const openList = () => page.goto(mailbox, { waitUntil: "domcontentloaded", timeout: Math.max(1000, Math.min(left(), 20_000)) }).catch(() => null);
  const looked = new Set<string>();
  let opened = 0;
  try {
    await openList();
    for (let loaded = Date.now(); left() > 0; await page.waitForTimeout(Math.max(0, Math.min(left(), 1000)))) {
      if (await isSignedOut(page, mailbox)) {
        await page.waitForTimeout(1500);
        if (!(await isSignedOut(page, mailbox))) continue;
        result = "The mailbox is signed out. Sign in again with: webrail codes on";
        return null;
      }
      for (const { frame, row } of await rowsOf(page, clocksBetween(ask.since, Date.now()))) {
        const lines = await runInPage(frame, linesIn, { address: ADDRESS, row }).catch(() => [] as Line[]);
        const said = lines.map((line) => line.text).join(" ");
        const key = `${frame.url()}\0${said}`;
        if (!said || looked.has(key)) continue;
        // A list has one message per row, so where the address stands in it does not matter.
        const inRow = judge([{ text: "", addresses: lines.flatMap((line) => line.addresses), named: lines.flatMap((line) => line.named ?? []) }, ...lines], ask, own, allowed);
        if (typeof inRow === "object" && "code" in inRow) {
          result = "Took the code from a new message and typed it in. The message was not opened.";
          return inRow.code;
        }
        const from = lines.flatMap((line) => line.addresses).filter((a) => !own.includes(a));
        const isAbout = isNamedIn(said);
        const stranger = from.find((a) => !fits(a, ask.site, allowed));
        looked.add(key);
        if (stranger || (from.length === 0 && !isAbout)) {
          // Who else writes to the person is not written down.
          if (stranger && isAbout) result = otherSender(ask.site, hostOfAddress(stranger));
          else if (inRow !== "nothing") result = `No message came that shows the name or an address of ${ask.site}. One with a number in it came from somebody else and was not opened. When ${ask.site} writes from another domain, name it: webrail codes allow ${ask.site} <domain>`;
          continue;
        }
        if (++opened > 5) continue;
        const inside = judge(await openMessage(page, frame, row), ask, own, allowed);
        if (typeof inside === "object" && "code" in inside) {
          result = "Opened a new message, took the code from it and typed it in.";
          return inside.code;
        }
        if (typeof inside === "object") result = otherSender(ask.site, inside.from);
        else if (inside === "unsure") result = `Opened a new message about ${ask.site}, and it was not clear which number is the code or who sent it.`;
        await openList();
        break;
      }
      // Some mailboxes show a new message only when they are loaded again.
      if (Date.now() - loaded > 8000 && left() > 3000) {
        loaded = Date.now();
        await openList();
      }
    }
    return null;
  } catch {
    result = "The mailbox could not be read.";
    return null;
  } finally {
    await conn.release().catch(() => {});
    forgetPages();
    noteUse(ask.site, result);
  }
}

const otherSender = (site: string, from: string): string => {
  const [at, sender] = [site, from].map((host) => getRegistrableDomain(host) ?? host);
  return `No message from ${at} came. One with a code or its name in it came from ${from}, which is not ${at}, so nothing was taken from it. Only if ${at} writes from there: webrail codes allow ${at} ${sender}`;
};

async function rowsOf(page: Page, clocks: string): Promise<{ frame: Frame; row: string }[]> {
  const all: { frame: Frame; row: string }[] = [];
  for (const frame of page.frames()) for (const row of await runInPage(frame, markRows, clocks).catch(() => [])) all.push({ frame, row });
  return all;
}

/** Opens one message and gives what the page shows of it: what was not there before the press. */
async function openMessage(page: Page, frame: Frame, row: string): Promise<Line[]> {
  for (const each of page.frames()) await runInPage(each, linesIn, { address: ADDRESS, isBefore: true }).catch(() => {});
  await frame.click(`[data-wr-open="${row}"]`, { timeout: 4000 });
  let lines: Line[] = [];
  let size = -1;
  // A message is there when it stops growing.
  for (let i = 0; i < 12; i++) {
    await page.waitForTimeout(500);
    lines = [];
    for (const each of page.frames()) lines.push(...(await runInPage(each, linesIn, { address: ADDRESS }).catch(() => [] as Line[])));
    const now = lines.reduce((sum, line) => sum + line.text.length, 0);
    if (now > 40 && now === size) break;
    size = now;
  }
  return lines;
}
