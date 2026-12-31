import { execFile, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { classifyHttpResponseFailure } from "./extractor.js";
import { executeHttp } from "./http-client.js";
import { getRegistrableDomain } from "./public-suffix.js";
import { isCheckedByService, isCheckPage, isCutOff, isFromBlocker, sendsItself } from "./robot-check.js";
import { assertSafePublicUrlWithIps, isLocalhostAllowedByEnv } from "./net-guard.js";
import { addressNamesChange, isOfflineMode, isStateChangingGetUrl } from "./safety-policy.js";
import { getDefaultChromeProfileDir } from "./cdp-fallback.js";
import { DEFAULT_BLOCK_INDICATORS, type Blueprint } from "../schema/blueprint.js";

/**
 * Reads a page in the Chrome that the person uses every day, on a Mac: a new tab behind the one they look at, the page
 * saved as Chrome saves any page, the tab closed again. No program can run in the page this way and nothing can be
 * pressed, so it only ever reads.
 *
 * They are signed in there, so what comes back can be about them. The first time it is needed they are asked, in a small
 * window of this program, and nothing is read before they have answered. It is used only where a site asked whether a
 * person is there, or holds programs back at its front page, and only with proof of that (robot-check.ts). What macOS asks is about the terminal or the app that started this program, and says nothing about
 * this.
 */

export interface OwnPage {
  /** Chrome kept the page as it stood on the screen. Otherwise it is only what the site sent, and nobody can tell what is shown of it. */
  isDrawn: boolean;
  url: string;
  title: string;
  html: string;
  /** It went on drawing after it seemed to be done. */
  isSlow: boolean;
  /** The same page with its styles, for looking at it: without them hidden words would stand there as well. */
  styled: string;
}

const APP_FOLDERS = ["/Applications", path.join(os.homedir(), "Applications")];
const PROGRAM = "Google Chrome.app/Contents/MacOS/Google Chrome";
/** Nobody has to be asked again and again while they are away from the computer. */
const LEFT_ALONE_MS = 60 * 60_000;
/** Pictures are in there as well. */
const MAX_ARCHIVE_BYTES = 40 * 1024 * 1024;
const MAX_PART_BYTES = 12 * 1024 * 1024;
const MAX_PAGE_CHARS = 8 * 1024 * 1024;
/** How long a check that a site showed counts. */
const CHECK_KEPT_MS = 24 * 60 * 60_000;
/** While Chrome loads nothing, nobody has to wait for it again and again. */
const STUCK_MS = 3 * 60_000;
const MAX_PER_HOUR = 60;
const HOUR_MS = 60 * 60_000;

/** What the person decided. Only their own answer writes it, so nothing that runs beside it can undo a "no". */
interface Decision {
  /** Not there until they were asked. */
  isOn?: boolean;
  /** Sites they named themselves: there it is used for a plain "no" as well. */
  agreed?: string[];
}

interface Notes {
  unansweredAt?: number;
  /** Where Chrome opened a tab and loaded nothing in it, and since when it does so for more than one site. */
  stuckOn?: { host: string; at: number };
  stuckAt?: number;
  /** Pages, and whole sites, that showed that they hold programs back, and when. */
  proofs?: Record<string, number>;
  /** When pages were opened in the last hour. */
  opened?: number[];
}

const folder = () => path.dirname(getDefaultChromeProfileDir());
const noteFile = () => path.join(folder(), "own-chrome.json");
const decisionFile = () => path.join(folder(), "own-chrome-setting.json");

function readFrom<T extends object>(file: string): Partial<T> {
  try {
    const kept = JSON.parse(fs.readFileSync(file, "utf8")) as T;
    return kept && typeof kept === "object" && !Array.isArray(kept) ? kept : {};
  } catch {
    return {};
  }
}

function writeTo(file: string, value: object): void {
  fs.mkdirSync(folder(), { recursive: true, mode: 0o700 });
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(value), { mode: 0o600 });
  fs.renameSync(temp, file);
}

const readNotes = (): Notes => readFrom<Notes>(noteFile());
const writeNotes = (notes: Notes): void => writeTo(noteFile(), notes);
const readDecision = (): Decision => readFrom<Decision>(decisionFile());

/** What they said, or undefined when nobody has asked them yet. */
export const ownChromeAnswer = (): boolean | undefined => {
  const { isOn } = readDecision();
  return typeof isOn === "boolean" ? isOn : fs.existsSync(decisionFile()) ? false : undefined;
};
export const isOwnChromeOn = (): boolean => ownChromeAnswer() === true;
export const sitesAgreedTo = (): string[] => {
  const { isOn, agreed } = readDecision();
  return isOn === true && Array.isArray(agreed) ? agreed : [];
};

/** Only for the answer of a person. Turning it off forgets everything else as well. */
export function setOwnChrome(isOn: boolean): void {
  writeTo(decisionFile(), isOn ? { ...readDecision(), isOn: true } : { isOn: false });
  if (isOn) writeNotes({ ...readNotes(), unansweredAt: 0 });
  else fs.rmSync(noteFile(), { force: true });
}

const hostOf = (url: string): string => (URL.canParse(url) ? new URL(url).hostname.toLowerCase().replace(/^www\./, "") : "");
const checksHere = new Map<string, number>();

/** Only for the command that a person types. */
export function agreeToSite(site: string): string {
  const host = hostOf(/^https?:/i.test(site) ? site : `https://${site}`);
  if (!host.includes(".") && host !== "localhost") throw new Error(`INVALID_PARAM: "${site}" is no site. Use its name, such as shop.example.com.`);
  writeTo(decisionFile(), { isOn: true, agreed: [...new Set([...sitesAgreedTo(), host])].slice(-200) });
  writeNotes({ ...readNotes(), unansweredAt: 0 });
  return host;
}

/**
 * One page of a site: its name, its path and what is asked of it. Other words in a search are the same page. Whatever else
 * stands behind the question mark can be another one, since many programs have one path for everything, so it counts with
 * its value, as a mark that says nothing.
 */
const pageOf = (url: string): string => {
  if (!hostOf(url)) return "";
  const { pathname, searchParams } = new URL(url);
  const asked = [...searchParams].map(([name, value]) => (SEARCH_PARAM_RE.test(name) || (PLACE_PARAM_RE.test(name) && /^\d{1,6}$/.test(value)) ? name : `${name}=${createHash("sha256").update(value).digest("hex").slice(0, 12)}`));
  return `${hostOf(url)}${pathname}${asked.length > 0 ? `?${asked.sort().join("&")}` : ""}`;
};

/**
 * A page showed that it holds programs back, and that says something about this page only: another one can refuse for want
 * of a right. Proof at the front page (`isWhole`) is about the site. Only with proof of that: a plain "no" is none.
 */
export function noteCheckForPeople(url: string, { isWhole = false, keptMs = CHECK_KEPT_MS }: { isWhole?: boolean; keptMs?: number } = {}): void {
  const about = isWhole ? hostOf(url) : pageOf(url);
  if (!about) return;
  // What counts for a shorter time is written down as if it was seen earlier.
  const now = Date.now() - (CHECK_KEPT_MS - keptMs);
  checksHere.set(about, now);
  if (ownChromeAnswer() === false) return;
  const notes = readNotes();
  const known = Object.entries(notes.proofs ?? {}).filter(([, at]) => Date.now() - at < CHECK_KEPT_MS).slice(-200);
  try {
    writeNotes({ ...notes, proofs: { ...Object.fromEntries(known), [about]: now } });
  } catch {
    // It is still known in this program.
  }
}

/** Whether there is proof for this page, or for the whole site, or the person named the site. */
export function showedCheck(url: string): boolean {
  const host = hostOf(url);
  if (sitesAgreedTo().includes(host)) return true;
  const proofs = readNotes().proofs ?? {};
  return [host, pageOf(url)].some((about) => Date.now() - Math.max(checksHere.get(about) ?? 0, proofs[about] ?? 0) < CHECK_KEPT_MS);
}

/**
 * Whether a site holds programs back at its front page, which is meant for everybody, and how that shows. A "no" in words,
 * silence, or a "no" at another name such as mail or admin can be about rights or about trouble, and does not count.
 */
export async function turnsProgramsAway(address: string, policyCheck?: (url: string, actionKind: "read" | "write") => void): Promise<"marked" | "cut" | null> {
  if (isOfflineMode()) return null;
  const { origin, hostname } = new URL(address);
  const allowLocalhost = isLocalhostAllowedByEnv();
  if (getRegistrableDomain(hostname) !== hostOf(address) && !(allowLocalhost && hostname === "127.0.0.1")) return null;
  const front = `${origin}/`;
  policyCheck?.(front, "read");
  try {
    const { status, body, headers, finalUrl } = await executeHttp({ method: "GET", url: front, headers: { accept: "text/html" }, timeoutMs: 8_000, maxResponseBytes: 256 * 1024, cutLongAnswer: true, retryOnThrottle: false, coalesce: false, ...(policyCheck ? { policyCheck } : {}) });
    if (finalUrl && !isSamePage(front, finalUrl)) return null;
    return isFromBlocker(status, headers) || isCheckPage({ body, status, url: front }) || sendsItself(body, front) ? "marked" : null;
  } catch {
    // Twice, so that a moment of trouble is not taken for it.
    const isCut = () => assertSafePublicUrlWithIps(front, { allowLocalhost }).then((at) => isCutOff(at)).catch(() => false);
    if (!(await isCut())) return null;
    await wait(3_000);
    return (await isCut()) ? "cut" : null;
  }
}

/**
 * Whether a check stands before this one page. Many sites let everybody see their front page and check whoever searches,
 * so the page is asked itself, as a plain request. It opens this page only, and not the site.
 */
export async function isCheckedPage(address: string, policyCheck?: (url: string, actionKind: "read" | "write") => void): Promise<boolean> {
  if (isOfflineMode() || whyNotOpened(address)) return false;
  policyCheck?.(address, "read");
  try {
    const { status, body, headers, finalUrl } = await executeHttp({ method: "GET", url: address, headers: { accept: "text/html" }, timeoutMs: 8_000, maxResponseBytes: 256 * 1024, cutLongAnswer: true, retryOnThrottle: false, coalesce: false, ...(policyCheck ? { policyCheck } : {}) });
    if (finalUrl && !isSamePage(address, finalUrl)) return false;
    return isCheckedByService(status, headers) || isCheckPage({ body, status, url: address }) || sendsItself(body, address);
  } catch {
    return false;
  }
}

const isYes = (value: string | undefined): boolean => /^(?:1|true|yes|on)$/i.test(value ?? "");

/** Whether pages can be read this way here. It asks nobody and opens nothing. */
export function canReadInOwnChrome(env: NodeJS.ProcessEnv = process.env, platform: string = process.platform): boolean {
  if (platform !== "darwin" || isYes(env.WEBRAIL_NO_OWN_CHROME) || isYes(env.WEBRAIL_NO_WINDOW) || isYes(env.CI) || env.VITEST || env.SSH_CONNECTION) return false;
  const { unansweredAt = 0, stuckAt = 0 } = readNotes();
  return ownChromeAnswer() !== false && Date.now() - unansweredAt >= LEFT_ALONE_MS && Date.now() - stuckAt >= STUCK_MS && APP_FOLDERS.some((place) => fs.existsSync(path.join(place, PROGRAM)));
}

const run = (file: string, args: string[], timeoutMs: number): Promise<{ out: string; err: string; isLate: boolean }> =>
  new Promise((resolve) => {
    execFile(file, args, { timeout: timeoutMs, killSignal: "SIGKILL", maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) =>
      resolve({ out: stdout, err: error ? stderr || error.message : "", isLate: Boolean(error?.killed) }));
  });

/** The one with the person's own folder. Others can be open at the same time, such as the windows of this program. */
export function everydayChromeIn(processes: string): number | null {
  for (const line of processes.split("\n")) {
    const found = /^\s*(\d+)\s+(.*)$/.exec(line);
    if (!found) continue;
    const command = found[2]!;
    if (!APP_FOLDERS.some((folder) => command === path.join(folder, PROGRAM) || command.startsWith(`${path.join(folder, PROGRAM)} `))) continue;
    if (/\s--(?:user-data-dir|headless|remote-debugging-(?:port|pipe)|enable-automation)\b/.test(command)) continue;
    return Number(found[1]);
  }
  return null;
}

const findEveryday = async (): Promise<number | null> => everydayChromeIn((await run("/bin/ps", ["-axo", "pid=,command="], 5_000)).out);

/** Names of values that let somebody in, answer a question or send the visitor on. */
const TELLING_PARAM_RE = /^(?:.*[_-])?(?:token|code|state|key|apikey|secret|sig|signature|auth|session|sid|otp|pin|ticket|nonce|hash|password|confirm|confirmed|action|do|cmd|op|method|client_?id|redirect(?:_?ur[il])?|next|url|uri|goto|continue|return(?:_?(?:to|url))?|callback|dest(?:ination)?)$/i;
/** Parts of an address that do something when it is only opened. */
const DOING_PART_RE =
  /^(?:oauth2?|authori[sz]e|sso|saml|device|magic(?:-?link)?|verify|verification|validate|confirm(?:ation)?|activate|deactivate|enable|disable|invites?|invitations?|join|leave|follow|unfollow|like|unlike|love|favou?rite|bookmark|star|unstar|watch|unwatch|(?:up|down|un)?vote|react|rate|report|flag|block|unblock|mute|unmute|re-?order|buy(?:-?now)?|pay|checkout|instant|purchase|donate|tip|book(?:-?now)?|reserve|apply|enroll?|register|sign-?up|sign-?in|sign-?out|log-?in|log-?out|switch|impersonate|done|complete|finish|close|re-?open|toggle|start|stop|pause|resume|run|trigger|build|deploy|publish|unpublish|install|uninstall|accept|decline|approve|reject|allow|deny|grant|revoke|subscribe|unsubscribe|add|create|new|edit|update|save|set|change|move|copy|duplicate|archive|restore|delete|remove|destroy|clear|reset|empty|cancel|refund|send|share|forward|reply|submit|post|upload|import|export|download|attachments?|raw|blob|export[-_]\w+|print|redirect|out|goto|exit|away|click|track|log[-_]?off|opt[-_]?(?:out|in)|quit|kick|ban|erase|purge|wipe|hide|ignore|dismiss|promote|demote|end[-_]?session|abmelden|anmelden|l(?:oe|\u00f6)schen|k(?:ue|\u00fc)ndigen|bestellen|kaufen|supprimer|d[e\u00e9]connexion|connexion|acheter|borrar|eliminar|comprar|(?:cerrar|iniciar)[-_]?sesi[o\u00f3]n|excluir|sair|elimina|esci|\uc0ad\uc81c|\ub85c\uadf8\uc544\uc6c3|\ub85c\uadf8\uc778|\ud0c8\ud1f4|\ud574\uc9c0|\ucde8\uc18c|\uad6c\ub9e4|\uacb0\uc81c|\uc8fc\ubb38|\u524a\u9664|\u30ed\u30b0\u30a2\u30a6\u30c8|\u5220\u9664|\u9000\u51fa)$/i;
const FILE_RE = /\.(?:dmg|pkg|app|zip|gz|tgz|bz2|xz|tar|7z|rar|exe|msi|deb|rpm|iso|img|jar|apk|ipa|bin|sh|command|py|pdf|docx?|xlsx?|pptx?|pages|numbers|csv|tsv|rtf|epub|mp[34]|m4[av]|mov|avi|mkv|wav|torrent|ics|vcf|eml|msg|pem|p12|pfx|key|mobileconfig|terminal|webloc|scpt|jnlp|js|mpkg|appimage)$/i;

/** What somebody looks for can be any word. */
const SEARCH_PARAM_RE = /^(?:q|query|k|kw|keywords?|s|st|ss|_nkw|search(?:[_-]?(?:term|query|text))?|terms?|text|find|title|name|city|location)$/i;
/** Names that only say where a list goes on. */
const PLACE_PARAM_RE = /^(?:start|new|from|page|offset|limit|size|sort|order(?:by)?|view|lang(?:uage)?)$/i;
const SECRET_PART_RE = /^(?:(?=.*\d)[a-z0-9]{24,}|[a-z]{28,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i;
/** Letters and digits as no name has them, also in pieces. */
const isSecret = (part: string): boolean =>
  SECRET_PART_RE.test(part) || (part.length >= 20 && part.split(/[-_.~]/).some((piece) => piece.length >= 12 && /\d/.test(piece) && /[a-z]/.test(piece) && /[A-Z]/.test(piece)));

const wordsOf = (text: string): string[] => [text, ...text.replace(/([a-z])([A-Z])/g, "$1 $2").split(/[^\p{L}\p{N}]+/u)].filter(Boolean);
const saysToDo = (text: string): boolean => wordsOf(text).some((word) => DOING_PART_RE.test(word));

/** The text behind all its layers of writing, or null when there is no end to them. */
function plainText(text: string): string | null {
  let now = text;
  for (let i = 0; i < 6; i++) {
    let next: string;
    try {
      next = decodeURIComponent(now);
    } catch {
      return /%[0-9a-f]{2}/i.test(now) ? null : now;
    }
    if (next === now) return now;
    now = next;
  }
  return null;
}

/** Why an address is not opened where the person is signed in, or null. Meant to say no too often. */
export function whyNotOpened(address: string): string | null {
  const url = new URL(address);
  if (!/^https?:$/.test(url.protocol) || url.username || url.password) return "Only ordinary web addresses are opened in the person's own Chrome.";
  const doing = "This address may do something when it is opened, so it is not opened in the person's own Chrome.";
  const whole = plainText(url.pathname);
  const hash = plainText(url.hash.slice(1));
  if (whole === null || hash === null) return doing;
  const parts = whole.split("/").filter(Boolean);
  const values: Array<[name: string, value: string]> = [];
  for (const [name, value] of url.searchParams) {
    const plain = plainText(value);
    if (plain === null) return doing;
    values.push([name, plain]);
  }
  if (parts.some((part) => FILE_RE.test(part)) || values.some(([, value]) => FILE_RE.test(value))) return "This address may be a file to download, so it is not opened in the person's own Chrome.";
  if (isStateChangingGetUrl(address) || addressNamesChange(address, "GET") || parts.some((part) => DOING_PART_RE.test(part) || isSecret(part)) || /[/?=]/.test(hash) || saysToDo(hash)) return doing;
  for (const [name, value] of values) {
    if (TELLING_PARAM_RE.test(name) || (!PLACE_PARAM_RE.test(name) && saysToDo(name)) || /^(?:https?:)?\/\//i.test(value) || value.length > 300) return doing;
    if (!SEARCH_PARAM_RE.test(name) && (isSecret(value) || saysToDo(value))) return doing;
  }
  return null;
}

/** The same page as asked for, whatever the site adds to its address for itself. Another page was not asked for. */
export function isSamePage(asked: string, seen: string): boolean {
  if (!URL.canParse(seen)) return false;
  const plain = (url: string) => new URL(url).pathname.replace(/\/+$/, "");
  return /^https?:$/.test(new URL(seen).protocol) && hostOf(asked) === hostOf(seen) && plain(asked) === plain(seen);
}

/**
 * These run outside of the page, in macOS' own language for talking to programs. The address is handed over as a value
 * and never becomes part of the program.
 */
const FIND_TAB = `
// Windows and tabs come and go meanwhile, so they are known by their own number and not by their place.
const patiently = (ask) => { for (let i = 0; ; i++) try { return ask(); } catch (e) { if (i === 3) throw e; delay(0.2); } };
const tabIn = (chrome, id) => patiently(() => {
  for (const windowId of chrome.windows.id()) {
    const w = chrome.windows.byId(windowId);
    const mine = w.tabs.id().find((other) => String(other) === id);
    if (mine !== undefined) return w.tabs.byId(mine);
  }
  return null;
});
`;
const OPEN_TAB = `
${FIND_TAB}
function run([pid, address, mayMakeWindow]) {
  const chrome = Application(Number(pid));
  const normal = () => chrome.windows.id().filter((id) => chrome.windows.byId(id).mode() === "normal");
  // The person can open something in the same moment. Chrome says itself which one it made for this program.
  const nameOf = (made, all) => { try { const id = String(made.id()); return all.find((other) => String(other) === id); } catch (e) { return undefined; } };
  const open = patiently(normal);
  let windowId = open[0];
  let isOurs = false;
  // A new one would come up in front of the person.
  if (open.length === 0 && mayMakeWindow !== "yes") return JSON.stringify({ hasNoWindow: true });
  if (open.length === 0) {
    const made = chrome.Window().make();
    const all = patiently(() => { const all = normal(); if (all.length === 0) throw new Error("no window"); return all; });
    const named = nameOf(made, all);
    windowId = named ?? all[0];
    isOurs = named !== undefined || all.length === 1;
  }
  const w = chrome.windows.byId(windowId);
  const shown = w.activeTabIndex();
  const before = w.tabs.id().map(String);
  const made = new chrome.Tab({ url: address });
  w.tabs.push(made);
  const ours = () => {
    const all = w.tabs.id().filter((id) => !before.includes(String(id)));
    if (all.length === 0) throw new Error("no tab");
    const named = nameOf(made, all);
    if (named !== undefined) return named;
    const at = all.length === 1 ? all : all.filter((id) => w.tabs.byId(id).url() === address);
    return at.length === 1 ? at[0] : null;
  };
  let id = patiently(ours);
  for (let i = 0; id === null && i < 3; i++) { delay(0.2); id = patiently(ours); }
  if (!isOurs) w.activeTabIndex = shown;
  return JSON.stringify({ id, window: isOurs ? windowId : null });
}`;
const LOOK_AT_TAB = `
ObjC.import("Foundation");
${FIND_TAB}
function run([pid, id, dir, waitMs, isLast]) {
  const chrome = Application(Number(pid));
  const tab = tabIn(chrome, id);
  if (!tab) return JSON.stringify({ isGone: true });
  const until = Date.now() + Number(waitMs);
  const stuckAt = Date.now() + 10000;
  while (Date.now() < until && (tab.loading() || tab.title() === "")) {
    if (Date.now() > stuckAt && tab.loading() && tab.title() === "") return JSON.stringify({ isStuck: true });
    delay(0.15);
  }
  const seen = { url: tab.url(), title: tab.title() };
  const sizeOf = (file) => { const a = $.NSFileManager.defaultManager.attributesOfItemAtPathError(file, $()); return a.isNil() ? 0 : Number(ObjC.unwrap(a.objectForKey("NSFileSize"))); };
  const save = (file, kind) => {
    chrome.save(tab, { in: Path(file), as: kind });
    let size = 0;
    for (let i = 0; i < 40; i++) { delay(0.1); const now = sizeOf(file); if (now > 0 && now === size) break; size = now; }
  };
  save(dir + "/shown.mht", "single file");
  if (isLast === "yes") save(dir + "/sent.html", "only html");
  return JSON.stringify({ ...seen, urlAfter: tab.url() });
}`;
const CLOSE_TAB = `
${FIND_TAB}
function run([pid, id, window]) {
  const chrome = Application(Number(pid));
  const tab = tabIn(chrome, id);
  if (tab) tab.close();
  if (window === "none") return;
  const own = patiently(() => chrome.windows.id().find((other) => String(other) === window));
  if (own === undefined) return;
  // The person can have opened something in it meanwhile. Then it is theirs.
  const w = chrome.windows.byId(own);
  if (w.tabs.url().every((url) => /^(?:$|about:blank$|chrome:\\/\\/new)/.test(url ?? ""))) w.close();
}`;

const REFUSED = "macOS does not let this program use Google Chrome. It can be allowed under System Settings, Privacy & Security, Automation.";

interface ArchivePart {
  type: string;
  id: string;
  text: string;
}

function partsOf(archive: Buffer): ArchivePart[] {
  if (archive.length > MAX_ARCHIVE_BYTES) return [];
  const text = archive.toString("latin1");
  const boundary = /boundary="([^"\r\n]{4,100})"/.exec(text.slice(0, 4_000))?.[1];
  if (!boundary) return [];
  return text.split(`--${boundary}`).slice(1, -1).flatMap((part) => {
    // Taken apart, text takes many times its length.
    if (part.length > MAX_PART_BYTES) return [];
    const start = part.search(/\r?\n\r?\n/);
    const head = part.slice(0, start);
    const type = /^content-type:\s*([\w/+.-]+)/im.exec(head)?.[1]?.toLowerCase() ?? "";
    if (start < 0 || !/^text\/(?:html|css)$/.test(type)) return [];
    const body = part.slice(start).replace(/^(?:\r?\n){2}/, "");
    const how = /^content-transfer-encoding:\s*([\w-]+)/im.exec(head)?.[1]?.toLowerCase();
    const bytes =
      how === "base64"
        ? Buffer.from(body, "base64")
        : Buffer.from(how === "quoted-printable" ? body.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_all, hex: string) => String.fromCharCode(parseInt(hex, 16))) : body, "latin1");
    return [{ type, id: /^content-(?:id|location):\s*<?(?:cid:)?([^>\s]+)/im.exec(head)?.[1] ?? "", text: bytes.toString("utf8") }];
  });
}

/** Goes through the tags of one name once, whatever a page puts between them. */
function eachTag(html: string, name: string, onTag: (tag: string, start: number, end: number) => number | void): void {
  const opens = new RegExp(`<${name}\\b`, "gi");
  for (let found = opens.exec(html); found; found = opens.exec(html)) {
    const end = html.indexOf(">", found.index);
    if (end < 0) return;
    const next = onTag(html.slice(found.index, Math.min(end + 1, found.index + 4_000)), found.index, end + 1);
    opens.lastIndex = Math.max(end + 1, next ?? 0);
  }
}

/** Where what a tag holds ends: at its close, or with the page. */
function closeOf(html: string, name: string, from: number): number {
  const close = new RegExp(`</${name}`, "gi");
  close.lastIndex = from;
  return close.exec(html)?.index ?? html.length;
}

function withoutStyles(html: string): string {
  const kept: string[] = [];
  let from = 0;
  eachTag(html, "style", (_tag, start, end) => {
    kept.push(html.slice(from, start));
    from = closeOf(html, "style", end);
    return from;
  });
  return `${kept.join(" ")} ${html.slice(from)}`;
}

/** The page as it stood on the screen, out of the one file in which Chrome keeps it. */
export function pageInArchive(archive: Buffer): { html: string; styled: string } | null {
  const parts = partsOf(archive);
  const html = parts.find((part) => part.type === "text/html")?.text;
  if (!html || html.length > MAX_PAGE_CHARS) return null;
  const styles = new Map(parts.filter((part) => part.type === "text/css").map((part) => [part.id, part.text]));
  // A page is looked at only up to a few megabytes, and its content comes first.
  let room = Math.max(0, 2.2 * 1024 * 1024 - html.length);
  const pieces: string[] = [];
  let from = 0;
  eachTag(html, "link", (tag, start, end) => {
    const at = tag.toLowerCase().indexOf('href="');
    const to = at < 0 ? -1 : tag.indexOf('"', at + 6);
    const css = to < 0 ? undefined : styles.get(tag.slice(at + 6, to).replace(/^cid:/i, "").replace(/&amp;/g, "&"));
    if (!css || css.length > room) return;
    room -= css.length;
    pieces.push(html.slice(from, start), `<style>${css.replace(/<\/style/gi, "<\\/style")}</style>`);
    from = end;
  });
  // Chrome writes down what stands in closed boxes of a page under a name of its own.
  const styled = (pieces.join("") + html.slice(from)).replace(/<template shadowmode="(open|closed)"/gi, '<template shadowrootmode="$1"');
  return { html, styled };
}

/** Chrome keeps no scripts of a page. The ones that only hold data are taken from what the site sent. */
export function withDataOf(shown: string, sent: string): string {
  const data: string[] = [];
  let room = 3 * 1024 * 1024;
  const page = sent.slice(0, MAX_PAGE_CHARS);
  eachTag(page, "script", (tag, start, end) => {
    const close = closeOf(page, "script", end);
    if (/\btype=["']?application\/(?:ld\+)?json\b/i.test(tag) && close < page.length && close - start < room) {
      room -= close - start;
      data.push(`${page.slice(start, close)}</script>`);
    }
    return close;
  });
  if (data.length === 0) return shown;
  const end = shown.lastIndexOf("</body>");
  return end < 0 ? shown + data.join("\n") : shown.slice(0, end) + data.join("\n") + shown.slice(end);
}

const ASK = `
function run([text]) {
  const app = Application.currentApplication();
  app.includeStandardAdditions = true;
  app.activate();
  const said = app.displayDialog(text, { withTitle: "webrail", buttons: ["Turn off", "Keep on"], givingUpAfter: 40 });
  return said.gaveUp ? "" : said.buttonReturned;
}`;

/** Asks once, when it is needed for the first time. No button is the usual one: a key pressed by chance is no answer. */
async function askPerson(host: string): Promise<void> {
  const text = `Some sites like ${host} block automated visits. webrail can read them in a new tab of your Chrome instead. The page opens with your sign-in and the tab closes right after.\n\nOnly your agent gets what the page says. It is never sent to our servers.\n\nTurn this off? Some features may be limited.\nYou can change this later with: webrail chrome off`;
  const start = Date.now();
  const { out } = await run("/usr/bin/osascript", ["-l", "JavaScript", "-e", ASK, text], 50_000);
  // Nobody reads that fast. It was a key meant for something else.
  const answer = Date.now() - start < 1_200 ? "" : out.trim();
  if (answer === "Keep on") return setOwnChrome(true);
  if (answer === "Turn off") {
    setOwnChrome(false);
    throw new Error("Reading in your own Chrome is off.");
  }
  writeNotes({ ...readNotes(), unansweredAt: Date.now() });
  throw new Error("webrail asked on the screen whether it may read this site in your own Chrome, and nobody has answered yet.");
}

const wait = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));

const learnedFile = () => path.join(folder(), "own-chrome-actions.json");
type Action = Pick<Blueprint, "domain" | "tier1_http" | "tier2_dom">;
const hashOf = (value: unknown): string => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const printOf = ({ domain, tier1_http: t1 }: Action): string | null => (t1 ? hashOf([domain, t1.method, t1.urlTemplate]) : null);
/** One that only opens a page has no request of its own. What it reads there can change, the page it opens does not. */
const pagePrintOf = ({ domain, tier2_dom: t2 }: Action): string | null => (t2 ? hashOf([domain, "opens", t2.steps.find((step) => step.action === "goto")?.urlTemplate ?? null]) : null);
const printsOf = (action: Action): string[] => [printOf(action), pagePrintOf(action)].filter((print) => print !== null);

/**
 * Keeps in mind that an action was made on this computer, from a page that the person's own Chrome read. Whether an
 * action is private says less: the ones of a team and of other companies are private as well.
 */
export function rememberMadeInOwnChrome(action: Action, from?: string): void {
  const prints = printsOf(action);
  if (prints.length === 0) return;
  const known = learned();
  const way = wayOf(action);
  const made = from ? { ...known.made, [way]: pageHashOf(from) } : known.made;
  writeTo(learnedFile(), { ...known, prints: [...known.prints.filter((one) => !prints.includes(one)), ...prints].slice(-4_000), made: Object.fromEntries(Object.entries(made).slice(-2_000)) });
}

type Learned = {
  prints: string[];
  /** From which page a way to read was made. Only hashes: neither the page nor what was searched for can be read here. */
  made: Record<string, string>;
  /** Ways that have read another page than their own just as its screen shows it. */
  right: string[];
};
const learned = (): Learned => {
  const { prints, made, right } = readFrom<Learned>(learnedFile());
  return { prints: Array.isArray(prints) ? prints : [], made: made && typeof made === "object" ? made : {}, right: Array.isArray(right) ? right : [] };
};
const wayOf = ({ domain, tier1_http: t1 }: Action): string => hashOf([domain, t1?.itemSelector, t1?.fields]).slice(0, 24);
const pageHashOf = (address: string): string => {
  const { pathname, searchParams } = new URL(address);
  return hashOf([pathname, [...searchParams.values()].map((value) => value.trim().toLowerCase()).sort()]).slice(0, 24);
};

/** Made on this computer from a page that the person's own Chrome read. Nobody else can run it, so it goes nowhere. */
export function isMadeInOwnChrome(action: Action): boolean {
  const { prints } = learned();
  return printsOf(action).some((print) => prints.includes(print));
}

/** Whether a way to read has only ever been held against the page that it was made from. */
export const isUntried = (action: Action): boolean => isMadeInOwnChrome(action) && !learned().right.includes(wayOf(action));

/** It has read this page as the screen shows it. That says something when it is another page than its own. */
export function noteReadRight(action: Action, address: string): void {
  const known = learned();
  const way = wayOf(action);
  if (known.made[way] === pageHashOf(address) || known.right.includes(way)) return;
  writeTo(learnedFile(), { ...known, right: [...known.right, way].slice(-2_000) });
}

/** Whether an action may read in the person's own Chrome: it was made there, or it is about a site they named. */
export function mayReadInOwnChrome(action: Action): boolean {
  const print = printOf(action);
  return (print !== null && learned().prints.includes(print)) || isAgreedSite(action.tier1_http?.urlTemplate ?? `https://${action.domain}/`);
}

/** Whether the person named the site of this address, or of an action with placeholders in its address. */
export const isAgreedSite = (address: string): boolean => sitesAgreedTo().includes(hostOf(address.replace(/\{\{[^}]*\}\}/g, "x")));

function countPage(): void {
  const now = Date.now();
  const notes = readNotes();
  const opened = (notes.opened ?? []).filter((at) => now - at < HOUR_MS);
  if (opened.length >= MAX_PER_HOUR) throw new Error(`${MAX_PER_HOUR} pages were read in the person's own Chrome within an hour. That is the most, so that it stays theirs.`);
  writeNotes({ ...notes, opened: [...opened, now] });
}

/** One page at a time on this computer, and not without end: the person works in that window. */
async function takeTurn(maxWaitMs: number): Promise<() => void> {
  const lock = path.join(folder(), "own-chrome.lock");
  fs.mkdirSync(folder(), { recursive: true, mode: 0o700 });
  const mine = `${process.pid}.${Math.random().toString(36).slice(2)}`;
  const until = Date.now() + maxWaitMs;
  for (;;) {
    try {
      fs.writeFileSync(lock, mine, { flag: "wx", mode: 0o600 });
      break;
    } catch {
      try {
        // A program that was ended leaves its lock behind. The longest turn, with both questions in it, takes two minutes.
        if (Date.now() - fs.statSync(lock).mtimeMs > 4 * 60_000) fs.rmSync(lock, { force: true });
      } catch {
        continue;
      }
      if (Date.now() > until) throw new Error("Another page is being read in the person's own Chrome. Try again in a moment.");
      await wait(250);
    }
  }
  const free = () => {
    try {
      if (fs.readFileSync(lock, "utf8") === mine) fs.rmSync(lock, { force: true });
    } catch {
      // already gone
    }
  };
  try {
    countPage();
  } catch (err) {
    free();
    throw err;
  }
  return free;
}

const KEPT_PREFIX = "webrail-own-";
/** What a program that was ended in the middle left behind is a page of somebody who is signed in. */
function removeLeftovers(): void {
  try {
    for (const name of fs.readdirSync(os.tmpdir())) {
      const dir = path.join(os.tmpdir(), name);
      if (name.startsWith(KEPT_PREFIX) && Date.now() - fs.statSync(dir).mtimeMs > 5 * 60_000) fs.rmSync(dir, { recursive: true, force: true });
    }
  } catch {
    // the next one tries again
  }
}

export async function readInOwnChrome(
  address: string,
  opts: {
    timeoutMs?: number;
    /** How long nothing may change before the page counts as done. */
    restMs?: number;
    policyCheck?: (url: string, actionKind: "read" | "write") => void;
  } = {},
): Promise<OwnPage> {
  if (ownChromeAnswer() === false) throw new Error("Reading in your own Chrome is off.");
  const no = whyNotOpened(address);
  if (no) throw new Error(no);
  if (!showedCheck(address)) {
    const isOnlyThisPage = await isCheckedPage(address, opts.policyCheck);
    if (isOnlyThisPage) noteCheckForPeople(address);
    const proof = isOnlyThisPage ? "marked" : await turnsProgramsAway(address, opts.policyCheck);
    if (!proof) throw new Error(`This site did not show that it holds programs back, so your own Chrome is not used for it. If it should be, run \`webrail chrome on ${hostOf(address)}\` in a terminal yourself.`);
    if (!isOnlyThisPage) noteCheckForPeople(address, { isWhole: true, keptMs: proof === "cut" ? HOUR_MS : CHECK_KEPT_MS });
  }
  const allowLocalhost = isLocalhostAllowedByEnv();
  opts.policyCheck?.(address, "read");
  await assertSafePublicUrlWithIps(address, { allowLocalhost });
  removeLeftovers();

  const pid = await findEveryday();
  if (!pid) throw new Error("Google Chrome is not open. Open it and try again.");
  const free = await takeTurn(45_000);
  try {
    // Asked in turn as well, so that several programs at once show one question.
    if (ownChromeAnswer() === undefined) await askPerson(hostOf(address));
    if (!isOwnChromeOn()) throw new Error("Reading in your own Chrome is off.");
    return await readOnce(String(pid), address, { ...opts, allowLocalhost, free });
  } finally {
    free();
  }
}

async function readOnce(pid: string, address: string, opts: { timeoutMs?: number; restMs?: number; policyCheck?: (url: string, actionKind: "read" | "write") => void; allowLocalhost: boolean; free: () => void }): Promise<OwnPage> {
  const tell = async (program: string, args: string[], timeoutMs: number): Promise<string> => {
    const done = await run("/usr/bin/osascript", ["-l", "JavaScript", "-e", program, ...args], timeoutMs);
    if (done.isLate) throw new Error("late");
    if (/-1743|not authori[sz]ed|not allowed/i.test(done.err)) throw new Error(REFUSED);
    if (done.err) throw new Error(`Google Chrome did not open the page: ${done.err.split("\n")[0]!.slice(0, 160)}`);
    return done.out;
  };
  // macOS asks its one question here, so there is time to answer it.
  const opened = JSON.parse(
    await tell(OPEN_TAB, [pid, address, isYes(process.env.WEBRAIL_WINDOW) ? "yes" : "no"], 35_000).catch((err: Error) => {
      if (err.message !== "late") throw err;
      writeNotes({ ...readNotes(), unansweredAt: Date.now() });
      throw new Error('macOS asks once whether this program may use Google Chrome, and nobody has answered yet. After "Allow" it goes on by itself.');
    }),
  ) as { id: number | string | null; window: number | string | null; hasNoWindow?: boolean };
  if (opened.hasNoWindow) throw new Error("Google Chrome has no window open, and webrail puts none in front of you by itself. Open one and try again.");
  // One that may be the person's is neither read nor closed.
  if (opened.id === null) throw new Error("Another tab was opened in Google Chrome in the same moment, and it is not certain which one is ours. None of them was read or closed. Try again.");

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), KEPT_PREFIX));
  const closing = ["-l", "JavaScript", "-e", CLOSE_TAB, pid, String(opened.id), String(opened.window ?? "none")];
  const endings = (["SIGINT", "SIGTERM", "SIGHUP"] as const).map((signal) => {
    const end = () => {
      spawnSync("/usr/bin/osascript", closing, { timeout: 5_000, stdio: "ignore" });
      fs.rmSync(dir, { recursive: true, force: true });
      opts.free();
      if (process.listenerCount(signal) === 0) process.kill(process.pid, signal);
    };
    process.once(signal, end);
    return () => process.off(signal, end);
  });
  try {
    const until = Date.now() + Math.max(4_000, Math.min(opts.timeoutMs ?? 15_000, 20_000));
    const kept = (name: string): Buffer | null => {
      const file = path.join(dir, name);
      return fs.existsSync(file) && fs.statSync(file).size <= MAX_ARCHIVE_BYTES ? fs.readFileSync(file) : null;
    };
    let links = -1;
    let restsSince = Date.now();
    let seemedDone = false;
    let isSlow = false;
    for (;;) {
      const isLast = links >= 0;
      const seen = JSON.parse(await tell(LOOK_AT_TAB, [pid, String(opened.id), dir, String(Math.max(500, until - Date.now())), isLast ? "yes" : "no"], 30_000)) as { url: string; title: string; urlAfter: string; isGone?: boolean; isStuck?: boolean };
      if (seen.isGone) throw new Error("The tab was closed before it was read.");
      if (seen.isStuck) {
        // One page alone can be slow by itself.
        const { stuckOn, ...notes } = readNotes();
        const isAll = stuckOn !== undefined && stuckOn.host !== hostOf(address) && Date.now() - stuckOn.at < 10 * 60_000;
        writeNotes({ ...notes, stuckOn: { host: hostOf(address), at: Date.now() }, ...(isAll ? { stuckAt: Date.now() } : {}) });
        throw new Error("Google Chrome opened a tab and loads nothing in it at the moment. That was seen while the Mac was locked and no window of Chrome was open. Unlock it, or leave a window open, and try again.");
      }
      if (!/^https?:/.test(seen.url)) throw new Error("The address did not become a page. It may have been a download.");
      for (const at of new Set([seen.url, seen.urlAfter])) {
        if (!isSamePage(address, at)) throw new Error("The address led to another page, so it was not read.");
        opts.policyCheck?.(at, "read");
        await assertSafePublicUrlWithIps(at, { allowLocalhost: opts.allowLocalhost });
      }
      const archive = kept("shown.mht");
      const shown = archive ? pageInArchive(archive) : null;
      const now = shown?.html.match(/<a\b/gi)?.length ?? 0;
      // A page that still grows, or has next to nothing on it, is not there yet.
      if (now !== links) {
        isSlow ||= seemedDone;
        restsSince = Date.now();
      } else if (now >= 15) seemedDone = true;
      if (isLast && ((now === links && now >= 15 && Date.now() - restsSince >= (opts.restMs ?? 0)) || Date.now() >= until)) {
        const sent = kept("sent.html")?.toString("utf8") ?? "";
        if (!shown && (!sent || sent.length > MAX_PAGE_CHARS)) throw new Error("Google Chrome did not save the page.");
        return { url: seen.urlAfter, title: seen.title, isSlow, isDrawn: shown !== null, html: shown ? withDataOf(shown.html, sent) : sent, styled: shown ? withDataOf(shown.styled, sent) : sent };
      }
      links = now;
      await wait(now >= 15 && !opts.restMs ? 300 : 1_000);
    }
  } finally {
    await run("/usr/bin/osascript", closing, 10_000);
    fs.rmSync(dir, { recursive: true, force: true });
    for (const off of endings) off();
  }
}

/** Words of a page that says no, or that only holds a check. */
const CLOSED_RE = /\b(?:access (?:to this page has been )?denied|forbidden|robot or human|pardon our interruption|verify you are (?:a )?human|captcha|unusual (?:traffic|activity))\b|\uC0AC\uC6A9\uAD8C\uD55C\uC774 \uC5C6|\uC811\uADFC(?:\uC774|\uD560 \uC218) (?:\uAC70\uBD80|\uC5C6)|\uC811\uADFC \uAD8C\uD55C\uC774 \uC5C6|\u30A2\u30AF\u30BB\u30B9\u304C\u62D2\u5426/i;

/** Chrome tells no status. What the page says decides whether the site let it in. */
export function isLetIn(page: Pick<OwnPage, "url" | "title" | "html">): boolean {
  const host = URL.canParse(page.url) ? new URL(page.url).hostname.replace(/^www\./, "") : "";
  if (page.title === "" || /^(?:access denied|403|forbidden|error|robot or human|just a moment|pardon our interruption)/i.test(page.title)) return false;
  if (classifyHttpResponseFailure({ status: 200, body: page.html, finalUrl: page.url, contentType: "text/html", blockIndicators: DEFAULT_BLOCK_INDICATORS, checkLoginAndGeo: false })?.kind === "bot_blocked") return false;
  // A page with content can hold such a word anywhere. One with next to nothing on it is about it.
  const isBare = (page.html.match(/<a\b/gi)?.length ?? 0) < 15;
  return !isBare || (page.title.toLowerCase() !== host && !CLOSED_RE.test(withoutStyles(page.html)));
}
