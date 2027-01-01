import { createHash } from "node:crypto";
import type { BrowserContext, ElementHandle, Page, Request, Route } from "playwright";
import type { Asking, BoxStep } from "./outside.js";

/**
 * Whether what is about to be sent belongs to the record that was meant.
 *
 * Nothing here knows what a page looks like. Whoever writes a change, an AI, also writes a function `whose` for that
 * site: it is shown the page and the control in the moment before the control is pressed, or the request in the moment
 * before that leaves, and finds out on the site which record they belong to. It is NOT told which one was meant, so it
 * cannot say it out of politeness. webrail compares the two, and as long as they are not the same nothing leaves.
 */

export class WrongRecord extends Error {
  readonly endsRun = true;
  constructor(message: string) {
    super(message);
    this.name = "RecordNotSure";
  }
}

/** The same words, however a page breaks or writes them. A record may go by more than one name, such as its title and its number. */
const same = (a: unknown, b: unknown): boolean => {
  if (Array.isArray(a)) return a.some((x) => !Array.isArray(x) && same(x, b));
  const plain = (v: unknown): string => String(v ?? "").normalize("NFKC").replace(/\s+/g, " ").trim().toLowerCase();
  return plain(a) !== "" && plain(a) === plain(b);
};

/** What a request is called where everything goes to one address, as GraphQL and JSON-RPC say it. Several questions can go out in one request, and each of them counts. */
function calledIn(body: string): string {
  if (/^\s*\[/.test(body)) {
    try {
      const all = JSON.parse(body) as unknown[];
      if (all.length > 1) return [...new Set(all.map((one) => calledIn(JSON.stringify(one)) + (/^\s*mutation\b/.test(String((one as { query?: unknown } | null)?.query ?? "")) ? " mutation" : "")))].filter(Boolean).join(" + ");
    } catch {
      // No JSON: the first name says it.
    }
  }
  const said = (key: string): string | undefined => new RegExp(`^\\s*[[{][^]{0,300}?"${key}"\\s*:\\s*"([\\w.$/-]{1,80})"`).exec(body)?.[1];
  return said("operationName") ?? (/"(?:jsonrpc|params)"\s*:/.test(body) ? said("method") : undefined) ?? "";
}

/**
 * The page stays as it is. After a plain abort of a form the browser puts a page of its own there, which says that the site
 * cannot be reached. What a script has asked for is ended plainly: only then the script hears that nothing came of it.
 */
export const holdBack = (route: Route): Promise<void> => route.abort(route.request().isNavigationRequest() ? "aborted" : undefined).catch(() => {});

/** What was pressed: what it says, and what it is in the page, whatever it says. */
export interface Pressed {
  said: string;
  marks: string;
  isButton?: boolean;
}
/**
 * What a person would call the thing they press or fill in. Older systems send every form to one address, also the one that
 * searches and the one that approves, and only the button says which it was. Runs in the page and uses nothing from outside.
 */
export function nameOfControl(found: unknown): Pressed {
  let el = found as HTMLElement | null;
  // The keyboard writes into a frame, and there into something.
  for (let deep = 0; deep < 5 && el?.tagName === "IFRAME"; deep++) {
    let inside: Element | null | undefined;
    try { inside = (el as HTMLIFrameElement).contentDocument?.activeElement; } catch { inside = null; }
    if (!inside) break;
    el = inside as HTMLElement;
  }
  if (!el || typeof el !== "object" || el.nodeType !== 1) return { said: "", marks: "" };
  const at = el.closest<HTMLElement>("button, a, input, select, textarea, label, [role=button], [onclick]") ?? el;
  const field = at as HTMLInputElement;
  const isButton = at.tagName === "INPUT" && /^(?:submit|button|image|reset)$/.test(field.type);
  const isField = !isButton && /^(?:INPUT|SELECT|TEXTAREA)$/.test(at.tagName);
  const said = isField ? "" : isButton ? field.value || field.alt : at.innerText;
  const name = at.getAttribute("name");
  const href = at.getAttribute("href") ?? "";
  const marks = [name && (isField ? name : `${name}=${field.value ?? ""}`), at.id, at.getAttribute("onclick"), /^javascript:/i.test(href) ? href : ""].filter(Boolean).join(" ");
  const plain = (text: string, most: number): string => text.replace(/\s+/g, " ").trim().slice(0, most);
  // What a button sends stands in its name as well: two can say the same.
  const label = plain(said || at.getAttribute("aria-label") || at.title, 60) || plain(marks, 120) || at.tagName;
  const isPressed = isButton || at.tagName === "BUTTON" || at.getAttribute("role") === "button";
  const sends = isPressed && name ? plain(`${name}=${field.value ?? ""}`, 80) : "";
  return { said: sends && !label.includes(sends) ? `${label} ${sends}` : label, marks: plain(marks, 120), isButton: isPressed || isField };
}
/** The name of a link can be the name of the record that this job was given. Then the next one is called differently and is the same link. */
export function saidWithoutGiven({ said, marks }: Pressed, given: Record<string, unknown>): string {
  const values = Object.values(given).map(String).filter((v) => v.length > 1).sort((a, b) => b.length - a.length);
  const plain = values.reduce((text, v) => text.replace(new RegExp(v.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&").replace(/\s+/g, "\\s+"), "giu"), "#"), said);
  return plain === said ? said : [plain, marks].filter(Boolean).join(" ");
}
const BY = / by (?=")/;
/** The name of a request as it was before the button stood in it. */
export const withoutButton = (wish: string): string => wish.split(BY)[0]!;

/** The same with what this job was given taken out of the address: the name of a project says no more there than its number. */
export function withoutGiven(wish: string, given: Record<string, unknown>): string {
  const values = new Set(Object.values(given).map((v) => String(v).toLowerCase()).filter((v) => v.length > 1));
  const plain = (part: string): string => { try { return decodeURIComponent(part).toLowerCase(); } catch { return part.toLowerCase(); } };
  return wish.replace(/^(\S+ )(\S+)/, (_all, method: string, at: string) => method + at.split("/").map((part) => (values.has(plain(part)) ? "#" : part)).join("/"));
}

/**
 * What a request is, without the numbers of the record it is about, for a site can have many: "POST /api/orders/#". What is
 * sent as a form is called by its button too: `POST /desk.aspx by "Search"`.
 */
export function wishOf(r: { method(): string; url(): string; postData(): string | null; headers?(): Record<string, string> }, pressed = ""): string {
  const path = new URL(r.url()).pathname.replace(/\/[^/]*\d[^/]*(?=\/|$)/g, "/#");
  const called = calledIn(r.postData() ?? "");
  let name = called && ` ${called}`;
  try {
    const body = JSON.parse(r.postData() ?? "null") as { query?: unknown } | null;
    if (typeof body?.query === "string" && /^\s*mutation\b/.test(body.query)) name += " mutation";
  } catch {
    // Not JSON: the address says enough.
  }
  // A long script is called by its beginning and by all of it.
  const short = pressed.length <= 160 ? pressed : `${pressed.slice(0, 120)} ${createHash("sha256").update(pressed).digest("hex").slice(0, 10)}`;
  const isForm = pressed !== "" && /form/.test(r.headers?.()["content-type"] ?? "");
  return `${r.method()} ${path}${name}${isForm ? ` by ${JSON.stringify(short)}` : ""}`;
}

/** A request with all that it carries, as somebody can read it: a page may send something else than what was typed into it. */
export function carriedBy(r: { method(): string; url(): string; postData(): string | null; headers(): Record<string, string> }, most = 3000): string {
  const body = r.postData() ?? "";
  const kind = r.headers()["content-type"] ?? "";
  const cut = (v: string): string => (v.length > 200 ? `${v.slice(0, 200)}…` : v);
  let fields = body;
  if (kind.includes("x-www-form-urlencoded")) fields = [...new URLSearchParams(body)].map(([k, v]) => `${k} = ${JSON.stringify(cut(v))}`).join("\n");
  else if (kind.includes("multipart/form-data")) fields = [...body.matchAll(/name="([^"]*)"(?:; filename="([^"]*)")?[^]*?\r?\n\r?\n([^]*?)\r?\n--/g)].map(([, k, file, v]) => `${k} = ${file === undefined ? JSON.stringify(cut(v!)) : `the file ${JSON.stringify(file)}`}`).join("\n") || body;
  // What is packed cannot be read by anybody. That something was sent is enough then.
  if (/[\u0000-\u0008]/.test(fields)) fields = `(${fields.length} characters that are not text)`;
  return `${r.method()} ${r.url().slice(0, 300)}\n${fields.slice(0, most)}`.trim();
}

/**
 * What a request looks like without its values: its address, what it is called where everything goes to one address, and
 * which of its fields carry something. A part of the
 * address that says what this job was given, such as the name of the shop, is a value as well.
 * A field that is off has a "?" behind it: a box without a tick says the same as no box.
 * `isFilled` adds what of the given values fills a field, where one fills one: "hours <time>".
 */
export function shapeOf(carried: string, given: Record<string, string | number | boolean> = {}, isFilled = false): string {
  const plain = (v: string): string => { try { v = decodeURIComponent(v); } catch { /* as it is */ } return v.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ""); };
  const values = Object.values(given).map((v) => plain(String(v))).filter((v) => v.length > 1);
  const isValue = (part: string): boolean => /\d/.test(part) || (part !== "" && values.some((v) => plain(part).includes(v)));
  const [first = "", ...rest] = carried.split("\nThe site answered ")[0]!.split("\n");
  const [method = "", url = ""] = first.split(" ");
  const path = URL.canParse(url) ? new URL(url).pathname.split("/").map((part) => (isValue(part) ? "#" : part)).join("/") : url;
  const full: string[] = [];
  const says: [string, string][] = [];
  const walk = (v: unknown, at: string): void => {
    if (Array.isArray(v)) return v.forEach((x) => walk(x, `${at}[]`));
    if (v !== null && typeof v === "object") return Object.entries(v).forEach(([k, x]) => walk(x, at ? `${at}.${k}` : k));
    if (v !== null && v !== undefined && String(v).trim() !== "") full.push(v === false ? `${at}?` : at), says.push([at, plain(String(v))]);
  };
  const body = rest.join("\n");
  const called = calledIn(body);
  try {
    walk(JSON.parse(body), "");
  } catch {
    for (const m of body.matchAll(/^([^\n=]+) = (.*)$/gm)) if (m[2] !== '""') full.push(m[2] === '"false"' ? `${m[1]}?` : m[1]!), says.push([m[1]!, plain(m[2]!)]);
  }
  // The same value twice says nothing about which of them fills it.
  for (const [name, value] of isFilled ? Object.entries(given).filter(([, v]) => typeof v !== "boolean" && plain(String(v)) !== "") : []) {
    const isIt = (v: unknown): boolean => plain(String(v)) === plain(String(value));
    const at = says.filter(([, v]) => isIt(v)).map(([k]) => full.indexOf(k));
    if (at.length === 1 && says.filter(([k]) => k === full[at[0]!]).length === 1 && Object.values(given).filter(isIt).length === 1) full[at[0]!] += ` <${name}>`;
  }
  return `${method} ${path}${called ? ` ${called}` : ""} | ${[...new Set(full)].sort().join(", ")}`;
}

/** A change that leaves as other pages only ask for something: such sites change by a plain address or on an open line. */
export const goesPlainly = (carried: string | undefined): boolean => /^(?:GET|WEBSOCKET) /.test(carried ?? "");

/** A field of a form: "hours <time>?" is one that `time` fills, and that has been right without it. */
const fieldOf = (entry: string): { name: string; by?: string; mayBeEmpty: boolean } => {
  const [, name, by, off] = /^(.*?)(?: <([^<>]*)>)?(\?)?$/s.exec(entry)!;
  return { name: name!, ...(by ? { by } : {}), mayBeEmpty: off === "?" };
};
const fieldsOf = (form: string): string[] => (form.split(" | ")[1] ?? "").split(", ").filter(Boolean);
type Given = Record<string, string | number | boolean>;
const isGiven = (by: string | undefined, given: Given): boolean => by !== undefined && String(given[by] ?? "").trim() !== "";

/**
 * What the site got before and would not get now. Null when nothing of it is missing. More than before is no fault. A field
 * that has been right without its value may be empty when none was given for it, and not when one was.
 */
export function lacks(now: string, before: string, given: Given = {}): string | null {
  const [a, b] = [now, before].map((s) => s.split(" | ")[0]);
  if (a !== b) return `it goes to ${a}, and it went to ${b}`;
  const has = new Set(fieldsOf(now).map((k) => fieldOf(k).name));
  const gone = fieldsOf(before).map(fieldOf).filter((k) => !has.has(k.name) && (!k.mayBeEmpty || isGiven(k.by, given))).map((k) => k.name);
  return gone.length > 0 ? `${gone.join(", ")} ${gone.length === 1 ? "is" : "are"} empty or missing` : null;
}

const MOST_FORMS = 5;
/**
 * The forms that the site has accepted, with this one. In another record other things are empty. What was empty in one that
 * somebody has looked at may be empty in every other, so what stays is what was in all of them, and what is only empty when
 * nothing was given for it.
 */
export function withForm(known: string[] = [], form?: string, given: Given = {}): string[] {
  if (!form || known.some((one) => lacks(form, one, given) === null)) return known;
  const place = form.split(" | ")[0]!;
  const same = known.find((one) => one.split(" | ")[0] === place);
  if (!same) return [...known, form].slice(-MOST_FORMS);
  const now = new Set(fieldsOf(form).map((k) => fieldOf(k).name));
  const stay = fieldsOf(same).flatMap((entry) => {
    const { name, by } = fieldOf(entry);
    return now.has(name) ? [entry] : by && !isGiven(by, given) ? [`${name} <${by}>?`] : [];
  });
  return known.map((one) => (one === same ? `${place} | ${stay.join(", ")}` : one));
}

/** Where something went, without the values of this job: `POST /orders/#/approve`. */
export const placeOf = (carried: string, given: Record<string, string | number | boolean> = {}): string => shapeOf(carried, given).split(" | ")[0]!;
const partsOf = (place: string): string[] => place.split(/[ /]/);
const fits = (known: string, now: string): boolean => {
  const [a, b] = [partsOf(known), partsOf(now)];
  return a.length === b.length && a.every((part, i) => part === "#" || part === b[i]);
};
/** What the job has sent when it was right, and has not sent now. */
export function notYetSent(known: string[], now: string[]): string[] {
  const rest = [...now];
  return known.filter((k) => {
    const at = rest.findIndex((n) => fits(k, n));
    if (at >= 0) rest.splice(at, 1);
    return at < 0;
  });
}
/**
 * What a job sends is learnt from the jobs that were right. A part of an address that is another one for another record
 * is a value. What did not leave although the site shows that the job is done does not belong to it, such as a counter.
 */
export function learnt(known: string[] | undefined, now: string[]): string[] {
  if (!known) return now;
  const missing = notYetSent(known, now);
  if (missing.length === 0) return known;
  const isSameJob = known.length === now.length && known.every((k, i) => partsOf(k).length === partsOf(now[i]!).length && partsOf(k)[0] === partsOf(now[i]!)[0]);
  if (isSameJob) return known.map((k, i) => [k.split(" ")[0], partsOf(k).slice(1).map((part, j) => (part === partsOf(now[i]!)[j + 1] ? part : "#")).join("/")].join(" "));
  return known.filter((k) => !missing.includes(k));
}

/** Whether whose wants to see the request that is about to leave, and not the control that is about to be pressed. */
export const readsTheRequest = (whose: string | undefined): boolean => /export\s+default\s+async\s+(?:function[^(]*)?\(\s*\{[^}]*\brequest\b/.test(whose ?? "");

/** Whether the code says itself when it changes something. */
export const saysWhenItSends = (code: string): boolean => /export\s+default\s+async\s+(?:function[^(]*)?\(\s*\{[^}]*\bsend\b/.test(code);

export interface RecordWatch {
  beforeStep: (step: BoxStep) => Promise<void>;
  afterStep: (step: BoxStep) => Promise<void>;
  /** A script in the page can press and send. One that only waits for something does neither. */
  beforeScript: (page: Page, onlyWaits?: boolean) => Promise<void>;
  beforeLeaving: (page: Page) => Promise<void>;
  /** A request of the code itself is about to leave. */
  beforeAsking: (r: Asking, page: Page) => Promise<(status: number, text: string) => void>;
  onSend: (when: "begin" | "end", page: Page) => Promise<void>;
  watch: (context: BrowserContext) => Promise<void>;
  /** Why the run was stopped, also when the code has caught the error. */
  stopped: () => WrongRecord | null;
  /** In a rehearsal: it came to the moment of sending with the right record. */
  rehearsed: () => boolean;
  /** What the first request of the job looks like without its values, read from the whole of it. */
  form: () => string | undefined;
  /** Nothing was sent because the page had nothing to send. From now on it is only looked at. */
  letGo: () => void;
  /** Requests before the moment of sending that nobody had named. They were kept back. */
  heldBack: () => string[];
  /** How many requests that change something were let go. */
  sent: () => number;
  /** What the page sends inside send(), with everything that stands in it: in a rehearsal what it would have sent. */
  carried: () => string[];
  /** Where everything went that has left inside send(). */
  left: () => string[];
}

export interface RecordOptions {
  /** What was meant: for every entry of `record` its value. Empty when nothing is touched that exists. */
  meant: Record<string, string>;
  /** Asks the function that reads whose page and control, or whose request, this is. Nothing is said when it is about no record. */
  whose: (page: Page, pressed: ElementHandle | null, request?: Asking, isQuick?: boolean) => Promise<{ said: Record<string, unknown> | null } | { error: string }>;
  /** whose is asked about the request that is about to leave. */
  byRequest?: boolean;
  rehearse: boolean;
  /** Requests that change no record although they are sent like a change. */
  /** Whether somebody has said that a request of this name changes no record. */
  isNamed: (wish: string) => boolean;
  nameOf: (r: Request) => string;
  /** Is shown what is about to leave, once, and says why it may not. */
  beforeSending?: (carried: string, page: Page | null, form: string) => Promise<string | null>;
  /** Nothing has been pressed, typed or run yet: what leaves then is what the site does for everybody who opens it. */
  isUntouched?: () => boolean;
  /** Nobody can look afterwards whether it was done, so at least something has to have left. */
  mustSend?: boolean;
  /** This change is known to go out as a plain request or as a message on an open line, and is counted as such. */
  isPlain?: boolean;
  /** Says why a request may not leave because money is spent by it. */
  pays?: (url: string) => string | null;
  /** The values of this job. */
  given?: Record<string, string | number | boolean>;
  /** What the change of this job looks like, from when it was shown or done. */
  accepted?: string[];
  /** What this job has sent when it was right. It is done when all of that has left, however long the page takes. */
  sends?: string[];
}

/** How long a page may take to send something after a press while nobody knows yet what it sends, and how long what is known is waited for. In tenths of a second. */
const SENDS_WITHIN = 40;
const KNOWN_WITHIN = 150;
/** How long it is quiet when nothing more comes. */
const QUIET_MS = 1200;
/**
 * The next line of a sheet leaves as soon as the one before was answered and is drawn. A question how far it is leaves when
 * its time has come. Where it is known what comes, it is through when it has been quiet for longer than this.
 */
const AT_ONCE_MS = 400;
/** How long an answer is waited for where the job itself goes, and elsewhere, for some pages wait there for news. As long as that a page may only ask for things. */
const ANSWERED_WITHIN_MS = 60_000;
const ELSE_WITHIN_MS = 10_000;
type Told = Pick<Request, "method" | "url" | "postData" | "headers">;

/** Steps that write or look, and press nothing. A page may send something for them, and most do not. */
const ONLY_WRITES = /^(?:fill|clear|type|pressSequentially|hover|focus|blur|selectText|mouse\.(?:move|wheel)|keyboard\.(?:type|insertText))$/;

/** What a step works on: its element, what stands at the place of the mouse, or where the keyboard writes. Null when nobody can say. */
export async function workedOn({ page, locator, element, method, values }: BoxStep): Promise<ElementHandle | null> {
  if (element) return element;
  if (locator) return locator.elementHandle({ timeout: 10_000 });
  const [x, y] = (values ?? []).map(Number);
  if (/^mouse\.(?:dbl)?click$/.test(method) && Number.isFinite(x) && Number.isFinite(y)) return (await page.evaluateHandle(([a, b]) => document.elementFromPoint(a!, b!), [x!, y!]).catch(() => null))?.asElement() ?? null;
  if (method.startsWith("mouse.")) return null;
  return (await page.evaluateHandle(() => document.activeElement).catch(() => null))?.asElement() ?? null;
}

/** The code marks the moment itself, with `await send(() => save.click())`. */
export function watchRecord({ meant, whose, rehearse, isNamed, nameOf, beforeSending, byRequest, isUntouched, mustSend, isPlain, pays, given, sends, accepted }: RecordOptions): RecordWatch {
  let held: WrongRecord | null = null;
  let phase: "before" | "asking" | "sending" | "after" = "before";
  let count = 0;
  let isRehearsed = false;
  const back: string[] = [];
  const carried: string[] = [];
  let asked: Promise<string | null> | undefined;
  /** Something was pressed or run inside send(), and it is asked about as soon as it wants to leave. */
  let isUnderWay = false;
  let turn: Promise<unknown> = Promise.resolve();
  let own: BrowserContext | undefined;
  /** A request for a new page has no frame yet. */
  const pageOf = (r: Request): Page => { try { return r.frame().page(); } catch { return own!.pages()[0]!; } };
  /** Plain requests, opened pages and messages that have left after the press. Most only fetch something, and some sites change by them. */
  const plainly: string[] = [];
  /** What has left, by its place. What a page asks for all the time counts once. */
  const left: string[] = [];
  /**
   * After a press a page sends the job, and it goes on with its own business. That is no part of the job:
   * - what it also sends when nothing is pressed, such as what counts its visitors, by its whole form;
   * - what it sends without wanting to know whether it has arrived;
   * - what it says once more word for word after a while, although nothing was pressed since, such as the question how far it is.
   * What it sends by itself can be the job all the same where that is known to look so: some pages save by themselves what
   * their button saves as well.
   */
  const byItself = new Set<string>();
  const saidAt = new Map<string, number>();
  let pressedAt = 0;
  /** Of the whole request, for in a long one what is missing can stand far behind. */
  const formOf = (r: Told): string => shapeOf(carriedBy(r, Infinity), given);
  /** The form of the first request of the job. */
  let form: string | undefined;
  /** Every line of a sheet goes to the same place, and not every one has a note in it. */
  const isWhereJobGoes = (r: Told): boolean => { const at = placeOf(carriedBy(r), given); return (accepted?.length ? accepted : form ? [form] : [at]).some((known) => known.split(" | ")[0] === at); };
  /** What was sent and is not answered yet, with how long that is waited for, and when something has left or was answered for the last time. */
  const onTheWay = new Map<Request, number>();
  let movedAt = 0;
  /** When something has left that had not been said before. */
  let newsAt = 0;
  /** The longest rest that the page has taken before a line of the job, after one press. */
  let rest = 0;
  /** It leaves as soon as the one before has left or was answered, so it is what comes next. */
  const isNext = (): boolean => Date.now() - movedAt < AT_ONCE_MS;
  const isBeside = (r: Request): boolean => {
    if (saidAt.get(carriedBy(r, Infinity)) === pressedAt) return !(isNext() && isWhereJobGoes(r));
    return (byItself.has(formOf(r)) || r.resourceType() === "ping") && !accepted?.some((known) => lacks(formOf(r), known, given) === null);
  };
  const besides: string[] = [];
  let onlyThat: Told | undefined;
  const leftPlainly = (r: Told): void => void (left.includes(placeOf(carriedBy(r), given)) || left.push(placeOf(carriedBy(r), given)));
  /** How much had left when something was pressed for the last time. As long as nothing is known, what that press sends is waited for. */
  let atLastPress = 0;
  const leftSoFar = (): number => count - besides.length + (isPlain ? plainly.length : 0);
  const isLastPressSent = (): boolean => leftSoFar() > atLastPress;
  /** What has left when it was right, and has not now: whether as much, and whether something of its kind. A sheet can have more or fewer lines than the last one. */
  const isLess = (): boolean => notYetSent(sends ?? [], left).length > 0;
  const missing = (): string[] => (left.length >= (sends?.length ?? 0) ? [] : (sends ?? []).filter((known) => !left.some((n) => fits(known, n))));
  /** For how long nothing has happened that has to do with the job. */
  const quietFor = (): number => ([...onTheWay.values()].some((until) => Date.now() < until) ? 0 : Date.now() - movedAt);
  /**
   * Whether the page has sent all that it wants to send. Nobody can count that beforehand: a page can save line after line,
   * each when the one before was answered. So it is through when nothing is on its way and nothing new comes. What is known
   * of the job says how long that takes to tell.
   */
  const isThrough = (): boolean => {
    // A page that rests between two lines rests longer on a slow computer. A line that is missing is far worse than a wait.
    const isQuiet = (ms: number): boolean => quietFor() > Math.max(ms, 4 * rest);
    if (sends && !isLess()) return isQuiet(AT_ONCE_MS);
    return isLastPressSent() && missing().length === 0 && isQuiet(sends ? SENDS_WITHIN * 100 : QUIET_MS);
  };
  /** What has left as a change is sent, by its kind and its address. */
  const went = new Map<string, string>();
  /** The last thing done inside send() was a script, or was written into a field. Whose it is is asked when something wants to leave. */
  let doubt: { page: Page; pressed: ElementHandle | null } | null = null;
  const answering: Promise<unknown>[] = [];
  const isInside = (): boolean => phase === "sending" || (phase === "asking" && isUnderWay);
  /** What the site said to it is added, for whoever has to find out why nothing stands there. */
  const carry = (r: Told): ((status: number, text: string) => void) => {
    form ??= shapeOf(carriedBy(r, Infinity), given, true);
    if (carried.length >= 5) return () => {};
    const at = carried.push(carriedBy(r)) - 1;
    return (status, text) => void (carried[at] += `\nThe site answered ${status} ${text.replace(/\s+/g, " ").slice(0, 400)}`);
  };
  const who = Object.values(meant).map((n) => `"${n}"`).join(", ");
  const stop = (why: string): never => {
    held = new WrongRecord(why);
    throw held;
  };
  const keepBack = (wish: string): void => void (back.length < 20 && !back.includes(wish) && back.push(wish));

  /** Compares what whose has read with what was meant. False when what wants to leave is about no record. */
  const compare = async (page: Page, pressed: ElementHandle | null, request?: Asking): Promise<boolean> => {
    const place = request ? `${request.method} ${request.url}` : page.url();
    const answer = await whose(page, pressed, request);
    if ("error" in answer) return stop(`NOT_SENT: whose could not read which record ${place} ${request ? "is about" : "shows"}: ${answer.error}. Nothing was sent.`);
    const said = answer.said;
    if (!said) return request ? false : stop(`NOT_SENT: whose said nothing about the record that ${place} shows. Nothing was sent.`);
    const wrong = Object.keys(meant).filter((k) => !same(said[k], meant[k]));
    if (wrong.length > 0) stop(`NOT_SENT: ${place} ${request ? "is about" : "shows"} ${JSON.stringify(Object.fromEntries(Object.keys(meant).map((k) => [k, said[k] ?? null])))}, and ${JSON.stringify(meant)} was meant. Nothing was sent.`);
    return true;
  };
  /** Whatever comes after the first belongs to the same record. It may belong to none, such as a question "Are you sure?", but not to another one. */
  const compareOnceMore = async (page: Page, pressed: ElementHandle | null, request?: Asking): Promise<void> => {
    // Another control on a page that has changed: whose may look in vain for what stood beside the first one.
    const answer = await whose(page, pressed, request, !request);
    if ("error" in answer || !answer.said) return;
    const said = answer.said;
    const other = Object.keys(meant).filter((k) => said[k] !== undefined && said[k] !== null && !same(said[k], meant[k]));
    if (other.length > 0) stop(`WRONG_RECORD: the first part went to the right record, and the next would have gone to ${JSON.stringify(Object.fromEntries(other.map((k) => [k, said[k]])))}, while ${JSON.stringify(meant)} was meant. That one was not sent.`);
  };
  /**
   * In a rehearsal a plain request, or a message on an open line, is kept waiting for a moment. When the page then sends
   * something as a change is sent, that was it. When nothing else comes, this is what the press does, and it is shown.
   */
  const waiting: Told[] = [];
  let decided: Promise<void> | undefined;
  const wait = (r: Told, page: () => Page): Promise<void> => {
    // A page may ask for news all the time. The same question once more is nothing new.
    if (!waiting.some((w) => wishOf(w) === wishOf(r))) waiting.push(r);
    return (decided ??= (async () => {
      for (let n = -1; n !== waiting.length && !held; ) {
        n = waiting.length;
        await new Promise((k) => setTimeout(k, QUIET_MS));
      }
      if (held) return;
      if (phase === "asking") {
        // whose has to know one of them, or nobody can say which record is changed by it.
        for (const w of waiting) if (await askAbout(w, page()).catch(() => false)) break;
        if (held || phase === "asking") return;
      }
      isRehearsed = true;
      for (const w of waiting) carry(w);
      held = new WrongRecord("REHEARSED: everything was done up to the moment of sending, and nothing was sent.");
    })());
  };
  /** Right before the first thing that is done inside send(). */
  const ask = async (page: Page, pressed: () => Promise<ElementHandle | null>, how: "press" | "write" | "script" | "wait" | "leave" = "press"): Promise<void> => {
    if (held) throw held;
    if (how === "press" || how === "script") {
      atLastPress = leftSoFar();
      pressedAt = Date.now();
    }
    if (phase === "sending" && who && !byRequest && how !== "leave") {
      doubt = how === "press" ? null : { page, pressed: how === "write" ? await pressed().catch(() => null) : null };
      if (!doubt) await compareOnceMore(page, await pressed());
    }
    if (phase !== "asking") return;
    if (who && byRequest) return void (isUnderWay = true);
    if (who) await compare(page, await pressed());
    phase = "sending";
  };
  /** Right before the first request leaves. One after the other, for a page may send several at once. */
  const askAbout = (r: Told, page: Page): Promise<boolean> => {
    const mine = turn.then(async () => {
      if (held) return false;
      if (phase !== "asking") return true;
      const isAboutIt = await compare(page, null, { method: r.method(), url: r.url(), headers: r.headers(), body: r.postData() });
      if (isAboutIt) phase = "sending";
      return isAboutIt;
    });
    turn = mine.catch(() => {});
    return mine;
  };
  /** The same for what leaves after the first. */
  const askOnceMore = async (r: Told, page: Page): Promise<void> => {
    const mine = turn.then(() => compareOnceMore(page, null, { method: r.method(), url: r.url(), headers: r.headers(), body: r.postData() }));
    turn = mine.catch(() => {});
    await mine.catch(() => {});
  };
  const kindOf = (r: Told): string => `${r.method()} ${URL.canParse(r.url()) ? new URL(r.url()).pathname.replace(/\d+/g, "#") : r.url()}`;

  /** That it has answered is enough to go on: some write their answer for as long as they think. */
  const follow = (r: Request, until: number): void => {
    onTheWay.set(r, until);
    movedAt = Date.now();
    void r.response().then(() => {}, () => {}).finally(() => (onTheWay.delete(r), (movedAt = Date.now())));
  };
  /** What a page only asks for right after a part of the job, such as the new sum, can stand between that and the next part. */
  const followBetween = (r: Request): void => void (Date.now() < newsAt + ELSE_WITHIN_MS && follow(r, newsAt + ELSE_WITHIN_MS));
  /** What the site answers. */
  const hearFrom = (r: Request, comesNext: boolean): void => {
    const isPart = isWhereJobGoes(r);
    // The first of its kind may be the next part of the job as well.
    if (isPart || comesNext || left.filter((one) => one === placeOf(carriedBy(r), given)).length < 2) {
      newsAt = Date.now();
      if (isPart && movedAt > pressedAt) rest = Math.max(rest, newsAt - movedAt);
      follow(r, newsAt + (isPart ? ANSWERED_WITHIN_MS : ELSE_WITHIN_MS));
    }
    const answered = carry(r);
    answering.push(r.response().then(async (a) => a && answered(a.status(), await Promise.race([a.text().catch(() => ""), new Promise<string>((k) => setTimeout(() => k(""), 1000).unref())])), () => {}));
  };

  const onRoute = async (route: Route): Promise<void> => {
    const r = route.request();
    if (!/^https?:/.test(r.url())) return route.continue().catch(() => {});
    if (held) return holdBack(route);
    const isRead = /^(?:GET|HEAD|OPTIONS)$/.test(r.method());
    const wish = nameOf(r);
    // Before anybody is asked about it, for that takes a while.
    const comesNext = isNext();
    const isOwn = !isRead && isBeside(r);
    const isOpening = isRead && r.isNavigationRequest() && !isNamed(wish);
    const isPlainAsk = isRead && !r.isNavigationRequest() && /^(?:fetch|xhr)$/.test(r.resourceType()) && !isNamed(wish);
    if (isPlainAsk && isInside() && rehearse) {
      await wait(r, () => pageOf(r));
      return holdBack(route);
    }
    const no = !isRead && isInside() ? pays?.(r.url()) : null;
    if (no) {
      held ??= new WrongRecord(no);
      return holdBack(route);
    }
    // Where this change is known to go out as a plain request, such a request is asked about like any other.
    if (phase === "asking" && isUnderWay && (isRead ? isOpening || (isPlain && isPlainAsk) : !isNamed(wish))) {
      const isAboutIt = await askAbout(r, pageOf(r)).catch(() => false);
      if (!isAboutIt) {
        if (!held) keepBack(wish);
        return holdBack(route);
      }
    } else if (isPlain && (isOpening || isPlainAsk) && isInside() && who && byRequest && plainly.length > 0) {
      await askOnceMore(r, pageOf(r));
      if (held) return holdBack(route);
    }
    if ((isOpening || isPlainAsk) && isInside() && !rehearse) {
      plainly.push(wish);
      if (isPlain) {
        leftPlainly(r);
        hearFrom(r, comesNext);
      }
    }
    if (phase === "sending" && rehearse && isOwn) {
      onlyThat ??= r;
      return holdBack(route);
    }
    if (phase === "sending" && rehearse && (isRead ? isOpening : !isNamed(wish))) {
      // A rehearsal ends where the change would have left the page.
      isRehearsed = true;
      carry(r);
      held = new WrongRecord("REHEARSED: everything was done up to the moment of sending, and nothing was sent.");
      return holdBack(route);
    }
    if (!isRead && !isInside()) byItself.add(formOf(r));
    if (phase === "sending" && comesNext && !(isRead && isPlain) && (isRead || isOwn || isNamed(wish)) && /^(?:fetch|xhr)$/.test(r.resourceType())) followBetween(r);
    if (isRead || isNamed(wish)) return route.continue().catch(() => {});
    if (phase !== "sending" && isUntouched?.()) return route.continue().catch(() => {});
    if (phase === "sending" && beforeSending && count === besides.length && !isOwn) {
      asked ??= beforeSending(carriedBy(r), pageOf(r), shapeOf(carriedBy(r, Infinity), given, true)).catch(() => null);
      const no = await asked;
      if (no) {
        held ??= new WrongRecord(`NOT_SENT: ${no}. Nothing was sent.`);
        return holdBack(route);
      }
    }
    if ((phase === "sending" || phase === "after") && who && count > 0) {
      const first = went.get(kindOf(r));
      if (byRequest) await askOnceMore(r, pageOf(r));
      else if (doubt && first !== undefined && first !== r.url()) {
        const answer = await whose(doubt.page, doubt.pressed, undefined, true);
        const said = "error" in answer ? null : answer.said;
        if (!said || Object.keys(meant).some((k) => !same(said[k], meant[k]))) held ??= new WrongRecord(`WRONG_RECORD: the first part went to ${first}, and a script or a field wants to send the same to ${r.url()}, which whose does not know as the record that was meant. That one was not sent. Press with a locator, so that whose sees the control.`);
      }
      if (held) return holdBack(route);
    }
    if (phase === "sending" || phase === "after") {
      count++;
      if (!went.has(kindOf(r))) went.set(kindOf(r), r.url());
      if (phase === "sending") {
        if (isOwn) {
          besides.push(placeOf(carriedBy(r), given));
        } else {
          saidAt.set(carriedBy(r, Infinity), pressedAt);
          left.push(placeOf(carriedBy(r), given));
          hearFrom(r, comesNext);
        }
      }
      return route.continue().catch(() => {});
    }
    keepBack(wish);
    await holdBack(route);
  };

  return {
    stopped: () => held,
    rehearsed: () => isRehearsed,
    letGo: () => { held = null; phase = "after"; },
    heldBack: () => back,
    sent: () => count || (isPlain ? plainly.length : 0),
    carried: () => carried,
    form: () => form,
    left: () => left,
    watch: async (context) => {
      own = context;
      await context.route("**/*", (route) => void onRoute(route));
      // A page may keep a line open and send its changes on it.
      const told = (url: string, message: string | Buffer): Told => ({ method: () => "WEBSOCKET", url: () => url, postData: () => (typeof message === "string" ? message : message.toString("latin1")), headers: () => ({}) });
      if (rehearse || isPlain) {
        await context.routeWebSocket(/.*/, (line) => {
          const site = line.connectToServer();
          const leave = async (m: Told, message: string | Buffer): Promise<void> => {
            if (phase === "asking" && !(await askAbout(m, own!.pages()[0]!).catch(() => false))) return void (held || keepBack(wishOf(m)));
            if (who && byRequest && plainly.length > 0) await askOnceMore(m, own!.pages()[0]!);
            if (held) return;
            plainly.push(wishOf(m));
            leftPlainly(m);
            carry(m);
            site.send(message);
          };
          line.onMessage((message) => {
            const m = told(line.url(), message);
            if (!isInside() || isNamed(wishOf(m))) return void (held || site.send(message));
            void (rehearse ? wait(m, () => own!.pages()[0]!) : leave(m, message));
          });
        });
      } else {
        const listen = (p: Page): void => void p.on("websocket", (line) => void line.on("framesent", ({ payload }) => {
          const m = told(line.url(), payload);
          if (!isInside() || isNamed(wishOf(m))) return;
          plainly.push(wishOf(m));
        }));
        context.pages().forEach(listen);
        context.on("page", listen);
      }
    },
    onSend: async (when, page) => {
      if (held) throw held;
      if (when === "begin") {
        if (phase !== "before") stop("NOT_SENT: send() is called once. Put everything that changes the record into the one call.");
        // Pressed before the page has arrived, a button does something else than it will do.
        await page.waitForLoadState("load", { timeout: 10_000 }).catch(() => {});
        phase = "asking";
        return;
      }
      // What was pressed may take a moment to send something. Until it has been asked about, nothing is let go.
      for (let i = 0; phase === "asking" && isUnderWay && !held && i < 40; i++) await new Promise((r) => setTimeout(r, 100));
      if (held) throw held;
      // Code that looks first may have found nothing left to do. Whether it stands there is said by check.
      if (phase === "asking" && !rehearse && !isUnderWay) return void (phase = "after");
      if (phase === "asking" && isUnderWay) stop(`${plainly.length > 0 && back.length === 0 ? `NOT_SURE: what stands inside send() was done, and only plain requests left (${[...new Set(plainly)].slice(0, 5).join(", ")}).` : "NOTHING_SENT: what stands inside send() was done, and no request left that whose could say anything about."} When the page changes the record in another way than by a request, press the button and let whose read the page: ({ page, pressed }).`);
      if (phase === "asking") stop("NOTHING_SENT: nothing was pressed inside send(). Put the press that changes the record inside it.");
      for (let i = 0; rehearse && !isRehearsed && !held && i < SENDS_WITHIN; i++) await new Promise((r) => setTimeout(r, 100));
      if (rehearse && !isRehearsed && !held && onlyThat) {
        isRehearsed = true;
        carry(onlyThat);
        held = new WrongRecord("REHEARSED: everything was done up to the moment of sending, and nothing was sent.");
      }
      if (isRehearsed) throw held!;
      if (held) throw held;
      if (rehearse) stop("NOTHING_SENT: what stands inside send() was done, and the page sent nothing. Put the press that changes the record inside send(), and nothing after it.");
      // Whoever goes on now may leave the page, and what has not left by then never does.
      const since = Date.now();
      const within = (sends ? KNOWN_WITHIN : SENDS_WITHIN) * 100;
      while (!isThrough() && !held && Math.min(quietFor(), Date.now() - since) < within) await new Promise((r) => setTimeout(r, 100));
      if (held) throw held;
      if (mustSend && count === besides.length && !(isPlain && plainly.length > 0)) stop(`NOTHING_SENT: what stands inside send() was done, and the page sent nothing${count > 0 ? " but what it also sends when nothing is pressed" : ""}.`);
      // Where the site shows it, that decides. Here nobody can look, and less than always is not done. As much under other addresses is another record.
      if (mustSend && sends && (missing().length > 0 || (isLess() && !isLastPressSent()))) stop(`NOT_ALL_SENT: this job sends ${sends.join(", ")}, and now only ${left.join(", ")} has left.`);
      // That the job was answered is known by now. This is for the words of the answer, and no other one is waited for.
      await Promise.race([Promise.all(answering), new Promise((r) => setTimeout(r, 1500).unref())]);
      if (held) throw held;
      phase = "after";
    },
    beforeStep: async (step) => ask(step.page, () => workedOn(step), ONLY_WRITES.test(step.method) ? "write" : "press"),
    beforeScript: async (page, onlyWaits) => ask(page, async () => null, onlyWaits ? "wait" : "script"),
    beforeLeaving: async (page) => ask(page, async () => null, "leave"),
    beforeAsking: async (r, page) => {
      if (held) throw held;
      const told: Told = { method: () => r.method, url: () => r.url, postData: () => r.body, headers: () => r.headers };
      const wish = wishOf(told);
      if (isNamed(wish)) return () => {};
      if (phase === "before") {
        keepBack(wish);
        throw new Error(`KEPT_BACK: ${wish} is sent like a change and goes out before send(). When it changes no record, name it in reads. Otherwise it belongs into send().`);
      }
      const no = pays?.(r.url);
      if (no) stop(no);
      if (phase === "after") throw new Error(`KEPT_BACK: ${wish} comes after send(). Everything that is sent belongs into the one send().`);
      if (phase === "asking") {
        if (!who) phase = "sending";
        else if (!byRequest) stop(`NOT_SENT: the code sends ${wish} itself, so nothing is pressed and whose has to read the request: export default async function ({ request, page, fetch }) { ... }. Nothing was sent.`);
        else if (!(await askAbout(told, page))) stop(`NOT_SENT: whose said that ${wish} is about no record, and it is what the code sends. Nothing was sent.`);
      }
      // What comes after the first is asked about as well. It may belong to no record, such as a file on its way, but not to another one.
      else if (who && byRequest && !rehearse) await compare(page, null, { method: r.method, url: r.url, headers: r.headers, body: r.body });
      if (rehearse) {
        isRehearsed = true;
        carry(told);
        held = new WrongRecord("REHEARSED: everything was done up to the moment of sending, and nothing was sent.");
        throw held;
      }
      if (beforeSending && count === 0) {
        const no = await (asked ??= beforeSending(carriedBy(told), page, shapeOf(carriedBy(told, Infinity), given, true)).catch(() => null));
        if (no) stop(`NOT_SENT: ${no}. Nothing was sent.`);
      }
      count++;
      if (!went.has(kindOf(told))) went.set(kindOf(told), told.url());
      left.push(placeOf(carriedBy(told), given));
      return carry(told);
    },
    afterStep: async () => {
      if (held) throw held;
    },
  };
}
