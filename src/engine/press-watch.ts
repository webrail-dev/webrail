import type { Dialog, Frame, Page, Request, Response, WebSocket } from "playwright";
import { markOfHost, sameLine } from "../compiler/judging.js";
import { isSameSiteHost } from "./public-suffix.js";
import { isStateChangingGetUrl, isStrictReadOnlyLookupPost } from "./safety-policy.js";

/** What a page shows, line by line. */
export interface ShownLines {
  /** Headings, notices and dialogs come first. */
  main: string[];
  /** The head and the menus of the page. */
  side: string[];
  /** Lines that stand only in the cards of other things, such as products that are recommended beside a cart. */
  aside?: string[];
  /** Lines of the menus and the foot of another page that the press led to. They belong to the site and not to what was done. */
  frame?: string[];
  /** The kinds of boxes around a line in each place where it stands, when all of them have a name of their own, such as "cart-size". */
  spots?: Record<string, string[]>;
  /** The kinds of boxes around the small card with a link and a picture that a line stands in, if it is about another thing. */
  cards?: Record<string, string>;
  /** What each box says that is laid over the page. */
  boxes?: string[];
  /** What the page was about before the press, and the lines that say that name now. */
  heading?: string;
  named?: string[];
  /** What the page said before the press. */
  stood?: string[];
  /** How the site answered what may have changed something, where it was no plain yes. */
  facts?: string[];
  /** What was sent to the site itself that may have changed something. */
  sends?: string[];
  /** Other hosts that took a change and said that it was fine, or that the press led to. */
  hosts?: string[];
  /** What nobody can know, such as the end of a page that is too long to read. It is asked about each time. */
  unsure?: string[];
}

/** A request that the page made after something was pressed. */
export interface SentRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  status?: number;
  answerType?: string;
  /** The body of the answer, after redirects, and where it came from. */
  answer?: string;
  answeredBy?: string;
}

/** What came of the last press. */
export interface PressResult {
  news: ShownLines;
  sent: SentRequest[];
  /** What another page said that was opened to see it. */
  elsewhere?: ShownLines;
  /** Everything that may have changed something, to whatever host it went. */
  changes: Array<Pick<SentRequest, "method" | "url">>;
  /** Everything that was asked of any site, in this order. */
  asked: Array<Pick<SentRequest, "method" | "url">>;
  /** The page as it was before the press. */
  before: { url: string; html: string };
  /** The press led to another page. Then its menus are new too, and say nothing. */
  hasMoved: boolean;
  /** Something was pressed before that asked the site for something, or a box was answered. */
  hasEarlier?: boolean;
  /** The page as the site sent it, when everything that stands with the button was in it. */
  sentPage?: SentPage;
}
export interface SentPage {
  html: string;
  /** The page asked its site for something by itself, so the site can know from that which page is open. */
  hasAsked: boolean;
}

/** How long a page is watched after a press before it is believed to have sent everything. */
export const WATCH_MS = 4_000;
const MAX_HTML = 1_800_000;
const MAX_ANSWER = 300_000;
const MAX_REQUESTS = 30;
const PASSIVE = new Set(["image", "font", "stylesheet", "media", "script", "manifest", "texttrack"]);
/** What every browser sends by itself. The other headers are the page's own. */
const USUAL_HEADERS = /^(?::|sec-|accept|user-agent$|referer$|origin$|cookie$|host$|connection$|content-length$|cache-control$|pragma$|upgrade-insecure-requests$|priority$|dnt$|te$|if-)/i;

/** A line in one place of the page, and how often it stands there. */
interface Entry {
  line: string;
  at: string;
  n: number;
  isLoud: boolean;
  isSide: boolean;
  isAside: boolean;
  isFrame: boolean;
  isNamed: boolean;
  /** One of the boxes around it has a name of its own. */
  isSpot: boolean;
  /** The kinds of boxes around the card that it stands in. */
  card?: string;
}
/** A line that is new, with every place where it was seen. */
type Seen = Omit<Entry, "line" | "n"> & { places: string[] };
const merged = (known: Seen | undefined, { line: _line, n: _n, ...e }: Entry): Seen =>
  // Where it was more than one thing, it is the one that counts more.
  known
    ? { ...known, places: [...new Set([...known.places, e.at])].slice(0, 8), isSpot: known.isSpot && e.isSpot, isLoud: known.isLoud || e.isLoud, isSide: known.isSide && e.isSide, isAside: known.isAside && e.isAside, isFrame: known.isFrame && e.isFrame, isNamed: known.isNamed || e.isNamed, card: known.card === e.card ? e.card : undefined }
    : { ...e, places: [e.at] };

interface Shown {
  entries: Entry[];
  boxes: string[];
  heading: string;
  isCut: boolean;
  /** What the page calls itself, its pictures and what can be chosen on it. */
  names: string[];
}

/** Also gives the heading of the page, and notes every line that names the same thing as `heading` or as that. */
async function readFrame(page: Page | Frame, heading?: string): Promise<Shown> {
  return page.evaluate((given) => {
    const plain = (text: string) => text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
    // Where no first heading says it, it is the heading that the title of the window begins with.
    const title = plain(document.title);
    const heads = [...document.querySelectorAll<HTMLElement>("h1, h2")].filter((h) => h.checkVisibility()).map((h) => ({ is: h.tagName, text: plain(h.innerText) })).filter((h) => h.text.length >= 2);
    const heading = given ?? (heads.find((h) => h.is === "H1") ?? heads.find((h) => title.startsWith(h.text)))?.text ?? "";
    const isNamed = (line: string) => {
      const text = plain(line);
      const words = text.split(" ").length;
      // Often it is there without its maker, or without what comes after a dash.
      return text.length >= 4 && (text === heading || (heading.startsWith(`${text} `) && words >= 2) || (words >= 3 && ` ${heading} `.includes(` ${text} `)));
    };
    // A drawing has text as well, and says it in another way.
    const textIn = (el: Element): string => (el as HTMLElement).innerText ?? el.textContent ?? "";
    /** One of several cards side by side, each with its own link and its own picture or price, and not about this page. */
    const isCard = (el: Element) => Boolean(el.querySelector("a[href]")) && (el.querySelector("img, picture, svg") !== null || /[$€£¥₩]\s?\d|\d\s?(?:€|\uC6D0|\u5186|kr|zł)/.test(textIn(el)));
    const headWords = [...new Set(heading.split(" "))].filter((w) => w.length > 2);
    /** The card of the thing that the page is about, also when it is called a little differently there. */
    const isOurs = (el: Element) => {
      if (el.querySelector("h1") || textIn(el).split("\n").some(isNamed)) return true;
      if (headWords.length === 0) return false;
      const words = new Set(plain(textIn(el)).split(" "));
      const share = headWords.filter((w) => words.has(w)).length / headWords.length;
      // What can still be changed is in the cart.
      return share === 1 || (share >= 0.6 && el.querySelector("input:not([type=hidden]), select, textarea") !== null);
    };
    const inline = new Map<Element, boolean>();
    const isInline = (el: Element) => {
      if (!inline.has(el)) inline.set(el, /^(?:inline|contents)$/.test(getComputedStyle(el).display));
      return inline.get(el)!;
    };
    const blocks = new Map<Element, boolean>();
    const hasBlocks = (el: Element) => {
      if (!blocks.has(el)) blocks.set(el, [...el.children].some((child) => !isInline(child) && textIn(child).trim()));
      return blocks.get(el)!;
    };
    const kind = (e: Element) => `${e.tagName} ${e.classList[0] ?? ""}`;
    const cards = new Map<Element, Element[] | null>();
    /** The card that something stands in, and the others beside it. */
    const cardOf = (from: Element): { card: Element; others: Element[] } | null => {
      for (let el: Element | null = from, up = 0; el && el !== document.body && up < 12; el = el.parentElement, up++) {
        let others = cards.get(el);
        if (others === undefined) {
          // Cards of one list are made alike and are small. Whole parts of a page that stand side by side are neither.
          const among = el.parentElement ? [...el.parentElement.children].filter((e) => kind(e) === kind(el!) && textIn(e).length <= 600) : [];
          others = among.length >= 3 && among.includes(el) && isCard(el) && among.filter(isCard).length >= 3 && !isOurs(el) ? among.filter((e) => e !== el).slice(0, 12) : null;
          cards.set(el, others);
        }
        if (others) return { card: el, others };
      }
      return null;
    };
    const lone = new Map<Element, Element | null>();
    /** A small card with a link and a picture that is about another thing, also when it stands there alone or with one more. */
    const loneCardOf = (own: Element): Element | null => {
      if (!own.parentElement || own.closest("h1, [role=alert], [role=status]")) return null;
      if (!lone.has(own)) {
        let card: Element | null = null;
        for (let el: Element | null = own, up = 0; el && el !== document.body && !card && up < 8 && textIn(el).length <= 600 && !isOurs(el); el = el.parentElement, up++) if (el.querySelector("a[href]") && el.querySelector("img, picture")) card = el;
        lone.set(own, card);
      }
      return lone.get(own)!;
    };
    const shapeOf = (el: Element | null) => (el && el.checkVisibility() ? plain(textIn(el)).replace(/\d+/g, "#") : "");
    /**
     * Whether a line of a card is only about that card. What none of the others has in the same place, or what differs
     * where all others say the same, was put there for a reason, such as "could not be added".
     */
    const isAboutCard = (own: Element): boolean => {
      const at = cardOf(own);
      if (!at) return false;
      const path: Array<[string, number]> = [];
      for (let e = own; e !== at.card; e = e.parentElement!) path.unshift([kind(e), [...e.parentElement!.children].filter((o) => kind(o) === kind(e)).indexOf(e)]);
      const shapes = at.others.map((other) => shapeOf(path.reduce<Element | null>((e, [k, i]) => (e && [...e.children].filter((o) => kind(o) === k)[i]) ?? null, other))).filter(Boolean);
      return shapes.length >= 2 && (new Set(shapes).size > 1 || shapes[0] === shapeOf(own));
    };
    const nameOf = (el: Element) => [el.tagName.toLowerCase(), el.id, ...[...el.classList].slice(0, 3)].filter(Boolean).join(".").replace(/\d+/g, "#").slice(0, 80);
    const fixed = new Map<Element, boolean>();
    const isLaid = (el: Element | null): boolean => {
      if (!el || el === document.body) return false;
      if (!fixed.has(el)) fixed.set(el, getComputedStyle(el).position === "fixed" || isLaid(el.parentElement));
      return fixed.get(el)!;
    };
    const seen = new Set<Element>();
    // Parts of a page can be components with a tree of their own.
    const texts: Node[] = [];
    let isCut = false;
    const gather = (root: Node): void => {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (texts.length >= 30_000) return void (isCut = true);
        if (node.nodeType === Node.TEXT_NODE) {
          if (node.nodeValue?.trim()) texts.push(node);
        } else if ((node as Element).shadowRoot) gather((node as Element).shadowRoot!);
      }
    };
    gather(document.body);
    const entries = new Map<string, Entry>();
    for (const node of texts) {
      if (!node.parentElement || node.parentElement.closest("script, style, noscript, template, select, textarea")) continue;
      let own = node.parentElement;
      while (own.parentElement && own.parentElement !== document.body && isInline(own)) {
        // A block that holds other blocks has only its own words here.
        if (!isInline(own.parentElement) && (hasBlocks(own.parentElement) || textIn(own.parentElement).length > 300)) break;
        own = own.parentElement;
      }
      if (seen.has(own)) continue;
      seen.add(own);
      if (!own.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue;
      const isSide = Boolean(own.closest("nav, aside, footer, [role=navigation], [role=contentinfo]") ?? (own.closest("main, article") ? null : own.closest("header, [role=banner]")));
      const isLoud = own.closest("h1, h2, h3, [role=alert], [role=status], [role=dialog], [role=alertdialog], [aria-live], dialog") !== null;
      const isAside = isAboutCard(own);
      const isFrame =
        (own.closest("nav, [role=navigation], [role=contentinfo]") !== null || own.closest("footer")?.closest("main, article, section, [role=dialog], dialog") === null) &&
        // A notice is a notice, wherever it stands.
        !own.closest("[role=alert], [role=status], [role=dialog], [role=alertdialog], [aria-live], dialog") &&
        !isLaid(own);
      const boxesAround = (el: Element) => [el, el.parentElement, el.parentElement?.parentElement].filter((e): e is HTMLElement => Boolean(e) && e !== document.body && e !== document.documentElement).map(nameOf).join("<");
      const at = boxesAround(own);
      const lonely = isAside ? null : loneCardOf(own);
      const card = lonely ? boxesAround(lonely) : undefined;
      // A long text is taken sentence by sentence, so that no refusal is lost in it.
      const parts = textIn(own).split("\n").flatMap((part) => (part.length > 200 ? part.split(/(?<=[.!?。])\s+/) : [part])).flatMap((part) => (part.length > 400 ? (part.match(/[^]{1,400}/g) ?? []) : [part]));
      for (const part of parts) {
        const line = part.replace(/\s+/g, " ").trim();
        if (line.length < 2 && !/[\p{So}\p{Lo}]/u.test(line)) continue;
        const key = `${line}\n${at}\n${isAside}`;
        const known = entries.get(key);
        if (known) known.n++;
        else if (entries.size >= 8_000) isCut = true;
        else entries.set(key, { line, at, n: 1, isLoud, isSide, isAside, isFrame, isNamed: isNamed(line), isSpot: at.includes("."), ...(card?.includes(".") ? { card } : {}) });
      }
    }
    const laid = [...document.querySelectorAll<HTMLElement>("[role=dialog], [role=alertdialog], [aria-modal=true], dialog, body > *, body > * > *")].filter((e) => {
      const box = e.getBoundingClientRect();
      return box.width * box.height > innerWidth * innerHeight * 0.1 && (e.matches("[role=dialog], [role=alertdialog], [aria-modal=true], dialog") || getComputedStyle(e).position === "fixed") && e.checkVisibility();
    });
    const boxes = laid.slice(0, 10).map((e) => textIn(e).replace(/[^\S\n]+/g, " ").trim().slice(0, 100_000)).filter(Boolean);
    const names = [document.title, ...[...document.querySelectorAll("img[alt], option, [role=radio], [role=option], label")].slice(0, 2_000).map((e) => e.getAttribute("alt") ?? e.getAttribute("aria-label") ?? e.textContent ?? "")];
    return { entries: [...entries.values()], boxes, heading, isCut, names: [...new Set(names.map((n) => n.replace(/\s+/g, " ").trim()))].filter((n) => n.length >= 3 && n.length <= 200).slice(0, 300) };
  }, heading);
}

/** The page with what stands in frames of the same site, as some shops show their notices. */
async function readShown(page: Page, heading?: string): Promise<Shown> {
  const shown = await readFrame(page, heading);
  const host = URL.canParse(page.url()) ? new URL(page.url()).hostname : "";
  const frames = page.frames().filter((f) => f.parentFrame() === page.mainFrame() && URL.canParse(f.url()) && isSameSiteHost(new URL(f.url()).hostname, host));
  for (const frame of frames.slice(0, 4)) {
    const isSeen = await frame.frameElement().then((el) => el.boundingBox()).then((box) => (box?.width ?? 0) > 20 && (box?.height ?? 0) > 20, () => false);
    const more = isSeen ? await readFrame(frame, shown.heading).catch(() => null) : null;
    if (!more) continue;
    shown.entries.push(...more.entries.map((e) => ({ ...e, at: `frame ${e.at}`, isSide: false, isFrame: false })));
    shown.isCut ||= more.isCut;
  }
  return shown;
}

/** How often each line stands on a page, by its place and in all. */
function countsOf(entries: Entry[]): { here: Map<string, number>; all: Map<string, number> } {
  const [here, all] = [new Map<string, number>(), new Map<string, number>()];
  for (const e of entries) {
    const line = sameLine(e.line);
    here.set(`${line}\n${e.at}`, (here.get(`${line}\n${e.at}`) ?? 0) + e.n);
    all.set(line, (all.get(line) ?? 0) + e.n);
  }
  return { here, all };
}

/**
 * What stands on a page now and did not before: other words, the same words in another place, or once more. On another
 * page only what stands in the same place is the same, such as its menus.
 */
function newOn(now: Entry[], old: Entry[], isOtherPage: boolean): Entry[] {
  const [counts, before] = [countsOf(now), countsOf(old)];
  return now.filter((e) => {
    const line = sameLine(e.line);
    const at = `${line}\n${e.at}`;
    if ((counts.here.get(at) ?? 0) > (before.here.get(at) ?? 0)) return true;
    return !isOtherPage && (counts.all.get(line) ?? 0) > (before.all.get(line) ?? 0);
  });
}

const TOO_LONG = "The page is longer than what can be read, so what stands at its end is not known.";
const NO_BEFORE = "The page that shows whether it was done could not be read before the press, so nobody knows what is new on it.";

/** Services that count visits for a site. What is sent there changes nothing for the person. */
export const COUNTER_HOST_RE =
  /(?:^|\.)(?:google-analytics\.com|analytics\.google\.com|googletagmanager\.com|doubleclick\.net|segment\.(?:io|com)|sentry\.io|datadoghq\.(?:com|eu)|hotjar\.(?:com|io)|clarity\.ms|amplitude\.com|mixpanel\.com|fullstory\.com|nr-data\.net)$/i;

/**
 * True when a request may change something, for whatever host it is. Only what is known to count or to look something up
 * is left out: a change that is missed would be left out the next time, and one too many only makes it slower.
 */
export function mayBeChange(req: Pick<Request, "method" | "url" | "resourceType" | "postData">): boolean {
  const type = req.resourceType();
  if (/^(?:OPTIONS|HEAD)$/.test(req.method()) || type === "ping" || !URL.canParse(req.url())) return false;
  const url = new URL(req.url());
  if (!/^https?:$/.test(url.protocol) || COUNTER_HOST_RE.test(url.hostname)) return false;
  if (req.method() === "GET") return (type === "document" || type === "fetch" || type === "xhr") && isStateChangingGetUrl(req.url());
  return !isStrictReadOnlyLookupPost({ method: req.method(), url: req.url(), bodyTemplate: req.postData() ?? undefined });
}

const firstOf = (req: Request): Request => {
  let first = req;
  while (first.redirectedFrom()) first = first.redirectedFrom()!;
  return first;
};
const lastOf = (req: Request): Request => {
  let last = req;
  while (last.redirectedTo()) last = last.redirectedTo()!;
  return last;
};
const unanswered = (name: string) => `The site has not answered ${name} yet.`;

/** An address without what is another one each time. */
const nameOfRequest = (req: Pick<Request, "method" | "url">, site: string): string => {
  const url = new URL(req.url());
  const path = url.pathname.split("/").map((part) => (/^\d+$/.test(part) || (part.length >= 6 && /\d/.test(part) && /[a-z]/i.test(part)) ? "#" : part)).join("/");
  return `${req.method()} ${isSameSiteHost(url.hostname, site) ? "" : url.hostname}${path}`.slice(0, 160);
};

/** When something was last sent over the sockets of a page. They are often opened long before the press. */
const socketsOf = new WeakMap<Page, { sentAt: number }>();
export function followSockets(page: Page): void {
  if (socketsOf.has(page) || typeof page.on !== "function") return;
  const state = { sentAt: 0 };
  socketsOf.set(page, state);
  page.on("websocket", (socket: WebSocket) => void socket.on("framesent", () => void (state.sentAt = Date.now())));
}

/** Watches what a press does: what the page shows then that it did not show before, and what it sends. */
export class PressWatch {
  private readonly requests: Request[] = [];
  private readonly changing: Request[] = [];
  private readonly asked: PressResult["asked"] = [];
  private readonly answers = new Map<Request, Promise<string | undefined>>();
  private readonly statuses = new Map<Request, number>();
  /** Answers with data. What only counts visits is answered with nothing or with a picture. */
  private readonly withData = new Set<Request>();
  private readonly said = new Set<string>();
  private readonly settled = new Set<Request>();
  /** Every new line that was seen, and in what kind of place each time. */
  private readonly lines = new Map<string, Seen>();
  /** When each of them was seen last. */
  private readonly seenAt = new Map<string, number>();
  private readonly boxes = new Set<string>();
  private isCut = false;
  private isStopped = false;
  private hasMoved = false;
  private readonly startedAt = Date.now();
  /** When the last of the changes was answered, and when the first one that went to the site itself was. */
  answeredAt = 0;
  private firstAnsweredAt = 0;

  private constructor(
    private readonly page: Page,
    private readonly old: Shown,
    private readonly before: PressResult["before"],
    /** Marks of other hosts that do something for this site. */
    private readonly helpers: ReadonlySet<string>,
  ) {
    this.isCut = old.isCut;
    page.on("request", this.onRequest);
    page.on("response", this.onResponse);
    page.on("requestfinished", this.onFinished);
    page.on("requestfailed", this.onFailed);
    page.on("dialog", this.onDialog);
    page.on("framenavigated", this.onMoved);
    void this.keepLooking().catch(() => {});
  }

  /** Call it right before the press. Null when the page cannot be read. */
  static async start(page: Page, helpers: readonly string[] = []): Promise<PressWatch | null> {
    try {
      const [shown, html] = [await readShown(page), await page.content()];
      return new PressWatch(page, shown, { url: page.url(), html: html.slice(0, MAX_HTML) }, new Set(helpers));
    } catch {
      return null;
    }
  }

  private get site(): string {
    return new URL(this.before.url).hostname;
  }

  private readonly onRequest = (req: Request): void => {
    if (!URL.canParse(req.url())) return;
    // What another page asks for that is only looked at has nothing to do with the press.
    if (!this.isStopped && !req.redirectedFrom() && mayBeChange(req) && this.changing.length < 200) this.changing.push(req);
    if (PASSIVE.has(req.resourceType())) return;
    const { hostname } = new URL(req.url());
    if (!this.isStopped && !req.redirectedFrom() && /^(?:document|fetch|xhr)$/.test(req.resourceType()) && !COUNTER_HOST_RE.test(hostname) && this.asked.length < 200) this.asked.push({ method: req.method(), url: req.url() });
    if (this.requests.length < MAX_REQUESTS && isSameSiteHost(hostname, this.site)) this.requests.push(req);
  };

  private readonly onResponse = (res: Response): void => {
    this.statuses.set(res.request(), res.status());
    if (/json/i.test(res.headers()["content-type"] ?? "")) this.withData.add(res.request());
  };

  private noteEnd(req: Request): void {
    this.settled.add(req);
    if (this.isStopped || !this.changing.includes(firstOf(req)) || req.redirectedTo()) return;
    this.answeredAt = Date.now();
    if (!this.firstAnsweredAt && firstOf(req) === this.changing.find((c) => isSameSiteHost(new URL(c.url()).hostname, this.site))) this.firstAnsweredAt = Date.now();
  }

  private readonly onFailed = (req: Request): void => this.noteEnd(req);

  private readonly onMoved = (frame: Frame): void => {
    if (frame === this.page.mainFrame()) this.hasMoved = true;
  };

  private readonly onFinished = (req: Request): void => {
    this.noteEnd(req);
    if (!this.requests.includes(req)) return;
    const read = req.response().then(async (res) => (res ? (await res.text()).slice(0, MAX_ANSWER) : undefined));
    this.answers.set(req, read.catch(() => undefined));
  };

  /** A notice is taken note of and closed. A question is answered with no, as it is without a watch. */
  private readonly onDialog = (dialog: Dialog): void => {
    for (const line of dialog.message().split("\n")) if (line.trim()) this.said.add(line.replace(/\s+/g, " ").trim().slice(0, 400));
    void (dialog.type() === "alert" ? dialog.accept() : dialog.dismiss()).catch(() => {});
  };

  /** The press led to a page with another address. */
  private get isElsewhere(): boolean {
    return this.hasMoved && URL.canParse(this.page.url()) && new URL(this.page.url()).pathname !== new URL(this.before.url).pathname;
  }

  private note(entries: Entry[], at: number): void {
    for (const entry of entries) {
      this.seenAt.set(entry.line, at);
      this.lines.set(entry.line, merged(this.lines.get(entry.line), entry));
    }
  }

  private get stood(): string[] {
    return (this.stoodLines ??= [...new Set([...this.old.entries.map((e) => e.line), ...this.old.names].map(sameLine))]);
  }
  private stoodLines?: string[];

  /** The lines as they are given to whoever judges them. */
  private linesFrom(lines: Iterable<[string, Seen]>, boxes: Iterable<string>): ShownLines {
    const all = [...lines];
    const pick = (is: (e: Seen) => boolean) => all.flatMap(([line, e]) => (is(e) ? [line] : []));
    return {
      main: [...pick((e) => !e.isSide && e.isLoud), ...pick((e) => !e.isSide && !e.isLoud)],
      side: pick((e) => e.isSide),
      aside: pick((e) => e.isAside),
      frame: pick((e) => e.isFrame),
      spots: Object.fromEntries(all.flatMap(([line, e]) => (e.isSpot ? [[line, e.places]] : []))),
      cards: Object.fromEntries(all.flatMap(([line, e]) => (e.card ? [[line, e.card]] : []))),
      named: pick((e) => e.isNamed),
      boxes: [...boxes].slice(0, 30),
      heading: this.old.heading,
      stood: this.stood,
    };
  }

  /** Whether it is the site itself, or a host that is known to do something for it. */
  private isOwn(req: Request): boolean {
    const { hostname } = new URL(req.url());
    return isSameSiteHost(hostname, this.site) || this.helpers.has(markOfHost(hostname));
  }

  /** What went to the site itself. Only when nothing did, another host can be the one that does it: most count visits. */
  private get own(): Request[] {
    const own = this.changing.filter((req) => this.isOwn(req));
    return own.length > 0 ? own : this.changing;
  }

  /** Nothing that a browser can follow was asked of the site, or something was sent over a socket as well. */
  get mayGoOn(): boolean {
    return this.own.length === 0 || (socketsOf.get(this.page)?.sentAt ?? 0) >= this.startedAt;
  }

  /** How the site answered what may have changed something, when that was no plain yes. */
  private facts(isLast: boolean): string[] {
    const said = this.own.flatMap((req) => {
      const last = lastOf(req);
      const [name, status] = [nameOfRequest(req, this.site), this.statuses.get(last)];
      if (status !== undefined && status >= 400) return [`The site answered ${name} with ${status}.`];
      if (this.settled.has(last)) return status === undefined && this.isOwn(req) ? [`The site gave no answer to ${name}.`] : [];
      return isLast ? [unanswered(name)] : [];
    });
    const pages = this.requests.flatMap((req) => {
      const status = this.statuses.get(req);
      if (!req.isNavigationRequest() || status === undefined || status < 400 || req.frame() !== this.page.mainFrame()) return [];
      return this.changing.includes(firstOf(req)) ? [] : [`The page that came was answered with ${status}.`];
    });
    return [...new Set([...said, ...pages])].slice(0, 40);
  }

  /** Other hosts that took a change just now and answered it with data, and those that the press led to. */
  private helpersNow(): string[] {
    const fine = this.changing.filter((req) => {
      const last = lastOf(req);
      const status = this.statuses.get(last) ?? 0;
      return status >= 200 && status < 300 && (this.withData.has(last) || (req.isNavigationRequest() && req.frame() === this.page.mainFrame()));
    });
    return [...new Set(fine.map((req) => new URL(req.url()).hostname))].filter((host) => !isSameSiteHost(host, this.site)).slice(0, 10);
  }

  /** What may have changed something and is not answered yet, in the words in which it is told. */
  openChanges(): string[] {
    return this.own.flatMap((req) => (this.settled.has(lastOf(req)) ? [] : [unanswered(nameOfRequest(req, this.site))]));
  }

  /** Takes note of what the page shows now. Some notices are gone a moment later. With `isLast`, what is not answered yet is told too. */
  async look({ isLast = false }: { isLast?: boolean } = {}): Promise<ShownLines> {
    const at = Date.now();
    const now = this.isStopped ? null : await readShown(this.page, this.old.heading).catch(() => null);
    if (now) {
      this.isCut ||= now.isCut;
      for (const box of now.boxes) this.boxes.add(box);
      const isOther = this.isElsewhere;
      this.note(newOn(now.entries, this.old.entries, isOther).map((e) => ({ ...e, isFrame: e.isFrame && isOther })), at);
    }
    // "Adding..." and "Added", as long as the site has not answered, are only what the page hopes for.
    const shown = this.linesFrom([...this.lines].filter(([line]) => (this.seenAt.get(line) ?? 0) >= this.firstAnsweredAt), this.boxes);
    return { ...shown, main: [...new Set([...this.said, ...shown.main])], facts: this.facts(isLast), hosts: this.helpersNow(), sends: this.changing.filter((req) => isSameSiteHost(new URL(req.url()).hostname, this.site)).map((req) => nameOfRequest(req, this.site)), unsure: this.isCut ? [TOO_LONG] : [] };
  }

  /** Opens a page and waits until it is filled. A cart is often filled by a script a moment later, and some take their time. */
  static async open(page: Page, url: string, heading?: string): Promise<Shown> {
    const open = new Set<Request>();
    const site = new URL(url).hostname;
    const onAsk = (req: Request): void => void (!PASSIVE.has(req.resourceType()) && URL.canParse(req.url()) && isSameSiteHost(new URL(req.url()).hostname, site) && open.add(req));
    const onEnd = (req: Request): void => void open.delete(req);
    page.on("request", onAsk).on("requestfinished", onEnd).on("requestfailed", onEnd);
    try {
      await page.goto(url, { waitUntil: "domcontentloaded", timeout: 20_000 });
      await page.waitForLoadState("load", { timeout: 10_000 }).catch(() => {});
      return await PressWatch.readFilled(page, () => [...open].some((req) => !req.redirectedTo()), heading);
    } finally {
      page.off("request", onAsk).off("requestfinished", onEnd).off("requestfailed", onEnd);
    }
  }

  private static async readFilled(page: Page, isWaiting: () => boolean, heading?: string): Promise<Shown> {
    let shown: Shown | null = null;
    for (let i = 0, before = "", same = 0; i < 60; i++) {
      await new Promise((resolve) => setTimeout(resolve, 400));
      shown = await readShown(page, heading).catch(() => shown);
      const now = shown ? shown.entries.map((e) => e.line).join("\n") : "";
      same = now === before ? same + 1 : 0;
      before = now;
      if ((same >= 3 && !isWaiting()) || same >= 25) break;
    }
    if (!shown) throw new Error("The page that shows whether it was done cannot be read.");
    return shown;
  }

  /**
   * Opens another page of the site to see whether it was done, as a person opens the cart. What it says counts from
   * then on, and what the page of the press goes on saying does not. `before` is what it said before the press: what
   * stood there already tells nothing. Null when it could not be read then, and left out when nobody looked.
   */
  async lookAt(url: string, before?: Shown | null): Promise<ShownLines> {
    await this.look();
    this.isStopped = true;
    const shown = await PressWatch.open(this.page, url, this.old.heading);
    const fresh = before ? newOn(shown.entries, before.entries, false) : newOn(shown.entries, this.old.entries, true);
    const lines = new Map<string, Seen>();
    for (const entry of fresh) lines.set(entry.line, merged(lines.get(entry.line), { ...entry, isFrame: entry.isFrame && !before }));
    const news = { ...this.linesFrom(lines, shown.boxes), unsure: [...(shown.isCut || before?.isCut ? [TOO_LONG] : []), ...(before === null ? [NO_BEFORE] : [])] };
    this.elsewhere = { url, news };
    return news;
  }

  /** How long ago the press was. */
  get age(): number {
    return Date.now() - this.startedAt;
  }

  /** What the other page said, when one was opened to see it. */
  elsewhere: { url: string; news: ShownLines } | null = null;

  /** True while the site has not answered yet what was asked of it by the press. */
  isWaiting(): boolean {
    return this.unanswered().length > 0;
  }

  private unanswered(): Request[] {
    // What a page asks for by a plain address after the press can be the change itself, or lead to it.
    return this.requests.filter((req) => !this.settled.has(req) && !req.redirectedTo());
  }

  /**
   * Waits for the answer to the press, and takes note of what the page shows then. Another page is worth more time than
   * what a page asks for in the background, which some keep open for good.
   */
  async settle(maxMs: number, { minMs = 0, backgroundMs = 4_000 }: { minMs?: number; backgroundMs?: number } = {}): Promise<void> {
    const start = Date.now();
    for (;;) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      const open = this.unanswered();
      if ((open.length === 0 && Date.now() - start >= minMs) || Date.now() - start >= (open.some((req) => req.isNavigationRequest()) ? maxMs : Math.min(maxMs, backgroundMs))) break;
    }
    await this.look();
  }

  async result(): Promise<PressResult> {
    const news = await this.look({ isLast: true });
    // All of them get the same three seconds, and not one after the other.
    const isOver = new Promise<null>((r) => setTimeout(r, 3_000, null).unref());
    const read = this.requests.filter((req) => !req.redirectedFrom()).map(async (req): Promise<SentRequest> => {
      const last = lastOf(req);
      const res = await Promise.race([last.response().catch(() => null), isOver]);
      const answer = (await Promise.race([this.answers.get(last), isOver])) ?? undefined;
      return {
        method: req.method(),
        url: req.url(),
        headers: Object.fromEntries(Object.entries(req.headers()).filter(([name]) => !USUAL_HEADERS.test(name))),
        ...(req.postData() ? { body: req.postData()! } : {}),
        ...(res ? { status: res.status(), answerType: res.headers()["content-type"] ?? "", answeredBy: last.url() } : {}),
        ...(answer !== undefined ? { answer } : {}),
      };
    });
    const changes = this.changing.map((req) => ({ method: req.method(), url: req.url() }));
    return { news, ...(this.elsewhere ? { elsewhere: this.elsewhere.news } : {}), sent: await Promise.all(read), changes, asked: [...this.asked], before: this.before, hasMoved: this.hasMoved };
  }

  /** Goes on looking for a while. Some notices come late, and some are gone a moment later. */
  private async keepLooking(): Promise<void> {
    for (const start = Date.now(); !this.isStopped && Date.now() - start < 10_000; ) {
      await new Promise((resolve) => setTimeout(resolve, 350).unref());
      if (!this.isStopped && !this.page.isClosed()) await this.look();
    }
  }

  /** Stops watching. What was seen until then can still be asked for. */
  stop(): void {
    this.isStopped = true;
    this.page.off("request", this.onRequest);
    this.page.off("response", this.onResponse);
    this.page.off("requestfinished", this.onFinished);
    this.page.off("requestfailed", this.onFailed);
    this.page.off("dialog", this.onDialog);
    this.page.off("framenavigated", this.onMoved);
  }
}

/** Takes note of what a page sends to change something, from the moment something is done on it. */
export class ChangeWatch {
  /** What may have changed something. */
  readonly changes: string[] = [];
  /** Everything that was asked of a site after a press. What a press asks for by a plain address can be the change itself. */
  readonly asked: string[] = [];
  private isPressed = false;
  private isFilling = false;

  constructor(
    private readonly page: Page,
    private readonly onChange?: (what: string) => void,
  ) {
    page.on("request", this.onRequest);
  }

  private readonly onRequest = (req: Request): void => {
    if (req.redirectedFrom() || !URL.canParse(req.url())) return;
    const url = new URL(req.url());
    const what = `${req.method()} ${url.pathname}`.slice(0, 120);
    // A page reports with a beacon that somebody was there. While a field is filled in, it can be what was typed.
    const isKept = this.isFilling && req.resourceType() === "ping" && req.method() === "POST" && URL.canParse(this.page.url()) && isSameSiteHost(url.hostname, new URL(this.page.url()).hostname) && !COUNTER_HOST_RE.test(url.hostname);
    const isChange = isKept || mayBeChange(req);
    if (isChange || (this.isPressed && /^(?:document|fetch|xhr)$/.test(req.resourceType()) && !COUNTER_HOST_RE.test(url.hostname))) this.asked.push(what);
    if (!isChange) return;
    this.changes.push(what);
    this.onChange?.(what);
  };

  /** Something is typed or chosen from now on, until something is pressed. */
  noteFilling(isOn: boolean): void {
    this.isFilling = isOn;
  }

  /** Something is pressed now that is not the last press. */
  notePress(): void {
    this.isPressed = true;
  }

  stop(): void {
    this.page.off("request", this.onRequest);
  }
}
