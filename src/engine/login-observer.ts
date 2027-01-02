import type { BrowserContext, CDPSession, Frame, Page, Request, Response } from "playwright";
import { AS_SEEN, type AsSeen } from "./deep-dom.js";
import { findLoginField, isNoSignInStart, isSignUpForm, tickStaySignedIn, type NotedField, type SignInFields } from "./login-form.js";
import { pressPlace, type PressOnTheWay } from "./on-the-way-in.js";
import { accountShownOn, asksPermission, flowOfArrival, isRepeatable, readQuestion, type SeenStep, type WayIn } from "./provider-steps.js";
import { carriedInAddress, carriedInHeaders, carries } from "./secret-in-flight.js";
import { isSameSiteHost } from "./public-suffix.js";
import { isStateChangingGetUrl } from "./safety-policy.js";
import type { PinnedDeviceFingerprint } from "./session-manager.js";

export interface KeepaliveCandidate {
  url: string;
  score: number;
}

/** What one sign-in showed about a site, so later checks and sign-ins need no manual setup. */
export interface LoginObservation {
  /** Address that leads to the login form and can be opened again later. */
  loginUrl?: string;
  /** Host whose page held the login form. */
  formHost?: string;
  /** Another site that handled the sign-in, such as a company identity provider. */
  identity?: { host: string; otherHosts: string[]; entryUrl: string; button?: string; press?: WayIn; accounts?: Record<string, string>; steps?: SeenStep[]; /** When the last of them was pressed. Not there when a page of the provider was opened again afterwards. */ steppedAt?: number };
  /** Page the person ended on. */
  landingUrl?: string;
  /** Requests of the signed-in app, best first, that may tell whether the session is alive. */
  candidates: KeepaliveCandidate[];
  /** The site ties its cookies to a key inside the browser, so copies stop working after minutes. */
  deviceBound: boolean;
  /** The site asked for a one-time code. */
  askedForCode: boolean;
  /** The site did not know the person when the window opened, and does now. */
  signedInAnew?: boolean;
  /** The window began at a page that asks only for a code: a sign-in that had been started before. */
  continued?: boolean;
  /** The person came in with a password typed at the site itself. Never what it was. */
  passwordTyped?: boolean;
  /** The fields the name and the password were typed into, to find them again. Never what was typed. */
  fields?: SignInFields;
  /** The name with it was another one than the saved one. */
  otherName?: boolean;
  /** A provider's window let the person in without asking anything. Not enough to learn it, only to keep it. */
  passedProvider?: string[];
  fingerprint?: PinnedDeviceFingerprint;
  /** What the person pressed and ticked from the first page on, until a while after the password. */
  presses?: PressOnTheWay[];
}

export interface TypedCredentials {
  username?: string;
  password: string;
  /** Host of the page they were typed on. */
  host: string;
}

/** Query values that work only once or carry a secret, so an address with them must not be kept. */
const ONE_TIME_QUERY_RE =
  /^(?:state|nonce|code|code_challenge(?:_method)?|saml(?:request|response)|relaystate|ticket|flow(?:id)?|session.*|sid|.*token|assertion|sig(?:nature)?|key|api_?key|password|login_challenge|consent_challenge|execution|otp|hash|expires?|x-amz-.*)$/i;
const CACHE_BUSTER_RE = /^(?:_|t|ts|cb|r|rnd|random|time|timestamp|nocache|cachebust(?:er)?|utm_.*|gclid|fbclid)$/i;
const AUTH_URL_RE = /(?:^|[/._-])(?:log-?in|sign-?in|signon|sso|saml2?|oauth2?|oidc|openid.*|adfs|auth(?:enticate|orize)?|idp|connect|accounts?|identity)(?:[/?#._-]|$)/i;
const WHO_AM_I_RE =
  /(?:^|[/._-])(?:me|whoami|session|current[-_]?user|user(?:info|[-_]?data)?|account|profile|viewer|self|identity|keep-?alive|heartbeat|status)(?:$|[/.?_-])/i;
const NOT_A_CHECK_RE =
  /log-?out|sign-?out|sign-?off|track|beacon|collect|analytics|telemetry|metric|pixel|advert|sentry|captcha|csrf|manifest|locale|i18n|translation|config\b|feature-?flag/i;
/** The way in to a sign-in. Opening one later would start a new sign-in and says nothing about this one. */
const STARTS_SIGN_IN_RE =
  /(?:^|[/_.-])(?:log[-_]?in|sign[-_]?in|sso|saml2?|oauth2?|authorize|initiate|callback|two[-_]?factor)(?:[/_.?-]|$)/i;
const MAX_CANDIDATES = 40;

/** The address without parts that change on every visit, or null when it cannot be opened again. */
export function reusableUrl(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.username || url.password) return null;
  url.hash = "";
  for (const key of [...url.searchParams.keys()]) {
    if (ONE_TIME_QUERY_RE.test(key)) return null;
    if (CACHE_BUSTER_RE.test(key)) url.searchParams.delete(key);
  }
  return url.toString().length <= 600 ? url.toString() : null;
}

/** Like `reusableUrl`, and opening it does nothing: never an address that signs out. */
export function startAddress(raw: string): string | null {
  const url = reusableUrl(raw);
  return url && !isStateChangingGetUrl(url) ? url : null;
}

/** True for an address that opens a sign-in instead of the site behind it. */
export function startsSignIn(raw: string): boolean {
  return URL.canParse(raw) && STARTS_SIGN_IN_RE.test(new URL(raw).pathname);
}

/** How well a request of the signed-in app would tell whether the session is alive; null when unusable. */
export function scoreKeepaliveCandidate(opts: {
  url: string;
  resourceType: string;
  contentType: string;
  targetHost: string;
}): KeepaliveCandidate | null {
  const url = reusableUrl(opts.url);
  if (!url || isStateChangingGetUrl(url)) return null;
  const { hostname, pathname, search } = new URL(url);
  if (!isSameSiteHost(hostname, opts.targetHost) || NOT_A_CHECK_RE.test(pathname + search) || startsSignIn(url)) return null;
  const isJson = /json/i.test(opts.contentType);
  const isPage = opts.resourceType === "document" && /html/i.test(opts.contentType);
  if (!isPage && !(isJson && /^(?:xhr|fetch)$/.test(opts.resourceType))) return null;
  let score = isJson ? 3 : 0;
  if (WHO_AM_I_RE.test(pathname)) score += 5;
  if (hostname === opts.targetHost) score += 1;
  if (search) score -= 2;
  score -= Math.min(3, pathname.split("/").length / 4);
  return { url, score };
}

/**
 * True when this request is the provider handing the person back, and not the person opening the site
 * again: it is redirected or posted from there, names it as the page before, or carries its answer.
 */
function returnsFrom(req: Request, providers: string[]): boolean {
  let root = req;
  while (root.redirectedFrom()) root = root.redirectedFrom()!;
  const hostOf = (raw: string | undefined) => (raw && URL.canParse(raw) ? new URL(raw).hostname : "");
  return (
    root.method() === "POST" ||
    providers.includes(hostOf(root.url())) ||
    providers.includes(hostOf(root.headers()["referer"])) ||
    [...new URL(root.url()).searchParams.keys()].some((key) => ONE_TIME_QUERY_RE.test(key))
  );
}

const only = <T>(from: Record<string, T>, hosts: string[]): Record<string, T> =>
  Object.fromEntries(Object.entries(from).filter(([host]) => hosts.includes(host)));

function inSubframe(req: Request): boolean {
  try {
    return req.frame().parentFrame() !== null;
  } catch {
    // The first request of a new window comes before the window itself is known.
    return false;
  }
}

/** Runs in an isolated world: the page cannot see or call it. */
function watchTyping(collectTyped: boolean, read: () => string | null, savedNames: string[] | null, seen: AsSeen): void {
  const report = (m: Record<string, string>) => {
    const send = (globalThis as unknown as { __wrLoginEvent?: (s: string) => void }).__wrLoginEvent;
    send?.(JSON.stringify({ ...m, host: location.hostname }));
  };
  // Whether anything was typed on this page, and never what: such a page cannot be passed by a button.
  let typedHere = false;
  /** An app can show its form and what comes after it on one page, so it counts whether the field is still there. */
  const filled = new Set<HTMLElement>();
  // Ticks and choices the person changed are theirs: the page would not come like that the next time.
  let changedHere = false;
  let lastAsked: string | undefined;
  const everywhere = (selector: string, root: ParentNode = document): HTMLInputElement[] => [
    ...root.querySelectorAll<HTMLInputElement>(selector),
    ...Array.from(root.querySelectorAll("*")).flatMap((el) => (el.shadowRoot ? everywhere(selector, el.shadowRoot) : [])),
  ];
  const shownField = (selector: string) => everywhere(selector).some(seen.isShown);
  /** Text fields that were seen hiding what is typed. One that shows it on request is still for the password. */
  const hiding = new WeakSet<HTMLInputElement>();
  const isSecret = (i: HTMLInputElement) => i.type === "password" || hiding.has(i);
  /** The fields for a password that the page shows now. */
  const secretsShown = (): HTMLInputElement[] => {
    const fields = everywhere('input:not([type]), input[type="text"], input[type="email"], input[type="tel"], input[type="number"], input[type="password"]');
    for (const i of seen.passwordsAmong(fields.filter((i) => seen.isMasked(i) && seen.isShown(i)))) hiding.add(i);
    return fields.filter((i) => isSecret(i) && seen.isShown(i));
  };
  /** How a field is found again. The label of a password can hold the name that was typed one step before. */
  const noted = (i: HTMLInputElement) => {
    const label = isSecret(i) ? "" : seen.labelOf(i);
    const all = { id: i.id.slice(0, 200), name: i.name.slice(0, 200), label: i.value && label.includes(i.value) ? "" : label };
    return JSON.stringify(Object.fromEntries(Object.entries(all).filter(([, value]) => value)));
  };
  // A page with a field still waits for the person. Whoever closes the window there has given up.
  let waits = false;
  setInterval(() => {
    const now = shownField('input:not([type]), input[type="text"], input[type="email"], input[type="tel"], input[type="number"], input[type="password"]');
    if (now !== waits) report({ t: "waits", value: now ? "1" : "" });
    waits = now;
    // Two of them, or one for a new password, are there to change it: the person is in then.
    const asked = secretsShown();
    const asksPassword = asked.length === 1 && asked[0]!.autocomplete !== "new-password";
    if (asksPassword && !formShown) report({ t: "form", value: "" });
    formShown = asksPassword;
  }, 200);
  /** That the person pressed or typed something here, and whether the page still asks to sign in. Never what it was. */
  const acted = (pressed = false) => {
    const isStart = secretsShown().length > 0 || shownField('input[type="email"], input[autocomplete~="username"]');
    const asks = isStart || shownField('input[autocomplete="one-time-code"], input[name*="mail" i], input[name*="user" i], input[name*="code" i]');
    report({ t: "acted", value: "", page: location.href, ...(pressed ? { pressed: "1" } : {}), ...(isStart ? { start: "1" } : {}), ...(asks ? { asks: "1" } : {}) });
  };
  // The saved name is compared here, so that what is typed stays on the page.
  const shownIn = (scope: ParentNode) => Array.from(scope.querySelectorAll("input")).filter((i) => seen.isShown(i) && !/^(?:checkbox|radio|button|submit|image)$/.test(i.type));
  /** How surely a field is for the name of the account. Below zero it is for something else. */
  const nameRank = (i: HTMLInputElement): number => {
    if (!/^(?:text|email|tel|)$/.test(i.type) || i.autocomplete === "one-time-code" || isSecret(i)) return -1;
    if (/\busername\b/.test(i.autocomplete)) return 4;
    const called = `${i.name} ${i.id}`;
    if (!/search|query|code|otp|captcha|token|verif/i.test(called)) return i.type === "email" ? 3 : /user|mail|login/i.test(called) ? 2 : 1;
    // Some sites call the name of an account a code. It stands right before the password then.
    const fields = shownIn(i.form ?? document);
    const next = fields[fields.indexOf(i) + 1];
    return next && isSecret(next) ? 0 : -1;
  };
  const isName = (i: HTMLInputElement) => nameRank(i) >= 0;
  const touched = new WeakSet<HTMLInputElement>();
  /** The name that goes with a password. The letters of a picture can stand between the two, and an empty newsletter field below. */
  const nameIn = (scope: ParentNode) => {
    const fields = shownIn(scope).filter((i) => i.value && isName(i));
    const best = Math.max(...fields.map(nameRank));
    const alike = fields.filter((i) => nameRank(i) === best);
    // What the person typed says more than what the page had put there.
    return alike.filter((i) => touched.has(i)).pop() ?? alike.pop();
  };
  /** A page can remember who signed in last, and ask only for the password. It says for whom then. */
  const accountBeside = (password = secretsShown()[0]) => {
    const named = password?.form ? seen.accountsBeside(password, "", password.form) : [];
    return named.length === 1 ? named[0] : undefined;
  };
  const isSaved = (i: HTMLInputElement) => !savedNames || savedNames.includes(i.value.trim().toLowerCase());
  /** A page that asks for the password again did not take the one from before. */
  let formShown = false;
  const typedSecret = (into?: HTMLInputElement) => {
    if (!formShown) report({ t: "form", value: "" });
    formShown = true;
    report({ t: "secret", value: "", ...(into ? { field: noted(into), page: location.pathname } : {}) });
  };
  /** The name that goes with the password in this form, whoever filled it in. */
  const compareName = (scope: ParentNode) => {
    const name = nameIn(scope);
    if (name) return report({ t: "name", value: isSaved(name) ? "saved" : "other", near: "1", field: noted(name) });
    const beside = accountBeside();
    // Whether an address belongs to a saved name that is none cannot be seen.
    if (beside && savedNames?.every((saved) => saved.includes("@"))) report({ t: "name", value: savedNames.includes(beside) ? "saved" : "other", beside: "1" });
  };
  const sentForm = (form: HTMLFormElement) => {
    compareName(form);
    typedSecret();
  };
  /** Whether a press sends the password that stands in a form, or is for something else. */
  const pressedAt = (el: HTMLElement) => {
    const form = secretsShown().find((i) => i.value)?.form;
    if (!form) return;
    const sends = (b: Element) => (b as HTMLElement).offsetWidth > 4 && b.matches('button:not([type]), button[type="submit"], input[type="submit"], input[type="image"]');
    const own = Array.from(form.elements);
    if (form.contains(el) || own.includes(el)) {
      if (sends(el) || el instanceof HTMLInputElement || !own.some(sends)) return sentForm(form);
    }
    report({ t: "elsewhere", value: "" });
  };
  // A button outside a form can send it all the same.
  addEventListener(
    "submit",
    (e) => {
      const form = e.composedPath()[0];
      if (form instanceof HTMLFormElement && shownIn(form).some((i) => isSecret(i) && i.value)) sentForm(form);
    },
    true,
  );
  // Some forms are sent by a script and not by a click.
  addEventListener(
    "keydown",
    (e) => {
      const el = e.composedPath()[0];
      if (!e.isTrusted || e.key !== "Enter" || !(el instanceof HTMLInputElement)) return;
      pressedAt(el);
      acted(true);
    },
    true,
  );
  addEventListener(
    "input",
    (e) => {
      const el = e.composedPath()[0];
      if (!e.isTrusted) return;
      if ((el instanceof HTMLInputElement && /^(?:checkbox|radio)$/.test(el.type)) || el instanceof HTMLSelectElement) {
        changedHere = true;
        return;
      }
      typedHere = true;
      if (el instanceof HTMLElement) filled.add(el);
      if (el instanceof HTMLInputElement) touched.add(el);
      // Some fields hide what is typed only since the click into them.
      secretsShown();
      if (el instanceof HTMLInputElement && (isName(el) || isSecret(el))) {
        const scope: ParentNode = el.form ?? document;
        if (shownIn(scope).some(isSecret)) compareName(scope);
        else if (el.value) report({ t: "name", value: isSaved(el) ? "saved" : "other", field: noted(el) });
        if (isSecret(el)) typedSecret(el);
        // Whoever corrects the name beside a password that is there already does not begin anew.
        else if (!shownIn(scope).some((i) => isSecret(i) && i.value)) report({ t: "begins", value: "" });
      }
      acted(true);
    },
    true,
  );
  // Typed text leaves the page only when the person asked to save it.
  const typedInto = new Map<HTMLInputElement, string>();
  const reportPassword = (el: HTMLInputElement) => {
    typedInto.set(el, el.value);
    report({ t: "password", value: el.value, near: nameIn(el.form ?? document)?.value ?? "", beside: accountBeside(el) ?? "", field: noted(el), page: location.pathname });
  };
  /** Some pages write what is typed anew afterwards, such as in capitals. What stands there when the form is sent counts. */
  const reportWritten = (e: Event) => {
    if (!e.isTrusted || (e instanceof KeyboardEvent && e.key !== "Enter")) return;
    const plain = (s: string) => s.trim().toLowerCase();
    for (const [el, was] of typedInto) if (el.isConnected && el.value !== was && plain(el.value) === plain(was)) reportPassword(el);
  };
  if (collectTyped) for (const type of ["click", "keydown"]) addEventListener(type, reportWritten, true);
  if (collectTyped) addEventListener(
    "input",
    (e) => {
      const el = e.composedPath()[0];
      if (!(el instanceof HTMLInputElement)) return;
      if (isSecret(el)) {
        reportPassword(el);
      } else if (/^(?:text|email|tel|)$/.test(el.type) && !/search|query/i.test(`${el.name} ${el.id}`)) {
        report({ t: "text", value: el.value });
      }
    },
    true,
  );
  addEventListener(
    "click",
    (e) => {
      // A page that clicks by itself teaches nothing.
      if (!e.isTrusted) return;
      const el = e
        .composedPath()
        .find((n): n is HTMLElement => n instanceof HTMLElement && n.matches("button, a, [role=button], [role=link], [tabindex='0'], input[type=submit], input[type=button]")) ??
        // Some buttons are boxes that only look like one.
        e.composedPath().filter((n): n is HTMLElement => n instanceof HTMLElement && n.childElementCount < 6 && getComputedStyle(n).cursor === "pointer" && n.innerText.trim() !== "").pop();
      if (el) pressedAt(el);
      acted(el !== undefined);
      // Which account the person picks at a provider that offers several. Some hide a part of the
      // address, as in "ki***@example.com", and what they do show is enough to find the row again.
      const names = (n: EventTarget | null): n is HTMLElement => n instanceof HTMLElement && /@|[*•●]{2,}/.test(n.innerText ?? "") && n.innerText.length < 200;
      const near = e.composedPath().find(names);
      // Beside a button can stand an address of somebody else, such as whom to ask. Only in a list it is the one that is meant.
      const isInList = (n: HTMLElement): boolean => n.matches("li, tr, [role=option], [role=listitem], [role=row]") || [...(n.parentElement?.children ?? [])].some((other) => other !== n && other.tagName === n.tagName && names(other));
      const row = near && (!el || el.contains(near) || !near.contains(el) || isInList(near)) ? near : undefined;
      const shown = row?.innerText ?? "";
      const account = (/[^\s()<>]*[*•●]{2,}[^\s()<>]*/.exec(shown) ?? /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/.exec(shown))?.[0];
      // A phone number with a part hidden is where a code is sent. It is in no list of accounts.
      if (account && /[^\s*•●]{2}/.test(account) && /[^\d\s*•●+().-]/.test(account)) report({ t: "account", value: account.toLowerCase() });
      const box = e.composedPath()[0];
      if (box instanceof HTMLElement && box.matches("input[type=checkbox], [role=checkbox]")) {
        // The browser has changed its own box by now, and a page changes one of its own after this.
        const isOn = box instanceof HTMLInputElement ? box.checked : box.getAttribute("aria-checked") !== "true";
        report({ t: "tick", value: seen.pressLabel(box), id: box.id.slice(0, 80), page: location.href, ...(isOn ? { on: "1" } : {}), ...(seen.isOver(box) ? { over: "1" } : {}) });
      }
      if (!el) return;
      // The names of the buttons of providers have been kept in this way from the beginning.
      const says = seen.pressLabel(el);
      const label = el.matches("button[value]") ? (el as HTMLButtonElement).value.replace(/\s+/g, " ").trim().slice(0, 80) || says : says;
      const link = el.closest("a")?.href ?? "";
      // A link to "#" leads nowhere. Every other such link on the page would look the same.
      const to = /^https?:/.test(link) && link.split("#")[0] !== location.href.split("#")[0] ? new URL(link) : null;
      const place = location.pathname + location.hash;
      if (!typedHere && !changedHere && secretsShown().length === 0 && !shownField('input[autocomplete="one-time-code"]')) {
        // The text is only compared: a hash of it is all that is kept.
        const text = read();
        // A click before this one on the same page can have chosen something that the page does not say.
        if (text !== null && lastAsked !== place + text) report({ t: "step", value: account ? "" : label, id: account ? "" : el.id.slice(0, 80), page: location.pathname, text, ...(account ? { account: "1" } : {}) });
        lastAsked = place + (text ?? "");
      }
      if (label || el.id || to) report({ t: "click", value: label, id: el.id.slice(0, 80), to: to ? to.host + to.pathname.slice(0, 120) : "", page: location.href, says, ...(seen.isOver(el) ? { over: "1" } : {}), ...([...filled].some((f) => f.isConnected && seen.isShown(f)) ? { typed: "1" } : {}) });
    },
    true,
  );
}

/**
 * How this browser presents itself to sites. A page can change what its own scripts see, so nothing is
 * read from there: the name comes from the browser, the rest from a world the page cannot reach.
 */
export async function readFingerprint(page: Page): Promise<PinnedDeviceFingerprint | undefined> {
  try {
    // Not detached afterwards: closing one connection to a page switches off passkeys on all of them.
    // It ends with the window.
    const cdp = await page.context().newCDPSession(page);
    const { userAgent } = await cdp.send("Browser.getVersion");
    const { frameTree } = await cdp.send("Page.getFrameTree");
    const { executionContextId } = await cdp.send("Page.createIsolatedWorld", {
      frameId: frameTree.frame.id,
      worldName: "webrail-fingerprint",
    });
    const { result } = await cdp.send("Runtime.evaluate", {
      contextId: executionContextId,
      returnByValue: true,
      expression:
        "({ width: innerWidth, height: innerHeight, locale: navigator.language, zone: Intl.DateTimeFormat().resolvedOptions().timeZone })",
    });
    const seen = result.value as { width: number; height: number; locale: string; zone: string };
    const name = userAgent.replace("HeadlessChrome/", "Chrome/");
    if (!/^Mozilla\/[\x20-\x7e]{10,400}$/.test(name)) return undefined;
    if (!/^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(seen.locale) || !/^[\w+/-]{1,64}$/.test(seen.zone)) return undefined;
    const size = (n: number, fallback: number) => (Number.isInteger(n) && n >= 200 && n <= 10_000 ? n : fallback);
    return {
      userAgent: name,
      viewport: { width: size(seen.width, 1280), height: size(seen.height, 860) },
      locale: seen.locale,
      timezoneId: seen.zone,
    };
  } catch {
    return undefined;
  }
}

export interface LoginObserver {
  /** Tells the observer which page currently shows a login form. */
  noteLoginForm(page: Page): Promise<void>;
  /** Same for any other page of the window, for someone who was already signed in. */
  noteOpenPage(page: Page): Promise<void>;
  /** Whether the site asks to sign in right now. What the person does there then is a sign-in. */
  noteVisitor(asks: boolean, onlyCode: boolean): void;
  /** webrail could not finish a sign-in at this site by itself, and asked for the person. */
  noteWaitedFor(): void;
  /** The site gave a new sign-in after it had asked for one. */
  noteSignedIn(): void;
  /** The person was still signed in when the window opened, and has signed out in it. */
  noteSignedOut(): void;
  /** Called while a provider's page is open, to learn which account the person signs in with there. */
  noteProviderPage(page: Page): Promise<void>;
  observation(): LoginObservation;
  /** What the person typed. Only collected when they asked to save it. */
  credentials(): TypedCredentials | undefined;
  dispose(): void;
}

/**
 * Watches a person sign in and learns what is needed to keep the session: where the login form is,
 * which other site handled the sign-in, and which request shows that the session is alive. Typed
 * text is ignored unless `collectCredentials` is set.
 */
export function observeLogin(
  context: BrowserContext,
  opts: {
    targetHost: () => string;
    startUrl?: string;
    collectCredentials?: boolean;
    tickStaySignedIn?: boolean;
    /**
     * What is saved for this site, to notice when somebody uses something else. The names are empty when
     * they are not known. The password never goes to a page: it is looked for in what the pages send.
     */
    saved?: { names: string[]; password?: string };
  },
): LoginObserver {
  const candidates = new Map<string, KeepaliveCandidate>();
  const observation: Omit<LoginObservation, "candidates"> = { deviceBound: false, askedForCode: false };
  let lastTargetPage = opts.startUrl;
  /**
   * The last address of the site that can be opened again. A sign-in page is often reached through one
   * and then shows an address with a value for one use.
   */
  let lastReusable = opts.startUrl ? (startAddress(opts.startUrl) ?? undefined) : undefined;
  let lastClick: { press: WayIn; at: number } | undefined;
  let leaving: { hosts: string[]; entryUrl: string; button?: string; press?: WayIn; steps: Array<SeenStep & { at: number }>; didAt?: number; arrivedAt?: number; closedAt?: number; waits?: boolean; movedAt?: number } | undefined;
  let typedName: string | undefined;
  /** Whether the site asks to sign in right now. */
  let isVisitor = false;
  /** The site gave its sign-in, and has not asked for one since. */
  let cameIn = false;
  /** The saved password has left the page, and the site has not shown its form anew since. */
  let carriedSaved = false;
  /** webrail had asked for a person at this site before the window opened. */
  let waitedFor = false;
  /** The site asked for a name or a password, or offered to sign in, and not only for a code. */
  let startSeen = false;
  /**
   * The account the person used, by the exact host that showed it. A site can send the window through a
   * page of its own that names any account, and what such a page says must not count for the provider.
   */
  let accounts: Record<string, string> = {};
  /** At these the person has said themself which one. */
  const chosen = new Set<string>();
  /** By host: one window can show several sites, and each password belongs to its own. */
  const typed = new Map<string, TypedCredentials>();
  /** By host as well: the fields it was typed into. */
  const fields = new Map<string, SignInFields>();
  /** By host: the field for the password since the name was typed last, and the page it stands on. */
  const steps = new Map<string, NotedField & { page?: string }>();
  /** The person has gone to a provider. */
  let hasLeft = false;
  /** What was pressed, in its order. */
  const presses: PressOnTheWay[] = [];
  /** The field at each host that the password was typed into. */
  const typedInto = new Map<string, string>();
  /** What was typed last into other fields that hide it, by the field. Never leaves this process. */
  const others = new Map<string, string>();
  /** Of what was typed at several hosts, what let the person in. Whoever came in through a provider did not do so with what was typed at the site before. */
  const ofWayIn = <T extends { host: string }>(all: Map<string, T>): T | undefined => {
    const { identity } = observation;
    const providers = identity ? [identity.host, ...identity.otherHosts] : [];
    return [...all.values()].find(({ host }) => (identity ? providers.includes(host) : onTarget(host)));
  };
  let formSeenAt: number | undefined;
  /** How well `loginUrl` serves to start a sign-in: 2 asks for the name, 1 only for the password. */
  let loginUrlRank = 0;
  const tickedOn = new Set<string>();
  const sessions: CDPSession[] = [];
  /** The sign-in address the person gave, for when the form it led to has no address of its own. */
  const givenLogin = () => {
    const given = opts.startUrl && startsSignIn(opts.startUrl) && !isNoSignInStart(opts.startUrl) ? startAddress(opts.startUrl) : null;
    return given ? { loginUrl: given } : {};
  };
  const onTarget = (host: string) => {
    const target = opts.targetHost();
    return Boolean(target) && isSameSiteHost(host, target);
  };

  /** False while only a window that closed says so, and not an answer that led back to the site. */
  let identitySure = false;
  /** Keeps how the person came in: the provider, the button for it and what they did there. */
  const noteIdentity = (way: NonNullable<typeof leaving>, sure: boolean) => {
    const host =
      observation.formHost && way.hosts.includes(observation.formHost)
        ? observation.formHost
        : way.hosts[0]!;
    // After the sign-in a site can send the person once through another site of its own company,
    // from a page with terms to accept. That is not how they signed in.
    const passedThrough =
      observation.identity !== undefined &&
      !way.hosts.some((h) => accounts[h] !== undefined || h === observation.formHost) &&
      !startsSignIn(way.press?.page ?? way.entryUrl);
    if (passedThrough) return;
    identitySure = sure;
    observation.identity = {
      host,
      otherHosts: way.hosts.filter((h) => h !== host),
      entryUrl: way.entryUrl,
      ...(way.button ? { button: way.button } : {}),
      ...(way.press ? { press: way.press } : {}),
      steps: way.steps.map(({ at: _at, ...step }) => step),
      ...(way.steps.length > 0 ? { steppedAt: Math.max(...way.steps.map((s) => s.at)) } : {}),
      ...(way.hosts.some((h) => accounts[h]) ? { accounts: only(accounts, way.hosts) } : {}),
    };
  };
  /**
   * A provider in a small window can hand its answer to the page behind by script and close the window.
   * Nothing leads back from its address then. Somebody who gives up closes it as well, and goes on with
   * another way to sign in, which can belong to another account. The two differ in one thing: a script
   * closes the window as soon as its last page is there, and nobody reads a page that fast. So it counts
   * when a page came after what the person did there, the window closed right after that page and not on
   * one that waits for something to be typed, and the site went on at once and by itself.
   */
  const cameThrough = (way: NonNullable<typeof leaving>): boolean => {
    if (way.didAt === undefined || way.arrivedAt === undefined || way.arrivedAt < way.didAt || way.waits) return false;
    if (way.closedAt === undefined) return Date.now() - way.arrivedAt < 2000;
    return way.closedAt - way.arrivedAt < 1000 && Date.now() - way.closedAt < 10_000;
  };
  /**
   * A provider that knows the person can let them in without a question, and its window closes by itself.
   * Somebody can also have closed it, so it counts only when nobody has that much time, and is not learned.
   */
  const passedBy = (way: NonNullable<typeof leaving>): boolean =>
    way.didAt === undefined && way.arrivedAt !== undefined && way.closedAt !== undefined && !way.waits && way.closedAt - way.arrivedAt < 1000 && Date.now() - way.closedAt < 3000;
  /** The way back can be faster than what the page at the provider reports. */
  let gone: { way: NonNullable<typeof leaving>; at: number } | undefined;
  const onWindowClosed = (p: Page) => {
    const host = URL.canParse(p.url()) ? new URL(p.url()).hostname : "";
    if (leaving && leaving.hosts.includes(host) && context.pages().some((other) => other !== p && !other.isClosed())) leaving.closedAt = Date.now();
    // The site can be quicker than the window, and go on while that is still closing.
    const { way, at } = gone ?? { at: 0 };
    if (!leaving && way?.hosts.includes(host) && way.arrivedAt !== undefined && at - way.arrivedAt < 1000 && passedBy({ ...way, closedAt: Date.now() })) {
      observation.passedProvider = way.hosts;
    }
    flows.delete(p);
  };

  /** Which app each window at a provider belongs to. */
  const flows = new Map<Page, string>();
  /**
   * A page at a provider that goes on by itself after a while was waiting for something else: a tap on
   * the phone, a mail. The button that led there would ask for that again, so it is not learned.
   */
  const noteMove = () => {
    if (!leaving) return;
    if (leaving.movedAt !== undefined && Date.now() - leaving.movedAt > 4000) leaving.steps.pop();
    leaving.movedAt = Date.now();
  };

  const noteArrival = (address: string) => {
    if (leaving && URL.canParse(address) && leaving.hosts.includes(new URL(address).hostname)) leaving.arrivedAt = Date.now();
  };

  /** A button anywhere on the page can send the password. If it is the saved one, this was the same way in. */
  const noteSent = (holds: (password: string) => boolean) => {
    if (!opts.saved?.password || cameIn || leaving || !holds(opts.saved.password)) return;
    carriedSaved = true;
    observation.passwordTyped = true;
  };
  const onAnyRequest = (req: Request) =>
    noteSent((password) => carriedInAddress(password, req.url()) || carries(password, req.postData()) || carriedInHeaders(password, req.headers()));

  const onRequest = (req: Request) => {
    try {
      if (!req.isNavigationRequest() || inSubframe(req)) return;
      const url = new URL(req.url());
      if (url.protocol !== "https:" && url.protocol !== "http:") return;
      // The given address led there by itself, so it was taken for somebody else at first. It is the site.
      if (leaving?.hosts.some(onTarget)) leaving = undefined;
      if (onTarget(url.hostname)) {
        let start = req;
        while (start.redirectedFrom()) start = start.redirectedFrom()!;
        const again = start.method() === "GET" && onTarget(new URL(start.url()).hostname) ? startAddress(start.url()) : null;
        if (again && !leaving) lastReusable = again;
        // From a pop-up the provider hands its answer to the page by script, and nothing leads back
        // here from its address. An account the person picked there says the same.
        if (leaving && leaving.hosts.length > 0) {
          noteMove();
          if (returnsFrom(req, leaving.hosts)) noteIdentity(leaving, true);
          else if (cameThrough(leaving) && (leaving.closedAt !== undefined || leaving.hosts.some((h) => accounts[h] !== undefined))) noteIdentity(leaving, false);
          else if (passedBy(leaving)) observation.passedProvider = leaving.hosts;
        }
        if (leaving) gone = { way: leaving, at: Date.now() };
        leaving = undefined;
        return;
      }
      // Another window after one that was closed is another try.
      if (leaving?.closedAt !== undefined) leaving = undefined;
      if (!leaving) {
        if (!AUTH_URL_RE.test(url.hostname + url.pathname)) return;
        let root = req;
        while (root.redirectedFrom()) root = root.redirectedFrom()!;
        const entry = root !== req && root.method() === "GET" ? startAddress(root.url()) : null;
        const fromPage = lastTargetPage ? (startAddress(lastTargetPage) ?? lastReusable ?? `${new URL(lastTargetPage).origin}/`) : null;
        const entryUrl = entry && onTarget(new URL(entry).hostname) ? entry : fromPage;
        if (!entryUrl) return;
        const press = lastClick && Date.now() - lastClick.at < 15_000 ? lastClick.press : undefined;
        const clicked = entryUrl !== entry && press?.label;
        accounts = {};
        hasLeft = true;
        leaving = { hosts: [], steps: [], entryUrl, ...(clicked ? { button: press!.label } : {}), ...(press ? { press } : {}) };
      }
      if (!leaving.hosts.includes(url.hostname)) leaving.hosts.push(url.hostname);
      leaving.waits = false;
      noteMove();
    } catch {
      // a request of a frame that is already gone
    }
  };

  const onResponse = (res: Response) => {
    try {
      const request = res.request();
      if (request.isNavigationRequest() && !inSubframe(request)) {
        const p = request.frame().page();
        noteArrival(res.url());
        const flow = flowOfArrival(res, (h) => !onTarget(h), flows.get(p));
        if (flow) flows.set(p, flow);
        else flows.delete(p);
      }
      const headers = res.headers();
      const host = new URL(res.url()).hostname;
      if (!onTarget(host)) return;
      // A page can take the answer of the provider without going anywhere. Then it is the site's new sign-in that tells.
      if (leaving?.closedAt !== undefined && !observation.identity && (cameThrough(leaving) || passedBy(leaving))) {
        const way = leaving;
        void res.allHeaders().then((all) => {
          const signsIn = (all["set-cookie"] ?? "").split("\n").some((c) => /^[^=;]*(?:sess|auth|token|sid|jwt|login)[^=;]*=[^;]{8,}/i.test(c));
          if (!signsIn || leaving !== way || observation.identity) return;
          if (cameThrough(way)) noteIdentity(way, false);
          else if (passedBy(way)) observation.passedProvider = way.hosts;
        }, () => {});
      }
      if (headers["secure-session-registration"] || headers["sec-session-registration"]) {
        observation.deviceBound = true;
      }
      const req = res.request();
      if (req.method() !== "GET" || res.status() !== 200 || candidates.size >= MAX_CANDIDATES) return;
      const candidate = scoreKeepaliveCandidate({
        url: res.url(),
        resourceType: req.resourceType(),
        contentType: headers["content-type"] ?? "",
        targetHost: opts.targetHost(),
      });
      if (candidate) candidates.set(candidate.url, candidate);
    } catch {
      // unparsable address
    }
  };

  // Each try leaves a connection to the page open, so a browser that gives no usable answer is not asked
  // again on every check of the window.
  let browserAsked = 0;
  const rememberBrowser = async (page: Page) => {
    if (observation.fingerprint || browserAsked >= 3) return;
    browserAsked++;
    observation.fingerprint = await readFingerprint(page);
  };

  /** Keeps the address of a page of the site with a form to sign in. */
  const noteLoginAddress = async (page: Page) => {
    const address = page.url();
    if (!URL.canParse(address) || !onTarget(new URL(address).hostname)) return;
    // People also make their account in this window. The pages for that, and the ones that ask for a
    // code, have fields as well, but nobody can sign in there the next time.
    const start = startAddress(address) ?? lastReusable;
    if (!start || isNoSignInStart(start) || (await isSignUpForm(page))) return;
    const anywhere = () => true;
    const rank = !(await findLoginField(page, "username", anywhere)) && (await findLoginField(page, "password", anywhere)) ? 1 : 2;
    if (rank >= loginUrlRank && page.url() === address) {
      observation.loginUrl = start;
      loginUrlRank = rank;
    }
  };

  const watchPage = async (page: Page) => {
    page.on("domcontentloaded", () => noteArrival(page.url()));
    page.on("websocket", (ws) => ws.on("framesent", ({ payload }) => noteSent((password) => carries(password, payload.toString()))));
    page.on("framenavigated", (frame: Frame) => {
      if (frame !== page.mainFrame()) return;
      try {
        const host = new URL(frame.url()).hostname;
        if (onTarget(host)) lastTargetPage = observation.landingUrl = frame.url();
        // What was given to the site can be taken back there.
        else if (observation.identity && [observation.identity.host, ...observation.identity.otherHosts].includes(host)) delete observation.identity.steppedAt;
      } catch {
        // about:blank
      }
    });
    try {
      const cdp = await context.newCDPSession(page);
      sessions.push(cdp);
      cdp.on("Runtime.bindingCalled", (e: { name: string; payload: string }) => {
        if (e.name !== "__wrLoginEvent") return;
        const m = JSON.parse(e.payload) as {
          t: string;
          value: string;
          near?: string;
          beside?: string;
          host: string;
          id?: string;
          to?: string;
          page?: string;
          account?: string;
          text?: string;
          asks?: string;
          start?: string;
          pressed?: string;
          field?: string;
          over?: string;
          says?: string;
          typed?: string;
          on?: string;
        };
        // What names the account in full is not replaced by something that hides a part.
        const known = accounts[m.host];
        if (m.t === "account" && !onTarget(m.host) && !(known && /^[^*•●]+@/.test(known) && !/^[^*•●]+@/.test(m.value))) {
          accounts[m.host] = m.value;
          chosen.add(m.host);
          // The way back can be faster than this message.
          const { identity } = observation;
          if (identity && [identity.host, ...identity.otherHosts].includes(m.host)) {
            identity.accounts = { ...identity.accounts, [m.host]: m.value };
          }
        }
        const late = !leaving && gone && Date.now() - gone.at < 3000 && !onTarget(m.host) && gone.way.hosts.includes(m.host) ? gone.way : undefined;
        // What is typed after the sign-in, as on a settings page, is something else.
        if (onTarget(m.host) && !cameIn) {
          // Once the saved password has left, a press beside the form can be for a box above it, such as one
          // for a code. Only a form that is shown anew says that the password was not taken.
          if (m.t === "form" || (m.t === "elsewhere" && !carriedSaved)) observation.passwordTyped = false;
          if (m.t === "form") carriedSaved = false;
          // After the password only the form it stands in can still change the name.
          if (m.t === "name" && m.beside) observation.otherName ??= m.value === "other";
          else if (m.t === "name" && (m.near || !observation.passwordTyped)) observation.otherName = m.value === "other";
          if (m.t === "secret") observation.passwordTyped = true;
          if (m.t === "acted" && isVisitor) {
            observation.signedInAnew = true;
            if (m.start) startSeen = true;
          }
        }
        // The first field for a secret after the name is the one for the password. What is typed into another one after
        // that, such as a code on the next page, is not it. Into the same one it is a second try. A field without a name is
        // read by a script and not sent by its form, so the page stays where it is when the password was not right.
        const noted = fields.get(m.host);
        const field = m.field ? (JSON.parse(m.field) as NotedField) : undefined;
        if (m.t === "begins") steps.delete(m.host);
        if (m.t === "secret" && field && !steps.has(m.host)) steps.set(m.host, { ...field, page: m.page });
        const step = steps.get(m.host);
        const isOther = m.t !== "name" && field !== undefined && step !== undefined && (field.name ?? step.name ? field.name !== step.name : field.id !== step.id || m.page !== step.page);
        if (field && !isOther && !(cameIn && onTarget(m.host))) {
          if (m.t === "secret") {
            fields.set(m.host, { ...noted, host: m.host, password: field });
            // Whatever else the page looks like, this is where somebody signs in.
            if (!observation.loginUrl) void noteLoginAddress(page).catch(() => {});
          }
          if (m.t === "name" && (m.near || !noted?.password)) fields.set(m.host, { ...noted, host: m.host, username: field });
        }
        if (m.t === "waits" && leaving?.hosts.includes(m.host) && !onTarget(m.host)) leaving.waits = m.value !== "";
        if (m.t === "acted") {
          if (leaving && !onTarget(m.host) && leaving.hosts.includes(m.host)) {
            // A click on nothing leads nowhere.
            if (m.pressed) leaving.didAt = Date.now();
            leaving.movedAt = Date.now();
          } else if (onTarget(m.host)) {
            // After the provider's window the site goes on by itself. Whoever has to press or type
            // something there signs in another way.
            if (leaving?.closedAt !== undefined) leaving = undefined;
            if (m.asks || startsSignIn(m.page ?? "")) {
              if (observation.identity && !identitySure) delete observation.identity;
              delete observation.passedProvider;
            }
          }
        }
        // Which buttons led through the provider's pages, for the app that asked.
        const way = late ?? leaving;
        if (m.t === "step" && way && way.hosts.includes(m.host) && !onTarget(m.host) && way.steps.length < 8) {
          const flow = flows.get(page);
          const at = { host: m.host, path: m.page ?? "/", page: m.text ?? "" };
          const step: SeenStep | null = !flow
            ? null
            : m.account
              ? { ...at, flow, kind: "account" }
              : isRepeatable(m.value)
                ? { ...at, flow, kind: "press", label: m.value, ...(m.id ? { id: m.id } : {}) }
                : null;
          // Who has pressed "Cancel" first and then come again has answered with the second one.
          const before = step ? way.steps.findIndex((s) => s.host === step.host && s.path === step.path && s.flow === step.flow && s.page === step.page) : -1;
          if (before >= 0) way.steps.splice(before, 1);
          if (step) way.steps.push({ ...step, at: Date.now() });
          if (step && late && observation.identity?.steps) {
            observation.identity.steps.push(step);
            observation.identity.steppedAt = Date.now();
          }
        }
        const said = m.says ?? m.value;
        // Where something was typed the press belongs to that form.
        if ((m.t === "tick" || (m.t === "click" && !m.typed)) && m.page && (said || m.id)) {
          const what: PressOnTheWay = { ...pressPlace(m.page), ...(said ? { label: said } : {}), ...(m.id ? { id: m.id } : {}), ...(m.t === "tick" ? { isTick: true } : {}), ...(m.over ? { isOver: true } : {}), ...(!observation.passwordTyped && !steps.has(m.host) && !hasLeft && !cameIn ? { isBefore: true } : {}) };
          const same = presses.findIndex((p) => p.host === what.host && p.path === what.path && p.label === what.label && p.id === what.id && p.isTick === what.isTick);
          // The form can come once more after a wrong password.
          if (same >= 0 && presses.splice(same, 1)[0]!.isBefore) what.isBefore = true;
          if (presses.length < 30 && (m.t === "click" || m.on)) presses.push(what);
        }
        if (m.t === "click" && onTarget(m.host)) {
          const shownAt = m.page ? startAddress(m.page) : null;
          lastClick = {
            at: Date.now(),
            press: { label: m.value, ...(m.id ? { id: m.id } : {}), ...(m.to ? { to: m.to } : {}), ...(shownAt ? { page: shownAt } : {}) },
          };
        }
        if (!opts.collectCredentials) return;
        if (m.t === "text") typedName = m.value;
        // Password fields that appear after the sign-in, as on a settings page, are something else. The one that was typed into
        // before is not, however long the person or a busy computer takes: half a password would be wrong each time.
        const place = JSON.stringify([m.field, m.page]);
        const afterSignIn = typed.has(m.host) && (cameIn || typedInto.get(m.host) !== place) && formSeenAt !== undefined && Date.now() - formSeenAt > 5000;
        // Some sites make whoever has signed in choose a new password first. That is typed twice, and a code
        // is not. A single digit in a field of its own can be there twice by chance.
        const isChosen = isOther && m.t === "password" && m.value.length > 3 && [...others].some(([at, value]) => at !== m.field && value === m.value);
        if (isOther && m.t === "password" && m.field) others.set(m.field, m.value);
        if (m.t === "password" && m.value && (isOther ? isChosen : !afterSignIn)) {
          const username = m.near || typedName || m.beside;
          typed.set(m.host, { password: m.value, host: m.host, ...(username ? { username } : {}) });
          typedInto.set(m.host, place);
        }
      });
      await cdp.send("Runtime.enable");
      await cdp.send("Runtime.addBinding", { name: "__wrLoginEvent", executionContextName: "webrail" });
      await cdp.send("Page.enable");
      await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
        source: `(${watchTyping.toString()})(${opts.collectCredentials === true}, ${readQuestion.toString()}, ${JSON.stringify(opts.saved?.names.map((name) => name.trim().toLowerCase()) ?? null)}, ${AS_SEEN})`,
        worldName: "webrail",
        runImmediately: true,
      });
    } catch {
      // The page closed first. Learning is optional; signing in still works.
    }
  };

  context.on("request", onRequest);
  context.on("request", onAnyRequest);
  context.on("response", onResponse);
  const onPage = (p: Page) => {
    p.once("close", onWindowClosed);
    void watchPage(p);
  };
  context.on("page", onPage);
  for (const p of context.pages()) onPage(p);

  return {
    async noteLoginForm(page) {
      let url: URL;
      try {
        url = new URL(page.url());
      } catch {
        return;
      }
      // What led to a field for a password or a code cannot be repeated: the person has to be there.
      if (leaving && !onTarget(url.hostname) && leaving.hosts.includes(url.hostname)) {
        leaving.steps = leaving.steps.filter((step) => Date.now() - step.at > 60_000);
      }
      // Whatever was requested so far was requested by a visitor who is not signed in.
      candidates.clear();
      formSeenAt = Date.now();
      observation.formHost = url.hostname;
      await noteLoginAddress(page);
      const code = await page
        .locator('input[autocomplete="one-time-code"]')
        .count()
        .then((n) => n > 0)
        .catch(() => false);
      if (code) observation.askedForCode = true;
      const key = url.host + url.pathname;
      if (opts.tickStaySignedIn !== false && !tickedOn.has(key)) {
        if ((await tickStaySignedIn(page)) > 0) tickedOn.add(key);
      }
      await rememberBrowser(page);
    },
    async noteProviderPage(page) {
      if (!URL.canParse(page.url())) return;
      const { hostname } = new URL(page.url());
      if (onTarget(hostname)) return;
      // What the person has chosen or written stays. The next page can name somebody else, such as whom to ask.
      if (chosen.has(hostname) && /^[^*•●]+$/.test(accounts[hostname] ?? "*")) return;
      const shown = await accountShownOn(page);
      // The page can have moved on while it was read.
      if (shown && URL.canParse(page.url()) && new URL(page.url()).hostname === hostname) accounts[hostname] = shown;
    },
    noteVisitor(asks, onlyCode) {
      isVisitor = asks;
      if (asks) cameIn = false;
      if (asks && !onlyCode) startSeen = true;
    },
    noteWaitedFor() {
      waitedFor = true;
    },
    noteSignedOut() {
      // What was pressed until then belongs to the app.
      presses.length = 0;
    },
    noteSignedIn() {
      observation.signedInAnew = true;
      cameIn = true;
    },
    async noteOpenPage(page) {
      if (/^https?:/.test(page.url())) await rememberBrowser(page);
    },
    observation: () => {
      if (leaving?.closedAt !== undefined && cameThrough(leaving) && !observation.identity) noteIdentity(leaving, false);
      const used = ofWayIn(fields);
      // At a provider that signs people in for others a press can give a right to an app, so nothing is taken from there.
      const providers = observation.identity ? [observation.identity.host, ...observation.identity.otherHosts] : [];
      const own = presses.filter((p) => onTarget(p.host) || (p.host === used?.host && !providers.includes(p.host) && !asksPermission(p.path)));
      return {
      ...observation,
      ...(used?.password ? { fields: used } : {}),
      ...(own.length > 0 ? { presses: own } : {}),
      ...(observation.signedInAnew && waitedFor && !startSeen ? { continued: true } : {}),
      // A form on another site opens through this site's own entry address.
      ...(observation.loginUrl ? {} : observation.identity ? { loginUrl: observation.identity.entryUrl } : givenLogin()),
      candidates: [...candidates.values()].sort((a, b) => b.score - a.score),
      };
    },
    credentials: () => ofWayIn(typed),
    dispose() {
      context.off("request", onRequest);
      context.off("request", onAnyRequest);
      context.off("response", onResponse);
      context.off("page", onPage);
      for (const s of sessions) void s.detach().catch(() => {});
    },
  };
}
