import type { Browser, BrowserContext, Page } from "playwright";
import { clearWayToForm } from "./on-the-way-in.js";
import {
  chromeProfileDirFor,
  chromeProfileOwner,
  hasSavedChromeProfile,
  installPageSsrfGuards,
  launchPersistentProfilePage,
  type PersistentProfileConnection,
} from "./cdp-fallback.js";
import { asksToSignIn, isAtProvider, isHeldBack, isLoginAddress, isSecondStep, offersSignIn, pressSignInOffer, showsLoginForm } from "./live-login-capture.js";
import { observeLogin, readFingerprint, startsSignIn, type LoginObservation } from "./login-observer.js";
import { forgetProfileDomain, isProfileDomain, listLeftDomains } from "./profile-domains.js";
import { StepsAgain, asksPerson, pressProviderButton, providerNames, takeProviderStep, type WayIn } from "./provider-steps.js";
import { isSameSiteHost } from "./public-suffix.js";
import type { PortalSessionConfig, SessionManager } from "./session-manager.js";

export interface SignedInVisit {
  /** Whether the site showed the person as signed in; null when the page does not tell. */
  signedIn: boolean | null;
  capturedCount: number;
  finalUrl: string;
  /** The visit went to the identity provider and came back. */
  viaProvider: boolean;
  /** The person was signed out, and this visit signed in again through the identity provider. */
  signedInAgain?: boolean;
  /** The provider whose page waited for the person when the visit ended. */
  stuckAt?: string;
  /** The provider had let go after what was pressed there, and the site did not take it. */
  letGo?: true;
  /** The answer behind `refused`. */
  status?: number;
  /** The button that led to the provider and back, to start with it the next time. */
  way?: WayIn;
  /** The provider offers several accounts, and it is not known which one the person uses here. */
  accountUnknown?: boolean;
  /** The site showed a check for robots, a refusal or an error, so nothing was learned or saved. */
  refused?: boolean;
  /** What the visit showed about the site, when `observe` was set. */
  seen?: LoginObservation;
}

/** True when the browser the person signed in with is available for this site. */
export function hasSavedBrowserFor(domain: string, profile: string): boolean {
  const dir = chromeProfileDirFor(profile);
  return hasSavedChromeProfile(dir) && isProfileDomain(domain, profile) && chromeProfileOwner(dir) === profile;
}

/**
 * Takes what a site has left in the saved browser out of it: cookies, and what its pages keep, also at `origins` that have no
 * cookie. With it goes whatever else the person has signed out of and that could not be taken out before.
 * `stays`: where the person is still signed in, and the providers that they came in with. What these need stays. Where one of
 * them is another address of the same site, only what belongs to this one address goes.
 */
export async function signOutInBrowser(domain: string, profile: string, origins: string[] = [], stays: string[] = []): Promise<void> {
  const profileDir = chromeProfileDirFor(profile);
  if (hasSavedChromeProfile(profileDir)) {
    const { context, page, release } = await launchPersistentProfilePage({ headless: true, profileDir, requireExisting: true, brief: true, site: domain });
    try {
      const out = [domain, ...listLeftDomains(profile)].filter((d) => !stays.some((s) => isSameSiteHost(s, d)));
      const goes = (host: string): boolean => host === domain || out.some((d) => isSameSiteHost(host, d));
      const hosts = new Set([domain, ...out]);
      for (const { domain: at } of await context.cookies()) {
        const host = at.replace(/^\./, "");
        // A cookie for everything below this address is one of those as well.
        if (!goes(host) || (at.startsWith(".") && stays.some((s) => s.endsWith(at)))) continue;
        hosts.add(host);
        await context.clearCookies({ domain: at });
      }
      const cdp = await context.newCDPSession(page);
      const all = new Set([...[...hosts].flatMap((host) => [`https://${host}`, `http://${host}`]), ...origins.filter((o) => URL.canParse(o) && goes(new URL(o).hostname))]);
      for (const origin of all) await cdp.send("Storage.clearDataForOrigin", { origin, storageTypes: "all" }).catch(() => {});
      for (const d of out) forgetProfileDomain(d, profile, true);
    } finally {
      await release();
    }
  } else if (!stays.some((s) => isSameSiteHost(s, domain))) forgetProfileDomain(domain, profile, true);
}

/**
 * Opens a page as a stranger. True when the site turns a stranger away, by a login form, an offer to
 * sign in, or another site. Only then does an ordinary page mean that someone is signed in.
 */
export async function visitorIsTurnedAway(opts: {
  domain: string;
  url: string;
  deadlineMs: number;
  allowLocalhost: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
}): Promise<boolean> {
  let browser: Browser | null = null;
  let guard: { dispose: () => void } | null = null;
  try {
    const { launchChromiumWithFallback } = await import("./dom-runner.js");
    browser = await launchChromiumWithFallback({ headless: true });
    const page = await (await browser.newContext()).newPage();
    guard = await installPageSsrfGuards(page, {
      isolatedContext: true,
      allowSafePopups: false,
      allowLocalhost: opts.allowLocalhost,
      policyCheck: opts.policyCheck,
      actionKind: "read",
    });
    await page.goto(opts.url, { waitUntil: "domcontentloaded", timeout: 12_000 });
    await page.waitForLoadState("networkidle", { timeout: 3000 }).catch(() => {});
    // The offer to sign in is often drawn late, long after the page looks finished.
    const until = Math.min(opts.deadlineMs, Date.now() + 6000);
    do {
      const host = URL.canParse(page.url()) ? new URL(page.url()).hostname : "";
      if (!(await isHeldBack(page)) && (!isSameSiteHost(host, opts.domain) || (await showsLoginForm(page)) || (await offersSignIn(page)))) return true;
      await pause(300);
    } while (Date.now() < until);
    return false;
  } catch {
    return false;
  } finally {
    guard?.dispose();
    await browser?.close().catch(() => {});
  }
}

/**
 * Takes the old sign-in out of the person's browser before a new one, and returns what puts it back. Only
 * cookies that the pages of the sign-in are sent are touched: other sites of the same company have their
 * own, and a try that fails must leave the browser as it was.
 */
export async function setSignInAside(
  context: BrowserContext,
  urls: readonly string[],
  isSessionCookie: (name: string) => boolean,
): Promise<() => Promise<void>> {
  const key = (c: { name: string; domain: string; path: string }) => `${c.name}\0${c.domain}\0${c.path}`;
  const taken = (await context.cookies([...urls]).catch(() => [])).filter((c) => isSessionCookie(c.name));
  for (const c of taken) await context.clearCookies({ name: c.name, domain: c.domain, path: c.path }).catch(() => {});
  return async () => {
    for (const c of taken) {
      const now = await context.cookies([...urls]).catch(() => null);
      if (now === null) return;
      const other = now.find((n) => key(n) === key(c));
      if (other?.value === c.value) continue;
      await context.addCookies([c]).catch(() => {});
    }
  };
}

/** The person signed out while a new sign-in was made. What it brought must not stay in the browser. */
export async function clearSignIn(context: BrowserContext, urls: readonly string[]): Promise<void> {
  for (const c of await context.cookies([...urls]).catch(() => [])) {
    await context.clearCookies({ name: c.name, domain: c.domain, path: c.path }).catch(() => {});
  }
}

/** Opens the browser that the person signed in with, for a page of a site that they signed in to there. */
export async function openSavedBrowser(url: string, opts: { headless?: boolean; sessionManager?: SessionManager; brief?: boolean; profile?: string; canTakeBack?: boolean } = {}): Promise<PersistentProfileConnection> {
  const conn = await launchPersistentProfilePage({ headless: opts.headless ?? true, requireExisting: true, ...(URL.canParse(url) ? { site: new URL(url).hostname } : {}), ...(opts.brief ? { brief: true } : {}), ...(opts.canTakeBack ? { canTakeBack: true } : {}), ...(opts.profile ? { profileDir: chromeProfileDirFor(opts.profile) } : {}) });
  const store = opts.sessionManager ?? new (await import("./session-manager.js")).SessionManager();
  const takeHome = await store.lendForgotten(conn.context, url, opts.profile).catch(() => null);
  if (!takeHome) return conn;
  return {
    ...conn,
    beforePagesClose: () => takeHome.onTheWay().catch(() => {}),
    release: async () => {
      // When it fails the note about them stays, and they are not lent again before they have proven themselves.
      await takeHome().catch(() => {});
      await conn.release();
    },
  };
}

/** One start page can fail and the next one work, so a step is taken a few times in one return. */
const MAX_PRESSES = 3;

const pause = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Waits until the page is back on the site without a login form, or until it clearly stays on one.
 * `atProvider` takes the next step on pages of an identity provider, in this window or in a pop-up.
 */
async function waitUntilSignedIn(
  page: Page,
  domain: string,
  until: number,
  opened: string,
  atProvider?: () => Promise<"busy" | "stuck" | "working" | "away">,
  /** How long a login form may stay. After a button was pressed the next page can take a while. */
  formMs = 2500,
): Promise<boolean> {
  let formSince: number | undefined;
  let stuckSince: number | undefined;
  let workingSince: number | undefined;
  /** The site sent the visit to a step of a sign-in. The page that was asked for is never one. */
  const sentToStep = async () =>
    page.url() !== opened && new URL(page.url()).pathname !== new URL(opened).pathname && (await isSecondStep(page));
  while (Date.now() < until) {
    const provider = (await atProvider?.()) ?? "away";
    if (provider !== "away") {
      formMs = 2500; // the provider was reached, so a login form after it means that the site refused
      stuckSince = provider === "stuck" ? (stuckSince ?? Date.now()) : undefined;
      if (stuckSince !== undefined && Date.now() - stuckSince > 6000) return false;
      workingSince = provider === "working" ? (workingSince ?? Date.now()) : undefined;
      if (workingSince !== undefined && Date.now() - workingSince > 18_000) return false;
      formSince = undefined;
      await pause(300);
      continue;
    }
    stuckSince = undefined;
    const host = URL.canParse(page.url()) ? new URL(page.url()).hostname : "";
    const back = isSameSiteHost(host, domain);
    const form = (await showsLoginForm(page)) || (back && ((await sentToStep()) || (await offersSignIn(page))));
    // Where the provider hands over its answer the sign-in is still being finished.
    const handingOver = back && page.url() !== opened && (startsSignIn(page.url()) || /callback/i.test(new URL(page.url()).pathname));
    if (back && !form && (handingOver || (await isHeldBack(page)))) {
      // Some checks finish by themselves. Until then the page says nothing about the sign-in.
      await pause(300);
      continue;
    }
    if (back && !form) {
      // A redirect to the login page can still follow, so the page has to stay as it is.
      await pause(400);
      const again = URL.canParse(page.url()) ? new URL(page.url()).hostname : "";
      if (isSameSiteHost(again, domain) && !(await showsLoginForm(page)) && !(await offersSignIn(page))) return true;
      continue;
    }
    if (form) {
      formSince ??= Date.now();
      if (Date.now() - formSince > formMs) return false;
    } else {
      formSince = undefined;
    }
    await pause(150);
  }
  return false;
}

/**
 * Opens a site in a real browser so that its own pages can renew the session, then saves the result.
 * `saved` uses the browser profile the person signed in with, which also holds what cannot be copied:
 * device keys and databases. `isolated` starts clean with only the stored cookies.
 * Returns null when the browser cannot be used now.
 */
export async function visitSignedIn(
  sessions: SessionManager,
  opts: {
    domain: string;
    profile: string;
    url: string;
    browser: "saved" | "isolated";
    config: PortalSessionConfig;
    deadlineMs: number;
    allowLocalhost: boolean;
    policyCheck?: (url: string, actionKind: "read" | "write") => void;
    /** Told when the saved browser is open in another window. */
    onBusy?: () => void;
    /** Identity provider whose saved sign-in continues this one. */
    parent?: { domain: string; profile: string };
    /**
     * The session has ended and this visit signs in again. Without it a visit only looks: the cookies of
     * the ended session are still there, and a sign-in that starts with them can fail.
     */
    signInAgain?: boolean;
    /** Exact hosts of the sign-in the person made. Only there is anything pressed. */
    providerHosts?: string[];
    /** How often each step was pressed, shared by all visits of one return. */
    presses?: Map<string, number>;
    /** Key of the learned steps, and the ones already taken in this return. Without it none is taken. */
    stepKey?: string;
    taken?: Set<number>;
    /** See `SessionNetworkOptions`. */
    justGiven?: boolean;
    /** Other pages of the site to start the sign-in from, when `url` shows no button for the provider. */
    signInPages?: string[];
    /** Which stored cookies to load (default: all). */
    include?: (cookie: { name: string }) => boolean;
    /** Also learn from the visit which requests show that the session is alive. */
    observe?: boolean;
    /** The session has ended: leave its cookies out, because some sites stumble over them. */
    withoutSession?: boolean;
    isSessionCookie?: (name: string) => boolean;
    /** Button to press when the site shows its sign-in page first. */
    button?: string;
  },
): Promise<SignedInVisit | null> {
  const budget = () => opts.deadlineMs - Date.now();
  if (budget() < 3000) return null;
  let context: BrowserContext;
  let page: Page;
  let close: () => Promise<void>;
  try {
    if (opts.browser === "saved") {
      if (!hasSavedBrowserFor(opts.domain, opts.profile)) return null;
      const conn = await launchPersistentProfilePage({
        headless: true,
        requireExisting: true,
        brief: true,
        site: opts.domain,
        profileDir: chromeProfileDirFor(opts.profile),
      });
      ({ context, page } = conn);
      close = conn.release;
    } else {
      const { launchChromiumWithFallback } = await import("./dom-runner.js");
      const browser: Browser = await launchChromiumWithFallback({ headless: true });
      close = () => browser.close();
      const fp = opts.config.fingerprint;
      try {
        context = await browser.newContext({
          ...(fp
            ? {
                userAgent: fp.userAgent,
                viewport: fp.viewport,
                locale: fp.locale,
                ...(fp.timezoneId ? { timezoneId: fp.timezoneId } : {}),
              }
            : {}),
        });
        page = await context.newPage();
      } catch (err) {
        await close().catch(() => {});
        throw err;
      }
    }
  } catch (err) {
    // The profile is open in another window, or no browser is installed.
    if (/PROFILE_IN_USE/.test(String(err))) opts.onBusy?.();
    return null;
  }

  let guard: { dispose: () => void } | null = null;
  let putBack: (() => Promise<void>) | undefined;
  /** What to do with the browser when the visit brought no sign-in. */
  let leftBehind: (() => Promise<void>) | undefined;
  // A window that never answers would keep every question to it waiting. Closing the browser ends them.
  const overdue = setTimeout(() => void close().catch(() => {}), Math.max(1000, budget() + 2000));
  overdue.unref();
  try {
    // What this visit finds is saved only while the session it began with still exists.
    const born = sessions.getStatus(opts.domain, opts.profile)?.createdAt;
    const parentBorn = opts.parent ? sessions.getStatus(opts.parent.domain, opts.parent.profile)?.createdAt : undefined;
    if (born === undefined) return null;
    // Direct requests may have rotated cookies since this browser was last open, so the stored ones
    // win. Cookies tied to a device key are the exception: only the browser itself can renew those.
    const own = new Set(
      opts.config.deviceBound
        ? (await context.cookies()).map((c) => `${c.name}\0${c.domain.replace(/^\./, "")}\0${c.path}`)
        : [],
    );
    const pages = [opts.url, ...(opts.signInPages ?? []), ...(opts.config.appUrl ? [opts.config.appUrl] : [])];
    if (opts.withoutSession && !opts.config.deviceBound) {
      putBack = await setSignInAside(context, pages, (name) => opts.isSessionCookie?.(name) ?? false);
    }
    leftBehind = async () => {
      if (sessions.getStatus(opts.domain, opts.profile)?.createdAt !== born) await clearSignIn(context, pages);
      else await putBack?.();
    };
    const injected = await sessions.injectIntoPlaywrightContext(context, opts.domain, opts.profile, {
      include: (c) => !own.has(`${c.name}\0${c.domain}\0${c.path || "/"}`) && (opts.include?.(c) ?? true),
    });
    const parentInjected = opts.parent
      ? await sessions.injectIntoPlaywrightContext(context, opts.parent.domain, opts.parent.profile, { use: "sso" })
      : null;
    guard = await installPageSsrfGuards(page, {
      isolatedContext: true,
      // Many sites open the provider in a pop-up. It is guarded like the page itself.
      allowSafePopups: opts.parent !== undefined,
      allowLocalhost: opts.allowLocalhost,
      policyCheck: opts.policyCheck,
      actionKind: "read",
    });
    const observer = opts.observe
      ? observeLogin(context, { targetHost: () => opts.domain, startUrl: opts.url, tickStaySignedIn: false })
      : null;
    let viaProvider = false;
    /** An app sent the visit to its login page by itself. It can come back from there and then show nothing. */
    let passedLogin = false;
    let asked = opts.url;
    page.on("framenavigated", (frame) => {
      if (frame === page.mainFrame() && !isLoginAddress(asked) && isLoginAddress(frame.url()) && isSameSiteHost(new URL(frame.url()).hostname, opts.domain)) passedLogin = true;
      if (frame !== page.mainFrame() || !opts.parent || !URL.canParse(frame.url())) return;
      if (isSameSiteHost(new URL(frame.url()).hostname, opts.parent.domain)) viaProvider = true;
    });
    const presses = opts.presses ?? new Map<string, number>();
    // A site needs one pop-up for this, and some a second. It cannot fill the computer with them.
    context.on("page", () => {
      const popups = context.pages().filter((p) => p !== page && !p.isClosed());
      for (const old of popups.slice(0, -2)) void old.close().catch(() => {});
    });
    const again = new StepsAgain(context, { hosts: opts.providerHosts ?? [], steps: opts.config.ssoSteps, key: opts.stepKey, accounts: opts.config.ssoAccounts, taken: opts.taken ?? new Set(), justGiven: opts.justGiven });
    page.on("request", (req) => {
      if (!opts.parent || !req.isNavigationRequest() || !URL.canParse(req.url())) return;
      if (isSameSiteHost(new URL(req.url()).hostname, opts.parent.domain)) viaProvider = true;
    });
    // An app with a service worker is made to open without its site, and looks as usual after the session
    // ended. Its own requests tell: a signed-out person gets 401 again and again.
    const opensWithoutSite = () =>
      page
        .evaluate(async () => Boolean((await navigator.serviceWorker?.getRegistration())?.active) && (await caches.keys()).length > 0)
        .catch(() => false);
    /** The site does not even take the cookies: a session it cannot read. */
    let rejected = false;
    /** What the site answered to the last page. */
    let lastStatus = 0;
    const answers = new Map<string, number>();
    page.on("response", (res) => {
      try {
        const { hostname, pathname } = new URL(res.url());
        const type = res.request().resourceType();
        if (type === "document" && res.frame() === page.mainFrame()) {
          lastStatus = res.status();
          rejected = isSameSiteHost(hostname, opts.domain) && res.status() === 400;
          answers.clear();
        } else if (/^(?:xhr|fetch)$/.test(type) && isSameSiteHost(hostname, opts.domain)) answers.set(pathname, res.status());
      } catch {
        // a frame that is already gone
      }
    });
    /** The app opened, but the site answers its requests with errors, so it says nothing. */
    let copyUnclear = false;
    const onlyACopy = async () => {
      if (!passedLogin && !(await opensWithoutSite())) return false;
      await pause(2000);
      const all = [...answers.values()];
      const refused = all.filter((status) => status === 401).length;
      if (refused >= 2 && refused > all.length * 0.15) return true;
      // An app can also pass there to renew its sign-in. It asks again then, and is refused nothing.
      if (passedLogin && refused >= 2) return true;
      const failed = all.filter((status) => status >= 400).length;
      copyUnclear = failed >= 5 && failed > all.length * 0.6;
      return false;
    };
    let accountUnknown = false;
    let stuckAt: string | undefined;
    /** A button of the person was pressed at the provider, and right after that it has let go. What went wrong then went wrong at the site. */
    let [hasPressed, letGo] = [false, false];
    let signedInAgain = false;
    const atProvider = opts.parent
      ? async () => {
          const hostOf = (p: Page) => (URL.canParse(p.url()) ? new URL(p.url()).hostname : "");
          // Also on a page of the provider that is no sign-in, such as a question about its cookies.
          const there = context
            .pages()
            .filter((p) => !p.isClosed() && (isAtProvider(p.url(), opts.domain) || (opts.providerHosts?.includes(hostOf(p)) ?? false)));
          stuckAt = undefined;
          if (there.length === 0) {
            if (hasPressed) letGo = true;
            return "away" as const;
          }
          viaProvider = true;
          for (const p of there) {
            const { hostname, pathname } = new URL(p.url());
            if (!opts.signInAgain || !opts.providerHosts?.includes(hostname)) continue;
            // A page that does not react is not pressed on and on: that would look like an attack.
            const key = `${hostname}${pathname}`;
            const count = presses.get(key) ?? 0;
            if (count >= MAX_PRESSES) continue;
            const account = opts.config.ssoAccounts?.[hostname];
            let step = await takeProviderStep(p, { host: hostname, account });
            // No rule knows this page. What the person pressed here before does.
            if (step === "none" && (await again.take(p))) {
              step = "pressed";
              hasPressed = true;
            }
            if (step === "pressed") presses.set(key, count + 1);
            accountUnknown = step === "choose";
            if (step === "pressed") {
              signedInAgain = true;
              await pause(700);
              return "busy" as const;
            }
          }
          stuckAt = new URL(there[0]!.url()).hostname;
          for (const p of there) if (await asksPerson(p)) return "stuck" as const;
          return "working" as const;
        }
      : undefined;
    const names = opts.parent
      ? providerNames([opts.parent.domain, ...(opts.providerHosts ?? [])], opts.config.ssoPress?.label ?? opts.button)
      : undefined;
    const pressWay = async () =>
      (await asksToSignIn(page))
        ? pressProviderButton(page, {
            press: opts.config.ssoPress,
            label: opts.button,
            names,
            hosts: opts.providerHosts,
            account: (opts.providerHosts ?? []).map((h) => opts.config.ssoAccounts?.[h]).find((a) => a !== undefined),
          })
        : null;
    let way: WayIn | null = null;
    const wait = (ms: number, opened: string, formMs?: number) =>
      waitUntilSignedIn(page, opts.domain, Math.min(opts.deadlineMs, Date.now() + ms), opened, atProvider, formMs);
    const { appUrl } = opts.config;
    let back = false;
    let stops = 0;
    for (const url of [opts.url, ...(opts.signInPages ?? [])]) {
      if (budget() < 3000) break;
      if (stuckAt !== undefined) {
        // The provider waits for the person. Another way in can still lead past that, but not a third one.
        if (++stops >= 2) break;
        for (const p of context.pages()) if (p !== page) await p.close().catch(() => {});
      }
      passedLogin = false;
      hasPressed = false;
      asked = url;
      const answer = await page.goto(url, { waitUntil: "domcontentloaded", timeout: Math.min(budget(), 15_000) }).catch((err: unknown) => {
        // An answer without a page, such as an empty 400, is an answer too.
        if (!/ERR_HTTP_RESPONSE_CODE_FAILURE|ERR_ABORTED/.test(String(err))) throw err;
        return null;
      });
      if (rejected) continue;
      await page.waitForLoadState("networkidle", { timeout: Math.max(1, Math.min(budget(), 4000)) }).catch(() => {});
      // "Not found" has no login form either. The site has moved the page, and others lead to the new one.
      if (opts.signInAgain && url !== appUrl && [404, 410].includes(answer?.status() ?? 0) && !(await showsLoginForm(page)) && !(await offersSignIn(page))) continue;
      if (opts.signInAgain && opts.parent) {
        // What the person pressed there first, such as a notice. The button of the provider is found below.
        const { label, id } = opts.config.ssoPress ?? { label: "" };
        const isAsking = await asksToSignIn(page);
        const onTheWay = sessions.onTheWay(opts.domain, opts.profile).filter((p) => p.isBefore && (p.isOver || !isAsking) && !((p.label ?? "") === label && p.id === id));
        if (onTheWay.length > 0) await clearWayToForm(page, { known: onTheWay, isKnownOnly: true, isFree: () => asksToSignIn(page), isCovered: async () => false, again: async () => false, left: () => budget() - 10_000 });
      }
      // A check of the browser can end by itself. An error of the server does not.
      back = (await wait((answer?.status() ?? 0) >= 500 ? 3000 : 12_000, url)) && !(await onlyACopy());
      if (back || accountUnknown || !opts.parent || !opts.signInAgain) break;
      // Pressed only on a sign-in page: inside the app a button with the same label can do anything.
      if (!isSameSiteHost(new URL(page.url()).hostname, opts.domain)) continue;
      let pressed = await pressWay();
      if (!pressed && (await pressSignInOffer(page))) {
        // The home page has a "Log in" first, and the button for the provider behind it.
        for (let i = 0; i < 10 && !pressed; i++) {
          await pause(400);
          if (isSameSiteHost(new URL(page.url()).hostname, opts.domain)) pressed = await pressWay();
        }
      }
      if (pressed) {
        way = pressed;
        signedInAgain = true;
        await page.waitForLoadState("networkidle", { timeout: Math.max(1, Math.min(budget(), 3000)) }).catch(() => {});
        // The requests the app made while it was signing in were refused. The check below starts anew.
        passedLogin = false;
        back = (await wait(20_000, url, 7000)) && (Boolean(appUrl) || !(await onlyACopy()));
        if (back || accountUnknown) break;
      }
    }
    // A site that refuses this browser has not signed the person out.
    if (!back && !rejected && (await isHeldBack(page))) {
      return { signedIn: null, capturedCount: 0, finalUrl: page.url(), viaProvider, refused: true, status: lastStatus };
    }
    if (back && signedInAgain && appUrl && budget() > 3000) {
      // Some apps finish the sign-in with requests of their own. Leaving too early would undo it.
      await page.waitForLoadState("networkidle", { timeout: Math.max(1, Math.min(budget(), 5000)) }).catch(() => {});
      await pause(500);
      // The person's own page has the last word on whether this worked.
      passedLogin = false;
      asked = appUrl;
      await page.goto(appUrl, { waitUntil: "domcontentloaded", timeout: Math.min(budget(), 15_000) }).catch(() => {});
      back = (await wait(10_000, appUrl)) && !(await onlyACopy());
    }
    if (back && signedInAgain && budget() > 6000) {
      const { asks } = await sessions.passNotices(page, opts.domain, opts.profile, {
        goal: appUrl,
        asksToSignIn: async () => !isSameSiteHost(new URL(page.url()).hostname, opts.domain) || (await asksToSignIn(page)),
        left: () => budget() - 4000,
        allowLocalhost: opts.allowLocalhost,
        policyCheck: opts.policyCheck,
      });
      if (asks || sessions.signInQuestion(opts.domain, opts.profile)) sessions.setSignInQuestion(opts.domain, opts.profile, asks);
    }
    if (back && copyUnclear) {
      return { signedIn: null, capturedCount: 0, finalUrl: page.url(), viaProvider, refused: true, status: lastStatus };
    }
    const finalUrl = page.url();
    if (!back) return { signedIn: false, capturedCount: 0, finalUrl, viaProvider, ...(accountUnknown ? { accountUnknown } : {}), ...(stuckAt ? { stuckAt } : {}), ...(letGo ? { letGo } : {}) };
    const cap = await sessions.captureFromPlaywrightContext(context, opts.domain, {
      profile: opts.profile,
      verify: false,
      baselineCookieKeys: injected.injectedCookieKeys,
      reconcileDeletions: injected.injectedCookieKeys.length > 0,
      sessionBorn: born,
      hasAsked: true,
      ...(opts.browser === "saved" ? { ownBrowser: true } : {}),
    });
    if (opts.parent && parentInjected && parentBorn) {
      await sessions.captureFromPlaywrightContext(context, opts.parent.domain, {
        profile: opts.parent.profile,
        verify: false,
        baselineCookieKeys: parentInjected.injectedCookieKeys,
        reconcileDeletions: parentInjected.injectedCookieKeys.length > 0,
        sessionBorn: parentBorn,
      });
    }
    if (cap.signedIn && sessions.getStatus(opts.domain, opts.profile)?.createdAt === born) leftBehind = undefined;
    observer?.dispose();
    const seen = observer?.observation();
    if (seen && opts.browser === "saved") seen.fingerprint ??= await readFingerprint(page);
    return {
      signedIn: cap.signedIn ? null : false,
      capturedCount: cap.capturedCount,
      finalUrl,
      viaProvider,
      ...(signedInAgain ? { signedInAgain } : {}),
      ...(way && viaProvider ? { way } : {}),
      ...(seen ? { seen } : {}),
    };
  } catch {
    return null;
  } finally {
    await leftBehind?.().catch(() => {});
    clearTimeout(overdue);
    guard?.dispose();
    await close().catch(() => {});
  }
}
