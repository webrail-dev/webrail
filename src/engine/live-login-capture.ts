import type { BrowserContext, Frame, Page, Request } from "playwright";
import { runInPage, type DeepAll } from "./deep-dom.js";
import { SECOND_STEP_RE, SIGN_UP_RE, asksForName, findLoginField, isSignUpAddress, searchLoginField } from "./login-form.js";
import type { LoginObserver } from "./login-observer.js";
import type { SessionManager } from "./session-manager.js";
import { getRegistrableDomain, isSameNameElsewhere, isSameSiteHost } from "./public-suffix.js";
import { observeAuthHeaders } from "./session-storage.js";

const LOGIN_URL_RE = /(?:^|[/._-])(?:log-?in|sign-?in|signon|sso|auth(?:enticate|orize)?)(?:[/?#._-]|$)/i;
const LOGIN_PAGE_RE = /(?:^|\/)(?:log-?in|sign-?in|signon|sign_in|log_in)(?:\.[a-z]+)?\/?$/i;

const PROVIDER_HOST_RE =
  /^(?:login|signin|sso|auth|accounts?|idp|id|identity|adfs|saml|oauth)\d*\.|(?:^|\.)(?:okta(?:preview|-emea)?|onelogin|auth0|duosecurity|pingone|pingidentity|jumpcloud|microsoftonline|cyberark|rippling)\.[a-z.]+$/i;

const LOGIN_HOST_RE = /^(?:login|signin|sso|auth|accounts?|idp|id|identity)\d*\./i;

/** Login pages are named by their path (`/login`) or by their host (`login.example.com`). */
export function isLoginAddress(raw: string): boolean {
  if (!URL.canParse(raw)) return false;
  const url = new URL(raw);
  return LOGIN_URL_RE.test(url.pathname) || LOGIN_HOST_RE.test(url.hostname);
}

/**
 * True on the site's own page for a step before the sign-in is done, also when it holds no field to
 * fill in. Apps use such words for their own pages too (`/w/acme/verification`). Those come with
 * menus and content, and these steps say little and often stand alone.
 */
export async function isSecondStep(page: Page): Promise<boolean> {
  if (page.isClosed() || !URL.canParse(page.url())) return false;
  const { pathname } = new URL(page.url());
  if (!SECOND_STEP_RE.test(pathname) && !SIGN_UP_RE.test(pathname)) return false;
  return runInPage(page, (deepAll) => {
    const text = (document.body?.innerText ?? "").replace(/\s+/g, " ").trim();
    const shown = (el: HTMLElement) => el.offsetWidth > 4 && el.offsetHeight > 4;
    return text.length < 1200 && !deepAll("nav, [role=navigation], aside, [role=menubar], [role=grid], table").some(shown);
  }).catch(() => false);
}

/** True for the address of a page where a new account is made. */

/** True while the window is at another site to sign in, for example at Google waiting for a passkey. */
export function isAtProvider(raw: string, target: string): boolean {
  if (!URL.canParse(raw) || !/^https?:/.test(raw)) return false;
  const { hostname } = new URL(raw);
  return !isSameSiteHost(hostname, target) && (isLoginAddress(raw) || PROVIDER_HOST_RE.test(hostname));
}

/** A form that asks for the name first can already hold its password field, hidden until the next step. */
function asksForNameFirst(deepAll: DeepAll): boolean {
  const shown = (el: HTMLElement) => el.offsetWidth > 4 && el.offsetHeight > 4;
  return (
    deepAll('input[autocomplete~="username"]').some(shown) &&
    deepAll('input[type="password"], input[autocomplete="current-password"]').length > 0
  );
}

/** A sign-in page can hold no field at all, only buttons such as "Continue with Google". */
function hasSignInButton(deepAll: DeepAll): boolean {
  const re = /(?:continue|sign ?in|log ?in) (?:with|using)|\uB85C (?:\uACC4\uC18D|\uB85C\uADF8\uC778)|\uB85C\uADF8\uC778/i;
  // A provider can draw its button itself, in a frame of its own.
  if (deepAll("iframe").some((f) => f.offsetWidth > 100 && f.offsetHeight > 25 && f.offsetHeight < 80 && /^https:\/\/(?:accounts?|login|auth|id|sso)\.[^/]+\/[^?]*button/i.test((f as HTMLIFrameElement).src))) return true;
  return deepAll("button, a, [role=button], input[type=submit]").some(
    (el) => el.offsetWidth > 4 && re.test((el as HTMLInputElement).value || el.innerText || ""),
  );
}

/** True while a page still asks the person to sign in: a password, a code, or a name on a login URL. */
export async function showsLoginForm(page: Page): Promise<boolean> {
  if (page.isClosed()) return false;
  const inPage = () => false;
  const secret = await searchLoginField(page, "password", inPage);
  // Text is hidden for other reasons as well: the number on a card, a key in the settings.
  if (secret && (!secret.isMasked || isLoginAddress(page.url()) || (await asksForName(page)))) return true;
  if (!URL.canParse(page.url())) return false;
  if (await runInPage(page, oneTimeCodeAsked).catch(() => false)) return true;
  if (isLoginAddress(page.url()) && (await findLoginField(page, "username", inPage)) !== null) return true;
  if (await runInPage(page, asksForNameFirst).catch(() => false)) return true;
  return LOGIN_PAGE_RE.test(new URL(page.url()).pathname) && (await runInPage(page, hasSignInButton).catch(() => false));
}

/** True while a page without a login form still offers a visitor to sign in, like most home pages. */
export const offersSignIn = (page: Page): Promise<boolean> => findSignInOffer(page, false);

/**
 * Presses the site's own "Log in", to open its sign-in page or window. A button of a provider is left
 * alone: which one is the right one is known to `pressProviderButton` only. `reached` presses only what a click of a
 * person would reach: what lies over a page can be an agreement, and nobody gets past that by a link below it.
 */
export const pressSignInOffer = (page: Page, how?: "reached"): Promise<boolean> => findSignInOffer(page, how ?? true);

/**
 * True where a visitor is asked to sign in. Pages for somebody who is signed in can look alike: a
 * security page has a password field, and next to it the buttons that take a way to sign in away.
 */
export async function asksToSignIn(page: Page): Promise<boolean> {
  if (page.isClosed() || !URL.canParse(page.url())) return false;
  const { pathname } = new URL(page.url());
  if (/(?:^|\/)(?:settings?|preferences|security|profile|connections|integrations|connected[-_]?(?:apps|accounts))(?:[/.]|$)/i.test(pathname) && !LOGIN_URL_RE.test(pathname)) return false;
  // Somebody who is signed in changes and saves things here. A sign-in form is never "saved".
  const edits = await runInPage(page, (deepAll) => {
    const shown = (el: HTMLElement) => el.offsetWidth > 4 && el.offsetHeight > 4;
    const text = (el: HTMLElement) => ((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").trim();
    const buttons = deepAll("button, input[type=submit], input[type=button], [role=button]").filter(
      (el) => shown(el) && !el.closest('[id*="cookie" i], [class*="cookie" i], [id*="consent" i], [class*="consent" i], [id*="onetrust" i], [class*="ketch" i]'),
    );
    if (buttons.some((el) => /^(?:save|update|change|edit|apply)(?: (?:changes?|password|e-?mail|profile|account|settings|details|my \w+))?$|^(?:\uC800\uC7A5|\uBCC0\uACBD|\uC218\uC815|\uC801\uC6A9|\uBE44\uBC00\uBC88\uD638 ?\uBCC0\uACBD)(?:\uD558\uAE30)?$|^(?:\u4FDD\u5B58|\u5909\u66F4|\u66F4\u65B0|\u5909\u66F4\u3092\u4FDD\u5B58|\u4FEE\u6539|\u66F4\u6539)(?:\u3059\u308B)?$|^(?:speichern|ändern|aktualisieren|enregistrer|modifier|guardar|cambiar|actualizar|salvar|alterar|salva|modifica|opslaan|wijzigen|spara|zapisz|\u0441\u043E\u0445\u0440\u0430\u043D\u0438\u0442\u044C|\u0438\u0437\u043C\u0435\u043D\u0438\u0442\u044C|kaydet|lưu)(?: .{0,20})?$/i.test(text(el)))) return true;
    // A sign-in page can remember the name, but then it says "Log in" as well.
    const filled = (deepAll("input") as HTMLInputElement[]).some((el) => shown(el) && /^(?:text|email|)$/.test(el.type) && /user|mail|login|account/i.test(`${el.name} ${el.id} ${el.autocomplete}`) && el.value.trim() !== "");
    return filled && !deepAll("button, a, input[type=submit], [role=button]").some((el) => shown(el) && /^(?:log ?in|sign ?in|log ?on|continue|next|\uB85C\uADF8\uC778|\uACC4\uC18D|\uB2E4\uC74C|\u30ED\u30B0\u30A4\u30F3|\u6B21\u3078|\u767B\u5F55|\u767B\u5165|anmelden|einloggen|weiter|se connecter|suivant|iniciar sesión|entrar|accedi|inloggen|logga in|\u0432\u043E\u0439\u0442\u0438)(?:\uD558\uAE30)?$/i.test(text(el)));
  }).catch(() => true);
  if (edits) return false;
  if (await offersSignIn(page)) return true;
  const inside = await runInPage(page, (deepAll) =>
    deepAll("a, button, [role=button], [role=menuitem]").some((el) => /^(?:log|sign) ?(?:out|off)$|^\uB85C\uADF8\uC544\uC6C3$|^\u30ED\u30B0\u30A2\u30A6\u30C8$|^\u9000\u51FA(?:\u767B\u5F55)?$|^\u767B\u51FA$|^abmelden$|^(?:se )?déconne(?:xion|cter)$|^cerrar sesión$|^sair$|^esci$|^uitloggen$|^logga ut$|^\u0432\u044B\u0439\u0442\u0438$/i.test((el.innerText || el.getAttribute("aria-label") || "").trim())),
  ).catch(() => true);
  if (inside || !(await showsLoginForm(page))) return false;
  const inPage = () => false;
  return !(await findLoginField(page, "password", inPage)) || (await findLoginField(page, "username", inPage)) !== null;
}

/**
 * True where the site offers its own sign-in to a visitor: a plain "Log in" at the top or in the menu. A
 * page for somebody who is signed in can have a "Partner login" at its foot.
 */
export const offersMainSignIn = (page: Page): Promise<boolean> => findSignInOffer(page, "main");

async function findSignInOffer(page: Page, press: boolean | "main" | "reached"): Promise<boolean> {
  if (page.isClosed()) return false;
  return runInPage(page, (deepAll, pressIt) => {
      const visible = (el: HTMLElement) => el.offsetWidth > 4 && el.offsetHeight > 4;
      const elements = deepAll("a, button, [role=button], input[type=submit]").filter(visible);
      // Pages can be about signing in: a design library has a category "Login", a forum a topic. An
      // offer leads to a sign-in address, stands at the top, or is most of what the page has to say.
      const short = (document.body?.innerText ?? "").length < 1500;
      const isOffer = (el: HTMLElement) => {
        const href = el.closest("a")?.getAttribute("href") ?? "";
        // A button leads nowhere by itself, so it is what it says.
        if (!href || /^(?:#|javascript:)/i.test(href)) return true;
        const inPlace =
          short || el.closest("header, nav, form, dialog, [role=banner], [role=navigation], [role=dialog]") !== null;
        if (!URL.canParse(href, location.href)) return inPlace;
        const { hostname, pathname, searchParams } = new URL(href, location.href);
        const signIn = /(?:log|sign)[-_ ]?(?:in|on)(?![a-z])|connexion|anmeld|inlogg|einlogg|iniciar[-_]?sesion|accedi/i;
        if (/^(?:log-?ins?|sign-?in|sso|auth|accounts?|id|nid)\d*\./i.test(hostname)) return true;
        if (/^\/(?:[\w.-]+\/)?(?:[\w-]*log[-_]?in|sign[-_]?in|logon|sign[-_]?on|auth|sso)(?:[/.-]|$)/i.test(pathname)) return true;
        if (/(?:^|\/)[\w-]*(?:connexion|se-connecter|anmeld(?:en|ung)|inloggen|einloggen|iniciar[-_]?sesion|acceso|accedi|logowanie)[\w-]*(?:[/.]|$)/i.test(pathname)) return true;
        // The page itself can be named in a parameter: `index.php?title=Special:UserLogin`, `ucp.php?mode=login`.
        const parameters = [...searchParams];
        if (parameters.some(([k, v]) => /^(?:title|act|action|mode|mod|do|page|view|route|op|cmd|module)$/i.test(k) && signIn.test(v))) return true;
        // A list about signing in, such as the screens called "Login" in a library of designs.
        if (parameters.some(([k, v]) => /^(?:q|query|s|search|keyword|filter|filters|category|tag|tags|topic|label)$/i.test(k) && signIn.test(v))) return false;
        if (inPlace) return true;
        // Elsewhere a link that leads deeper into this site is a topic or a category.
        const deeper = hostname === location.hostname && pathname.split("/").filter(Boolean).length > 1;
        return el.getBoundingClientRect().top + scrollY < 160 && (!deeper || /account|session|member|auth|identity/i.test(pathname));
      };
      const linesOf = (el: HTMLElement) => [((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").trim()]
        // A sign-in link can have a second line: "Hello, sign in" above "Account & Lists". Rows of a
        // mailbox or a task list are links of several lines too, with titles such as "New sign in".
        .flatMap((text) => {
          const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
          if (lines.length !== 2 || text.length > 40) return [text];
          return /^(?:(?:(?:my |your )?account|hello|hi|welcome)\b|\uB0B4 ?\uC815\uBCF4|\uB9C8\uC774 ?\uD398\uC774\uC9C0)/i.test(lines[0]!) ? [text, ...lines] : [text, lines[0]!];
        })
        .filter((text) => text.length > 0 && text.length <= 32);
      const everything = elements.map((el) => (el.innerText || el.getAttribute("aria-label") || "").trim());
      if (everything.some((t) => t.length <= 32 && /(?:log|sign) ?(?:out|off)$|\uB85C\uADF8\uC544\uC6C3|\u30ED\u30B0\u30A2\u30A6\u30C8|\u9000\u51FA|abmelden|déconnexion|cerrar sesión/i.test(t))) return false;
      const by =
        /^(?:(?:continue|start) (?:with|using) (?:google|github|gitlab|bitbucket|apple|microsoft|facebook|slack|linkedin|discord|okta|sso|saml|e-?mail|a? ?passkey)|(?:log|sign) ?in (?:with|using|via) .+|(?:google|\uAD6C\uAE00|github|apple|\uC560\uD50C|\uCE74\uCE74\uC624|\uB124\uC774\uBC84|\uC774\uBA54\uC77C|\uD734\uB300\uD3F0)(?:\uD1A1|\uACC4\uC815|\uC544\uC774\uB514| \uACC4\uC815| \uC544\uC774\uB514)?(?:\uC73C\uB85C|\uB85C) ?(?:\uACC4\uC18D|\uC2DC\uC791|\uB85C\uADF8\uC778)(?:\uD558\uAE30)?|(?!.*(?:\u30C7\u30D0\u30A4\u30B9|\u7AEF\u672B|\u573A\u6240|\u8BBE\u5907)).{2,20}(?:\u3067|\u3092\u4F7F\u7528\u3057\u3066|\u3092\u4F7F\u3063\u3066)(?:\u30ED\u30B0\u30A4\u30F3|\u30B5\u30A4\u30F3\u30A4\u30F3)(?:\u3059\u308B)?|(?:\u4F7F\u7528|\u901A\u8FC7|\u900F\u904E|\u7528|\u4EE5) ?(?!.*\u8BBE\u5907).{2,20}(?:\u767B\u5F55|\u767B\u5165|\u767B\u9304)|mit .{2,24} (?:anmelden|einloggen)|(?:anmelden|einloggen) (?:mit|über) .{2,24}|(?:se connecter|s['’]identifier) (?:avec|via) .{2,24}|(?:iniciar sesión|iniciar sessão|fazer login) (?:con|com|usando) .{2,24}|accedi (?:con|tramite) .{2,24}|(?:inloggen|aanmelden) (?:met|via) .{2,24}|logga in med .{2,24}|zaloguj(?: się)? (?:przez|z|za pomocą) .{2,24}|\u0432\u043E\u0439\u0442\u0438 (?:\u0447\u0435\u0440\u0435\u0437|\u0441 \u043F\u043E\u043C\u043E\u0449\u044C\u044E|\u0441) .{2,24}|.{2,20} ile (?:giriş yap|oturum aç)|đăng nhập (?:bằng|với) .{2,24})$/i;
      // "Continue with" is said of lessons and orders as well, so the rest has to be a way to sign in.
      const way = "(?:google|github|gitlab|bitbucket|apple|microsoft|facebook|slack|linkedin|discord|okta|twitter|x|kakao|naver|line|yahoo|sso|saml|passkey|e-?mail|mail|correo|courriel|\u30E1\u30FC\u30EB(?:\u30A2\u30C9\u30EC\u30B9)?|\u96FB\u8A71\u756A\u53F7|\u90AE\u7BB1|\u90F5\u7BB1|\u624B\u673A|\u624B\u6A5F|\u5FAE\u4FE1|\u652F\u4ED8\u5B9D)(?:[ -]?(?:konto|account|\u30A2\u30AB\u30A6\u30F3\u30C8|\u8D26\u53F7|\u5E33\u865F))?";
      const goesOn = new RegExp(
        `^(?:${way} ?(?:\u3067|\u3092\u4F7F\u7528\u3057\u3066|\u3092\u4F7F\u3063\u3066)(?:\u7D9A\u3051\u308B|\u7D9A\u884C|\u767B\u9332|\u59CB\u3081\u308B|\u306F\u3058\u3081\u308B)(?:\u3059\u308B)?|(?:\u4F7F\u7528|\u901A\u8FC7|\u900F\u904E|\u7528|\u4EE5) ?${way} ?(?:\u7EE7\u7EED|\u7E7C\u7E8C)|(?:weiter|fortfahren) (?:mit|über) ${way}|mit ${way} (?:fortfahren|weiter)|continuer (?:avec|via) ${way}|(?:continuar|entrar|acceder|ingresar) (?:con|com|usando) (?:el |tu |su |o )?${way}|continua (?:con|tramite) ${way}|doorgaan (?:met|via) ${way}|fortsätt med ${way}|kontynuuj (?:przez|z|za pomocą) ${way}|\u043F\u0440\u043E\u0434\u043E\u043B\u0436\u0438\u0442\u044C (?:\u0447\u0435\u0440\u0435\u0437|\u0441 \u043F\u043E\u043C\u043E\u0449\u044C\u044E|\u0441) ${way}|${way} ile devam et|tiếp tục (?:bằng|với) ${way})$`,
        "i",
      );
      // One label for both: "Sign in or create account".
      const both =
        /^(?:log ?in|sign ?in|\uB85C\uADF8\uC778)\s*(?:\/|\||·|&|or|and|\uB610\uB294)\s*(?:sign ?up|register|join|create (?:an )?account|(?:\uD68C\uC6D0)? ?\uAC00\uC785)$|^(?:sign ?up|register|join|(?:\uD68C\uC6D0)? ?\uAC00\uC785)\s*(?:\/|\||·|&|or|and|\uB610\uB294)\s*(?:log ?in|sign ?in|\uB85C\uADF8\uC778)$/i;
      // Titles of mails and tasks end in the same words.
      const title =
        /(?:can(?:'|’)?t|cannot|unable to|new|recent|last|failed|slow|fix|broken) (?:log|sign) ?(?:in|on)$|(?:\uC0C8|\uC0C8\uB85C\uC6B4|\uCD5C\uADFC|\uB9C8\uC9C0\uB9C9|\uC5D0\uC11C) ?\uB85C\uADF8\uC778$/i;
      // A few sites say "Enter". That is a sign-in only when the address says so as well.
      const enters = (el: HTMLElement) => /^\/enter(?:[/?]|$)/i.test(el.closest("a")?.getAttribute("href") ?? "") && linesOf(el).some((t) => /^enter$/i.test(t));
      const isLabel = (t: string) =>
        by.test(t) || goesOn.test(t) || both.test(t) || /already have an account/i.test(t) || (t.length <= 24 && !title.test(t) && /(?:^|\s)(?:log ?in|sign ?in|log ?on|\uB85C\uADF8\uC778(?:\uD558\uAE30)?|\u30ED\u30B0\u30A4\u30F3|\u767B\u5F55|\u767B\u5165|anmelden|einloggen|se connecter|connexion|iniciar sesión|entrar|ingresar?|acceder|accedi|inloggen|zaloguj(?: się)?|logga in|\u0432\u043E\u0439\u0442\u0438|giriş yap|đăng nhập)$/i.test(t));
      const offers = elements.filter((el) => isOffer(el) && (linesOf(el).some(isLabel) || enters(el)));
      if (!pressIt) return offers.length > 0;
      const plain =
        /^(?:log ?in|sign ?in|log ?on|\uB85C\uADF8\uC778(?:\uD558\uAE30)?|\u30ED\u30B0\u30A4\u30F3|\u767B\u5F55|\u767B\u5165|anmelden|einloggen|se connecter|connexion|iniciar sesión|entrar|ingresar?|acceder|accedi|inloggen|zaloguj(?: się)?|logga in|\u0432\u043E\u0439\u0442\u0438|giriş yap|đăng nhập)$/i;
      const provider = /google|\uAD6C\uAE00|github|gitlab|bitbucket|apple|\uC560\uD50C|microsoft|\uB9C8\uC774\uD06C\uB85C\uC18C\uD504\uD2B8|facebook|\uD398\uC774\uC2A4\uBD81|slack|linkedin|discord|okta|twitter|kakao|\uCE74\uCE74\uC624|naver|\uB124\uC774\uBC84|\bline\b|\uB77C\uC778|\bsso\b|passkey|\uD328\uC2A4\uD0A4/i;
      if (pressIt === "main") {
        const small = (document.body?.innerText ?? "").length < 1500;
        return offers.some(
          (el) =>
            (linesOf(el).some((t) => plain.test(t) || both.test(t)) || enters(el)) &&
            !el.closest("footer, [role=contentinfo]") &&
            (small || el.closest("header, nav, [role=banner], [role=navigation]") !== null || el.getBoundingClientRect().top + scrollY < 200),
        );
      }
      // The button of a form that has its password field already opens nothing. It would send the form as it is.
      const sends = (el: HTMLElement) =>
        (el as HTMLButtonElement).type === "submit" &&
        deepAll.passwordsAmong(Array.from((el as HTMLButtonElement).form?.elements ?? []).filter((i): i is HTMLInputElement => i instanceof HTMLInputElement && deepAll.isShown(i))).length > 0;
      const own = offers.filter((el) => (pressIt !== "reached" || deepAll.isReached(el)) && !sends(el) && !linesOf(el).some((t) => by.test(t) || goesOn.test(t) || provider.test(t)));
      const offer = own.find((el) => linesOf(el).some((t) => plain.test(t))) ?? own[0];
      offer?.click();
      return offer !== undefined;
    }, press).catch(() => false);
}

/** True while a puzzle for people lies on the page. Only a person can go on from there. */
export async function showsPuzzle(page: Page): Promise<boolean> {
  if (page.isClosed()) return false;
  return runInPage(page, (deepAll) =>
    deepAll("iframe").some((el) => {
      const src = (el as HTMLIFrameElement).src;
      if (!/arkoselabs|funcaptcha|captcha|challenges\.cloudflare\.com|geetest/i.test(src) || /size=invisible|\/anchor\?/i.test(src)) return false;
      const r = el.getBoundingClientRect();
      return r.width > 240 && r.height > 240 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth && getComputedStyle(el).visibility !== "hidden" && Number(getComputedStyle(el).opacity) > 0.1;
    }),
  ).catch(() => false);
}

/**
 * True while the site shows a check for robots, a refusal or an error instead of its pages. That says
 * nothing about a sign-in. Pages of the site itself can hold such a check too, so the page must have
 * little else on it.
 */
export async function isHeldBack(page: Page): Promise<boolean> {
  if (page.isClosed()) return false;
  return runInPage(page, (deepAll) => {
      const [entry] = performance.getEntriesByType("navigation") as Array<PerformanceNavigationTiming & { responseStatus?: number }>;
      const status = entry?.responseStatus ?? 0;
      if (location.protocol === "chrome-error:" || status === 403 || status === 429 || status >= 500) return true;
      const text = (document.body?.innerText ?? "").replace(/\s+/g, " ").trim();
      if (text.length > 700) return false;
      if (/(?:^|\/)[\w-]*captcha[\w-]*(?:[/.]|$)/i.test(location.pathname)) return true;
      const re =
        /prove your humanity|(?:verify|confirm|make sure|checking) (?:that |if )?you(?:'|’)?(?: a)?re (?:a )?(?:human|not a (?:ro)?bot)|are you a (?:ro)?bot|checking your browser|^just a moment|press (?:&|and) hold|complete the (?:security check|challenge|captcha)|\uC0AC\uB78C\uC778\uC9C0 \uD655\uC778|\uB85C\uBD07\uC774 \uC544\uB2D8|\uC790\uB3D9 ?\uC785\uB825 ?\uBC29\uC9C0/i;
      if (re.test(document.title) || re.test(text)) return true;
      // The badge of an invisible check is on ordinary pages and asks nothing.
      return deepAll(
        'iframe[src*="recaptcha/api2/anchor"]:not([src*="size=invisible"]), iframe[src*="recaptcha/enterprise/anchor"]:not([src*="size=invisible"]), iframe[src*="hcaptcha.com"], iframe[src*="challenges.cloudflare.com"], iframe[src*="captcha-delivery.com"]',
      ).some((el) => el.offsetWidth > 100 && el.offsetHeight > 50 && getComputedStyle(el).visibility !== "hidden");
    }).catch(() => false);
}

/** Asks every page. A page that is closing answers "no" to anything, so then there is no answer. */
async function askEach(pages: Page[], ask: (page: Page) => Promise<boolean>): Promise<boolean[] | undefined> {
  const answers = await Promise.all(
    pages.map(async (page) => {
      const answer = await ask(page).catch(() => undefined);
      return (await page.evaluate(() => true).catch(() => false)) ? answer : undefined;
    }),
  );
  return answers.includes(undefined) ? undefined : (answers as boolean[]);
}

function oneTimeCodeAsked(deepAll: DeepAll): boolean {
  return deepAll('input[autocomplete="one-time-code"]').some((field) => field.offsetWidth > 4);
}

/** True for the second step of a sign-in: a code is asked for, and neither a name nor a password. */
async function asksOnlyForCode(page: Page): Promise<boolean> {
  if (page.isClosed() || !(await runInPage(page, oneTimeCodeAsked).catch(() => false))) return false;
  const anywhere = () => true;
  return !(await findLoginField(page, "password", anywhere)) && !(await findLoginField(page, "username", anywhere));
}

/**
 * After a sign-in, a lone password field on another page is a setting or a check. A form that also
 * asks for the name, or that sits on a login address, means the sign-in did not work after all.
 */
async function askedToLogInAgain(page: Page): Promise<boolean> {
  if (!(await showsLoginForm(page))) return false;
  const { pathname } = new URL(page.url());
  if (LOGIN_PAGE_RE.test(pathname)) return true;
  if (/settings|security|account|profile|password|preferences/i.test(pathname)) return false;
  return isLoginAddress(page.url()) || (await findLoginField(page, "username", () => false)) !== null;
}

/**
 * Saves the session while a person signs in, because nothing can be read once the window is closed.
 */
/**
 * Whether this address belongs to somebody who signs people in for others. Such a page is told for whom it does so
 * and where to send the person afterwards; a site that has only moved is told neither. Not every one of them says so,
 * so this alone never makes a sign-in usable.
 */
export function signsInForAnother(raw: string, start: string): boolean {
  if (!URL.canParse(raw)) return true;
  const url = new URL(raw);
  if (PROVIDER_HOST_RE.test(url.hostname)) return true;
  const site = (getRegistrableDomain(start) ?? start).toLowerCase();
  let whole = raw.toLowerCase();
  // An address inside of an address is written in code, sometimes twice.
  for (let i = 0; i < 2; i++) {
    try {
      whole += ` ${decodeURIComponent(whole)}`;
    } catch {
      break;
    }
  }
  if (whole.includes(site)) return true;
  const given = [...url.searchParams, ...new URLSearchParams(url.hash.replace(/^#\/?[^?]*\?|^#/, ""))];
  return given.some(([name]) => /^(?:client_?id|redirect_?ur[il]|response_type|saml(?:request|response)|relaystate|wa|wtrealm|service|openid\..+)$/i.test(name));
}

export function createLiveBrowserSessionCapture(opts: {
  context: BrowserContext;
  initialPage: Page;
  getTargetDomain: () => string;
  /**
   * The person gave an address, and the site can have moved: it answers with another address of its own, and the
   * sign-in is there. Told whenever it changes, with nothing when the window is back at the address that was given.
   */
  onMoved?: (host: string | undefined) => void;
  onMainFrameNavigate?: (url: string) => void;
  profile: string;
  sessionManager: SessionManager;
  intervalMs?: number;
  /** Learns from the sign-in what the session needs later. */
  observer?: LoginObserver;
}) {
  let disposed = false;
  let inFlight: Promise<void> | null = null;
  let liveSnapshotCompleted = false;
  let lastCaptured:
    | { domain: string; profile: string; capturedCount: number; liveCookieCount: number }
    | undefined;
  /** Last answer of `showsLoginForm`; undefined right after a page change, until it is asked again. */
  let loginFormOpen: boolean | undefined;
  /** Whether each site had a saved session when this window first showed it. */
  const existedBefore = new Map<string, boolean>();
  /** A login form was there and then gave way to the site. */
  let signedInHere = false;
  /** What the browser had when somebody was signed in here in this window. */
  let heldThen: { domain: string; agreed: Map<string, string> } | undefined;
  let hasSignedOut = false;
  let formSeen = false;
  /** No login form appeared yet, and the page still offers to sign in: this is a visitor. */
  let onlyVisiting = false;
  /** How often in a row the page offered to sign in although a login form had been there before. */
  let offeredAgain = 0;
  /** The site shows a check for robots and has not said yet who is visiting. */
  let humanCheck = false;
  /** Where the sign-in was still going on, when it was: at a provider, or at a step after the password. */
  let unfinishedAt: string | undefined;
  /** What the browser held while the site last asked to sign in. */
  let asVisitor: Set<string> | undefined;
  /** Where the given address led by itself, before anybody could press anything. */
  let ledTo: string | undefined;
  /** The same, while the window is there or somewhere on the way from there. */
  let movedTo: string | undefined;
  let hasArrived = false;
  /** Some address on the way said that somebody signs people in there for others. What comes after it says nothing. */
  let isForAnother = false;
  const targetNow = () => movedTo ?? opts.getTargetDomain().trim();
  const moveTo = (now: string | undefined) => {
    if (now === movedTo) return;
    if (!now && lastCaptured && isSameSiteHost(lastCaptured.domain, movedTo!)) lastCaptured = undefined;
    movedTo = now;
    asVisitor = undefined;
    opts.onMoved?.(now);
  };
  /**
   * Another name can be the same company, or its sign-in service, or somebody else altogether. Only the person knows,
   * so until they have said it the sign-in there opens nothing but the sites behind it.
   */
  const wasUsable = new Map<string, boolean>();
  const isUnsure = (host: string | undefined): host is string => host !== undefined && !isSameNameElsewhere(opts.getTargetDomain().trim(), host) && wasUsable.get(host) !== true;
  /** Every address the first page asks for, also those that only lead on, until somebody could do something there. */
  const onWay = (req: Request) => {
    if (!opts.onMoved || isForAnother || formSeen || !req.isNavigationRequest()) return;
    try {
      if (req.frame() !== opts.initialPage.mainFrame()) return;
    } catch {
      return;
    }
    const start = opts.getTargetDomain().trim();
    if (!start || !URL.canParse(req.url()) || !/^https?:/.test(req.url())) return;
    const { hostname } = new URL(req.url());
    if (isSameSiteHost(hostname, start) || (ledTo && !isSameSiteHost(hostname, ledTo)) || !signsInForAnother(req.url(), start)) return;
    isForAnother = true;
    ledTo = undefined;
    moveTo(undefined);
  };
  const noteArrival = (raw: string) => {
    if (!opts.onMoved || !/^https?:/.test(raw) || !URL.canParse(raw)) return;
    const start = opts.getTargetDomain().trim();
    const { hostname } = new URL(raw);
    const isFirst = !hasArrived;
    hasArrived = true;
    const isBack = isSameSiteHost(hostname, start);
    if (isFirst && start && !isBack && !isForAnother && !signsInForAnother(raw, start)) {
      ledTo = hostname;
      trail.push(start);
    }
    // Somebody who signs people in for others sends them back, and then it was only on the way.
    moveTo(isBack ? undefined : ledTo && isSameSiteHost(hostname, ledTo) ? ledTo : movedTo);
  };
  /** Sites in the order the window showed them. A provider sits between two visits to the same site. */
  const trail: string[] = [];
  const isStopover = (host: string) =>
    trail.some((h, i) => h === host && i > 0 && trail[i + 1] !== undefined && isSameSiteHost(trail[i - 1]!, trail[i + 1]!));
  const trackedPages = new Set<Page>();
  const pageCleanups: Array<() => void> = [];
  observeAuthHeaders(opts.context);

  const captureSnapshotOnce = async (): Promise<void> => {
    if (disposed) return;
    if (inFlight) {
      await inFlight.catch(() => {});
      return;
    }
    const targetDomain = targetNow();
    if (!targetDomain || targetDomain === "(unknown host)") return;
    if (!existedBefore.has(targetDomain)) {
      const before = opts.sessionManager.getStatus(targetDomain, opts.profile);
      existedBefore.set(targetDomain, before !== null);
      wasUsable.set(targetDomain, before !== null && !before.config.ssoOnly);
      if (before?.pendingHandoffId) opts.observer?.noteWaitedFor();
    }
    const task = (async () => {
      try {
        const open = [...trackedPages].filter((p) => !p.isClosed());
        if (open.length > 0) {
          const asks = signedInHere ? askedToLogInAgain : showsLoginForm;
          const asking = await Promise.race([
            askEach(open, asks),
            new Promise<undefined>((r) => setTimeout(() => r(undefined), 1500).unref()),
          ]);
          if (asking !== undefined) {
            loginFormOpen = asking.some(Boolean);
            if (loginFormOpen) formSeen = true;
            const page = open[asking.indexOf(true)];
            if (page) await opts.observer?.noteLoginForm(page);
            else if (open[0]) await opts.observer?.noteOpenPage(open[0]);
            for (const p of open) if (isAtProvider(p.url(), targetDomain)) await opts.observer?.noteProviderPage(p);
          }
        }
        if (!loginFormOpen && !formSeen && open.length > 0) {
          onlyVisiting = (await askEach(open, offersSignIn))?.some(Boolean) ?? onlyVisiting;
        } else if (formSeen && !loginFormOpen && open.length > 0) {
          // Whoever gave up at the form, or was sent back from a provider, is a visitor again. A page can
          // show its offer for a moment before it knows the person, so once is not enough.
          const offers = (await askEach(open, offersMainSignIn))?.some(Boolean);
          if (offers !== undefined) offeredAgain = offers ? offeredAgain + 1 : 0;
          onlyVisiting = offeredAgain >= 2;
          if (onlyVisiting) signedInHere = false;
        } else if (formSeen) {
          offeredAgain = 0;
          onlyVisiting = false;
        }
        const asks = Boolean(loginFormOpen || onlyVisiting);
        const onlyCode = asks && !onlyVisiting && ((await askEach(open, asksOnlyForCode))?.some(Boolean) ?? false);
        opts.observer?.noteVisitor(asks, onlyCode);
        if (asks) asVisitor = await opts.sessionManager.signInCookiesIn(opts.context, targetDomain);
        if (open.length > 0) humanCheck = (await askEach(open, isHeldBack))?.some(Boolean) ?? humanCheck;
        // Leaving the login form is not enough: the next page can be Google asking for a passkey, or the
        // site waiting for a tap on the phone. Neither has a field, and the site still knows no one.
        if (open.length > 0) {
          const steps = await Promise.all(open.map(async (p) => formSeen && (await isSecondStep(p))));
          // A page to make an account comes after the provider has sent somebody back whom the site does
          // not know, however much the page in between looked like the site itself.
          const unfinished = open.find((p, i) =>
            signedInHere ? steps[i] && isSignUpAddress(p.url()) : (!lastCaptured && isAtProvider(p.url(), targetDomain)) || steps[i],
          );
          unfinishedAt = unfinished ? new URL(unfinished.url()).hostname : undefined;
        }
        if ((loginFormOpen || onlyVisiting) && heldThen?.domain === targetDomain) {
          // Somebody signed out. What the site took away is no sign-in for anybody any more. Whoever only gives up at
          // the form had none of it in this window, and keeps the old one.
          if (!hasSignedOut) opts.observer?.noteSignedOut();
          hasSignedOut = true;
          await opts.sessionManager.takeHome(opts.context, targetDomain, opts.profile, heldThen.agreed);
        }
        if (loginFormOpen || onlyVisiting || unfinishedAt || (humanCheck && !signedInHere)) {
          // Visitor cookies are not a session. Nothing is saved while the site asks to log in, and
          // what was saved before the form appeared goes too, in case the window is killed now.
          if (existedBefore.get(targetDomain) === false && opts.sessionManager.getStatus(targetDomain, opts.profile)) {
            opts.sessionManager.delete(targetDomain, opts.profile);
            if (lastCaptured && isSameSiteHost(lastCaptured.domain, targetDomain)) lastCaptured = undefined;
          }
          return;
        }
        const cap = await Promise.race([
          opts.sessionManager.captureFromPlaywrightContext(opts.context, targetDomain, {
            profile: opts.profile,
            verify: false,
            reconcileDeletions: true,
            ownBrowser: true,
            keepalive: true,
          }),
          new Promise<null>((r) => {
            const t = setTimeout(() => r(null), 1500);
            if (typeof t.unref === "function") t.unref();
          }),
        ]);
        if (cap) {
          liveSnapshotCompleted = true;
          // At once, because the window can be ended at any moment.
          if (movedTo && targetDomain === movedTo && isUnsure(movedTo)) opts.sessionManager.keepOnlyForSso(targetDomain, opts.profile);
          if (cap.signedIn) {
            hasSignedOut = false;
            heldThen = { domain: targetDomain, agreed: await opts.sessionManager.storedIn(opts.context, targetDomain, opts.profile) };
            if (formSeen) signedInHere = true;
            const visitor = asVisitor;
            if (visitor && [...(await opts.sessionManager.signInCookiesIn(opts.context, targetDomain))].some((c) => !visitor.has(c))) {
              opts.observer?.noteSignedIn();
            }
            const identity = opts.observer?.observation().identity;
            if (identity && !isSameSiteHost(identity.host, targetDomain)) {
              await opts.sessionManager.captureIdentitySession(opts.context, identity.host, {
                profile: opts.profile,
                otherHosts: identity.otherHosts,
                onlyForSso: existedBefore.get(identity.host) === false,
              });
            }
            lastCaptured = {
              domain: cap.metadata.domain,
              profile: cap.metadata.profile,
              capturedCount: cap.capturedCount,
              liveCookieCount: cap.liveCookieCount,
            };
          } else if (existedBefore.get(targetDomain) === false) {
            opts.sessionManager.delete(targetDomain, opts.profile);
          }
        }
      } catch {
        // context may already be closing or closed; preserve previous live snapshot
      }
    })();
    const current = task.finally(() => {
      if (inFlight === current) inFlight = null;
    });
    inFlight = current;
    await current;
  };

  const attachPage = (p: Page) => {
    if (disposed || trackedPages.has(p)) return;
    trackedPages.add(p);
    const onNav = (frame: Frame) => {
      try {
        if (frame === p.mainFrame()) {
          loginFormOpen = undefined;
          if (p === opts.initialPage) noteArrival(frame.url());
          const host = URL.canParse(frame.url()) ? new URL(frame.url()).hostname : "";
          if (host && !(trail.length > 0 && isSameSiteHost(trail.at(-1)!, host))) trail.push(host);
          opts.onMainFrameNavigate?.(frame.url());
          void captureSnapshotOnce();
        }
      } catch {
        // ignore detached frame
      }
    };
    const onLoad = () => {
      void captureSnapshotOnce();
    };
    p.on("framenavigated", onNav);
    p.on("load", onLoad);
    pageCleanups.push(() => {
      try {
        p.off("framenavigated", onNav);
        p.off("load", onLoad);
      } catch {
        // ignore closed page cleanup
      }
    });
  };

  attachPage(opts.initialPage);
  const onNewPage = (p: Page) => attachPage(p);
  opts.context.on("page", onNewPage);
  opts.initialPage.on("request", onWay);

  const timer = setInterval(() => {
    void captureSnapshotOnce();
  }, opts.intervalMs ?? 1500);
  if (typeof timer.unref === "function") timer.unref();

  return {
    captureNow: captureSnapshotOnce,
    async finalize(optsFinalize: { markVerified?: boolean } = {}): Promise<{
      captured?: { domain: string; profile: string; capturedCount: number };
      /**
       * The sign-in is at another site than the one that was given, with another name. It is kept only to sign in to
       * the sites behind it, until the person has said that they mean this one.
       */
      askAbout?: string;
      /** Set when the window was closed while the site still showed its login form. */
      notSignedIn?: { domain: string; reason: string };
      liveSnapshotCompleted: boolean;
    }> {
      clearInterval(timer);
      try {
        opts.context.off("page", onNewPage);
        opts.initialPage.off("request", onWay);
      } catch {
        // ignore
      }
      for (const fn of pageCleanups) fn();
      pageCleanups.length = 0;

      if (inFlight) {
        await Promise.race([
          inFlight.catch(() => {}),
          new Promise<void>((r) => {
            const t = setTimeout(r, 1500);
            if (typeof t.unref === "function") t.unref();
          }),
        ]);
      }
      await captureSnapshotOnce();
      disposed = true;

      if (loginFormOpen || onlyVisiting || unfinishedAt || (humanCheck && !signedInHere)) {
        const reason = loginFormOpen
          ? "was still showing its login form"
          : onlyVisiting
            ? "was still offering to sign in"
            : unfinishedAt
              ? `was still waiting for the sign-in to finish at ${unfinishedAt}`
              : "was still asking for a human check, or refused this browser,";
        return { notSignedIn: { domain: targetNow(), reason }, liveSnapshotCompleted };
      }

      // Without a start address the window can save the identity provider as a site of its own on the way.
      for (const [domain, before] of existedBefore) {
        if (!before && domain !== lastCaptured?.domain && (isStopover(domain) || PROVIDER_HOST_RE.test(domain))) {
          opts.sessionManager.keepOnlyForSso(domain, opts.profile);
        }
      }

      if (optsFinalize.markVerified !== false && lastCaptured && lastCaptured.capturedCount > 0) {
        try {
          opts.sessionManager.markVerified(lastCaptured.domain, lastCaptured.profile, { signedIn: true });
        } catch {
          // non-fatal
        }
      }
      return {
        captured: lastCaptured
          ? {
              domain: lastCaptured.domain,
              profile: lastCaptured.profile,
              capturedCount: lastCaptured.capturedCount,
            }
          : undefined,
        ...(lastCaptured && isUnsure(movedTo) && isSameSiteHost(lastCaptured.domain, movedTo) ? { askAbout: movedTo } : {}),
        liveSnapshotCompleted,
      };
    },
  };
}
