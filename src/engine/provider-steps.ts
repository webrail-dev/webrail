import crypto from "node:crypto";
import type { BrowserContext, ElementHandle, Frame, Page, Request, Response } from "playwright";
import { findInPage, runInPage } from "./deep-dom.js";

/**
 * What a person does on the way back in through an identity provider such as Google: press the
 * provider's button on the site and pick the account. Everything else is left to them, a password, a code,
 * and a "Continue" or "Authorize" that nobody has answered yet. What they have answered at their own sign-in
 * is answered the same way again, as long as the same app asks for the same in the same words: see `repeatStep`.
 */

/** Labels that agree to something. Nobody presses them on a page that the person has not answered. */
const AGREES = /continue|allow|authori[sz]e|agree|accept|confirm|approve|grant|\uACC4\uC18D|\uD5C8\uC6A9|\uB3D9\uC758|\uD655\uC778|\uC2B9\uC778|\u7D9A\u884C|\u8A31\u53EF|\u540C\u610F|\u7EE7\u7EED|\u5141\u8BB8|weiter|fortfahren|erlauben|zulassen|zustimmen|akzeptieren|autoriser|accepter|continuar|permitir|aceptar|autorizar|consenti|accetta|autorizza/i;
/** Labels that end a sign-in or take a way to sign in away. */
const TAKES_AWAY =
  /disconnect|un-?link|detach|remov|delet|revok|disabl|de-?activat|(?:turn|switch) ?off|forget|(?:sign|log)(?:ing)?[ -]?(?:out|off)|(?:^|[^a-z])connect(?![a-z]| (?:with|using|via))|\uD574\uC81C|\uC0AD\uC81C|\uB04A|\uD0C8\uD1F4|\uC81C\uAC70|\uCDE8\uC18C|\uB85C\uADF8\uC544\uC6C3|\uD574\uC9C0|\u89E3\u9664|\u524A\u9664|\u5207\u65AD|\u9000\u4F1A|\u30ED\u30B0\u30A2\u30A6\u30C8|\u89E3\u7ED1|\u89E3\u7D81|\u53D6\u6D88|\u5220\u9664|\u522A\u9664|\u65AD\u5F00|\u79FB\u9664|\u6CE8\u9500|\u505C\u7528|\u9000\u51FA|trennen|entfern|lösch|deaktiv|abmeld|widerruf|déconnect|dissoci|supprim|désactiv|retir|révoqu|desconect|desvincul|elimin|borrar|quitar|desactiv|revoc|cerrar|scolleg|disconnett|rimuov|disattiv|ontkoppel|verwijder|loskoppel|uitschakel|uitlog|odłącz|usuń|wyloguj|\u043E\u0442\u043A\u043B\u044E\u0447|\u0443\u0434\u0430\u043B|\u043E\u0442\u0432\u044F\u0437|\u0432\u044B\u0439\u0442\u0438|remover|excluir|desativar|sair|kaldır|çıkış|gỡ|xóa|đăng xuất/i;
export const takesAway = (label: string) => TAKES_AWAY.test(label);
/** In a list of accounts, a row that takes one out of it. "Signed out" is said of an account as well. */
const REMOVES = /remov|delet|forget|\uC0AD\uC81C|\uC81C\uAC70|\u524A\u9664|\u79FB\u9664|\u5220\u9664|\u522A\u9664|entfern|lösch|supprim|elimin|borrar|quitar|rimuov|verwijder|usuń|\u0443\u0434\u0430\u043B|excluir|kaldır|xóa/i;
/** At such an address a provider asks for a permission. */
export const PERMISSION_PLACE = "consent|approv|grant|authori[sz]e|/oauth";
export const asksPermission = (place: string) => new RegExp(PERMISSION_PLACE, "i").test(place) && !/choose|select/i.test(place);
const EMAIL_SOURCE = "[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+";
const NAMES: Array<[host: RegExp, name: string]> = [
  [/(?:^|\.)google\./, "google|\uAD6C\uAE00"],
  [/(?:^|\.)github\.com$/, "github|\uAE43\uD5C8\uBE0C|\uAE43\uD5D9"],
  [/(?:^|\.)(?:microsoftonline|live|microsoft)\.com$/, "microsoft|\uB9C8\uC774\uD06C\uB85C\uC18C\uD504\uD2B8"],
  [/(?:^|\.)apple\.com$/, "apple|\uC560\uD50C"],
  [/(?:^|\.)facebook\.com$/, "facebook|\uD398\uC774\uC2A4\uBD81"],
  [/(?:^|\.)gitlab\.com$/, "gitlab"],
  [/(?:^|\.)slack\.com$/, "slack"],
  [/(?:^|\.)linkedin\.com$/, "linkedin"],
  [/(?:^|\.)kakao\.com$/, "kakao|\uCE74\uCE74\uC624"],
  [/(?:^|\.)naver\.com$/, "naver|\uB124\uC774\uBC84"],
];

/** The names a provider goes by on sign-in buttons. A label the person pressed names it as well. */
export function providerNames(hosts: string[], label = ""): string | undefined {
  const found = NAMES.filter(([host, name]) => hosts.some((h) => host.test(h)) || new RegExp(name, "i").test(label));
  return found.length > 0 ? found.map(([, name]) => name).join("|") : undefined;
}

/** The button a person pressed on the site to go to the provider, as far as it can be found again. */
export interface WayIn {
  label: string;
  id?: string;
  /** Host and path the button leads to, when it is a link. */
  to?: string;
  /** Page it was on. */
  page?: string;
}

/**
 * Presses the site's button for this provider on a page that asks to sign in, and returns what it was.
 *
 * Nothing about single providers is needed: the button the person pressed is looked for first, by its
 * words, its id and where it leads. When the site has changed it, a button counts that leads to a host
 * of the first sign-in, or that carries the distinctive word of the old label ("Acme" in "Continue with
 * Acme"), of the provider's host, or of the address behind a button that is only a picture. It has to
 * be about signing in and nothing else. A label with any word that is neither the provider nor a usual
 * word of such buttons is left alone, so "Disconnect Google" is not pressed in any language. The caller
 * has to know that the page asks to sign in. `names` only adds other spellings, such as the one in another script. A button
 * to sign up comes last, because at many sites it signs in as well.
 */
export async function pressProviderButton(page: Page, want: WantedButton): Promise<WayIn | null> {
  const found = await findProviderButton(page, want);
  if (found) {
    // Some sites open the provider only for a real click, and some lay the provider's own button on top.
    const [before, windows] = [page.url(), page.context().pages().length];
    const clicked = await found.el.click({ timeout: 2000, noWaitAfter: true }).then(() => true, () => false);
    if (clicked || page.isClosed() || page.url() !== before || page.context().pages().length > windows) return found.way;
  }
  for (const frame of page.frames()) {
    // A provider can draw its button itself, in a frame of its own.
    if (frame === page.mainFrame() || !URL.canParse(frame.url()) || !(want.hosts ?? []).includes(new URL(frame.url()).hostname)) continue;
    const box = await frame.frameElement().then((f) => f.boundingBox()).catch(() => null);
    if (!box || box.width < 20 || box.height < 20) continue;
    const inside = await findProviderButton(frame, { ...want, inFrame: true });
    if (inside && (await inside.el.click({ timeout: 2000, noWaitAfter: true }).then(() => true, () => false))) {
      // The name and the address of the person are not kept.
      return { label: /@/.test(inside.way.label) ? "" : inside.way.label, page: page.url() };
    }
  }
  if (!found) return null;
  // Something covers the button, such as a notice about cookies.
  return found.el.evaluate((el: unknown) => (el as HTMLElement).click()).then(() => found.way, () => null);
}

interface WantedButton {
  press?: WayIn;
  label?: string;
  names?: string;
  hosts?: string[];
  /** The account of this sign-in. A provider's own button can carry its address, and then it has to be this one. */
  account?: string;
}

async function findProviderButton(page: Page | Frame, want: WantedButton & { inFrame?: boolean }): Promise<{ way: WayIn; el: ElementHandle } | null> {
  const handle = await findInPage(
    page,
    (deepAll, w) => {
      const tidy = (s: string) => s.replace(/\s+/g, " ").trim();
      const labelOf = (el: HTMLElement) => {
        const image = el.querySelector("img[alt], svg title, [aria-label], [title]");
        return tidy(
          (el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || el.title ||
            image?.getAttribute("alt") || image?.getAttribute("aria-label") || image?.getAttribute("title") || image?.textContent || "",
        );
      };
      const generic = new RegExp(
        "^(?:" +
          "continue|proceed|start|started|get|sign|log|in|on|up|with|using|use|via|by|through|your|my|an?|the|to|or|and|accounts?|id|login|signin|signup|register|connect|join|now|quick|easy|fast|work|button|icon|logo|symbol|last|used|recent|recently|recommended|" +
          "mit|anmelden|einloggen|weiter|fortfahren|registrieren|konto|über|bei|ihrem|deinem|sich|" +
          "avec|se|connecter|continuer|connexion|inscrire|votre|compte|par|un|le|" +
          "con|com|iniciar|inicia|sesión|sesion|sessão|continuar|entrar|acceder|acesse|ingresar|registrarse|cuenta|conta|tu|su|sua|usar|" +
          "accedi|continua|registrati|tramite|met|inloggen|aanmelden|doorgaan|verder|gaan|med|logga|fortsätt|" +
          "przez|zaloguj|się|kontynuuj|pomocą|za|z|\u0432\u043E\u0439\u0442\u0438|\u0447\u0435\u0440\u0435\u0437|\u043F\u0440\u043E\u0434\u043E\u043B\u0436\u0438\u0442\u044C|\u0441|\u043F\u043E\u043C\u043E\u0449\u044C\u044E|ile|giriş|yap|devam|et|đăng|nhập|bằng|tiếp|tục|với" +
          ")$",
        "i",
      );
      const eastern =
        /(?:\uACC4\uC815|\uC544\uC774\uB514)?(?:\uC73C\uB85C|\uB85C)?\s*(?:\uAC04\uD3B8|\uBE60\uB974\uAC8C|\uBE60\uB978)?\s*(?:\d\uCD08\s*\uB9CC\uC5D0)?\s*(?:\uACC4\uC18D|\uB85C\uADF8\uC778|\uC2DC\uC791|\uD68C\uC6D0 ?\uAC00\uC785|\uAC00\uC785|\uC774\uC6A9)(?:\uD558\uAE30|\uD558\uC138\uC694)?|\uAC04\uD3B8|\uC18C\uC15C|\uACC4\uC815|\uC544\uC774\uB514|\uD1A1(?=\uC73C\uB85C|\uB85C|\s|$)|\uCD5C\uADFC\uC5D0?|(?:\u3092\u4F7F\u7528\u3057\u3066|\u3067)?(?:\u30ED\u30B0\u30A4\u30F3|\u30B5\u30A4\u30F3\u30A4\u30F3|\u30B5\u30A4\u30F3\u30A2\u30C3\u30D7|\u7D9A\u3051\u308B|\u7D9A\u884C|\u65B0\u898F\u767B\u9332|\u767B\u9332|\u59CB\u3081\u308B|\u306F\u3058\u3081\u308B)(?:\u3059\u308B)?|\u30A2\u30AB\u30A6\u30F3\u30C8|\u4F7F\u7528|\u901A\u8FC7|\u900F\u904E|\u8D26\u53F7|\u5E10\u53F7|\u8D26\u6237|\u5E33\u865F|\u767B\u5F55|\u767B\u5165|\u7EE7\u7EED|\u7E7C\u7E8C|\u6CE8\u518C|\u8A3B\u518A|\u4E00\u952E|\u5FEB\u6377/g;
      /** What is left of a label without the words every such button has. */
      const core = (text: string) =>
        tidy(text.toLowerCase().replace(eastern, " "))
          .split(/[\s/·|,.!?:()"'’-]+/)
          .map((t) => t.replace(/(?:\uC73C\uB85C|\uB85C)$/, ""))
          .filter((t) => t.length > 0 && !generic.test(t));
      const learned = w.press?.label ?? w.label ?? "";
      const words = new Set(core(learned));
      const hostWords = (w.hosts ?? []).flatMap((h) => {
        const parts = h.split(".");
        const name = parts.length > 2 && /^(?:co|com|or|ne|go)$/.test(parts[parts.length - 2]!) ? parts[parts.length - 3] : parts[parts.length - 2];
        return name && name.length >= 4 ? [name] : [];
      });
      const names = w.names ? new RegExp(`(?:^|[^a-z])(?:${w.names})(?:$|[^a-z])`, "i") : null;
      const leadsTo = (el: HTMLElement) => {
        const link = el.closest("a")?.href ?? "";
        return /^https?:/.test(link) && link.split("#")[0] !== location.href.split("#")[0] ? new URL(link) : null;
      };
      const signsIn = (text: string) =>
        text.search(eastern) >= 0 ||
        /(?:^|[^a-z])(?:continue|proceed|start|sign ?(?:in|up|on)|log ?(?:in|on)|signin|login|connect with|join|use|anmelden|einloggen|weiter|connecter|continuer|iniciar|inicia|continuar|entrar|acceder|ingresar|accedi|continua|inloggen|doorgaan|logga|zaloguj|kontynuuj|\u0432\u043E\u0439\u0442\u0438|\u043F\u0440\u043E\u0434\u043E\u043B\u0436\u0438\u0442\u044C|giriş|đăng nhập)(?:$|[^a-z])/i.test(text);
      const takesAway = new RegExp(w.takesAway, "i");
      /** Everything an element says about itself, also to a screen reader, and where it leads. */
      const says = (el: HTMLElement) =>
        [el, ...Array.from(el.querySelectorAll<HTMLElement>("[aria-label], [title], [alt]"))]
          .flatMap((e) => [e.getAttribute("aria-label"), e.title, e.getAttribute("alt")])
          .concat([el.innerText, (el as HTMLInputElement).value, el.id.replace(/([a-z])([A-Z])/g, "$1-$2"), leadsTo(el)?.pathname ?? ""])
          .filter(Boolean)
          .join(" | ");
      const parent = (el: Element): HTMLElement | null => {
        const root = el.getRootNode();
        return el.assignedSlot ?? el.parentElement ?? (root instanceof ShadowRoot ? (root.host as HTMLElement) : null);
      };
      /** Inside a real button, also across the border of a shadow root, or in an element that holds one there. */
      const isInside = (el: HTMLElement) => {
        for (let up: HTMLElement | null = el; up; up = parent(up)) if (up.matches(pressable) || (up !== el && up.shadowRoot?.querySelector(pressable))) return true;
        return false;
      };
      const pressable = 'button, a, input, label, [role="button"], [role="link"], [role="switch"], [role="menuitem"], [role="option"], [aria-checked], [aria-pressed], [tabindex="0"]';
      const sameOwner = (a: string, b: string) => a === b || a.split(".").slice(-2).join(".") === b.split(".").slice(-2).join(".");
      /** Words of an address or of a picture's file, for buttons without any text. */
      const marks = (el: HTMLElement, to: URL | null) => {
        const path = to && /auth|login|log-in|signin|sign-in|sso|social|connect|session/i.test(to.pathname) ? to.pathname : "";
        const src = el.querySelector("img")?.getAttribute("src") ?? "";
        const file = /^data:/.test(src) ? "" : (src.split(/[?#]/)[0]!.split("/").pop() ?? "").replace(/\.\w+$/, "");
        return `${path} ${file}`.toLowerCase().split(/[^a-z\d\uAC00-\uD7A3]+/).filter((t) => t.length >= 4 && !generic.test(t));
      };
      /** The small cross in a field, which only takes away what was typed there. */
      const emptiesField = (o: HTMLElement, within: HTMLElement) => {
        for (let box = o.parentElement, n = 0; box && box !== within && n < 3; box = box.parentElement, n++) {
          if (box.querySelectorAll('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"])').length === 1) return box.querySelectorAll(pressable).length <= 4;
        }
        return false;
      };
      const isNamed = (t: string) => {
        const account = w.account?.toLowerCase();
        if (!account || t.length > 120 || !t.toLowerCase().endsWith(account)) return false;
        const rest = t.slice(0, -account.length).replace(/[\s(<]+$/, "");
        const name = /^(?:sign ?in|log ?in|continue) as (.+)$/i.exec(rest)?.[1] ?? /^(.+?) ?(?:\uB2D8|\uACC4\uC815)?(?:\(\uC73C\)\uB85C|\uC73C\uB85C|\uB85C) (?:\uB85C\uADF8\uC778|\uACC4\uC18D)(?:\uD558\uAE30)?$/.exec(rest)?.[1];
        // A name is a few words with capitals, or in a script without them.
        return name !== undefined && name.length <= 40 && name.split(" ").length <= 4 && name.split(" ").every((part) => /^(?:\p{Lu}[\p{L}\p{M}'’.-]*|\p{Lo}+)$/u.test(part));
      };
      const isNew = (t: string) => /sign ?up|register|\uD68C\uC6D0 ?\uAC00\uC785|\uAC00\uC785\uD558\uAE30/i.test(t);
      const score = (el: HTMLElement) => {
        const text = labelOf(el);
        // Somebody the provider knows is named on its own button, as in "Sign in as Sam, sam@example.com".
        // It has to say that and nothing else: other words can agree to something.
        if (w.inFrame && /@/.test(text)) return isNamed(text) && !takesAway.test(says(el)) ? 5 : 0;
        if (text.length > 60) return 0;
        const to = leadsTo(el);
        const same = Boolean(learned) && text.toLowerCase() === learned.toLowerCase();
        // A switch shows a state, and pressing it changes that state.
        const state = "[role=switch], [aria-checked], [aria-pressed]";
        if (takesAway.test(says(el)) || el.matches(state)) return 0;
        // A word inside a button is not a button: "Google" in "Disconnect Google".
        for (let up = parent(el); up; up = parent(up)) {
          if (up.matches(pressable) && (up.matches(state) || (up.innerText.length <= 200 && takesAway.test(says(up))))) return 0;
        }
        // Neither is a word in a row that has a button to take something away, as in "Google  Remove".
        for (let up = parent(el), n = 0; up && n < 4 && up.innerText.length <= 300; up = parent(up), n++) {
          if (up.innerText.length <= 60 && takesAway.test(up.innerText)) return 0;
          const others = Array.from(up.querySelectorAll<HTMLElement>(pressable + ", span, div")).filter((o) => o !== el && !o.contains(el) && o.childElementCount === 0 && !emptiesField(o, up!));
          if (others.some((o) => o.innerText.length <= 40 && takesAway.test(o.innerText) && !/^(?:\uCDE8\uC18C|\u53D6\u6D88)$/.test(o.innerText.trim()))) return 0;
        }
        const isProvider = (t: string) =>
          words.has(t) || (t.length >= 4 && hostWords.some((h) => h.startsWith(t) || t.startsWith(h))) || Boolean(names?.test(t));
        const mine = core(text);
        // One unknown word is enough to leave it alone: terms, a channel, a setting.
        if (!same && !mine.every(isProvider)) return 0;
        // The bare name of a provider is also what links to its own website say.
        const atProvider = Boolean(to) && (w.hosts ?? []).some((h) => sameOwner(h, to!.hostname)) && !sameOwner(location.hostname, to!.hostname);
        const startsThere = /auth|login|log-in|signin|sign-in|sso|dialog|authorize|oidc|connect|session|\/v\d/i.test(to?.pathname ?? "");
        // The page of a company at Facebook is at Facebook as well.
        if (atProvider && !startsThere) return 0;
        // And on the site itself it can be a topic: courses by Google, jobs at Google.
        const known = Boolean(to && w.press?.to && to.host + to.pathname.slice(0, 120) === w.press.to);
        if (to && !atProvider && !same && !known && text && !signsIn(text) && !startsThere && !/social|sns|external|provider|member|account|join/i.test(to.pathname)) return 0;
        if (to && !same && !signsIn(text) && ![location.hostname, ...(w.hosts ?? [])].some((h) => sameOwner(h, to.hostname))) return 0;
        let n = 0;
        if (same) n += 8;
        if (w.press?.id && el.id === w.press.id) n += 5;
        if (to && w.press?.to && to.host + to.pathname.slice(0, 120) === w.press.to) n += 6;
        if (to && (w.hosts ?? []).includes(to.hostname)) n += 6;
        if (mine.length > 0) n += 5;
        if (!text && marks(el, to).some((t) => words.has(t) || hostWords.includes(t))) n += 4;
        if (n > 0 && signsIn(text)) n += 1;
        return n > 0 && isNew(text) ? n - 3 : n;
      };
      const bestOf = (els: HTMLElement[]) =>
        els
          .filter((el) => el.offsetWidth > 4 && el.offsetHeight > 4)
          .map((el) => ({ el, n: score(el) }))
          .filter((b) => b.n > 0)
          .sort((a, b) => b.n - a.n)[0];
      // Some buttons are boxes that only look like one.
      const best =
        bestOf(deepAll('button, a, input[type="submit"], input[type="button"], [role="button"], [role="link"], [tabindex="0"]')) ??
        // The pointer is inherited, so only the outermost box is one, and nothing inside a real button.
        bestOf(
          deepAll("div, span, li").filter(
            (el) =>
              el.childElementCount < 6 &&
              getComputedStyle(el).cursor === "pointer" &&
              !isInside(el) &&
              !(parent(el) && getComputedStyle(parent(el)!).cursor === "pointer"),
          ),
        );
      if (!best) return null;
      const to = leadsTo(best.el);
      const found = {
        label: labelOf(best.el).slice(0, 80),
        ...(best.el.id ? { id: best.el.id.slice(0, 80) } : {}),
        ...(to ? { to: to.host + to.pathname.slice(0, 120) } : {}),
        page: location.href,
      };
      return { way: found, el: best.el };
    },
    { ...want, takesAway: TAKES_AWAY.source },
  ).catch(() => null);
  if (!handle) return null;
  const parts = await handle.getProperties().catch(() => null);
  const el = parts?.get("el")?.asElement();
  const way = (await parts?.get("way")?.jsonValue().catch(() => undefined)) as WayIn | undefined;
  return el && way ? { way, el } : null;
}

/** Runs in the page: the accounts a provider offers to choose from, and which element picks each. */
function accountsOn(deepAll: (s: string) => HTMLElement[], emailSource: string, agreesSource: string, removesSource: string, permissionSource: string): Array<{ mail: string; el: HTMLElement; twice?: boolean }> {
  const email = new RegExp(emailSource, "i");
  // "Continue as sam@example.com" names the account as well, and agrees to something.
  const agrees = new RegExp(agreesSource, "i");
  const removes = new RegExp(removesSource, "i");
  // At such an address a provider asks for a permission. Some choose the account there as well, and no
  // list of words tells the two apart in every language. A page that has a field for a name asks who
  // somebody is, and a page for a permission never does.
  const permissionPlace =
    new RegExp(permissionSource, "i").test(location.pathname) && !/choose|select/i.test(location.pathname);
  const seen = (el: HTMLElement) => {
    const r = el.getBoundingClientRect();
    return r.width > 4 && r.height > 4 && r.right > 0 && r.bottom > 0 && r.left < innerWidth && el.getAttribute("aria-hidden") !== "true" && getComputedStyle(el).visibility !== "hidden";
  };
  const asksWho = (deepAll('input[type="email"], input[type="text"], input[type="tel"], input:not([type])') as HTMLInputElement[]).some(
    (el) => seen(el) && !el.disabled && !el.readOnly && !/search|query/i.test(`${el.name} ${el.id}`),
  );
  /** There the address also has to stand alone in its row, as in a list, and not within a sentence. */
  const listed = (text: string) => asksWho && text.split("\n").some((line) => /^[^\s()<>]+$/.test(line.trim()) && (hidden.test(line) || email.test(line)));
  const hidden = /[^\s()<>]*[*•●]{2,}[^\s()<>]*/;
  const out: Array<{ mail: string; el: HTMLElement; twice?: boolean }> = [];
  for (const el of deepAll('[data-identifier], [data-email], [data-test-id*="@"], button, a, [role="link"], [role="button"], [role="option"], li, [tabindex="0"]')) {
    if (el.offsetWidth < 5 || el.offsetHeight < 5) continue;
    const from = ["data-identifier", "data-email", "data-test-id"].map((a) => el.getAttribute(a) ?? "").join(" ");
    const text = el.innerText.length >= 200 || (permissionPlace && !listed(el.innerText)) ? "" : el.innerText;
    const mail = (email.exec(from) ?? hidden.exec(text) ?? email.exec(text))?.[0].toLowerCase();
    if (agrees.test(el.innerText) || removes.test(el.innerText)) continue;
    if (!mail) continue;
    // The outer element of an account row comes first. Its parts name the same account.
    const known = out.find((a) => a.mail === mail);
    if (!known) out.push({ mail, el });
    // Two people can look the same once a part of the address is hidden. Then nobody is picked.
    else if (hidden.test(mail) && !known.el.contains(el)) known.twice = true;
  }
  return out;
}

export type ProviderStep = "pressed" | "choose" | "none";

/**
 * True when a provider's page waits for the person: for something to type, or for a "Continue". A page
 * that only says "Trying to sign you in" does not, and goes on by itself after a while.
 */
export async function asksPerson(page: Page): Promise<boolean> {
  if (page.isClosed()) return false;
  return runInPage(page, (deepAll) => {
    const shown = (el: HTMLElement) => {
      const r = el.getBoundingClientRect();
      return r.width > 4 && r.height > 4 && r.right > 0 && r.bottom > 0 && r.left < innerWidth && el.getAttribute("aria-hidden") !== "true" && getComputedStyle(el).visibility !== "hidden" && Number(getComputedStyle(el).opacity) > 0.05;
    };
    if ((deepAll("input, select, textarea") as HTMLInputElement[]).some((el) => shown(el) && !el.disabled && !/^(?:hidden|submit|button|image|reset)$/.test(el.type))) return true;
    const boxes = deepAll("div, span, li").filter((el) => el.childElementCount < 6 && getComputedStyle(el).cursor === "pointer");
    return [...deepAll("button, input[type=submit], input[type=button], [role=button], [role=option], [tabindex='0'], [data-identifier]"), ...boxes].some((el) => {
      const text = ((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").trim();
      return shown(el) && text !== "" && !/^(?:cancel|back|help|close|\.\.\.|…|\uCDE8\uC18C|\uB4A4\uB85C|\uB3C4\uC6C0\uB9D0|\uB2EB\uAE30|\u30AD\u30E3\u30F3\u30BB\u30EB|\u53D6\u6D88|abbrechen|annuler|cancelar|annulla|annuleren|avbryt|anuluj|\u043E\u0442\u043C\u0435\u043D\u0430|iptal|hủy)$/i.test(text) && !/terms|privacy|cookie|language|\uC57D\uAD00|\uAC1C\uC778\uC815\uBCF4|\uC5B8\uC5B4/i.test(text);
    });
  }).catch(() => false);
}

/** A step the person took at a provider, as it was seen. It never leaves the memory of this process. */
export interface SeenStep {
  host: string;
  path: string;
  /** Which app asked the provider for what, see `flowOf`. */
  flow: string;
  /** `account` is the row of the account the person uses, `press` any other button. */
  kind: "account" | "press";
  label?: string;
  id?: string;
  /** What the page said, see `readQuestion`. The button is pressed again only when it says the same. */
  page: string;
}

/**
 * The same step as it is kept: everything but the host is a hash with a key of this session, so the file
 * tells neither names nor addresses, and nobody can try names against it without the session itself.
 */
export interface SignInStep {
  host: string;
  path: string;
  flow: string;
  kind: "account" | "press";
  label?: string;
  id?: string;
  page: string;
  /** It did not lead back the last time. That can have been the site, so it is taken once more. */
  missed?: boolean;
  /** It did not lead back twice, so it waits until the person signs in again. */
  off?: boolean;
  /**
   * Only where it may be a permission. A provider that asks for it each time gets the same answer again. One that asks once asks
   * again only after the person has taken the permission back, and webrail does not give back what they have taken.
   */
  asks?: "each time" | "once" | "unknown";
}

/** A path without the parts that are new every time. */
export const shapeOf = (pathname: string) =>
  pathname
    .split("/")
    .map((part) => (/@|%40|\d{5,}|^[0-9a-f-]{12,}$/i.test(part) || part.length > 32 ? "*" : part))
    .join("/");
export const tidyLabel = (label: string) => label.replace(/\s+/g, " ").trim().toLowerCase();

/**
 * Runs in the page, and in the window of a sign-in: everything the page says, for a comparison only. Also
 * what is folded away, stands in a field, a tick, a picture or behind the border of an open shadow root.
 * `null` where that cannot be told, because a frame or a drawing shows something of its own.
 */
export function readQuestion(): string | null {
  const said: string[] = [];
  let left = 20_000;
  let unknown = false;
  const say = (text: string | null | undefined) => {
    const tidy = (text ?? "").replace(/\s+/g, " ").trim();
    if (tidy) said.push(tidy);
  };
  const shown = (el: Element) => {
    const r = el.getBoundingClientRect();
    const c = getComputedStyle(el);
    return r.width > 4 && r.height > 4 && c.visibility !== "hidden" && Number(c.opacity) > 0.05;
  };
  const walk = (node: Node) => {
    if (unknown || left-- <= 0) {
      unknown = true;
      return;
    }
    if (node.nodeType === Node.TEXT_NODE) say(node.nodeValue);
    if (!(node instanceof Element)) return;
    const tag = node.tagName.toUpperCase();
    if (/^(?:SCRIPT|STYLE|NOSCRIPT|TEMPLATE|LINK|META)$/.test(tag)) return;
    if (/^(?:IFRAME|FRAME|FENCEDFRAME|OBJECT|EMBED|CANVAS|VIDEO)$/.test(tag)) {
      if (shown(node)) unknown = true;
      return;
    }
    for (const name of ["alt", "title", "placeholder", "aria-label", "aria-description", "aria-valuetext", "aria-checked", "aria-pressed", "aria-selected"]) say(node.getAttribute(name));
    for (const part of ["::before", "::after"]) {
      const { content } = getComputedStyle(node, part);
      if (/^".*[\p{L}\p{N}].*"$/su.test(content)) say(content);
    }
    // Pictures by their address, because nobody can tell what they say.
    const style = getComputedStyle(node);
    const addresses = [style.backgroundImage, style.borderImageSource, style.maskImage, style.listStyleImage, style.content].flatMap((v) => v?.match(/url\("[^"]*"\)/g) ?? []);
    for (const name of ["src", "srcset", "href", "xlink:href", "poster"]) if (/^(?:IMG|INPUT|SOURCE|IMAGE|USE|FEIMAGE)$/.test(tag)) addresses.push(node.getAttribute(name) ?? "");
    for (const a of addresses) say(/data:/.test(a) ? a : a.replace(/[?#][^\s"')]*/g, ""));
    if (style.display === "list-item") say(style.listStyleType);
    if (node instanceof HTMLInputElement && !/^(?:hidden|password)$/.test(node.type)) say(/^(?:checkbox|radio)$/.test(node.type) ? `[${node.checked ? "x" : "-"}]` : node.value);
    if (node instanceof HTMLTextAreaElement) say(node.value);
    if (node instanceof HTMLSelectElement) say(`[${Array.from(node.selectedOptions).map((o) => o.index).join(",")}]`);
    if (node.shadowRoot) node.shadowRoot.childNodes.forEach(walk);
    node.childNodes.forEach(walk);
  };
  if (document.body) walk(document.body);
  const text = said.join("\n");
  return unknown || text.length > 200_000 ? null : text;
}

export function sealStep(step: SeenStep, key: string): SignInStep {
  // In letters only: digits in a row can look like the number of a card, and those are never saved.
  const seal = (field: string, value: string) => crypto.createHmac("sha256", key).update(`${field}\n${value}`).digest("hex").slice(0, 32).replace(/\d/g, (d) => "ghijklmnop"[Number(d)]!);
  return {
    host: step.host,
    path: seal("path", shapeOf(step.path)),
    flow: seal("flow", step.flow),
    kind: step.kind,
    ...(step.label !== undefined ? { label: seal("label", tidyLabel(step.label)) } : {}),
    ...(step.id ? { id: seal("id", step.id) } : {}),
    page: seal("page", step.page),
    ...(asksPermission(step.path) || (step.label !== undefined && AGREES.test(step.label)) ? { asks: step.flow.startsWith(EACH_TIME) ? "each time" : "unknown" } : {}),
  };
}

/** The steps of a sign-in as they are kept. `last`: those of the one before it, by the same person. */
export function keptSteps(seen: SeenStep[], key: string, last: { steps?: SignInStep[]; key?: string }): SignInStep[] {
  return seen.map((step) => {
    const now = sealStep(step, key);
    if (!now.asks || !last.key) return now;
    const then = sealStep(step, last.key);
    const same = last.steps?.find((s) => (["host", "path", "flow", "kind", "label", "id", "page"] as const).every((k) => s[k] === then[k]));
    // What was seen before holds. Two sign-ins with a question say nothing: it can have been taken back in between.
    return same?.asks && same.asks !== "unknown" ? { ...now, asks: same.asks } : now;
  });
}

/** What a way back has shown: whoever let it through without asking remembers the permission. */
export const stepsAfter = (steps: SignInStep[], taken: ReadonlySet<number>): SignInStep[] =>
  steps.map(({ missed, ...step }, n) => ({ ...step, ...(missed && !taken.has(n) ? { missed } : {}), ...(step.asks && !step.off ? { asks: taken.has(n) && step.asks !== "once" ? "each time" as const : "once" as const } : {}) }));

/** Parameters that are new every time. Any other one that changes makes it another request. */
const EVERY_TIME =
  /^(?:state|nonce|code_challenge|login_hint|session_state|logger_id|cbt|e2e|auth_tran_id|client-request-id|(?:request|trace|correlation)[-_]?id|contextid|uaid|opidt?|ts|t|_|rand|rnd)$/i;

/** The app itself wants the person to be asked at each sign-in. */
const EACH_TIME = "each time ";

/** Names the app and all it asks for in the address that starts a sign-in at a provider. */
export function flowOf(raw: string): string | undefined {
  if (!URL.canParse(raw)) return undefined;
  const { hostname, pathname, searchParams } = new URL(raw);
  if (!searchParams.get("client_id") && !searchParams.get("app_id")) return undefined;
  const parts = [...searchParams].filter(([k]) => !EVERY_TIME.test(k)).map(([k, v]) => `${k}=${v}`).sort();
  const isEachTime = /(?:^|\s)consent(?:\s|$)/.test(searchParams.get("prompt") ?? "") || searchParams.get("approval_prompt") === "force";
  return (isEachTime ? EACH_TIME : "") + crypto.createHash("sha256").update([hostname, pathname, ...parts].join("\n")).digest("hex");
}

/**
 * Which app a page of the provider belongs to, from how the page arrived: the redirects that led to it,
 * or a link of the provider itself on a page of that app. A page the site sent the window to by another
 * address belongs to none, also when the provider had sent the window to the site just before.
 */
export function flowOfArrival(res: Response, isProvider: (host: string) => boolean, before: string | undefined): string | undefined {
  const chain: Request[] = [];
  for (let req: Request | null = res.request(); req; req = req.redirectedFrom()) chain.push(req);
  const hostOf = (raw: string | undefined) => (raw && URL.canParse(raw) ? new URL(raw).hostname : "");
  for (const req of chain) {
    // The site sent the window here, and nothing after that said for which app.
    if (!isProvider(hostOf(req.url()))) return undefined;
    const flow = flowOf(req.url());
    if (flow) return flow;
  }
  const from = hostOf(chain.at(-1)!.headers()["referer"]);
  return before !== undefined && from !== "" && from === hostOf(res.url()) ? before : undefined;
}

/** True when a label may be learned and pressed again, on a page that asks exactly the same. */
export function isRepeatable(label: string): boolean {
  const text = tidyLabel(label);
  return text.length > 0 && text.length <= 60 && !TAKES_AWAY.test(text);
}

/** True when a part of the page is closed to scripts, so that nobody can tell what it says. */
async function hasClosedPart(page: Page): Promise<boolean> {
  interface Node {
    shadowRootType?: string;
    children?: Node[];
    shadowRoots?: Node[];
  }
  try {
    // Not detached afterwards: closing one connection to a page switches off passkeys on all of them.
    const cdp = await page.context().newCDPSession(page);
    const { root } = (await cdp.send("DOM.getDocument", { depth: -1, pierce: true })) as unknown as { root: Node };
    const closed = (node: Node): boolean => node.shadowRootType === "closed" || [...(node.shadowRoots ?? []), ...(node.children ?? [])].some(closed);
    return closed(root);
  } catch {
    return true;
  }
}

/** Everything on a page that can be pressed by itself. */
const PRESSABLE = 'button, a, input, label, [role="button"], [role="link"], [role="switch"], [role="menuitem"], [role="option"], [aria-checked], [aria-pressed], [tabindex="0"]';

/**
 * Takes a step at a provider that the person took before. It is what gets a sign-in past a page that no
 * rule knows, also past a permission that a site asks for at each sign-in. It is taken only when nothing is
 * different: the same app asks for the same, the page says the same, and exactly one whole button is the one
 * that was pressed. An app that wants one right more asks something else, and that is the person's to answer. So is
 * a permission that the provider remembers: when it asks for that again, the person has taken it back.
 * Every step is taken once in a return. Returns the number of the step that was taken.
 */
async function repeatStep(
  page: Page,
  opts: { host: string; account?: string; steps?: SignInStep[]; key?: string; flow?: string; taken: ReadonlySet<number>; justGiven?: boolean },
): Promise<number | null> {
  const { key, flow, steps } = opts;
  if (page.isClosed() || !flow || !key || !steps?.length || !URL.canParse(page.url())) return null;
  const { hostname, pathname } = new URL(page.url());
  if (hostname !== opts.host) return null;
  const here = sealStep({ host: hostname, path: pathname, flow, kind: "press", page: "" }, key);
  const mine = steps.map((step, n) => ({ step, n })).filter(({ step, n }) => !step.off && (!step.asks || step.asks === "each time" || (step.asks === "unknown" && opts.justGiven)) && !opts.taken.has(n) && step.host === hostname && step.path === here.path && step.flow === here.flow);
  if (mine.length === 0) return null;
  if (await hasClosedPart(page)) return null;
  const question = await page.evaluate(`(${readQuestion.toString()})()`).catch(() => null);
  if (typeof question !== "string") return null;
  const shown = await runInPage(
    page,
    (deepAll, w) => {
      /** Goes on through the border of a shadow root, where `parentElement` stops. */
      const parent = (el: Element): HTMLElement | null => {
        const root = el.getRootNode();
        return el.assignedSlot ?? el.parentElement ?? (root instanceof ShadowRoot ? (root.host as HTMLElement) : null);
      };
      const seen = (el: HTMLElement) => {
        const r = el.getBoundingClientRect();
        const c = getComputedStyle(el);
        return r.width > 4 && r.height > 4 && r.right > 0 && r.bottom > 0 && r.left < innerWidth && el.getAttribute("aria-hidden") !== "true" && c.visibility !== "hidden" && Number(c.opacity) > 0.05;
      };
      const pointer = (el: HTMLElement | null) => el !== null && getComputedStyle(el).cursor === "pointer";
      const inside = (el: HTMLElement) => {
        for (let up = parent(el); up; up = parent(up)) if (up.matches?.(w.pressable)) return true;
        return false;
      };
      const fields = (deepAll("input") as HTMLInputElement[]).filter((el) => seen(el) && !el.disabled);
      return {
        secret: fields.some((el) => el.type === "password" || el.autocomplete === "one-time-code"),
        buttons: deepAll("*")
          .filter((el) => el instanceof HTMLElement && seen(el) && !el.matches('[role="switch"], [aria-checked], [aria-pressed]') && (el.matches(w.pressable) ? !inside(el) : pointer(el) && !pointer(parent(el)) && !inside(el)))
          .map((el, n) => {
            el.setAttribute("data-wr-step", String(n));
            const r = el.getBoundingClientRect();
            return { n, id: el.id, text: ((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").trim(), x: r.x + r.width / 2, y: r.y + r.height / 2 };
          })
          .filter((b) => b.text.length > 0 && b.text.length <= 200),
      };
    },
    { pressable: PRESSABLE },
  ).catch(() => null);
  if (!shown || shown.secret) return null;
  const { page: asked } = sealStep({ host: hostname, path: pathname, flow, kind: "press", page: question }, key);
  const account = opts.account?.toLowerCase();
  for (const { step, n } of mine) {
    if (step.page !== asked) continue;
    const hits = shown.buttons.filter((b) => {
      if (step.kind === "account") return account !== undefined && b.text.toLowerCase().split("\n").some((line) => line.trim() === account) && !AGREES.test(b.text) && !TAKES_AWAY.test(b.text);
      const sealed = sealStep({ host: hostname, path: pathname, flow, kind: "press", label: b.text, id: b.id, page: "" }, key);
      return isRepeatable(b.text) && sealed.label === step.label && sealed.id === step.id;
    });
    if (hits.length !== 1) continue;
    if (!URL.canParse(page.url()) || new URL(page.url()).pathname !== pathname) return null;
    const target = page.locator(`[data-wr-step="${hits[0]!.n}"]`).first();
    // Some buttons can be pressed after a moment only. The page can have asked something else by then, so it is read once
    // more right before the press, and that waits for nothing.
    if (!(await target.click({ timeout: 3000, trial: true }).then(() => true, () => false))) return null;
    if ((await page.evaluate(`(${readQuestion.toString()})()`).catch(() => null)) !== question) return null;
    return target.click({ timeout: 1000, force: true, noWaitAfter: true }).then(() => n, () => null);
  }
  return null;
}

/**
 * The steps of the person at their provider, for one way back in. It listens from the first page on: only how a page arrived
 * tells which app asks there.
 */
export class StepsAgain {
  /** Which app each window belongs to. Others can use the same pages. */
  private readonly flows = new Map<Page, string>();
  /** The provider was asked for this app at all. */
  wasThere = false;

  constructor(
    context: BrowserContext,
    private readonly o: { hosts: string[]; steps?: SignInStep[]; key?: string; accounts?: Record<string, string>; taken: Set<number>; /** The person has signed in this very moment. */ justGiven?: boolean },
  ) {
    context.on("response", (res) => {
      try {
        const req = res.request();
        if (!req.isNavigationRequest() || req.frame().parentFrame() !== null) return;
        const p = req.frame().page();
        const flow = flowOfArrival(res, (host) => o.hosts.includes(host), this.flows.get(p));
        if (flow) this.flows.set(p, flow), (this.wasThere = true);
        else this.flows.delete(p);
      } catch {
        // a window that is already gone
      }
    });
  }

  /** Presses what the person has pressed on this very page. False when that is not known, or the page asks something else. */
  async take(page: Page): Promise<boolean> {
    const { hosts, steps, key, accounts, taken, justGiven } = this.o;
    const host = URL.canParse(page.url()) ? new URL(page.url()).hostname : "";
    if (!key || taken.size >= 8 || !hosts.includes(host)) return false;
    const n = await repeatStep(page, { host, account: accounts?.[host], steps, key, flow: this.flows.get(page), taken, justGiven });
    if (n !== null) taken.add(n);
    return n !== null;
  }
}

/**
 * Takes the next step on a provider's page. `choose` means that several accounts are offered and it is
 * not known which one the person used. The caller has checked that `host` is the provider of the first
 * sign-in; the page has to be there still when it is pressed.
 */
export async function takeProviderStep(
  page: Page,
  opts: {
    host: string;
    account?: string;
  },
): Promise<ProviderStep> {
  if (page.isClosed()) return "none";
  // Earlier versions could take the phone number a code was sent to for the account.
  const account = opts.account && /[^\d\s*•●+().-]/.test(opts.account) ? opts.account : undefined;
  const found = (await page
    .evaluate(
      `(() => {
        const deepAll = (s) => [...document.querySelectorAll(s)];
        if (location.hostname !== ${JSON.stringify(opts.host)}) return null;
        // A field that is kept outside the page for a password manager asks nobody anything.
        const seen = (e) => { const r = e.getBoundingClientRect(), c = getComputedStyle(e); return r.width > 4 && r.height > 4 && r.right > 0 && r.bottom > 0 && r.left < innerWidth && e.getAttribute("aria-hidden") !== "true" && c.visibility !== "hidden" && Number(c.opacity) > 0.05; };
        if (deepAll('input[type="password"], input[autocomplete="one-time-code"]').some(seen)) return null;
        const wanted = ${JSON.stringify(account?.toLowerCase() ?? null)};
        // In a wide row only the link in it may take the press. The list can still grow, so it is the element that is pressed and no place.
        const own = 'a, button, [role="button"], [role="link"], [role="option"], [tabindex="0"]';
        const mark = (el) => { const inner = el.matches(own) ? [] : [...el.querySelectorAll(own)].filter((e) => seen(e) && e.innerText.includes("@")); (inner.length === 1 ? inner[0] : el).setAttribute("data-wr-account", ""); return "marked"; };
        deepAll("[data-wr-account]").forEach((e) => e.removeAttribute("data-wr-account"));
        const accounts = (${accountsOn.toString()})(deepAll, ${JSON.stringify(EMAIL_SOURCE)}, ${JSON.stringify(AGREES.source)}, ${JSON.stringify(REMOVES.source)}, ${JSON.stringify(PERMISSION_PLACE)});
        if (accounts.length === 0) return null;
        const pick = wanted ? accounts.find((a) => a.mail === wanted) : accounts.length === 1 ? accounts[0] : undefined;
        if (pick && pick.twice) return "choose";
        return pick ? mark(pick.el) : wanted ? null : "choose";
      })()`,
    )
    .catch(() => null)) as "marked" | "choose" | null;
  if (found === "choose") return "choose";
  if (!found) return "none";
  if (!URL.canParse(page.url()) || new URL(page.url()).hostname !== opts.host) return "none";
  const target = page.locator("[data-wr-account]").first();
  return target.click({ timeout: 3000, noWaitAfter: true }).then(() => "pressed" as const, () => "none" as const);
}

/**
 * The account a provider's page is about, when it shows exactly one: the page for a password, a passkey
 * or a confirmation. Read from what the page shows, never from what is typed.
 */
export async function accountShownOn(page: Page): Promise<string | undefined> {
  if (page.isClosed()) return undefined;
  const mails = await page
    .evaluate(
      `(() => { const re = new RegExp(${JSON.stringify(EMAIL_SOURCE)}, "gi"); const attrs = [...document.querySelectorAll("[data-profile-identifier], [data-identifier], [data-email]")].map((e) => (e.getAttribute("data-profile-identifier") || e.getAttribute("data-identifier") || e.getAttribute("data-email") || e.textContent || ""));
        return [...new Set((attrs.join(" ") + " " + (document.body?.innerText ?? "").slice(0, 3000)).match(re)?.map((m) => m.toLowerCase()) ?? [])]; })()`,
    )
    .catch(() => []);
  return Array.isArray(mails) && mails.length === 1 && typeof mails[0] === "string" ? mails[0] : undefined;
}
