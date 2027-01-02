import type { ElementHandle, Frame, Page } from "playwright";
import { AS_SEEN, runInPage, type DeepAll } from "./deep-dom.js";

/** Addresses of the steps after the password: a code, a phone to confirm on, a passkey, a new device. */
export const SECOND_STEP_RE =
  /(?:^|[/_-])(?:two[-_]?factor|two[-_]?step|2fa|mfa|otp|totp|webauthn|passkeys?|challenge|checkpoint|verif(?:y|ication)|verified[-_]device|confirm[-_](?:identity|device|login))(?:[/_.-]|$)/i;

/** Addresses where a new account is made. The person has none yet, or has not finished making it. */
export const SIGN_UP_RE = /^(?:\/(?:[a-z]{2}(?:-[a-z]{2})?|app|ap|accounts?|users?|members?|auth))?\/(?:sign[-_]?up|register|registration|join|create[-_]?account)(?:[/.]|$)/i;

export function isSignUpAddress(raw: string): boolean {
  return URL.canParse(raw) && SIGN_UP_RE.test(new URL(raw).pathname);
}

/** An address where a sign-in cannot start: a new account is made there, or a code is asked for. */
export function isNoSignInStart(raw: string): boolean {
  return isSignUpAddress(raw) || (URL.canParse(raw) && SECOND_STEP_RE.test(new URL(raw).pathname));
}

/**
 * True when what the page asks for is a new account and not a sign-in. A saved password must never be
 * sent there. A page with both forms, as many shops have, is a sign-in page. `alone` as in `searchLoginField`.
 */
export async function isSignUpForm(page: Page, frame: Frame = page.mainFrame(), alone = false): Promise<boolean> {
  if (isSignUpAddress(page.url())) return true;
  return runInPage(frame, (deepAll, isAlone) => {
    const visible = (el: HTMLElement) => el.offsetWidth > 4 && el.offsetHeight > 4;
    const fields = (deepAll("input") as HTMLInputElement[]).filter((el) => /^(?:text|email|tel|password)$/.test(el.type) && !el.disabled);
    const shown = fields.filter((el) => (isAlone ? deepAll.isReached(el) : deepAll.isShown(el)));
    const passwords = deepAll.passwordsAmong(shown);
    const signIn = /(?:^|[^a-z])(?:log ?in|sign ?in|log ?on)(?:$|[^a-z])|\uB85C\uADF8\uC778|\u30ED\u30B0\u30A4\u30F3|\u30B5\u30A4\u30F3\u30A4\u30F3|\u767B\u5F55|\u767B\u5165|anmelden|einloggen|se connecter|connexion|iniciar sesión|entrar|acceder|ingresar|accedi|inloggen|logga in|zaloguj|\u0432\u043E\u0439\u0442\u0438|giriş|đăng nhập/i;
    const newAccount =
      /(?:create|make|open|set ?up|start)(?: (?:your|an?|my|the|new|free))* accounts?|sign(?:ing)? ?up|(?:^|[^a-z])(?:register|join)(?:$|[^a-z])|(?:choose|create|set|pick)(?: (?:your|an?|new|strong|secure))* password|(?:free|your|a) trial|try (?:it |us )?(?:for )?free|(?:start|get started|join) for free|\uBB34\uB8CC ?(?:\uCCB4\uD5D8|\uB85C \uC2DC\uC791)|\uAC00\uC785|\uACC4\uC815 ?(?:\uB9CC\uB4E4|\uC0DD\uC131)|\uBE44\uBC00\uBC88\uD638 ?(?:\uC124\uC815|\uB9CC\uB4E4)|\u65B0\u898F\u767B\u9332|\u4F1A\u54E1\u767B\u9332|\u30A2\u30AB\u30A6\u30F3\u30C8(?:\u3092)?\u4F5C\u6210|\u6CE8\u518C|\u8A3B\u518A|\u521B\u5EFA|\u5EFA\u7ACB\u5E33|registrier|konto erstellen|inscri(?:re|ption|vez)|créer|crear (?:una )?cuenta|crea(?:r)? account|regístr|registrarse|criar conta|cadastr|registrati|registreren|account aanmaken|skapa konto|zarejestruj|załóż|\u0437\u0430\u0440\u0435\u0433\u0438\u0441\u0442\u0440|\u0441\u043E\u0437\u0434\u0430\u0442\u044C|kayıt|üye ol|đăng ký/i;
    const textOf = (el: HTMLElement) => ((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").trim();
    const buttons = (root: ParentNode | null) =>
      (root ? Array.from(root.querySelectorAll<HTMLElement>("button, input[type=submit], [role=button]")) : deepAll("button, input[type=submit], [role=button]"))
        .filter(visible)
        .map((b) => ({ text: textOf(b), sends: (b as HTMLButtonElement).type === "submit" }))
        .filter((b) => b.text.length > 0 && b.text.length <= 40);
    const forNew = (t: string) => newAccount.test(t);
    const forSignIn = (t: string) => signIn.test(t) && !newAccount.test(t);
    const headings = [document.title, ...deepAll("h1, h2, h3, legend, [role=heading]").filter(visible).map(textOf)];
    const makesAccount = (el: HTMLInputElement) => {
      const near = shown.filter((other) => other.form === el.form);
      if (near.filter((other) => passwords.includes(other)).length > 1) return true;
      if (el.autocomplete === "current-password") return false;
      const text = near.filter((other) => !passwords.includes(other) && !/search|query/i.test(other.name + other.id));
      const says = buttons(el.form);
      const headedSignIn = headings.some((t) => signIn.test(t)) && !headings.some(forNew);
      // The first button that sends the form is the one that Enter presses. Without a form the buttons
      // are those of the whole page, with a "Sign up" at the top of it.
      const main = el.form ? says.find((b) => b.sends)?.text : undefined;
      if (main && forNew(main)) {
        const other = says.some((b) => b.sends && forSignIn(b.text));
        return !(other && (headedSignIn || text.length === 1));
      }
      if (says.some((b) => forSignIn(b.text)) || headedSignIn) return false;
      // Nothing here says that somebody signs in. One sign of a new account is enough now.
      if (says.some((b) => forNew(b.text)) || headings.some((t) => forNew(t) && !signIn.test(t))) return true;
      if (main && /^(?:get started|start now|\uC2DC\uC791\uD558\uAE30|\u306F\u3058\u3081\u308B|\u5F00\u59CB\u4F7F\u7528)$/i.test(main)) return true;
      // Company portals ask for a code of the company next to the name. Only questions about the person
      // are those of a new account, and so are a name and an e-mail address together.
      const asks = text.map((other) =>
        [other.name, other.id, other.placeholder, other.getAttribute("aria-label"), other.labels?.[0]?.textContent, other.autocomplete]
          .filter(Boolean)
          .join(" ")
          .replace(/([a-z])([A-Z])/g, "$1 $2")
          .replace(/[_-]+/g, " ")
          .toLowerCase(),
      );
      const company = /compan|tenant|organi[sz]ation|\borg\b|corp|store|shop|branch|domain|workspace|client|customer|\uD68C\uC0AC|\uAE30\uC5C5|\uC5C5\uCCB4|\uC9C0\uC810|\uB9E4\uC7A5|\uACE0\uAC1D|\uC0AC\uBC88|\uBC95\uC778|\u4F1A\u793E|\u4F01\u696D|\u5E97\u8217|\u516C\u53F8|firma|mandant|société|entreprise|empresa|azienda|bedrijf/;
      const person = /\b(?:first|last|given|family)\b|(?:full|middle|sur|real|display|nick) ?name|(?:^|\b(?:your|my) )name\b|phone|mobile|\btel\b|birth|bday|\bdob\b|(?<!mail )address|\bzip\b|postal|country|\bcity\b|gender|\uC774\uB984|\uC131\uBA85|\uC0DD\uB144|\uD734\uB300\uD3F0|\uD734\uB300\uC804\uD654|\uC804\uD654\uBC88\uD638|\uC8FC\uC18C|\uB2C9\uB124\uC784|\u6C0F\u540D|\u304A\u540D\u524D|\u96FB\u8A71|\u4F4F\u6240|\u59D3\u540D|\u624B\u673A|vorname|nachname|telefon|prénom|nombre|apellido|cognome/;
      const mails = asks.filter((t) => /mail|\uC774\uBA54\uC77C|\u30E1\u30FC\u30EB|\u90AE\u7BB1/.test(t)).length;
      const names = asks.filter((t) => /user|login|\uC544\uC774\uB514|\u30E6\u30FC\u30B6\u30FC|\u7528\u6237\u540D/.test(t) && !/mail/.test(t)).length;
      if (text.length > 1 && (asks.some((t) => person.test(t) && !company.test(t)) || mails > 1 || (mails > 0 && names > 0 && !asks.some((t) => company.test(t))))) return true;
      const words = (document.body?.innerText ?? "").slice(0, 3000);
      if (/your new account|(?:choose|create|set|pick)(?: [a-z]+){0,3} password|\uBE44\uBC00\uBC88\uD638\uB97C? ?(?:\uC124\uC815|\uB9CC\uB4E4|\uC815\uD574)|\u30D1\u30B9\u30EF\u30FC\u30C9\u3092(?:\u8A2D\u5B9A|\u4F5C\u6210)|\u8BBE\u7F6E\u5BC6\u7801|\u8A2D\u5B9A\u5BC6\u78BC/i.test(words)) return true;
      // A new password next to one name can still be a sign-in: some sites use the word to stop autofill.
      return el.autocomplete === "new-password" && text.length !== 1;
    };
    return passwords.length > 0 && passwords.every(makesAccount);
  }, alone).catch(() => false);
}

export type LoginFieldKind = "username" | "password" | "totp";

/** How a field is found again. Never what was typed into it. */
export interface NotedField {
  id?: string;
  name?: string;
  label?: string;
}

/** The fields a person signed in with, on the host that showed them. */
export interface SignInFields {
  host: string;
  username?: NotedField;
  password?: NotedField;
}

interface FieldWanted {
  kind: LoginFieldKind;
  alone: boolean;
  noted?: NotedField;
}

/**
 * Finds the sign-in field of a kind on the page and marks it, so forms work without hand-written
 * selectors. A field that can only be read counts while it is empty: many are opened by the click.
 */
function markLoginField(deepAll: DeepAll, want: FieldWanted): { isMasked: boolean } | null {
  const attr = "data-wr-login";
  const { kind, noted } = want;
  const describe = (el: HTMLInputElement): string => {
    const label = el.labels?.[0]?.textContent ?? "";
    return [el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? "", label, el.autocomplete]
      .join(" ")
      .toLowerCase();
  };
  const otpRe = /one-time-code|\b(?:otp|totp|2fa|mfa)\b|(?:verification|authenticat\w*|security|one.?time|passcode|6.?digit)[^a-z]*(?:code)?|\bcode\b/;
  const asksForCode = (el: HTMLInputElement) => otpRe.test(describe(el));
  // It is the same field while more than half of what was noted about it still holds.
  const isNoted = (el: HTMLInputElement): boolean => {
    if (!noted) return false;
    const now = { id: el.id, name: el.name, label: deepAll.labelOf(el) };
    const keys = (["id", "name", "label"] as const).filter((key) => noted[key]);
    return keys.filter((key) => now[key] === noted[key]).length * 2 > keys.length;
  };
  const inputs = (deepAll("input") as HTMLInputElement[])
    .filter((el) => /^(?:text|email|tel|number|password)$/.test(el.type) && !el.disabled && (!el.readOnly || !el.value || el.getAttribute(attr) === kind))
    .filter((el) => (want.alone ? el.getAttribute("data-wr-passed") !== kind && deepAll.isReached(el) : deepAll.isShown(el)))
    // Lists to choose from are fields that can only be read, too.
    .sort((a, b) => Number(a.readOnly) - Number(b.readOnly));
  const passwords = deepAll.passwordsAmong(inputs);
  const textual = inputs.filter((el) => !passwords.includes(el));
  let hit: HTMLInputElement | undefined;
  if (noted) {
    // Some fields for a password become one by the click only. One that has the name in it is none.
    hit = inputs.find((el) => isNoted(el) && (kind === "password" ? passwords.includes(el) || el.getAttribute(attr) !== "username" : textual.includes(el)));
  } else if (kind === "password") {
    hit = passwords.find((el) => !asksForCode(el));
  } else if (kind === "totp") {
    // Some pages have a box for each digit, and only the first one or none at all says what it is for.
    const boxes = textual.filter((el) => el.maxLength === 1);
    hit = inputs.find((el) => el.autocomplete === "one-time-code") ?? inputs.find(asksForCode) ?? (boxes.length >= 4 && boxes.length <= 10 && boxes.length === textual.length ? boxes[0] : undefined);
  } else {
    const nameRe = /user|e-?mail|login|account|identifier|member|customer|\bid\b/;
    const pool = textual.filter((el) => !/search|query|coupon|promo|newsletter/.test(describe(el)));
    hit =
      pool.find((el) => /\b(?:username|email)\b/.test(el.autocomplete)) ??
      pool.find((el) => nameRe.test(describe(el)) && !asksForCode(el));
    if (!hit) {
      const pw = passwords[0];
      if (pw) hit = pool.filter((el) => pw.form === el.form && !asksForCode(el)).pop();
    }
  }
  if (!hit) return null;
  deepAll(`[${attr}="${kind}"]`).forEach((el) => el.removeAttribute(attr));
  hit.setAttribute(attr, kind);
  return { isMasked: hit.type !== "password" && passwords.includes(hit) };
}

/** Marks the button that submits the form holding the given field. */
function markSubmitFor(deepAll: DeepAll, kind: LoginFieldKind): boolean {
  const attr = "data-wr-login";
  deepAll(`[${attr}="submit"]`).forEach((el) => el.removeAttribute(attr));
  const field = deepAll(`[${attr}="${kind}"]`)[0] as HTMLInputElement | undefined;
  const all = deepAll('button, input[type="submit"], input[type="button"], [role="button"]').filter(
    (el) => deepAll.isShown(el) && !(el as HTMLButtonElement).disabled,
  );
  const form = field?.form;
  const own = form ? all.filter((el) => (el as HTMLButtonElement).form === form || form.contains(el)) : [];
  const buttons = own.length > 0 ? own : all;
  const text = (el: HTMLElement) =>
    `${el.textContent ?? ""} ${(el as HTMLInputElement).value ?? ""} ${el.getAttribute("aria-label") ?? ""}`.toLowerCase();
  // Buttons such as "Sign in with Google" start another flow and must not be pressed.
  const other = /\bwith\b|google|apple|microsoft|facebook|github|sso|passkey|forgot|reset|register|sign ?up|create|show|hide|resend|back|cancel/;
  const go = /sign ?in|log ?in|log ?on|next|continue|submit|verify|confirm|\uB85C\uADF8\uC778|\uB2E4\uC74C|\uACC4\uC18D|\uD655\uC778/;
  const usable = buttons.filter((el) => !other.test(text(el)));
  const isSubmit = (el: HTMLElement) =>
    (el as HTMLButtonElement).type === "submit" && Boolean((el as HTMLButtonElement).form);
  const hit =
    usable.find((el) => isSubmit(el) && go.test(text(el))) ??
    usable.find((el) => go.test(text(el))) ??
    usable.find(isSubmit);
  if (!hit) return false;
  hit.setAttribute(attr, "submit");
  return true;
}

/** Address of the document a frame shows. An `about:` frame belongs to the page that embeds it. */
export function frameDocumentUrl(frame: Frame): string {
  let current: Frame | null = frame;
  while (current && !/^https?:/i.test(current.url())) current = current.parentFrame();
  return current?.url() ?? "";
}

export interface LoginFieldSearch {
  /** Nobody else looks at this page, so it may be scrolled to see which fields a click reaches. */
  alone?: boolean;
  /** The fields a person signed in with here. They are looked for first. */
  noted?: SignInFields;
}

export interface FoundLoginField {
  frame: Frame;
  /** It is one of the fields a person signed in with. */
  isNoted: boolean;
  /** A text field that hides what is typed, and not one made for passwords. */
  isMasked: boolean;
}

export async function searchLoginField(
  page: Page,
  kind: LoginFieldKind,
  accepts: (frame: Frame) => boolean,
  { alone = false, noted }: LoginFieldSearch = {},
): Promise<FoundLoginField | null> {
  const known = kind === "totp" ? undefined : noted?.[kind];
  for (const isNoted of known ? [true, false] : [false]) {
    for (const frame of page.frames()) {
      // An embedded page of another site can show a field that looks like a login. Its address is
      // checked again after the search, because a frame reports its parent's until it has loaded.
      const allowed = () => {
        if (frame !== page.mainFrame() && !accepts(frame)) return false;
        const address = isNoted ? frameDocumentUrl(frame) : "";
        return !isNoted || (URL.canParse(address) && new URL(address).hostname === noted!.host);
      };
      if (!allowed()) continue;
      const found = await runInPage(frame, markLoginField, { kind, alone, ...(isNoted ? { noted: known } : {}) }).catch(() => null);
      if (found && allowed()) return { frame, isNoted, ...found };
    }
  }
  return null;
}

export async function findLoginField(
  page: Page,
  kind: LoginFieldKind,
  accepts: (frame: Frame) => boolean,
  how?: LoginFieldSearch,
): Promise<Frame | null> {
  return (await searchLoginField(page, kind, accepts, how))?.frame ?? null;
}

/**
 * Clicks into a field, as a person does before they type. Pages open a field on the click, hide what is typed there, or
 * put another field in its place. Returns the field that has the cursor then, or null when there is none to write in. A
 * field that was `named` by hand gets the cursor in any case.
 */
export async function enterLoginField(field: ElementHandle<Element>, kind: LoginFieldKind, timeoutMs: number, named = false): Promise<ElementHandle<Element> | null> {
  const isReached = new Function("el", `return ${AS_SEEN}.isReached(el)`) as (el: Element) => boolean;
  // Some forms slide in.
  await field.waitForElementState("stable", { timeout: Math.min(timeoutMs, 2000) }).catch(() => {});
  // Any other click would land on something else, such as a question about cookies.
  if (await field.evaluate(isReached)) await field.click({ force: true, noWaitAfter: true, timeout: timeoutMs });
  if (named || kind === "totp") await field.focus().catch(() => {});
  const cursorAt = new Function(
    "el",
    "kind",
    `const { isMasked } = ${AS_SEEN};
    let at = document.activeElement;
    while (at?.shadowRoot?.activeElement) at = at.shadowRoot.activeElement;
    if (at === el) return el;
    if (kind === "totp" || at?.tagName !== "INPUT" || !/^(?:text|email|tel|number|password)$/.test(at.type) || isMasked(at) !== (kind === "password") || (el.isConnected && at.form !== el.form)) return null;
    if (el.getAttribute("data-wr-login") === kind) el.removeAttribute("data-wr-login");
    at.setAttribute("data-wr-login", kind);
    return at;`,
  ) as (el: Element, kind: string) => Element | null;
  // Some pages lead into the field, or open it, a moment after the click.
  let at: ElementHandle<Element> | null = null;
  for (const since = Date.now(); Date.now() - since < Math.min(timeoutMs, at ? 2000 : 400); await new Promise((r) => setTimeout(r, 50))) {
    at = (await field.evaluateHandle(cursorAt, kind)).asElement() as ElementHandle<Element> | null;
    if (await at?.isEditable().catch(() => false)) return at;
  }
  return null;
}

/**
 * Finds the field for a name, a password or a code, and puts the cursor into it. What a field looks like, and that a
 * person has used it before, only says where to begin: when the click does not lead into it, or what is typed there could
 * be read, it is passed over and the next one is tried. `shows` tells of the latter.
 */
export async function openLoginField(
  page: Page,
  kind: LoginFieldKind,
  accepts: (frame: Frame) => boolean,
  how: LoginFieldSearch,
  timeoutMs: number,
): Promise<{ frame: Frame; field: ElementHandle<Element> } | { frame: null; shows: boolean }> {
  const attr = "data-wr-passed";
  let shows = false;
  for (const until = Date.now() + timeoutMs; ; ) {
    for (const frame of page.frames()) await runInPage(frame, (deepAll, name) => deepAll(`[${name}]`).forEach((el) => el.removeAttribute(name)), attr).catch(() => {});
    let tried = 0;
    for (let found; tried < 8 && (found = await searchLoginField(page, kind, accepts, how)); tried++) {
      const { frame } = found;
      const field = await frame.$(loginFieldSelector(kind)).catch(() => null);
      const at = field && (await enterLoginField(field, kind, 3000).catch(() => null));
      if (at && (kind !== "password" || (await hidesTyping(at).catch(() => false)))) return { frame, field: at };
      shows ||= at !== null;
      await field?.evaluate((el, [name, value]) => el.setAttribute(name!, value!), [attr, kind]).catch(() => {});
    }
    if (Date.now() >= until) return { frame: null, shows };
    await new Promise((r) => setTimeout(r, tried > 0 ? 500 : 120));
  }
}

/**
 * How a field stands to what was typed into it. A password has to be there letter for letter. A name can be written
 * in another way by the page itself, in capitals or as a phone number with dashes, while all of it is there.
 */
async function compareLoginField(field: ElementHandle<Element>, text: string, kind: LoginFieldKind): Promise<"right" | "empty" | "wrong" | "gone"> {
  return field
    .evaluate(
      (el, want) => {
        if (!el.isConnected) return "gone" as const;
        const now = "value" in el ? String(el.value) : (el.textContent ?? "");
        if (now === want.text) return "right" as const;
        if (now === "") return "empty" as const;
        const plain = (s: string) => s.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
        return !want.isExact && plain(want.text) !== "" && plain(now).includes(plain(want.text)) ? ("right" as const) : ("wrong" as const);
      },
      { text, isExact: kind === "password" },
    )
    .catch(() => "gone" as const);
}

export interface Typing {
  kind: LoginFieldKind;
  timeoutMs: number;
  /** Throws when the text must not go to the page that is shown now. Asked before every letter. */
  assertPlace: () => void;
  /** Told what the page has been given so far, before it gets it. */
  onGiven?: (part: string) => void;
  /** The page has begun to send what it was given before all of it was there. */
  isLeaving?: () => boolean;
  /** The page has sent all of it by itself. */
  isSent?: (isEmpty: boolean) => boolean;
  /** Whether it may be given to the page once more. */
  mayRepeat?: () => boolean;
  /** The page draws the field anew while somebody types, so the text is set. */
  isAtOnce?: boolean;
}

/** Whether the page has sent off what it has emptied. That a request has left is heard of a moment after the field is seen empty. */
export async function hasSentIt(isSent: () => boolean, withinMs = 1000): Promise<boolean> {
  for (const until = Date.now() + withinMs; !isSent() && Date.now() < until; ) await new Promise((r) => setTimeout(r, 25));
  return isSent();
}

/**
 * Types a text into the field that has the cursor, with plain key events: some pages count what was only set as filled
 * in by the browser. A page can move the cursor, show the field, lead elsewhere or send the form after any letter, so
 * each of that is looked at before the next one. When the text does not stand there in the end it is set at once, and
 * when that is not right either the field is left empty. What the page makes of it once the cursor has left is its own
 * business. "redrawn" is a field that the page has replaced before all of the text was there.
 */
export async function typeLoginField(page: Page, field: ElementHandle<Element>, text: string, how: Typing): Promise<"right" | "wrong" | "shows" | "redrawn" | "gone"> {
  const lookAt = new Function(
    "el",
    `let at = document.activeElement;
    while (at?.shadowRoot?.activeElement) at = at.shadowRoot.activeElement;
    return { isConnected: el.isConnected, hasCursor: at === el && document.hasFocus(), isMasked: ${AS_SEEN}.isMasked(el) };`,
  ) as (el: Element) => { isConnected: boolean; hasCursor: boolean; isMasked: boolean };
  const look = () => field.evaluate(lookAt).catch(() => null);
  const empty = () => field.fill("", { timeout: how.timeoutMs }).catch(() => {});
  const compare = () => compareLoginField(field, text, how.kind);
  const isSecret = how.kind === "password";
  if ((await compare()) !== "empty") await empty();
  // The cursor can move between the look and the letter. Nothing gets into another field then.
  const guard = await field
    .evaluateHandle((el) => {
      const stop = (e: Event) => {
        if (!e.isTrusted || e.composedPath()[0] === el) return;
        e.preventDefault();
        e.stopImmediatePropagation();
      };
      const types = ["keydown", "keypress", "beforeinput"];
      for (const type of types) addEventListener(type, stop, true);
      return () => types.forEach((type) => removeEventListener(type, stop, true));
    })
    .catch(() => null);
  const until = Date.now() + how.timeoutMs;
  try {
    let part = "";
    for (const letter of how.isAtOnce ? "" : text) {
      how.assertPlace();
      const now = await look();
      if (!now) return "gone";
      if (!now.isConnected) return "redrawn";
      if (isSecret && !now.isMasked) {
        await empty();
        return "shows";
      }
      if (!now.hasCursor || how.isLeaving?.() || Date.now() > until) break;
      part += letter;
      how.onGiven?.(part);
      await page.keyboard.type(letter);
      // That the page has sent off what it has is heard of a moment later. Each letter more would be one more wrong try.
      if (how.isLeaving && part.length >= 4) await page.waitForTimeout(30);
    }
    for (const isLast of [false, true]) {
      const now = await compare();
      if (now === "right" || now === "gone") return now;
      const { isSent } = how;
      if (isSent && (now === "empty" ? await hasSentIt(() => isSent(true)) : isSent(false))) return "right";
      if (isLast || how.mayRepeat?.() === false) break;
      how.assertPlace();
      if (isSecret && !(await look())?.isMasked) {
        await empty();
        return "shows";
      }
      how.onGiven?.(text);
      await field.fill(text, { timeout: how.timeoutMs }).catch(() => {});
    }
    await empty();
    return "wrong";
  } finally {
    await guard?.evaluate((off) => off()).catch(() => {});
  }
}

/** Whether what is typed into a field cannot be read on the screen. */
export async function hidesTyping(field: ElementHandle<Element>): Promise<boolean> {
  return field.evaluate(new Function("el", `return ${AS_SEEN}.isMasked(el)`) as (el: Element) => boolean);
}

/** True when a page wants nothing but a one-time code. A shop has fields for other codes, next to more fields. */
export async function wantsOnlyCode(frame: Frame): Promise<boolean> {
  return runInPage(frame, (deepAll) => {
    const fields = (deepAll('input:not([type]), input[type="text"], input[type="tel"], input[type="number"], input[type="email"], input[type="password"], input[type="search"], textarea, select') as HTMLInputElement[]).filter(deepAll.isShown);
    // Some pages have a box for each digit.
    return fields.length === 1 || fields.some((el) => el.autocomplete === "one-time-code") || (fields.length > 1 && fields.every((el) => el.maxLength === 1));
  }).catch(() => false);
}

/** What a page says about the code it wants: how long it is, and whether each digit has a box of its own. */
export async function codeWanted(frame: Frame): Promise<{ length?: number; digitsOnly: boolean; hasBoxes: boolean }> {
  return runInPage(frame, (deepAll) => {
    const field = deepAll('[data-wr-login="totp"]')[0] as HTMLInputElement | undefined;
    const boxes = (deepAll("input") as HTMLInputElement[]).filter((el) => el.maxLength === 1 && deepAll.isShown(el)).length;
    const hasBoxes = field?.maxLength === 1 && boxes > 1;
    const length = hasBoxes ? boxes : field && field.maxLength >= 4 && field.maxLength <= 10 ? field.maxLength : undefined;
    const digitsOnly = field ? /^(?:number|tel)$/.test(field.type) || field.inputMode === "numeric" || /^\^?(?:\[0-9\]|\\d)/.test(field.pattern) : false;
    return { ...(length ? { length } : {}), digitsOnly, hasBoxes };
  }).catch(() => ({ digitsOnly: false, hasBoxes: false }));
}

/** True when a field says itself that it is for the name of an account. */
export async function asksForName(page: Page): Promise<boolean> {
  return runInPage(page, (deepAll) =>
    (deepAll('input[autocomplete~="username"]') as HTMLInputElement[]).some((el) => deepAll.isShown(el) && !el.disabled),
  ).catch(() => false);
}

/** Whether a page that asks only for a password says itself that it is for this account, and for no other one. */
export async function asksPasswordOf(frame: Frame, name: string): Promise<boolean> {
  return runInPage(
    frame,
    (deepAll, { selector, name }) => {
      const field = deepAll(selector)[0];
      const named = field ? deepAll.accountsBeside(field, name) : [];
      return named.length === 1 && named[0] === name.trim().toLowerCase();
    },
    { selector: loginFieldSelector("password"), name },
  ).catch(() => false);
}

export async function waitForLoginField(
  page: Page,
  kinds: LoginFieldKind[],
  timeoutMs: number,
  accepts: (frame: Frame) => boolean,
  how?: LoginFieldSearch,
): Promise<({ kind: LoginFieldKind } & FoundLoginField) | null> {
  const until = Date.now() + timeoutMs;
  do {
    for (const kind of kinds) {
      const found = await searchLoginField(page, kind, accepts, how);
      if (found) return { kind, ...found };
    }
    await new Promise((r) => setTimeout(r, 120));
  } while (Date.now() < until);
  return null;
}

export const loginFieldSelector = (kind: LoginFieldKind | "submit"): string =>
  `[data-wr-login="${kind}"]`;

/** Submits the step the field belongs to: its own button when a click reaches one, otherwise Enter. */
export async function submitLoginStep(frame: Frame, kind: LoginFieldKind, timeoutMs: number): Promise<void> {
  const hasButton = await runInPage(frame, markSubmitFor, kind).catch(() => false);
  const button = loginFieldSelector("submit");
  // Something can lie over it, for a moment or for good. This only looks, it does not press.
  if (hasButton && (await frame.click(button, { trial: true, timeout: Math.min(timeoutMs, 3000) }).then(() => true, () => false))) {
    // The next page can take longer than the click may. Whoever calls this waits for it.
    await frame.click(button, { timeout: timeoutMs, noWaitAfter: true });
  } else {
    await frame.press(loginFieldSelector(kind), "Enter", { timeout: timeoutMs });
  }
}

/**
 * What the button that was pressed looks like. While a site is still working on a sign-in it is
 * switched off, or shows a spinner in place of its words.
 */
export async function submitButtonState(frame: Frame): Promise<{ text: string; off: boolean; asking: boolean } | null> {
  return runInPage(
    frame,
    (deepAll, selector) => {
      const el = deepAll(selector)[0];
      if (!el || el.offsetWidth < 5) return null;
      return {
        text: ((el as HTMLInputElement).value || el.innerText || "").trim(),
        // The field itself is often switched off as well for that time.
        asking: deepAll("input").some((i) => deepAll.isMasked(i) && i.offsetWidth > 4),
        off: (el as HTMLButtonElement).disabled === true || /^true$/.test(el.getAttribute("aria-disabled") ?? el.getAttribute("aria-busy") ?? ""),
      };
    },
    loginFieldSelector("submit"),
  ).catch(() => null);
}

/**
 * Ticks "stay signed in" and "trust this device" boxes that are still empty, once per box, so a
 * person or program that clears one afterwards is not overruled. Returns how many were ticked.
 */
function tickStaySignedInBoxes(deepAll: DeepAll): number {
  const attr = "data-wr-stay";
  const wanted =
    /(?:stay|keep(?: me)?|remain)[^.]{0,20}(?:signed|logged)[ -]?in|remember[ -_]?(?:me|my|this|device|browser|computer|login)|save (?:my |this |your )?(?:log-?in|sign-?in|account)(?: info(?:rmation)?| details)?|trust (?:this |my )?(?:device|browser|computer)|\uB85C\uADF8\uC778 ?\uC815\uBCF4 ?(?:\uC800\uC7A5|\uAE30\uC5B5)|(?:\u30ED\u30B0\u30A4\u30F3\u60C5\u5831|\u30A2\u30AB\u30A6\u30F3\u30C8)\u3092(?:\u4FDD\u5B58|\u8A18\u61B6)|don['’]?t ask(?: me)?(?: for (?:a )?codes?)? again|\uB85C\uADF8\uC778 ?\uC0C1\uD0DC|\uB85C\uADF8\uC778 ?\uC720\uC9C0|\uC790\uB3D9 ?\uB85C\uADF8\uC778|(?:\uC774|\uD604\uC7AC) ?(?:\uAE30\uAE30|\uBE0C\uB77C\uC6B0\uC800|\uCEF4\uD4E8\uD130|pc)[^.]{0,12}(?:\uC2E0\uB8B0|\uAE30\uC5B5|\uB4F1\uB85D)|\u30ED\u30B0\u30A4\u30F3(?:\u72B6\u614B|\u3057\u305F\u307E\u307E)|\u4FDD\u6301\u767B\u5F55|\u8BB0\u4F4F\u6211/i;
  const unwanted =
    /newsletter|marketing|\bterms\b|agree|consent|public (?:computer|device)|shared (?:computer|device)|(?:do not|don['’]?t) (?:remember|trust|keep)|\uB3D9\uC758|\uACF5\uC6A9|\uC218\uC2E0/i;
  const visible = (el: Element | null): boolean => {
    if (!(el instanceof HTMLElement)) return false;
    const r = el.getBoundingClientRect();
    return r.width > 2 && r.height > 2 && getComputedStyle(el).visibility !== "hidden";
  };
  let ticked = 0;
  for (const box of deepAll('input[type="checkbox"], [role="checkbox"], [role="switch"]')) {
    const root = box.getRootNode() as Document | ShadowRoot;
    if (box.hasAttribute(attr)) continue;
    const input = box instanceof HTMLInputElement ? box : null;
    const label =
      input?.labels?.[0] ??
      (box.id ? root.querySelector<HTMLElement>(`label[for="${CSS.escape(box.id)}"]`) : null);
    const near = label ?? (box.textContent?.trim() ? box : box.parentElement);
    const named = (box.getAttribute("aria-labelledby") ?? "")
      .split(/\s+/)
      .map((id) => (id ? root.getElementById(id)?.textContent ?? "" : ""))
      .join(" ");
    const text = [box.getAttribute("aria-label"), named, near?.textContent?.slice(0, 160)].join(" ");
    const names = [input?.name, box.id].join(" ");
    if (unwanted.test(text)) continue;
    if (!wanted.test(text) && !/remember|persist|stay_?signed|keep_?(?:me|login|signed)|trust_?device/i.test(names)) continue;
    if (!visible(box) && !visible(label)) continue;
    box.setAttribute(attr, "1");
    const isOn = () => (input ? input.checked : box.getAttribute("aria-checked") === "true");
    if (isOn() || input?.disabled) continue;
    box.click();
    if (!isOn()) label?.click();
    if (isOn()) ticked++;
  }
  return ticked;
}

/** Asks the site to keep this sign-in: ticks its "stay signed in" and "trust this device" boxes. */
export async function tickStaySignedIn(
  page: Page,
  accepts: (frame: Frame) => boolean = () => false,
): Promise<number> {
  let ticked = 0;
  for (const frame of page.frames()) {
    if (frame !== page.mainFrame() && !accepts(frame)) continue;
    ticked += await runInPage(frame, tickStaySignedInBoxes).catch(() => 0);
  }
  return ticked;
}

/** Presses the button that agrees to "Stay signed in?" or "Trust this browser?" after a sign-in. */
function pressStaySignedIn(deepAll: DeepAll): boolean {
  const asks =
    /stay signed in\?|keep (?:me|you) signed in\?|trust this (?:browser|device|computer)\?|remember this (?:browser|device)\?|\uB85C\uADF8\uC778 \uC0C1\uD0DC\uB97C \uC720\uC9C0|\uC774 (?:\uBE0C\uB77C\uC6B0\uC800|\uAE30\uAE30)\uB97C? (?:\uC2E0\uB8B0|\uB4F1\uB85D)/i;
  const agree =
    /^(?:yes|yes, (?:trust|this is my).*|ok|stay signed in|keep me signed in|trust(?: this)?(?: browser| device| computer)?|remember this (?:browser|device)|\uC608|\uB124|\uC720\uC9C0|\uC2E0\uB8B0|\uB4F1\uB85D)$/i;
  const headings = deepAll("h1, h2, h3, legend, p").map((el) => el.innerText);
  const text = [document.body?.innerText ?? "", ...headings].join("\n").slice(0, 8000);
  if (!asks.test(text)) return false;
  const buttons = deepAll('button, input[type="submit"], input[type="button"], [role="button"]');
  const hit = buttons.find((el) => {
    const label = ((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").trim();
    return el.offsetWidth > 4 && el.offsetHeight > 4 && agree.test(label);
  });
  hit?.click();
  return Boolean(hit);
}

export async function acceptStaySignedIn(page: Page): Promise<boolean> {
  return runInPage(page, pressStaySignedIn).catch(() => false);
}

/**
 * Chooses the way with a name and password on a page that offers several: "Sign in with email" beside
 * the buttons of other providers, or "Use your password instead" where a code would be sent.
 * With a saved name the way has to fit it: an address is never typed where a phone number is asked for. `reached` as
 * for `pressSignInOffer`.
 */
export async function choosePasswordWay(page: Page, missing: "name" | "password", name = "", how?: "reached"): Promise<boolean> {
  const kind = /@/.test(name) ? "mail" : /^\+?[\d\s().-]{7,}$/.test(name.trim()) ? "phone" : "user";
  return runInPage(
    page,
    (deepAll, want) => {
      const way = {
        name: /^(?:(?:sign|log) ?(?:in|on)|continue|start|use|go on) ?(?:with|using|via|by)? ?(?:an? |my |your )?(?:e-?mail|user ?name|phone|mobile|password|account)(?: address| number| account)?(?:,? ?(?:\/|or|and) ?(?:phone|mobile|e-?mail|user ?name|password)(?: number| address)?){0,2}$|^e-?mail$|^(?:\uC774\uBA54\uC77C|\uC544\uC774\uB514|\uD734\uB300\uD3F0(?: ?\uBC88\uD638)?|\uACC4\uC815)(?: ?\uC8FC\uC18C)?(?:\uC73C\uB85C|\uB85C) ?(?:\uB85C\uADF8\uC778|\uACC4\uC18D|\uC2DC\uC791)(?:\uD558\uAE30)?$|^mit e-?mail.*(?:anmelden|fortfahren)$|^(?:se connecter|continuer) avec (?:une |mon )?(?:adresse )?e-?mail$/i,
        password: /^(?:use|enter|try|(?:sign|log) ?in with|continue with|i have) ?(?:my |your |a |an? )?password(?: instead)?$|^password$|^\uBE44\uBC00\uBC88\uD638(?:\uB85C|\uB97C) ?(?:\uB85C\uADF8\uC778|\uC785\uB825|\uC0AC\uC6A9|\uACC4\uC18D)(?:\uD558\uAE30)?$|^(?:stattdessen )?(?:mit )?(?:dem |ihr )?(?:passwort|kennwort) .*$|^utiliser (?:un|mon) mot de passe$/i,
      }[want.missing];
      /** How well a way fits the saved name; below zero it does not. */
      const fit = (text: string) => {
        if (want.missing === "password") return 1;
        const mail = /e-?mail|\uC774\uBA54\uC77C/i.test(text);
        const phone = /phone|mobile|\uD734\uB300\uD3F0/i.test(text);
        const user = /user ?name|\uC544\uC774\uB514|\uACC4\uC815|account|password/i.test(text);
        if (want.kind === "mail") return mail ? 2 : phone ? -1 : 1;
        if (want.kind === "phone") return phone ? 2 : user ? 1 : -1;
        return user ? 2 : phone && !mail ? -1 : 1;
      };
      const label = (el: HTMLElement) => ((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim();
      const hit = deepAll('button, a, input[type="submit"], input[type="button"], [role="button"], [role="link"]')
        .filter((el) => el.offsetWidth > 4 && el.offsetHeight > 4 && label(el).length <= 60 && way.test(label(el)) && fit(label(el)) >= 0 && (!want.isReached || deepAll.isReached(el)))
        .sort((a, b) => fit(label(b)) - fit(label(a)))[0];
      hit?.click();
      return Boolean(hit);
    },
    { missing, kind, isReached: how === "reached" },
  ).catch(() => false);
}

/** Clicks the visible button or link with this label, e.g. "Continue with Okta". */
export async function clickLabelled(page: Page, label: string): Promise<boolean> {
  return runInPage(
    page,
    (deepAll, wanted) => {
      const norm = (s: string) => s.replace(/\s+/g, " ").trim().toLowerCase();
      const hit = deepAll('button, a, input[type="submit"], input[type="button"], [role="button"]').find((el) => {
        const text = (el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "";
        return el.offsetWidth > 4 && el.offsetHeight > 4 && norm(String(text)).slice(0, 80) === norm(wanted);
      });
      hit?.click();
      return Boolean(hit);
    },
    label,
  ).catch(() => false);
}
