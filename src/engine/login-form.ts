import type { Frame, Page } from "playwright";
import { runInPage, type DeepAll } from "./deep-dom.js";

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
 * sent there. A page with both forms, as many shops have, is a sign-in page.
 */
export async function isSignUpForm(page: Page, frame: Frame = page.mainFrame()): Promise<boolean> {
  if (isSignUpAddress(page.url())) return true;
  return runInPage(frame, (deepAll) => {
    const visible = (el: HTMLElement) => el.offsetWidth > 4 && el.offsetHeight > 4;
    const shown = (deepAll("input") as HTMLInputElement[]).filter((el) => visible(el) && !el.disabled);
    const passwords = shown.filter((el) => el.type === "password");
    const signIn = /(?:^|[^a-z])(?:log ?in|sign ?in|log ?on)(?:$|[^a-z])|로그인|ログイン|サインイン|登录|登入|anmelden|einloggen|se connecter|connexion|iniciar sesión|entrar|acceder|ingresar|accedi|inloggen|logga in|zaloguj|войти|giriş|đăng nhập/i;
    const newAccount =
      /(?:create|make|open|set ?up|start)(?: (?:your|an?|my|the|new|free))* accounts?|sign(?:ing)? ?up|(?:^|[^a-z])(?:register|join)(?:$|[^a-z])|(?:choose|create|set|pick)(?: (?:your|an?|new|strong|secure))* password|(?:free|your|a) trial|try (?:it |us )?(?:for )?free|(?:start|get started|join) for free|무료 ?(?:체험|로 시작)|가입|계정 ?(?:만들|생성)|비밀번호 ?(?:설정|만들)|新規登録|会員登録|アカウント(?:を)?作成|注册|註冊|创建|建立帳|registrier|konto erstellen|inscri(?:re|ption|vez)|créer|crear (?:una )?cuenta|crea(?:r)? account|regístr|registrarse|criar conta|cadastr|registrati|registreren|account aanmaken|skapa konto|zarejestruj|załóż|зарегистр|создать|kayıt|üye ol|đăng ký/i;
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
      if (near.filter((other) => other.type === "password").length > 1) return true;
      if (el.autocomplete === "current-password") return false;
      const text = near.filter((other) => /^(?:text|email|tel|)$/.test(other.type) && !/search|query/i.test(other.name + other.id));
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
      if (main && /^(?:get started|start now|시작하기|はじめる|开始使用)$/i.test(main)) return true;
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
      const company = /compan|tenant|organi[sz]ation|\borg\b|corp|store|shop|branch|domain|workspace|client|customer|회사|기업|업체|지점|매장|고객|사번|법인|会社|企業|店舗|公司|firma|mandant|société|entreprise|empresa|azienda|bedrijf/;
      const person = /\b(?:first|last|given|family)\b|(?:full|middle|sur|real|display|nick) ?name|(?:^|\b(?:your|my) )name\b|phone|mobile|\btel\b|birth|bday|\bdob\b|(?<!mail )address|\bzip\b|postal|country|\bcity\b|gender|이름|성명|생년|휴대폰|휴대전화|전화번호|주소|닉네임|氏名|お名前|電話|住所|姓名|手机|vorname|nachname|telefon|prénom|nombre|apellido|cognome/;
      const mails = asks.filter((t) => /mail|이메일|メール|邮箱/.test(t)).length;
      const names = asks.filter((t) => /user|login|아이디|ユーザー|用户名/.test(t) && !/mail/.test(t)).length;
      if (text.length > 1 && (asks.some((t) => person.test(t) && !company.test(t)) || mails > 1 || (mails > 0 && names > 0 && !asks.some((t) => company.test(t))))) return true;
      const words = (document.body?.innerText ?? "").slice(0, 3000);
      if (/your new account|(?:choose|create|set|pick)(?: [a-z]+){0,3} password|비밀번호를? ?(?:설정|만들|정해)|パスワードを(?:設定|作成)|设置密码|設定密碼/i.test(words)) return true;
      // A new password next to one name can still be a sign-in: some sites use the word to stop autofill.
      return el.autocomplete === "new-password" && text.length !== 1;
    };
    return passwords.length > 0 && passwords.every(makesAccount);
  }).catch(() => false);
}

export type LoginFieldKind = "username" | "password" | "totp";

/**
 * Finds the visible sign-in field of a kind on the page or in its frames and marks it, so forms
 * work without hand-written selectors.
 */
function markLoginField(deepAll: DeepAll, kind: LoginFieldKind): boolean {
  const attr = "data-wr-login";
  deepAll(`[${attr}="${kind}"]`).forEach((el) => el.removeAttribute(attr));
  const visible = (el: HTMLElement): boolean => {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    return (
      r.width > 4 &&
      r.height > 4 &&
      st.visibility !== "hidden" &&
      st.display !== "none" &&
      Number(st.opacity) > 0.05 &&
      el.getAttribute("aria-hidden") !== "true"
    );
  };
  const describe = (el: HTMLInputElement): string => {
    const label = el.labels?.[0]?.textContent ?? "";
    return [el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? "", label, el.autocomplete]
      .join(" ")
      .toLowerCase();
  };
  const inputs = (deepAll("input") as HTMLInputElement[]).filter(
    (el) => visible(el) && !el.disabled && !el.readOnly,
  );
  const textual = inputs.filter((el) => /^(?:text|email|tel|number|)$/.test(el.type));
  const otpRe = /one-time-code|\b(?:otp|totp|2fa|mfa)\b|(?:verification|authenticat\w*|security|one.?time|passcode|6.?digit)[^a-z]*(?:code)?|\bcode\b/;
  let hit: HTMLInputElement | undefined;
  if (kind === "password") {
    hit = inputs.find((el) => el.type === "password" && !otpRe.test(describe(el)));
  } else if (kind === "totp") {
    hit =
      inputs.find((el) => el.autocomplete === "one-time-code") ??
      inputs.find((el) => (el.type === "password" || textual.includes(el)) && otpRe.test(describe(el)));
  } else {
    const nameRe = /user|e-?mail|login|account|identifier|member|customer|\bid\b/;
    const pool = textual.filter((el) => !/search|query|coupon|promo|newsletter/.test(describe(el)));
    hit =
      pool.find((el) => /\b(?:username|email)\b/.test(el.autocomplete)) ??
      pool.find((el) => nameRe.test(describe(el)) && !otpRe.test(describe(el)));
    if (!hit) {
      const pw = inputs.find((el) => el.type === "password");
      if (pw) hit = pool.filter((el) => pw.form === el.form && !otpRe.test(describe(el))).pop();
    }
  }
  if (!hit) return false;
  hit.setAttribute(attr, kind);
  return true;
}

/** Marks the button that submits the form holding the given field. */
function markSubmitFor(deepAll: DeepAll, kind: LoginFieldKind): boolean {
  const attr = "data-wr-login";
  deepAll(`[${attr}="submit"]`).forEach((el) => el.removeAttribute(attr));
  const field = deepAll(`[${attr}="${kind}"]`)[0] as HTMLInputElement | undefined;
  const visible = (el: HTMLElement) => el.offsetWidth > 4 && el.offsetHeight > 4;
  const all = deepAll('button, input[type="submit"], input[type="button"], [role="button"]').filter(
    (el) => visible(el) && !(el as HTMLButtonElement).disabled,
  );
  const form = field?.form;
  const own = form ? all.filter((el) => (el as HTMLButtonElement).form === form || form.contains(el)) : [];
  const buttons = own.length > 0 ? own : all;
  const text = (el: HTMLElement) =>
    `${el.textContent ?? ""} ${(el as HTMLInputElement).value ?? ""} ${el.getAttribute("aria-label") ?? ""}`.toLowerCase();
  // Buttons such as "Sign in with Google" start another flow and must not be pressed.
  const other = /\bwith\b|google|apple|microsoft|facebook|github|sso|passkey|forgot|reset|register|sign ?up|create|show|hide|resend|back|cancel/;
  const go = /sign ?in|log ?in|log ?on|next|continue|submit|verify|confirm|로그인|다음|계속|확인/;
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

export async function findLoginField(
  page: Page,
  kind: LoginFieldKind,
  accepts: (frame: Frame) => boolean,
): Promise<Frame | null> {
  for (const frame of page.frames()) {
    // An embedded page of another site can show a field that looks like a login. Its address is
    // checked again after the search, because a frame reports its parent's until it has loaded.
    const allowed = () => frame === page.mainFrame() || accepts(frame);
    if (!allowed()) continue;
    if ((await runInPage(frame, markLoginField, kind).catch(() => false)) && allowed()) return frame;
  }
  return null;
}

/** True when a page wants nothing but a one-time code. A shop has fields for other codes, next to more fields. */
export async function wantsOnlyCode(frame: Frame): Promise<boolean> {
  return runInPage(frame, (deepAll) => {
    const fields = (deepAll('input:not([type]), input[type="text"], input[type="tel"], input[type="number"], input[type="email"], input[type="password"], input[type="search"], textarea, select') as HTMLInputElement[]).filter(
      (el) => el.offsetWidth > 4 && el.offsetHeight > 4,
    );
    // Some pages have a box for each digit.
    return fields.length === 1 || fields.some((el) => el.autocomplete === "one-time-code") || (fields.length > 1 && fields.every((el) => el.maxLength === 1));
  }).catch(() => false);
}

/** True when a field says itself that it is for the name of an account. */
export async function asksForName(page: Page): Promise<boolean> {
  return runInPage(page, (deepAll) =>
    (deepAll('input[autocomplete~="username"]') as HTMLInputElement[]).some((el) => el.offsetWidth > 4 && el.offsetHeight > 4 && !el.disabled),
  ).catch(() => false);
}

export async function waitForLoginField(
  page: Page,
  kinds: LoginFieldKind[],
  timeoutMs: number,
  accepts: (frame: Frame) => boolean,
): Promise<{ kind: LoginFieldKind; frame: Frame } | null> {
  const until = Date.now() + timeoutMs;
  do {
    for (const kind of kinds) {
      const frame = await findLoginField(page, kind, accepts);
      if (frame) return { kind, frame };
    }
    await new Promise((r) => setTimeout(r, 120));
  } while (Date.now() < until);
  return null;
}

export const loginFieldSelector = (kind: LoginFieldKind | "submit"): string =>
  `[data-wr-login="${kind}"]`;

/** Submits the step the field belongs to: its own button when there is one, otherwise Enter. */
export async function submitLoginStep(frame: Frame, kind: LoginFieldKind, timeoutMs: number): Promise<void> {
  const hasButton = await runInPage(frame, markSubmitFor, kind).catch(() => false);
  if (hasButton) {
    // The next page can take longer than the click may. Whoever calls this waits for it.
    await frame.click(loginFieldSelector("submit"), { timeout: timeoutMs, noWaitAfter: true });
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
        asking: deepAll('input[type="password"]').some((i) => i.offsetWidth > 4),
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
    /(?:stay|keep(?: me)?|remain)[^.]{0,20}(?:signed|logged)[ -]?in|remember[ -_]?(?:me|my|this|device|browser|computer|login)|save (?:my |this |your )?(?:log-?in|sign-?in|account)(?: info(?:rmation)?| details)?|trust (?:this |my )?(?:device|browser|computer)|로그인 ?정보 ?(?:저장|기억)|(?:ログイン情報|アカウント)を(?:保存|記憶)|don['’]?t ask(?: me)?(?: for (?:a )?codes?)? again|로그인 ?상태|로그인 ?유지|자동 ?로그인|(?:이|현재) ?(?:기기|브라우저|컴퓨터|pc)[^.]{0,12}(?:신뢰|기억|등록)|ログイン(?:状態|したまま)|保持登录|记住我/i;
  const unwanted =
    /newsletter|marketing|\bterms\b|agree|consent|public (?:computer|device)|shared (?:computer|device)|(?:do not|don['’]?t) (?:remember|trust|keep)|동의|공용|수신/i;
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
    /stay signed in\?|keep (?:me|you) signed in\?|trust this (?:browser|device|computer)\?|remember this (?:browser|device)\?|로그인 상태를 유지|이 (?:브라우저|기기)를? (?:신뢰|등록)/i;
  const agree =
    /^(?:yes|yes, (?:trust|this is my).*|ok|stay signed in|keep me signed in|trust(?: this)?(?: browser| device| computer)?|remember this (?:browser|device)|예|네|유지|신뢰|등록)$/i;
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
 * With a saved name the way has to fit it: an address is never typed where a phone number is asked for.
 */
export async function choosePasswordWay(page: Page, missing: "name" | "password", name = ""): Promise<boolean> {
  const kind = /@/.test(name) ? "mail" : /^\+?[\d\s().-]{7,}$/.test(name.trim()) ? "phone" : "user";
  return runInPage(
    page,
    (deepAll, want) => {
      const way = {
        name: /^(?:(?:sign|log) ?(?:in|on)|continue|start|use|go on) ?(?:with|using|via|by)? ?(?:an? |my |your )?(?:e-?mail|user ?name|phone|mobile|password|account)(?: address| number| account)?(?:,? ?(?:\/|or|and) ?(?:phone|mobile|e-?mail|user ?name|password)(?: number| address)?){0,2}$|^e-?mail$|^(?:이메일|아이디|휴대폰(?: ?번호)?|계정)(?: ?주소)?(?:으로|로) ?(?:로그인|계속|시작)(?:하기)?$|^mit e-?mail.*(?:anmelden|fortfahren)$|^(?:se connecter|continuer) avec (?:une |mon )?(?:adresse )?e-?mail$/i,
        password: /^(?:use|enter|try|(?:sign|log) ?in with|continue with|i have) ?(?:my |your |a |an? )?password(?: instead)?$|^password$|^비밀번호(?:로|를) ?(?:로그인|입력|사용|계속)(?:하기)?$|^(?:stattdessen )?(?:mit )?(?:dem |ihr )?(?:passwort|kennwort) .*$|^utiliser (?:un|mon) mot de passe$/i,
      }[want.missing];
      /** How well a way fits the saved name; below zero it does not. */
      const fit = (text: string) => {
        if (want.missing === "password") return 1;
        const mail = /e-?mail|이메일/i.test(text);
        const phone = /phone|mobile|휴대폰/i.test(text);
        const user = /user ?name|아이디|계정|account|password/i.test(text);
        if (want.kind === "mail") return mail ? 2 : phone ? -1 : 1;
        if (want.kind === "phone") return phone ? 2 : user ? 1 : -1;
        return user ? 2 : phone && !mail ? -1 : 1;
      };
      const label = (el: HTMLElement) => ((el as HTMLInputElement).value || el.innerText || el.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim();
      const hit = deepAll('button, a, input[type="submit"], input[type="button"], [role="button"], [role="link"]')
        .filter((el) => el.offsetWidth > 4 && el.offsetHeight > 4 && label(el).length <= 60 && way.test(label(el)) && fit(label(el)) >= 0)
        .sort((a, b) => fit(label(b)) - fit(label(a)))[0];
      hit?.click();
      return Boolean(hit);
    },
    { missing, kind },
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
