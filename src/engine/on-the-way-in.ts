import type { ElementHandle, Page } from "playwright";
import { findInPage } from "./deep-dom.js";
import { flowOf, providerNames, shapeOf, takesAway, tidyLabel } from "./provider-steps.js";

/**
 * What a site puts between a person and being signed in: a notice over the form, a page before it, or one after the
 * password that has to be agreed to each time. Whoever has webrail sign in has ordered that as well, so webrail presses
 * it. What the person pressed at the first sign-in shows which button it is, also when the page says something else today.
 */
export interface PressOnTheWay {
  host: string;
  /** Without the parts that are new every time, see `shapeOf`. */
  path: string;
  label?: string;
  id?: string;
  /** A box that was ticked. */
  isTick?: true;
  /** It stood in a box that lay over the page. */
  isOver?: true;
  /** It was pressed before the password or the provider. After that the same page can be the first one of the app. */
  isBefore?: true;
  /** The agent has named it, so there is no doubt about the page. */
  isNamed?: true;
}

/** A page on the way in that nobody has passed yet with webrail, with more than one way on. */
export interface SignInQuestion {
  /** It stands before the form. */
  isBefore?: true;
  url: string;
  says: string;
  buttons: string[];
}

/** What such a question is answered under, in the tools and on the command line. */
export const SIGN_IN_QUESTION = "sign-in";

interface Choice {
  n: number;
  label: string;
  id: string;
  isLink: boolean;
  isTick: boolean;
  isTicked: boolean;
  isRequired: boolean;
  isOff: boolean;
  isOver: boolean;
}

interface Around {
  choices: Choice[];
  /** Fields that ask the person for something. */
  hasFields: boolean;
  /** One of them is for a password or a code, so the page waits for that and for no press. */
  hasSecret: boolean;
  element: (c: Choice) => Promise<ElementHandle | null>;
}

/** Host and path of a page, as they are kept. Some apps have their pages behind a "#/". */
export function pressPlace(raw: string): { host: string; path: string } {
  if (!URL.canParse(raw)) return { host: "", path: "" };
  const { hostname, pathname, hash } = new URL(raw);
  const path = shapeOf(pathname + (hash.startsWith("#/") ? hash.split("?")[0]! : ""));
  return { host: hostname, path: path.length > 1 ? path.replace(/\/$/, "") : path };
}
/** At such an address somebody gives an app rights to an account. That stays with the person, also at the site itself. */
const givesRights = (raw: string) => flowOf(raw) !== undefined || (URL.canParse(raw) && /(?:^|\/)(?:oauth2?|authori[sz]e)(?:\/|$)/i.test(new URL(raw).pathname));
const isSamePlace = (a: string, b: string) => pressPlace(a).host === pressPlace(b).host && pressPlace(a).path === pressPlace(b).path;

/** Everything on the page that a click would reach now. */
async function lookAround(page: Page): Promise<Around> {
  const nothing: Around = { choices: [], hasFields: false, hasSecret: false, element: async () => null };
  const found = await findInPage(
    page,
    (deepAll) => {
      const PRESSABLE = "button, a, input[type=submit], input[type=button], input[type=image], input[type=checkbox], [role=button], [role=link], [role=checkbox], [tabindex='0']";
      const pointer = (el: HTMLElement | null) => el !== null && getComputedStyle(el).cursor === "pointer";
      // Some buttons are boxes that only look like one.
      const looksLikeOne = (el: HTMLElement) => pointer(el) && !pointer(el.parentElement) && el.childElementCount < 6 && Boolean(el.innerText?.trim()) && !el.querySelector(PRESSABLE) && !el.closest(`label, ${PRESSABLE}`);
      const els = deepAll("*")
        .filter((el) => el instanceof HTMLElement && (el.matches(PRESSABLE) ? !el.parentElement?.closest(PRESSABLE) : looksLikeOne(el)) && deepAll.isShown(el))
        .slice(0, 150)
        .filter((el) => deepAll.isReached(el));
      const told = els.map((el, n) => {
        const isTick = el.matches("input[type=checkbox], [role=checkbox]");
        const field = el as HTMLInputElement;
        return {
          n,
          label: deepAll.pressLabel(el),
          id: el.id.slice(0, 80),
          isLink: el.matches("a[href], [role=link]"),
          isTick,
          isTicked: isTick && (field.checked === true || el.getAttribute("aria-checked") === "true"),
          isRequired: field.required === true || el.getAttribute("aria-required") === "true",
          isOff: field.disabled === true || el.getAttribute("aria-disabled") === "true",
          isOver: deepAll.isOver(el),
        };
      });
      const fields = deepAll("input:not([type=hidden], [type=submit], [type=button], [type=image], [type=checkbox], [type=reset]), select, textarea, [contenteditable=true]").filter((el) => deepAll.isReached(el));
      const hasSecret = fields.some((el) => deepAll.isMasked(el) || (el as HTMLInputElement).autocomplete === "one-time-code");
      return { els, told, hasFields: fields.length > 0, hasSecret };
    },
    null,
  ).catch(() => null);
  if (!found) return nothing;
  const { told, ...has } = await found.evaluate(({ told, hasFields, hasSecret }) => ({ told, hasFields, hasSecret })).catch(() => ({ told: [] as Choice[], hasFields: false, hasSecret: false }));
  return { choices: told, ...has, element: async (c) => (await found.evaluateHandle(({ els }, n) => els[n] ?? null, c.n).catch(() => null))?.asElement() ?? null };
}

/** After a press the page goes on by itself for a moment. */
async function settle(page: Page, ms: number): Promise<void> {
  await page.waitForTimeout(Math.min(250, ms));
  await page.waitForLoadState("domcontentloaded", { timeout: Math.max(1, Math.min(ms, 5000)) }).catch(() => {});
  await page.waitForLoadState("networkidle", { timeout: Math.max(1, Math.min(ms, 1500)) }).catch(() => {});
}

const pressOf = (page: Page, c: Choice): PressOnTheWay => ({
  ...pressPlace(page.url()),
  ...(c.label ? { label: c.label } : {}),
  ...(c.id ? { id: c.id } : {}),
  ...(c.isTick ? { isTick: true } : {}),
  ...(c.isOver ? { isOver: true } : {}),
});

const click = async (around: Around, c: Choice): Promise<boolean> =>
  (await (await around.element(c))?.click({ timeout: 2500, noWaitAfter: true }).then(() => true, () => false)) ?? false;

/** Presses this one, and ticks first what has to be ticked for it. Returns what was done, or null when nothing was. */
async function press(page: Page, around: Around, c: Choice, ms: number): Promise<PressOnTheWay[] | null> {
  const open = c.isTick ? [] : around.choices.filter((t) => t.isTick && !t.isTicked && t.isOver === c.isOver);
  const ticks = open.filter((t) => t.isRequired || (c.isOff && open.length === 1));
  const done: PressOnTheWay[] = [];
  for (const t of ticks) if (await click(around, t)) done.push(pressOf(page, t));
  const what = pressOf(page, c);
  if (!(await click(around, c))) return null;
  await settle(page, ms);
  return [...done, what];
}

/** The first thing the person pressed that is there today, by what it said and what it was called. */
function asBefore(page: Page, around: Around, known: PressOnTheWay[], mayPress: (c: Choice, k: PressOnTheWay) => boolean): (Choice & { was: PressOnTheWay }) | undefined {
  const { host, path } = pressPlace(page.url());
  for (const k of known) {
    if (k.host !== host || k.path !== path) continue;
    const label = k.label && tidyLabel(k.label);
    const there = around.choices.filter((c) => c.isTick === Boolean(k.isTick) && !c.isTicked && mayPress(c, k));
    const says = label ? there.filter((c) => tidyLabel(c.label) === label) : [];
    // Some pages number their buttons anew each time, and then the same number is another button.
    const hit = says.find((c) => c.id === (k.id ?? "")) ?? says[0] ?? (k.id && !/\d/.test(k.id) ? there.find((c) => c.id === k.id) : undefined);
    if (hit) return { ...hit, was: k };
  }
  return undefined;
}

/**
 * Clears the way to the sign-in form. First comes what the person pressed there. Where that is not known and the form can
 * be seen under a notice, each button of the notice is tried once from the beginning until one leads to the form: nobody
 * is signed in then, and the wrong one only leads somewhere else. Any other page is a question for the agent.
 */
export async function clearWayToForm(
  page: Page,
  o: {
    known: PressOnTheWay[];
    isFree: () => Promise<boolean>;
    /** The form is there, and something lies over it. */
    isCovered: () => Promise<boolean>;
    /** Opens the page anew. */
    again: () => Promise<boolean>;
    /** Milliseconds that are left for this. */
    left: () => number;
    /** Presses only what is known. */
    isKnownOnly?: boolean;
  },
): Promise<{ led?: PressOnTheWay[]; asks?: SignInQuestion }> {
  const done: PressOnTheWay[] = [];
  const used = new Set<PressOnTheWay>();
  const known = o.known.filter((k) => k.isBefore);
  const asBeforeForm = (all: PressOnTheWay[]) => all.map((p): PressOnTheWay => ({ ...p, isBefore: true }));
  for (let i = 0; i < 6 && o.left() > 0; i++) {
    const around = await lookAround(page);
    const next = asBefore(page, around, known, (_c, k) => !used.has(k));
    if (!next) break;
    used.add(next.was);
    const pressed = await press(page, around, next, o.left());
    if (!pressed) break;
    done.push(...pressed);
    if (await o.isFree()) return { led: asBeforeForm(done) };
  }
  if (o.isKnownOnly || (done.length > 0 && !(await o.again()))) return {};
  const ways = ({ choices }: Around) => {
    const all = choices.filter((c) => !c.isTick && !c.isLink);
    return all.some((c) => c.isOver) ? all.filter((c) => c.isOver) : all;
  };
  const first = await lookAround(page);
  const all = ways(first);
  if (first.hasSecret || givesRights(page.url())) return {};
  // The button of a provider can sign in to another account, or make one.
  if (!all.some((c) => c.isOver) || !(await o.isCovered()) || all.length > 4 || all.some((c) => providerNames([], c.label))) {
    const asks = await questionOf(page, all, true);
    return asks ? { asks } : {};
  }
  for (let i = 0; i < all.length && o.left() > 0; i++) {
    if (i > 0 && !(await o.again())) return {};
    const around = await lookAround(page);
    const now = ways(around).find((c) => c.label === all[i]!.label && c.id === all[i]!.id);
    const pressed = now && (await press(page, around, now, o.left()));
    if (pressed && (await o.isFree())) return { led: asBeforeForm(pressed) };
  }
  return {};
}

async function questionOf(page: Page, choices: Choice[], isBefore = false): Promise<SignInQuestion | undefined> {
  const buttons = [...new Set(choices.map((c) => c.label).filter(Boolean))];
  if (buttons.length < (isBefore ? 1 : 2) || buttons.length > 12) return undefined;
  const says = (await page.evaluate("document.body?.innerText ?? ''").catch(() => "")) as string;
  // What stands behind the question mark can be a ticket for this one visit.
  return { url: page.url().split(/[?#](?!\/)/)[0]!, says: says.replace(/\s+/g, " ").trim().slice(0, 1500), buttons, ...(isBefore ? { isBefore: true } : {}) };
}

/** Ticks in the form what the person ticked there, such as an agreement to the terms. */
export async function tickAsBefore(page: Page, known: PressOnTheWay[], isStillHidden: () => Promise<boolean>): Promise<void> {
  const ticks = known.filter((k) => k.isTick);
  if (ticks.length === 0) return;
  for (const tick of ticks) {
    const around = await lookAround(page);
    const box = asBefore(page, around, [tick], () => true);
    if (!box || !(await click(around, box))) continue;
    // The box that shows the password is one as well.
    if (!(await isStillHidden())) await click(around, box);
  }
}

/**
 * Goes on past what the site shows after the password. A box over the page is closed as the person did it, or when it
 * has one button only. A page of its own stands in the way when the site shows it instead of the page the person ended on.
 * That page can also be gone, and then this is a page of the app: one with much to press is left to the agent.
 */
export async function goPastNotices(
  page: Page,
  o: {
    /** The page that the person ended on. */
    goal?: string;
    known: PressOnTheWay[];
    open: (url: string) => Promise<boolean>;
    /** The address belongs to the site that is signed in to. */
    isOwn: (url: string) => boolean;
    asksToSignIn: () => Promise<boolean>;
    left: () => number;
  },
): Promise<{ pressed: PressOnTheWay[]; isThrough: boolean; asks?: SignInQuestion; failed?: PressOnTheWay }> {
  const pressed: PressOnTheWay[] = [];
  const known = o.known.filter((k) => !k.isBefore);
  /** The last press, when the site still shows the page that it was on. */
  const failed = () => {
    const last = pressed.at(-1);
    return last && last.path === pressPlace(page.url()).path ? { failed: last } : {};
  };
  let isOpened = false;
  for (let i = 0; i < 10 && o.left() > 0; i++) {
    const isInTheWay = o.goal !== undefined && !isSamePlace(page.url(), o.goal);
    // What led out again was the wrong one.
    if (await o.asksToSignIn()) return { pressed, isThrough: false, ...(pressed.length > 0 ? { failed: pressed.at(-1)! } : {}) };
    const isOurs = o.isOwn(page.url()) && !givesRights(page.url());
    const around = await lookAround(page);
    const isNew = (c: Choice) => !pressed.some((p) => p.label === (c.label || undefined) && p.id === (c.id || undefined) && p.path === pressPlace(page.url()).path);
    const inBox = around.choices.filter((c) => c.isOver && !c.isTick);
    /** The one thing to press, when it only leads on. */
    const only = (all: Choice[]) => (all.length === 1 && !around.hasFields && !takesAway(all[0]!.label) && isNew(all[0]!) ? all[0] : undefined);
    let next: Choice | undefined = isOurs ? (asBefore(page, around, known, (c, k) => k.isOver === true && c.isOver && isNew(c)) ?? (around.choices.every((c) => c.isOver) ? only(inBox) : undefined)) : undefined;
    if (!next && isInTheWay) {
      if (!isOpened) {
        // Many sites lead to their first page after a sign-in, and that one is in nobody's way.
        isOpened = true;
        if (!(await o.open(o.goal!))) return { pressed, isThrough: false };
        await settle(page, o.left());
        continue;
      }
      if (!isOurs) return { pressed, isThrough: false };
      const buttons = around.choices.filter((c) => !c.isTick);
      next = asBefore(page, around, known, (c, k) => isNew(c) && (buttons.length <= 6 || k.isNamed === true)) ?? only(buttons);
      if (!next) {
        const asks = around.hasSecret ? undefined : await questionOf(page, buttons);
        return { pressed, isThrough: false, ...failed(), ...(asks ? { asks } : {}) };
      }
    }
    if (!next) return { pressed, isThrough: true };
    const done = await press(page, around, next, o.left());
    if (!done) return { pressed, isThrough: false };
    pressed.push(...done);
    isOpened = false;
  }
  return { pressed, isThrough: false };
}
