import crypto from "node:crypto";
import type { ElementHandle, JSHandle, Locator, Page } from "playwright";
import { boxMark, looseBoxMark, markOf, sameLine, StepQuestion } from "../compiler/judging.js";
import { isSafeCssSelector } from "../schema/blueprint.js";
import { isSameRest, markOfRest, newInRest, restOf, standsNow, type NewRest, type Rest } from "./rest-of-page.js";

/** A button or a field the way a person calls it. The page can be rebuilt, and it still has this name. */
export interface NamedControl {
  role: string;
  name: string;
  /** "@title" when it is the one of the page itself: the heading of the page stands in its part, and no other of this name does. */
  near?: string;
  /**
   * A mark of the heading of the page and of everything that stands in the box around it, such as the whole row of a
   * table. It can be the name of a person, so no words are kept. On the same page it has to be the same again, with
   * nothing missing and nothing added.
   */
  row?: string;
  /**
   * A mark of what stands around its row, such as the name over a list: "Rights of Ann". The other entries are left out.
   * It is gone once somebody who can read has said that it does not matter.
   */
  around?: string;
  /** Marks of all that the page says apart from that, and of the places that may say anything, because somebody who can read has said so. */
  rest?: string;
  /** It stood in an entry of a list, so on another page there is another one in its place. */
  entry?: boolean;
  /** A mark of the kinds of boxes around it, when several have this name. It is the same on the page of another product. */
  place?: string;
  /**
   * Marks of where it stands, seen from the heading of the page: the boxes on the way to it, and what kind of heading
   * comes last before it. The page of another product is made the same way, so there it is the one in this place. That
   * it is the only one of its name there says nothing, because it can belong to something that the page only recommends.
   */
  spots?: string[];
  /** Marks of rows on other pages, each with the heading of its page, that somebody who can read has said yes to. */
  rows?: string[];
  /** Any number may stand in the name, as in "Add to cart (2)". Somebody who can read said so. */
  anyNumber?: boolean;
  /** No other had this name when it was saved, so on the page of another product it is the only one again. */
  alone?: boolean;
  /** Somebody who can read said that it does not matter what stands beside it, as long as it is the only one. */
  freely?: boolean;
}

/** One of several that stand together, such as the sizes of a shoe. */
export interface Choice {
  picked: string;
  among: string[];
  /** What is chosen, as the page calls it. */
  of: string;
  /** How it is known as one of these. Nobody can tell "M" of "S, M, L" from "Approve" of "Approve, Reject, Later" by looking. */
  control?: NamedControl;
}

/** Runs in the page: names every control, or only the ones given. */
function nameControls(els: Element[]): NamedControl[] {
  // The value of an entry of a list is a number, and not text.
  const clean = (text: unknown) => String(text ?? "").replace(/\s+/g, " ").trim().slice(0, 80);
  return els.map((el) => {
    const tag = el.tagName.toLowerCase();
    // Many shops hide the round button of a size and show only its words.
    const behind = tag === "label" ? (el as HTMLLabelElement).control : null;
    if (behind) return { role: clean(behind.getAttribute("type") ?? "label").slice(0, 20), name: clean((el as HTMLElement).innerText) || clean(behind.getAttribute("aria-label")) };
    const type = (el.getAttribute("type") ?? "").toLowerCase();
    const isPressed = tag === "button" || tag === "a" || tag === "summary" || /^(?:submit|button|image|reset)$/.test(type) || /^(?:button|link|tab|menuitem|option)$/.test(el.getAttribute("role") ?? "");
    const role = el.getAttribute("role") ?? (tag === "a" ? "link" : isPressed ? "button" : tag === "select" ? "select" : tag === "input" ? type || "text" : tag);
    // In a component the words stand in its own tree.
    const root = el.getRootNode() as Document | ShadowRoot;
    const byId = (el.getAttribute("aria-labelledby") ?? "").split(/\s+/).map((id) => (id ? (root.getElementById?.(id) ?? document.getElementById(id))?.textContent : "")).join(" ");
    const labels = [...((el as HTMLInputElement).labels ?? [])].map((l) => l.innerText).join(" ");
    const name = isPressed
      ? clean(el.getAttribute("aria-label")) || clean((el as HTMLElement).innerText) || clean((el as HTMLInputElement).value) || clean(el.getAttribute("title")) || clean(el.querySelector("img")?.getAttribute("alt")) || clean(byId)
      : clean(el.getAttribute("aria-label")) || clean(byId) || clean(labels) || clean(el.getAttribute("placeholder")) || clean(el.getAttribute("name")) || clean((el as HTMLElement).innerText);
    return { role: clean(role).slice(0, 20), name };
  });
}

interface Row {
  /** The heading of the page stands in the part of the page that has only this one. */
  isTitle: boolean;
  isEntry: boolean;
  /** Everything that stands in the box around it, piece by piece, and the heading of the page. */
  cells: string[];
  /** What is drawn on the control itself, when it is one that is pressed. */
  drawn: string[];
  /** What stands around that box, without the other entries of its list. */
  around: string[];
  heading: string;
  /** It has the mark of the guard. */
  isFound: boolean;
}

/** On a field that was filled in by an action. What stands in it then is no part of the page. */
const TYPED = "data-wr-typed";
/** On what an action has chosen by its press. That it is ticked then is its own doing, and no news about the page. */
const CHOSEN = "data-wr-chosen";
/** On the control that is going to be pressed, and on one whose press was held back. */
const FOUND = "data-wr-at";
const HELD = "data-wr-held";
/** Where the page keeps the pieces that stand beside a button. */
const BESIDE = `__wr${crypto.randomBytes(6).toString("hex")}`;
/** What must not have changed when the press arrives. */
interface Guard {
  mark: string;
  /** What stands beside it counts too, and what stands around that. */
  withRow: boolean;
  withAround: boolean;
  /** The heading of the page counts. On another page it is all that says whose page it is. */
  withHeading: boolean;
}
/** Marked by the press itself, so that a press that was held back marks nothing. By its element and never by its name. */
export const noteChoice = (at: Locator): Promise<void> =>
  at
    .evaluate(
      (el, name) =>
        el.addEventListener(
          "click",
          () => {
            const control = el.closest("label")?.control ?? el;
            const holder = el.closest("[role=radio], [role=checkbox], [role=switch], [role=option], [role=tab], [role=treeitem], [role=menuitemradio], [role=menuitemcheckbox], [aria-checked], [aria-pressed], [aria-selected]");
            // A row that was ticked before is not ticked by a press on something in it.
            const isOwn = holder === el || !holder?.matches("[aria-checked=true], [aria-pressed=true], [aria-selected=true]");
            for (const one of [el, control, isOwn ? holder : null, ...((control as HTMLInputElement).labels ?? [])]) one?.setAttribute(name, "");
          },
          { capture: true, once: true },
        ),
      CHOSEN,
      { timeout: 2_000 },
    )
    .catch(() => {});
export const noteTyped = (at: Locator): Promise<void> => at.evaluate((el, name) => el.setAttribute(name, ""), TYPED).catch(() => {});

/**
 * Runs in the page: what each of these controls stands with. For one of several that is the largest box that holds none
 * of the others, which is a row or a card, and without such a box what stands between the one before and this one. For
 * the only one it is the part of the page that has the heading, because a page can show another thing at the same address
 * each time. Menus, the foot and cards of other things say nothing about it.
 * Pictures and fields say something as well, and so do components and frames of the site. What lies over the page is
 * left out, unless the control stands in it: then that box is all that counts.
 *
 * With `guard`, the one with that mark is watched from this very moment on: when the press arrives and something else
 * stands there than was read now, the press does not reach the page. Between a look from outside and the press there
 * is always a moment, and a page can fill the same row with somebody else in it.
 */
function readRows(all: Element[], { places, typed, found, held, guard, wide, isChoice, beside }: { /** Under this name the page keeps what the first of `wide` stands with. */ beside?: string; /** The others that can be chosen in its place are left out. */ isChoice?: boolean; places: number[]; typed: string; found: string; held: string; guard?: Guard; /** For which of them it is read what stands around, by their number in `places`. */ wide: number[] }): Row[] {
  const els = places.map((i) => all[i]!);
  const ENTRY = "tr, li, [role=row], [role=listitem]";
  const isLaid = (e: Element) => e.matches("[role=dialog], [role=alertdialog], [aria-modal=true], dialog") || getComputedStyle(e).position === "fixed";
  // The value of an entry of a list is a number, and not text. Many menus are made of such entries.
  const clean = (text: unknown) => String(text ?? "").replace(/\s+/g, " ").trim();
  const isSeen = (e: Element) => e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  /** A component has a tree of its own. What is around it goes on at the element that it is. */
  const above = (e: Element): Element | null => e.parentElement ?? ((e.getRootNode() as ShadowRoot).host as Element | undefined) ?? null;
  const holds = (a: Element, b: Element): boolean => {
    for (let e: Element | null = b; e; e = above(e)) if (e === a) return true;
    return false;
  };
  const kind = (e: Element) => `${e.tagName} ${e.classList[0] ?? ""}`;
  /** One of several things side by side that are made alike, each with a link and a picture. */
  const isOneOfCards = (e: Element): boolean => {
    if (!e.parentElement || !e.querySelector("a[href]") || !e.querySelector("img, picture")) return false;
    return [...e.parentElement.children].filter((o) => kind(o) === kind(e) && o.querySelector("a[href]") && o.querySelector("img, picture")).length >= 3;
  };
  const headings = () => [...document.querySelectorAll<HTMLElement>("h1")].filter((h) => h.checkVisibility());
  const headingNow = () => headings().map((h) => clean(h.textContent)).join("\n");
  /** How many of them each box holds. A list can have thousands of entries. */
  const within = new Map<Element, number>();
  for (const el of els) for (let up: Element | null = el; up; up = above(up)) within.set(up, (within.get(up) ?? 0) + 1);
  const heads = headings();
  const headingIn = new Set<Element>();
  for (const h of heads) for (let up: Element | null = h; up; up = above(up)) headingIn.add(up);

  /**
   * What a box says, in the order in which it stands there. With `isAll` also what cannot be seen now, because the mouse
   * alone can make it appear. With `between` only what stands between the control before this one and this one.
   */
  let noted: Set<Node> | null = null;
  const cellsOf = (box: Element, el: Element, { isAll = false, skips = () => false, between = null, without = null, isWords = false }: { isAll?: boolean; skips?: (e: Element) => boolean; between?: { after?: Element } | null; without?: Element | null; /** Only words, and no addresses of pictures. */ isWords?: boolean }): string[] => {
    let cells: string[] = [];
    let isOver = false;
    const visit = (node: Node): void => {
      if (isOver) return;
      if (node instanceof Element || node.nodeType === Node.ELEMENT_NODE) {
        const e = node as HTMLElement;
        if (e === el && box !== el) return void (isOver = between !== null);
        if (e === without || options.has(e)) return;
        if (e.matches("script, style, noscript, template") || (e !== box && (isLaid(e) || (!holds(e, el) && skips(e))))) return;
        const isShown = isAll || isSeen(e);
        if (isShown && !(e === box && between)) {
          noted?.add(e);
          for (const name of ["alt", "aria-label", "title"]) if (clean(e.getAttribute(name))) cells.push(clean(e.getAttribute(name)));
          // What the page put into a field is part of it, and what was typed there is not. A password is nobody's business.
          if (e.matches("input, textarea, select") && !e.hasAttribute(typed) && !e.matches("[type=password], [type=hidden], [type=file], [type=checkbox], [type=radio]")) {
            const value = e.tagName === "SELECT" ? [...(e as unknown as HTMLSelectElement).selectedOptions].map((o) => o.text).join(" ") : (e as HTMLInputElement).value;
            if (clean(value)) cells.push(clean(value));
          }
          // A picture without a name is known by its address.
          const address = !isWords && e.matches("img") && !["alt", "aria-label", "title"].some((name) => clean(e.getAttribute(name))) ? (e.getAttribute("src") ?? "") : "";
          if (address && !address.startsWith("data:")) cells.push(address.split(/[?#]/)[0]!.slice(-300));
        }
        if (e.matches("textarea, select")) return;
        if (e.matches("iframe") && isShown) {
          try {
            const inside = (e as unknown as HTMLIFrameElement).contentDocument?.body;
            if (inside) visit(inside);
          } catch {
            // It belongs to another site.
          }
        }
        for (const child of e.shadowRoot?.childNodes ?? []) visit(child);
        for (const child of e.childNodes) visit(child);
        // What stands before the control before this one belongs to that one.
        if (between && e === between.after) {
          cells = [];
          noted?.clear();
        }
        return;
      }
      if (node.nodeType !== Node.TEXT_NODE || !clean(node.nodeValue)) return;
      const by = node.parentElement ?? ((node.getRootNode() as ShadowRoot).host as Element | undefined);
      if (!by || !(isAll || isSeen(by))) return;
      noted?.add(node);
      cells.push(clean(node.nodeValue));
    };
    visit(box);
    return cells;
  };

  /** Those that can be chosen in its place, found as in readChoice. Whose they are can stand in the same box with them. */
  const optionsOf = (given: Element): Set<Element> => {
    const el = given.tagName === "LABEL" ? ((given as HTMLLabelElement).control ?? given) : given;
    const type = (el.getAttribute("type") ?? "").toLowerCase();
    const isAlike = (e: Element) => e.tagName === el.tagName && (e.getAttribute("type") ?? "").toLowerCase() === type && (e.getAttribute("role") ?? "") === (el.getAttribute("role") ?? "") && (type !== "radio" || (e as HTMLInputElement).name === (el as HTMLInputElement).name);
    for (let up = el.parentElement, n = 0; up && n < 4; up = up.parentElement, n++) {
      const all = [...up.querySelectorAll(el.tagName)].filter((e) => isAlike(e) && (type === "radio" || e.checkVisibility()));
      if (all.length >= 3) return new Set(all.flatMap((e) => [e, ...((e as HTMLInputElement).labels ?? [])]));
    }
    return new Set();
  };
  let options = new Set<Element>();

  return els.map((el, k) => {
    const isOnly = els.length === 1;
    const others = isChoice ? optionsOf(el) : new Set<Element>();
    options = others;
    // What is pressed can be an entry itself, as in a menu. Then it is known by its own name and stands in no other's entry.
    let entry: Element | null = above(el);
    while (entry && !entry.matches(ENTRY)) entry = above(entry);
    let box: Element | null = null;
    let isTitle = false;
    let isPlain = false;
    let isWhole = false;
    const isEmpty = () => !box || cellsOf(box, el, {}).length === 0;
    for (let up = above(el); up; up = above(up)) {
      if (within.get(up)! > 1) {
        // In a page without boxes the things only stand one after the other.
        if (isEmpty()) [box, isPlain] = [up, true];
        break;
      }
      const hasHeading = headingIn.has(up) && !headingIn.has(el);
      // A question that lies over the page is about itself, and the page behind it stays the same.
      const isEnd = hasHeading || up === document.body || isLaid(up);
      if (isEnd) {
        isTitle = hasHeading;
        if (isOnly || isLaid(up) || isEmpty()) [box, isWhole] = [up, true];
        break;
      }
      box = up;
      if (isOnly && up === entry) break;
    }
    const after = isPlain ? els[k - 1] : undefined;
    const cellsNow = (isAll = false): string[] => {
      // It is asked again when the press arrives, and the last one that was looked at then is another one.
      options = others;
      if (!box) return [];
      if (isPlain) return cellsOf(box, el, { isAll, between: after ? { after } : {} });
      if (!isWhole) return cellsOf(box, el, { isAll });
      // The headings are counted in every case, so they are left out here.
      const counted = headings();
      return cellsOf(box, el, { isAll, skips: (e) => counted.includes(e as HTMLElement) || e.matches("nav, footer, aside, [role=navigation], [role=contentinfo], [role=complementary]") || isOneOfCards(e) });
    };
    const isWide = wide.includes(k) || (guard !== undefined && el.getAttribute(found) === guard.mark);
    let region = isWide ? box : null;
    if (region && !isWhole) for (let up: Element | null = box; up; up = above(up)) {
      region = up;
      if (up === document.body || isLaid(up) || headingIn.has(up)) break;
    }
    const aroundNow = (isAll = false): string[] => {
      options = others;
      if (!region || isWhole) return [];
      const counted = headings();
      // Never the way to the control itself, which is asked before.
      const isOther = (e: Element) => (within.get(e) ?? 0) > 0;
      return cellsOf(region, el, { isAll, skips: (e) => isOther(e) || counted.includes(e as HTMLElement) || e.matches("nav, footer, aside, [role=navigation], [role=contentinfo], [role=complementary]") || isOneOfCards(e), without: isPlain ? null : box });
    };
    if (beside && k === wide[0]) {
      noted = new Set();
      // The headings are compared as well.
      for (const h of headings()) for (let walk = document.createTreeWalker(h, NodeFilter.SHOW_TEXT), node = walk.nextNode(); node; node = walk.nextNode()) noted.add(node);
    }
    const cells = cellsNow();
    const around = aroundNow();
    if (noted && beside) Object.defineProperty(window, beside, { value: { nodes: noted, options: others }, configurable: true });
    noted = null;
    // A name can be given to a button that shows something else, such as "Approve" on one that says whose bill it is. A
    // field shows what is in it, and a list all that can be chosen, and neither says which one it is.
    const isPressed = !el.matches("input, select, textarea, [contenteditable=true]");
    const drawn = isPressed ? cellsOf(el, el, { isWords: true }).filter((cell) => cell !== clean(el.getAttribute("aria-label")) && cell !== clean(el.getAttribute("title"))) : [];
    if (guard && el.getAttribute(found) === guard.mark) {
      const own = () => `${clean(el.getAttribute("aria-label"))}\n${clean(el.textContent)}\n${clean((el as HTMLInputElement).value)}`;
      const rowNow = () => (guard.withRow ? [headingNow(), ...cellsNow(true), ...(guard.withAround ? aroundNow(true) : [])].join("\n") : guard.withHeading ? headingNow() : "");
      // The mouse makes things appear. What could be seen and is gone was put away by the page.
      const isAllThere = () => {
        if (!guard.withRow) return true;
        const [now, nowAround] = [cellsNow(), guard.withAround ? aroundNow() : around];
        return cells.every((cell) => now.includes(cell)) && around.every((cell) => nowAround.includes(cell));
      };
      // The last guard is the one that counts, also when the page takes the mark away.
      const live = window as unknown as Record<string, string>;
      Object.defineProperty(window, held, { value: guard.mark, configurable: true });
      const [name, row] = [own(), rowNow()];
      const kinds = ["pointerdown", "mousedown", "pointerup", "mouseup", "click", "keydown", "keypress"];
      let isHeld = false;
      let hasBegun = false;
      const check = (event: Event): void => {
        if (live[held] !== guard.mark || !event.composedPath().includes(el)) return;
        // The page may write "Adding..." on the button as soon as it is touched.
        isHeld ||= !el.isConnected || (!hasBegun && own() !== name) || rowNow() !== row || !isAllThere() || (guard.withRow && box !== null && !holds(box, el));
        hasBegun = true;
        if (isHeld) {
          event.preventDefault();
          event.stopImmediatePropagation();
          el.setAttribute(held, guard.mark);
        }
        // It has arrived. What is pressed later is another press.
        if (event.type === "click" || event.type === "keypress") for (const kind of kinds) window.removeEventListener(kind, check, { capture: true });
      };
      for (const kind of kinds) window.addEventListener(kind, check, { capture: true });
    }
    return { isTitle, isEntry: entry !== null, cells, drawn, around, heading: headingNow(), isFound: guard !== undefined && el.getAttribute(found) === guard.mark };
  });
}

const CONTROLS = "button, a[href], input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=option], [role=checkbox], [role=radio], [contenteditable=true], label:has(input[type=radio], input[type=checkbox]), label[for]";

/** Runs in the page: the group that a pressed option belongs to. */
function readChoice(given: Element): Choice | null {
  const el = given.tagName === "LABEL" ? ((given as HTMLLabelElement).control ?? given) : given;
  const clean = (text: string | null | undefined) => (text ?? "").replace(/\s+/g, " ").trim();
  const type = (el.getAttribute("type") ?? "").toLowerCase();
  const role = el.getAttribute("role") ?? "";
  const isOption = el.tagName === "BUTTON" || type === "radio" || /^(?:radio|option|button)$/.test(role);
  if (!isOption || type === "submit" || el.closest("nav, header, footer, [role=navigation], [role=tablist]")) return null;
  const word = (e: Element) => clean(type === "radio" ? ([...((e as HTMLInputElement).labels ?? [])].map((l) => l.innerText).join(" ") || (e as HTMLInputElement).value) : (e as HTMLElement).innerText || e.getAttribute("aria-label"));
  const picked = word(el);
  if (!picked || picked.length > 24) return null;
  const isAlike = (e: Element) => e.tagName === el.tagName && (e.getAttribute("type") ?? "").toLowerCase() === type && (e.getAttribute("role") ?? "") === role && (type !== "radio" || (e as HTMLInputElement).name === (el as HTMLInputElement).name);
  for (let box = el.parentElement, up = 0; box && up < 4; box = box.parentElement, up++) {
    const all = [...box.querySelectorAll(el.tagName)].filter((e) => isAlike(e) && (type === "radio" || e.checkVisibility()));
    if (all.length < 3) continue;
    const among = all.map(word);
    if (all.length > 40 || among.some((w) => !w || w.length > 24) || new Set(among).size !== among.length) return null;
    const label = clean(box.getAttribute("aria-label")) || clean(document.getElementById(box.getAttribute("aria-labelledby") ?? "")?.textContent) || clean(box.closest("fieldset")?.querySelector("legend")?.textContent);
    const said = clean(el.getAttribute("aria-label"));
    return { picked, among, of: (label || (said.includes(picked) ? said.replace(picked, "") : "")).slice(0, 60) };
  }
  return null;
}

/** The numbers in the form of a button that stand there from the start, such as how many of a product. */
export async function numbersBeside(at: Locator): Promise<Array<{ selector: string; value: string; control?: NamedControl }>> {
  const found = await at
    .evaluate((button) => {
      let box: Element | null = button.closest("form");
      for (let e = button.parentElement, up = 0; !box && e && up < 4; e = e.parentElement, up++) if (e.querySelector("input")) box = e;
      return [...(box?.querySelectorAll<HTMLInputElement>("input") ?? [])]
        .filter((el) => (el.type === "number" || (el.type === "text" && el.inputMode === "numeric")) && /^\d{1,3}$/.test(el.value) && el.checkVisibility() && !el.readOnly && !el.disabled)
        .slice(0, 3)
        .flatMap((el) => {
          const selector = [/^[\w.[\]:-]{1,60}$/.test(el.name) ? `input[name="${el.name}"]` : "", /^[a-z][\w-]{1,60}$/i.test(el.id) ? `#${el.id}` : ""].find((s) => s && document.querySelectorAll(s).length === 1);
          return selector ? [{ selector, value: el.value }] : [];
        });
    })
    .catch(() => []);
  // How many is an input of the action from now on, so another number there is no other row.
  for (const f of found) await noteTyped(at.page().locator(f.selector));
  return Promise.all(found.map(async (f) => ({ ...f, control: (await describeControl(at.page().locator(f.selector))).control })));
}

/** A button that has no name, as a picture alone. Plain text cannot be this, so nothing that has a name is taken for it. */
const NO_NAME = " ";
/**
 * How a control is known. `control` is for filling it in, which changes nothing yet. `sent` is for pressing it, or a key
 * in it: that can send something, so what stands beside it is always part of it.
 */
export async function describeControl(at: Locator, /** What the action has filled in before. */ entered: string[] = []): Promise<{ control?: NamedControl; sent?: NamedControl; path?: string; choice?: Choice }> {
  try {
    const first = (await at.evaluateAll(nameControls))[0];
    const path = await at.evaluate((el) => {
      const parts: string[] = [];
      /** What the makers of the page call this place, such as data-test="add-to-cart". */
      const mark = (e: Element) => {
        const own = [...e.attributes].filter((a) => /^data-(?!wr-)[a-z-]{2,40}$/.test(a.name) && /^[a-z][\w-]{2,48}$/i.test(a.value)).map((a) => `[${a.name}="${a.value}"]`);
        if (/^[a-z][\w-]{1,40}$/i.test(e.id)) own.unshift(`#${e.id}`);
        return own.find((s) => document.querySelectorAll(s).length === 1);
      };
      for (let e: Element | null = el; e && e !== document.body && parts.length < 5; e = e.parentElement) {
        const at = mark(e);
        if (at) return [at, ...parts].join(" > ");
        parts.unshift(`${e.tagName.toLowerCase()}:nth-child(${[...(e.parentElement?.children ?? [])].indexOf(e) + 1})`);
      }
      const found = parts.join(" > ");
      return document.querySelectorAll(found).length === 1 ? found : null;
    });
    const choice = await at.evaluate(readChoice);
    // Without a place of its own, the name is enough when no other control has it, or when it stands with something.
    let isKnown = false;
    let control: NamedControl | undefined;
    let sent: NamedControl | undefined;
    if (first) {
      const is: NamedControl = { role: first.role, name: first.name || NO_NAME };
      const pressed = await at.elementHandle();
      const { list, same } = await findSame(at.page(), is, { pressed });
      const mine = same.indexOf(await list.evaluate((all, el) => all.indexOf(el!), pressed));
      const row = mine >= 0 ? (await rowsOf(list, same, is, { wide: [mine] }))[mine] : undefined;
      if (row?.isTitle) is.near = "@title";
      // Three buttons that stand together can be three sizes or three things to do. Which it is shows only later.
      const spots = mine >= 0 ? [...(await readMarks(list, [same[mine]!], false)), ...(choice ? await readMarks(list, [same[mine]!], true) : [])].filter((spot) => spot !== undefined) : [];
      if (spots.length > 0) is.spots = spots;
      if (row?.mark) is.row = row.mark;
      if (is.row && row?.aroundMark) is.around = row.aroundMark;
      if (same.length > 1 && mine >= 0) {
        const isEntryOfList = await isEntry(list, same, mine);
        if (row?.isEntry || isEntryOfList) is.entry = true;
        const places = await placesOf(list, same);
        // One entry of a list is known by what it says. Its place there is another one's tomorrow.
        if (places[mine] && places.filter((p) => p === places[mine]).length === 1 && !is.entry) is.place = places[mine];
      } else if (same.length === 1) {
        is.alone = true;
        if (row?.isEntry && row.mark) is.entry = true;
      }
      if (mine >= 0) {
        const rest = await restAt(list, same, mine, is, { entered });
        if (rest) is.rest = markOfRest(rest);
      }
      sent = is;
      if (choice) {
        // Of "S, M, L" another one can be asked for, so the others are left out. All the rest has to be the same.
        const { row: _row, around: _around, ...rest } = is;
        const mark = (await rowsOf(list, same, is, { isChoice: true }))[mine]?.mark;
        const others = mine >= 0 ? await restAt(list, same, mine, is, { entered, isChoice: true }) : null;
        choice.control = { ...rest, ...(mark ? { row: mark } : {}), rest: others ? markOfRest(others) : undefined };
      }
      if (first.name) {
        // To type into the only field of a name changes nothing yet, whatever stands beside it.
        const { row: _row, around: _around, entry: _entry, rest: _rest, ...bare } = is;
        const isField = await at.evaluate((el) => el.matches("select, textarea, [contenteditable=true], input:not([type=submit], [type=button], [type=image], [type=reset], [type=radio], [type=checkbox])")).catch(() => false);
        control = isField && same.length === 1 ? bare : isField ? { ...is, rest: undefined } : is;
      }
      isKnown = same.length === 1 || is.near !== undefined || is.row !== undefined || is.place !== undefined;
    }
    const place = path && isSafeCssSelector(path) ? path : isKnown ? await at.evaluate((el) => el.tagName.toLowerCase()) : null;
    return { ...(control ? { control } : {}), ...(sent ? { sent } : {}), ...(place ? { path: place } : {}), ...(choice ? { choice } : {}) };
  } catch {
    return {};
  }
}

const plain = (name: string) => name.toLowerCase().replace(/(?<!\p{N})\p{P}|\p{P}(?!\p{N})/gu, " ").replace(/\s+/g, " ").trim();
/** Of names that are signs alone, such as "+" and "-", the signs are compared. */
const isSame = (a: string, b: string) => plain(a) === plain(b) && (plain(a) !== "" || a.trim() === b.trim());
/** Whether this is the button that was meant. A number belongs to its name: who saved "Delete 2 chairs" did not mean 500. */
const isMeant = (name: string, control: NamedControl) => isSame(name, control.name) || (control.anyNumber === true && isSame(name.replace(/\p{N}[\p{N}.,]*/gu, "0"), control.name.replace(/\p{N}[\p{N}.,]*/gu, "0")));

/** All controls that can be seen, as they are at one moment. The list keeps hold of them, whatever moves on the page later. */
type Controls = JSHandle<Element[]>;
const KEPT = `__wr${crypto.randomBytes(6).toString("hex")}`;
async function listControls(page: Page): Promise<Controls> {
  await page.locator(CONTROLS).filter({ visible: true }).evaluateAll((els, key) => void Object.defineProperty(window, key, { value: els, configurable: true }), KEPT);
  return page.evaluateHandle((key) => {
    const kept = (window as unknown as Record<string, Element[]>)[key] ?? [];
    delete (window as unknown as Record<string, Element[]>)[key];
    return kept;
  }, KEPT);
}

/**
 * Runs in the page: the labels whose own field can be seen as well. A field and its label have one name because they are
 * one thing, so only one of the two counts: the field, unless it was the label that was pressed.
 */
function readTwins(all: Element[], { selector, pressed }: { selector?: string; pressed?: Element | null }): number[] {
  const seen = new Set(all);
  const isKept = (e: Element) => {
    try {
      return pressed ? e === pressed : selector !== undefined && e.matches(selector);
    } catch {
      return false;
    }
  };
  const kept = all.find((e) => e.tagName === "LABEL" && isKept(e)) as HTMLLabelElement | undefined;
  return all.flatMap((e, i) => {
    const field = e.tagName === "LABEL" ? (e as HTMLLabelElement).control : null;
    return (field && seen.has(field) && e !== kept) || (kept && kept.control === e) ? [i] : [];
  });
}

interface Named {
  list: Controls;
  names: NamedControl[];
  same: number[];
  /** With the labels of those that have a field of their own to be seen, which were counted as well until 1.4.7. */
  withTwins: number[];
}
/** The controls with this name among all of them. */
async function findSame(page: Page, control: NamedControl, by: { selector: string } | { pressed: ElementHandle | null }): Promise<Named> {
  const list = await listControls(page);
  const names = await list.evaluate(nameControls).catch(() => []);
  const twins = new Set(await list.evaluate(readTwins as (all: Element[], by: unknown) => number[], by).catch(() => []));
  const withTwins = names.flatMap((c, i) => (isMeant(c.name, control) && c.role === control.role ? [i] : []));
  return { list, names, same: withTwins.filter((i) => !twins.has(i)), withTwins };
}

/** Runs in the page: the kinds of boxes around each of these. */
function readPlaces(all: Element[], places: number[]): string[] {
  return places.map((i) => {
    const kinds: string[] = [];
    for (let e: Element | null = all[i] ?? null; e && e !== document.body && kinds.length < 14; e = e.parentElement) kinds.push([e.tagName.toLowerCase(), e.id, ...[...e.classList].slice(0, 3)].filter(Boolean).join(".").replace(/\d+/g, "#"));
    return kinds.join("<");
  });
}
/**
 * Runs in the page: where each of these stands, seen from the heading of the page. With `isLoose` its number among
 * things that are made alike is left out: the size "M" stands beside the size "S".
 */
function readSpots(all: Element[], { places, isLoose }: { places: number[]; isLoose: boolean }): string[] {
  const above = (e: Element): Element | null => e.parentElement ?? ((e.getRootNode() as ShadowRoot).host as Element | undefined) ?? null;
  const read = (part: string) => {
    try {
      return decodeURIComponent(part);
    } catch {
      return part;
    }
  };
  // Some shops write the name of the product into the names of its boxes.
  const own = [...location.pathname.split("/"), ...new URLSearchParams(location.search).values()].map((part) => read(part).toLowerCase()).filter((part) => part.length >= 3).sort((a, b) => b.length - a.length);
  const kind = (e: Element) => {
    let is = [e.tagName, e.id, ...[...e.classList].slice(0, 3)].filter(Boolean).join(".").toLowerCase();
    for (const part of own) is = is.split(part).join("@");
    return is.replace(/\d+/g, "#");
  };
  /** The how-manieth of its kind each child is. A list can have thousands of entries, so each parent is counted once. */
  const counted = new Map<Element, Map<Element, string>>();
  const numberOf = (e: Element): string => {
    const parent = e.parentElement;
    if (!parent) return "0";
    let numbers = counted.get(parent);
    if (!numbers) {
      const seen = new Map<string, number>();
      const next = (is: string) => (seen.set(is, (seen.get(is) ?? -1) + 1), seen.get(is)!);
      numbers = new Map([...parent.children].map((o) => [o, `${next(kind(o))}.${next(`<${o.tagName}>`)}`]));
      counted.set(parent, numbers);
    }
    return numbers.get(e)!;
  };
  const heads = [...document.querySelectorAll<HTMLElement>("h1, h2, h3, h4, h5, h6, [role=heading]")].filter((h) => h.checkVisibility());
  const titled = new Set<Element>();
  for (const h of heads) if (h.tagName === "H1") for (let up: Element | null = h; up; up = above(up)) titled.add(up);
  return places.map((i) => {
    const el = all[i];
    if (!el) return "";
    const way: string[] = [];
    let outer = el;
    for (let e: Element | null = el; e; e = above(e)) {
      outer = e;
      const isEnd = titled.has(e) || e === document.body;
      // The button itself can look another way, for example while it waits, so of it only the element counts.
      way.push(isEnd ? "" : `${e === el ? e.tagName : kind(e)}${isLoose ? "" : `:${numberOf(e).split(".")[e === el ? 1 : 0]}`}`);
      if (isEnd || e.matches("[role=dialog], [role=alertdialog], [aria-modal=true], dialog")) break;
    }
    // In a component the heading is compared with the element that the component is.
    let at: Element = el;
    while (at.getRootNode() instanceof ShadowRoot) at = (at.getRootNode() as ShadowRoot).host;
    const before = heads.filter((h) => !h.contains(at) && (h.compareDocumentPosition(at) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0).at(-1);
    return `${before ? before.tagName : "none"}|${outer === document.body && titled.size === 0 ? "untitled" : ""}|${way.join("<")}`;
  });
}
const readMarks = (list: Controls, at: number[], isLoose: boolean): Promise<Array<string | undefined>> =>
  list.evaluate(readSpots, { places: at, isLoose }).then((all) => all.map((spot) => (spot ? markOf(`spot ${isLoose ? "~" : ""}${spot}`) : undefined)), () => []);
/**
 * Where each one stands, for those that stand there alone. Of several things that are made alike none has a place of its
 * own: the first card on this page is somebody else's than the only card on the other one.
 */
async function spotsOf(list: Controls, at: number[], isChoice: boolean): Promise<Array<string | undefined>> {
  const alike = await readMarks(list, at, true);
  const own = isChoice ? alike : await readMarks(list, at, false);
  const times = new Map<string | undefined, number>();
  for (const is of alike) times.set(is, (times.get(is) ?? 0) + 1);
  return own.map((spot, i) => (times.get(alike[i]) === 1 ? spot : undefined));
}

const placesOf = (list: Controls, at: number[]): Promise<string[]> => list.evaluate(readPlaces, at).then((all) => all.map((place) => markOf(`place ${place}`)), () => []);

/** Whether one of these stands in an entry of a list, with others of them in entries that are made alike. */
const isEntry = (list: Controls, at: number[], mine: number): Promise<boolean> =>
  list
    .evaluate(
      (all, { places, me }) => {
        const own = all[me]!;
        return places.some((i) => {
          if (i === me) return false;
          let box: Element = own;
          while (box.parentElement && !box.parentElement.contains(all[i]!)) box = box.parentElement;
          const other = [...(box.parentElement?.children ?? [])].find((e) => e.contains(all[i]!));
          if (!other || other.tagName !== box.tagName) return false;
          return /^(?:TR|LI|DD|DT|OPTION)$/.test(box.tagName) || (box.classList.length === 0 && other.classList.length === 0) || [...box.classList].some((c) => other.classList.contains(c));
        });
      },
      { places: at, me: at[mine]! },
    )
    .catch(() => true);

type ReadRow = Row & { mark?: string; aroundMark?: string };
/** What a control shows beside its name stands with it like everything around it. Its name alone was compared already. */
const withDrawn = (row: Row, control: NamedControl): Row => {
  const drawn = row.drawn.join(" ");
  // The pieces of a word can stand in boxes of their own.
  const isName = drawn === "" || isMeant(drawn, control) || plain(drawn).replaceAll(" ", "") === plain(control.name).replaceAll(" ", "");
  return isName ? row : { ...row, cells: [...row.cells, ...row.drawn] };
};
const rowsOf = (list: Controls, at: number[], control: NamedControl, { guard, wide = [], isChoice = false, beside }: { guard?: Guard; wide?: number[]; isChoice?: boolean; beside?: string } = {}): Promise<ReadRow[]> =>
  list
    .evaluate(readRows, { places: at, typed: TYPED, found: FOUND, held: HELD, wide, isChoice, ...(beside ? { beside } : {}), ...(guard ? { guard } : {}) })
    .then((rows) => rows.map((row) => withDrawn(row, control)).map((row) => ({ ...row, ...(row.heading || row.cells.length > 0 ? { mark: markOf(`row ${[row.heading, ...row.cells].map(sameLine).join("\n")}`) } : {}), ...(row.around.length > 0 ? { aroundMark: markOf(`around ${row.around.map(sameLine).join("\n")}`) } : {}) })), () => []);

/** The rest of the page, seen from one of these. */
async function restAt(list: Controls, among: number[], i: number, control: NamedControl, { entered = [], isChoice = false, guard }: { entered?: string[]; isChoice?: boolean; guard?: string }): Promise<Rest | null> {
  const look = async (watch?: { mark: string; held: string; stood: string[] }) => {
    // The page itself keeps which of its pieces stand beside the button, so that the same words elsewhere are not left out.
    const row = (await rowsOf(list, among, control, { wide: [i], isChoice, beside: BESIDE }))[i];
    return row ? restOf(list, { at: among[i]!, same: among, typed: TYPED, chosen: CHOSEN, beside: BESIDE, ...(watch ? { guard: watch } : {}) }, entered) : null;
  };
  const now = await look();
  if (!guard || !now) return now;
  // Watched from now on for what was just seen, without the places that may change.
  const again = await look({ mark: guard, held: HELD, stood: standsNow(control.rest, now) });
  return again && markOfRest(again) === markOfRest(now) ? now : null;
}

export interface FoundControl {
  at: Locator;
  /**
   * Whether it is still the one that is meant. A page can fill the same boxes with other things at any moment, so from
   * then on the press is held back in the page itself when that happens.
   */
  isStill(): Promise<boolean>;
  /** Whether the press was held back. Then nothing of it has reached the page. */
  wasHeld(): Promise<boolean>;
  /** Everything that it stands with: the heading of the page, its row and what stands around that. Null when that cannot be read. */
  says(): Promise<{ heading: string; beside: string[]; around: string[]; /** All the rest of the page, and what was kept of it. */ rest: Rest | null; kept?: string } | null>;
  /** Set when it stands somewhere else than before. */
  movedTo?: string;
}

const UNGUARDED = { isStill: async () => true, wasHeld: async () => false, says: async () => null };

/** Which of the controls with the right name is meant, by what it stands with. Undefined when that is not certain. */
async function pickMeant(list: Controls, named: number[], control: NamedControl, where: Where, guard?: Guard): Promise<number | undefined> {
  if (named.length === 0) return undefined;
  const { isElsewhere } = where;
  const only = named.length === 1 ? named[0] : undefined;
  const rows = control.freely && !guard ? [] : await rowsOf(list, named, control, { guard, isChoice: where.isChoice });
  /** With a guard only the one that it watches will do. */
  const isIt = (i: number | undefined) => (i === undefined || (guard && !rows[named.indexOf(i)]?.isFound) ? undefined : i);
  // Another page says other things, so nothing beside it can be compared. Only where it stands is the same there.
  if (isElsewhere && (!control.entry || where.isChoice)) {
    const spots = await spotsOf(list, named, where.isChoice);
    const here = named.filter((_, i) => spots[i] !== undefined && control.spots?.includes(spots[i]!));
    // To type into the only field of a name changes nothing yet, and what is pressed later is looked at again.
    return isIt(here.length === 1 ? here[0] : here.length === 0 && where.isField ? only : undefined);
  }
  if (control.freely) {
    // Of several without a name the one in its place is meant.
    const spots = only === undefined && control.name === NO_NAME ? await spotsOf(list, named, false) : [];
    const here = named.filter((_, i) => spots[i] !== undefined && control.spots?.includes(spots[i]!));
    return isIt(only ?? (here.length === 1 ? here[0] : undefined));
  }
  if (rows.length !== named.length) return undefined;
  const placed = async (among: number[]): Promise<number | undefined> => {
    const places = control.place ? await placesOf(list, among) : [];
    const here = among.filter((_, i) => places[i] === control.place);
    return control.place && here.length === 1 ? here[0] : undefined;
  };
  const fits = control.row ? named.filter((_, i) => rows[i]!.mark === control.row) : [];
  const titled = control.near === "@title" ? named.filter((_, i) => rows[i]!.isTitle) : [];
  if (!isElsewhere && control.row) {
    // Several that say exactly the same are the same to anybody who reads the page, such as a button that is there twice.
    const places = fits.map((i) => named.indexOf(i));
    const seen = control.around && places.length > 0 ? (guard && places.length === 1 ? rows : await rowsOf(list, named, control, { guard, wide: places, isChoice: where.isChoice })) : [];
    // The same row can stand under another name today, and two of them can stand under two names.
    const under = control.around ? fits.filter((i) => seen[named.indexOf(i)]?.aroundMark === control.around) : fits;
    return isIt(under.length <= 1 ? under[0] : await placed(under));
  }
  // Another page has other things in its lists, and nobody has said which one of them is meant.
  if (isElsewhere) {
    const known = named.filter((_, i) => rows[i]!.mark !== undefined && (rows[i]!.mark === control.row || control.rows?.includes(rows[i]!.mark!)));
    return isIt(known.length === 1 ? known[0] : undefined);
  }
  // What can send something needs one of three: the same stands beside it, or somebody who can read has seen what stands
  // there now, or has said that it does not matter. Whatever has none of them is asked about, whatever kind of step it is.
  if (where.isSent && rows.some((row) => row.mark !== undefined)) return undefined;
  if (titled.length === 1) return isIt(titled[0]);
  // It was the only one. Now it is one of several, and nothing tells which.
  if (control.alone) return isIt(only);
  return isIt((await placed(named)) ?? only);
}

/** What was saved before the label of a field stopped counting still has the marks of the two, so then both are looked at. */
const pickAmong = async (now: Named, control: NamedControl, where: Where, guard?: Guard): Promise<number | undefined> =>
  (await pickMeant(now.list, now.same, control, where, guard)) ?? (now.withTwins.length > now.same.length ? await pickMeant(now.list, now.withTwins, control, where, guard) : undefined);

/** On which page it is looked for, and what for. */
interface Where {
  isElsewhere: boolean;
  isChoice: boolean;
  isField: boolean;
  /** It is pressed, or a key in it, so something can be sent. */
  isSent: boolean;
}

/**
 * The control of a saved step: the one with its name, and among several the one that stands with the same things as
 * before. Where it stood is no proof, because a list can be in another order today. When it is not certain which one it
 * is, or when there is none, that is asked.
 */
export async function findControl(
  page: Page,
  step: {
    action: string;
    selector: string;
    key?: string;
    control?: NamedControl;
    choice?: string;
    index?: number;
    /** It is done on another page than the one it was saved on. */
    isElsewhere?: boolean;
    /** It can be asked about, because the action is judged by what the page shows. */
    canAsk?: boolean;
    /** It was saved without anything about the control, which is read from the page now. */
    isRead?: boolean;
    /** What this run has filled in before. */
    entered?: string[];
    /** The first field of an action that was saved without the rest of the page. It can send something while it is filled in. */
    isUnseen?: boolean;
  },
  timeoutMs = 8_000,
): Promise<FoundControl> {
  const until = Date.now() + timeoutMs;
  // Tab goes to the next field and Escape puts something away. Every other key can send something, and so can every press.
  const isSent = step.action === "click" || (step.action === "press" && !/^(?:Tab|Escape)$/.test(step.key ?? ""));
  if (!step.control && isSent && step.canAsk) {
    const at = page.locator(step.selector).filter({ visible: true }).first();
    if (await at.waitFor({ state: "visible", timeout: timeoutMs }).then(() => true, () => false)) {
      const { sent } = await describeControl(at);
      if (!sent?.row) throw new Error(`STEP_NOT_FOUND: It was not kept ${step.action === "press" ? "in which field the key was pressed" : "what the button is called"} when this was saved, and it cannot be read from the page.`);
      const { row: _row, around: _around, ...control } = sent;
      return findControl(page, { ...step, control, isRead: true }, timeoutMs);
    }
  }
  const { selector, control } = step;
  const isElsewhere = step.isElsewhere ?? false;
  const where: Where = { isElsewhere, isChoice: step.choice !== undefined, isField: step.action === "fill" || step.action === "select", isSent };
  let other: string | undefined;
  let many = 0;
  let kept: Controls | undefined;
  // A field has it only when it was seen to send something while it was filled in.
  const isRestKept = !isElsewhere && control !== undefined && (isSent ? step.canAsk === true : control.rest !== undefined || step.isUnseen === true);
  const isRestSame = async (now: Named, i: number, guard?: string) => {
    const among = now.same.includes(i) ? now.same : now.withTwins;
    const rest = await restAt(now.list, among, among.indexOf(i), control!, { entered: step.entered, isChoice: where.isChoice, guard });
    return rest !== null && isSameRest(control!.rest, rest);
  };
  let isMouseAway = false;
  for (;;) {
    const here = page.locator(selector).filter({ visible: true }).first();
    const isHere = (await here.count().catch(() => 0)) > 0;
    if (!control) {
      if (isHere) return { at: here, ...UNGUARDED };
    } else {
      const found = await findSame(page, control, { selector }).catch(() => null);
      const { list, names, same: named } = found ?? { list: undefined, names: [], same: [] };
      kept = list;
      if (!list) {
        // The page is on its way to another one.
        if (Date.now() >= until) break;
        await page.waitForTimeout(200);
        continue;
      }
      many = named.length;
      const now = isHere ? (await here.evaluateAll(nameControls).catch(() => []))[0] : undefined;
      other = now && !isMeant(now.name, control) ? now.name : undefined;
      let one = await pickAmong(found!, control, where);
      // "M" is the one that is called "M (6-8)" here. Whatever else it says in words can make it another one.
      if (named.length === 0 && step.choice && /\p{L}/u.test(control.name)) {
        const wanted = `${plain(control.name)} `;
        const alike = names.flatMap((c, i) => (c.role === control.role && plain(c.name).startsWith(wanted) ? [i] : []));
        if (alike.length === 1 && !/\p{L}/u.test(plain(names[alike[0]!]!.name).slice(wanted.length))) one = isElsewhere ? await pickMeant(list, alike, control, where) : alike[0];
      }
      // What can send something has to be about the same thing, and what tells that can stand anywhere on the page.
      if (one !== undefined && isRestKept && !(await isRestSame(found!, one))) one = undefined;
      if (one !== undefined) {
        // Its number among all controls changes as soon as something moves, so the element itself is marked.
        const mark = crypto.randomBytes(6).toString("hex");
        const isMarked = await list.evaluate((all, { i, name, id }) => (all[i]!.setAttribute(name, id), true), { i: one, name: FOUND, id: mark }).catch(() => false);
        const at = page.locator(`[${FOUND}="${mark}"]`);
        // The page can have changed between the two looks. What is marked has to be what was meant.
        const marked = isMarked ? (await at.evaluateAll(nameControls).catch(() => []))[0] : undefined;
        if (!marked || (named.length > 0 && !isMeant(marked.name, control))) {
          if (Date.now() >= until) break;
          continue;
        }
        const isSamePlace = isHere && (await here.evaluate((a, b) => a === b, await at.elementHandle()).catch(() => false));
        const { path } = isSamePlace || step.choice ? {} : await describeControl(at);
        const guard: Guard = { mark, withRow: control.row !== undefined && !control.freely && (!isElsewhere || (control.entry === true && !where.isChoice)), withAround: control.around !== undefined && !isElsewhere, withHeading: isElsewhere };
        const look = async () => {
          const now = await findSame(page, control, { selector }).catch(() => null);
          if (!now) return false;
          if (now.same.length === 0) return named.length === 0 && (await at.count().catch(() => 0)) === 1;
          const still = await pickAmong(now, control, where, guard);
          const isIt = still !== undefined && (!isRestKept || (await isRestSame(now, still, mark)));
          void now.list.dispose().catch(() => {});
          if (!isIt) return false;
          // It is guarded by now, so what it is called is asked last.
          const [last] = await at.evaluateAll(nameControls).catch(() => []);
          return last !== undefined && isMeant(last.name, control);
        };
        const isStill = async () => {
          if (await look()) return true;
          // Trying out whether it can be pressed has brought the mouse there.
          await page.mouse.move(0, 0).catch(() => {});
          await page.waitForTimeout(60);
          return look();
        };
        const wasHeld = () => at.evaluateAll((els, { name, id }) => els.some((el) => el.getAttribute(name) === id), { name: HELD, id: mark }).catch(() => false);
        const says = async () => {
          const now = await findSame(page, control, { selector }).catch(() => null);
          const at = now ? await now.list.evaluate((all, { name, id }) => all.findIndex((el) => el.getAttribute(name) === id), { name: FOUND, id: mark }).catch(() => -1) : -1;
          const among = now?.same.includes(at) ? now.same : (now?.withTwins ?? []);
          const mine = among.indexOf(at);
          const row = now && mine >= 0 ? (await rowsOf(now.list, among, control, { wide: [mine] }))[mine] : undefined;
          const rest = row && now ? await restAt(now.list, among, mine, control, { entered: step.entered, isChoice: where.isChoice }) : null;
          return row ? { heading: row.heading, beside: row.cells, around: row.around, rest, ...(control.rest === undefined ? {} : { kept: control.rest }) } : null;
        };
        return { at, isStill, wasHeld, says, ...(path ? { movedTo: path } : {}) };
      }
      // Something that can be pressed and is called right, but is made in a way that is not looked for.
      if (named.length === 0 && now && isMeant(now.name, control)) return { at: here, ...UNGUARDED };
    }
    void kept?.dispose().catch(() => {});
    // The mouse still lies where something was pressed before, and can show words there that are not always there.
    if (many > 0 && control?.row && !isMouseAway) {
      isMouseAway = true;
      await page.mouse.move(0, 0).catch(() => {});
    }
    // Another button stands in its place, and that will not change by waiting long.
    // What was never kept does not come by waiting either, only the rest of the page.
    const isUnmarked = many > 0 && (where.isSent || step.isUnseen) && control !== undefined && !isElsewhere && ((control.row === undefined && !control.freely) || (isRestKept && control.rest === undefined));
    if (Date.now() >= (isUnmarked ? until - timeoutMs + Math.min(timeoutMs, 2_000) : other === undefined ? until : until - timeoutMs + Math.min(timeoutMs, 6_000))) break;
    await page.waitForTimeout(200);
  }
  const wanted = !control ? selector : control.name === NO_NAME ? "button without a name" : `"${control.name}"`;
  if (control && many > 0) {
    const { list, same } = await findSame(page, control, { selector });
    // An entry of a list is another one on every page, so of it the row is remembered.
    const isBySpot = isElsewhere && (!control.entry || where.isChoice);
    const spots = isBySpot ? await spotsOf(list, same, where.isChoice) : [];
    // The first ones are told, and the one with the same row wherever it stands.
    const short = await rowsOf(list, same, control, { isChoice: where.isChoice });
    const wide = [...new Set([...short.keys()].filter((i) => i < 20 || short[i]!.mark === control.row))].slice(0, 40);
    const [rows, places] = [await rowsOf(list, same, control, { wide, isChoice: where.isChoice }), await placesOf(list, same)];
    const all = rows.map((row, i) => {
      // Of the only one also the heading, because that can be all that has changed.
      const words = same.length === 1 && row.heading ? [row.heading, ...row.cells] : row.cells;
      const text = words.join(" · ");
      const beside = text.length > 300 ? `${text.slice(0, 300)} …` : text;
      const isTwice = rows.some((r, k) => k !== i && r.cells.join(" · ").slice(0, 300) === text.slice(0, 300));
      return { says: `${text ? `the one beside "${beside}"` : ""}${!text || isTwice ? `${text ? ", " : ""}number ${i + 1} on the page` : ""}`, ...(row.mark ? { row: row.mark } : {}), ...(row.aroundMark ? { around: row.aroundMark } : {}), ...(row.isTitle ? { near: "@title" } : {}), ...(places.filter((p) => p === places[i]).length === 1 ? { place: places[i]! } : {}), ...(spots[i] ? { spot: spots[i] } : {}) };
    });
    const titled = rows.filter((row) => row.isTitle);
    // Of several, the one at the saved place is meant when nothing else was kept.
    const read = step.isRead ? await list.evaluate((all, { at, css }) => at.findIndex((i) => all[i]!.matches(css)), { at: same, css: selector }).catch(() => -1) : -1;
    /** Only what would find this one again can be an answer. Otherwise the same is asked the next time, whatever was said. */
    const isEnough = (one: (typeof all)[number]) => {
      if (isBySpot) return one.spot !== undefined;
      const alike = one.row ? all.filter((o) => o.row === one.row && (!one.around || o.around === one.around)) : one.near ? all.filter((o) => o.near) : all;
      return alike.length === 1 || (one.place !== undefined && !control.entry);
    };
    const told = [
      ...all.filter((one, i) => wide.includes(i) && isEnough(one) && (!step.isRead || i === read)),
      // Beside the button of a product there can be something else each day.
      ...(!isBySpot && !step.isRead && !where.isSent && same.length > 1 && titled.length === 1 ? [{ says: "the one of the page itself, whatever stands beside it", near: "@title" }] : []),
    ];
    const lookedAt = await findSame(page, control, { selector }).catch(() => null);
    const same1 = lookedAt && isRestKept ? await pickAmong(lookedAt, control, where) : undefined;
    // The same stands beside it, so it is the rest of the page that is another one.
    const isRestOnly = same1 !== undefined;
    const shownAt = isRestOnly ? same.indexOf(same1) : told.length === 1 ? all.findIndex((one) => one === told[0]) : -1;
    let oneRest: NewRest | undefined;
    // One after the other, because the page itself keeps what stands beside the one that is looked at.
    for (const [i, one] of all.entries()) {
      if (!isRestKept || (i !== shownAt && (isRestOnly || i >= 8 || !told.includes(one)))) continue;
      const rest = await restAt(list, same, i, control, { entered: step.entered, isChoice: where.isChoice });
      if (!rest || isSameRest(control.rest, rest)) continue;
      const is = newInRest(control.rest, rest, 150);
      oneRest ??= is;
      Object.assign(all[i]!, { rest: is.mark, restIfAny: is.markIfAny });
    }
    const newLines = oneRest?.shown ?? [];
    const newSays = [...newLines, ...(oneRest?.about ?? [])];
    const moreLines = (oneRest?.more ?? 0) + Math.max(0, newLines.length - 12);
    if (isRestOnly && shownAt >= 0 && step.index !== undefined) {
      const shown = newLines.slice(0, 12).map((line) => `"${line.slice(0, 120)}"`).join(", ");
      const what = control.rest === undefined ? "what else the page said was not kept when this was saved. Now it says" : newLines.length > 0 ? "but elsewhere on the page there is something new" : "but something that stood elsewhere on the page is gone";
      const { says, ...is } = all[shownAt]!;
      throw new StepQuestion(`STEP_NOT_FOUND: The same stands beside ${wanted} as before, ${what}${shown ? `: ${shown}${moreLines > 0 ? ` and ${moreLines} more lines` : ""}` : ""}.`, { about: "control", step: step.index, same: [{ says, ...is }], isRest: true, ...(step.isRead ? { control } : {}) }, [says], newSays.length > 0 ? newSays : undefined);
    }
    // Its row is there and stands under something else.
    const under = !step.isElsewhere && control.row && control.around ? rows.filter((row) => row.mark === control.row) : [];
    const isMoved = under.length === 1 && under[0]!.aroundMark !== control.around;
    // An answer is kept with what stands around them too, so that is shown when it is not what it was: for whom it is can
    // stand there, and not beside the button.
    const unseen = isBySpot ? [] : [...new Set(rows.flatMap((row, i) => (wide.includes(i) && row.around.length > 0 && row.aroundMark !== control.around ? [row.around.join(" · ").slice(0, 400)] : [])))].slice(0, 5);
    const message =
      isMoved
        ? `STEP_NOT_FOUND: The ${wanted} ${told.find((one) => "row" in one && one.row === control.row)?.says.replace(/^the one /, "") ?? ""} is there, but something else stands around it than before: "${[under[0]!.heading, ...under[0]!.around].filter(Boolean).join(" · ").slice(0, 300)}".`
      : told.length === 0
        ? `STEP_NOT_FOUND: The page has ${same.length} of ${wanted}, and nothing beside them tells which one is meant.`
        : isBySpot
        ? `STEP_NOT_FOUND: On this page${rows[0]?.heading ? `, "${rows[0].heading.slice(0, 80)}",` : ""} ${same.length === 1 ? `the only ${wanted} does` : `${same.length} of ${wanted} do`} not stand where it stood on the page this was saved on. It can belong to something else: ${told.slice(0, 8).map((one) => one.says).join(", ")}.`
        : same.length === 1
        ? `STEP_NOT_FOUND: The page has one ${wanted}, ${control.row ? "but it stands with something else than before" : "and what stood beside it was not kept when this was saved. Now it is"}: ${told[0]?.says ?? "nothing"}.`
        : `STEP_NOT_FOUND: The page has ${same.length} of ${wanted}, and none of them stands with what it stood with, so it is not clear which one is meant. There is ${told.slice(0, 8).map((one) => one.says).join(", ")}.`;
    if (step.index !== undefined && told.length > 0) {
      const only = same.length === 1 ? page.locator(CONTROLS).filter({ visible: true }).nth(same[0]!) : undefined;
      throw Object.assign(new StepQuestion(message, { about: "control", step: step.index, same: told, ...(step.isRead ? { control } : {}), ...(isElsewhere ? { isElsewhere: true } : {}), ...(isMoved ? { isMoved } : only ? { isOnly: true } : {}) }, told.map((one) => one.says), unseen.length + newSays.length > 0 ? [...unseen, ...newSays] : undefined), { only });
    }
    throw new Error(message);
  }
  const others = control ? (await page.locator(CONTROLS).filter({ visible: true }).evaluateAll(nameControls).catch(() => [])).filter((c) => c.role === control.role && c.name.length > (step.choice ? 0 : 2)).map((c) => c.name) : [];
  const title = (await page.title().catch(() => "")).slice(0, 80);
  const names = [...new Set(others)];
  const choices = [...(other && names.includes(other) ? [other] : []), ...names.filter((name) => name !== other).slice(-30)];
  const message = `STEP_NOT_FOUND: The page${title ? ` "${title}"` : ""} has no ${wanted} ${step.choice ? `to choose for "${step.choice}" ` : ""}now${other ? `, in its place stands "${other}"` : ""}.${choices.length > 0 ? ` It has: ${choices.slice(0, step.choice ? 30 : 12).map((name) => `"${name.slice(0, 60)}"`).join(", ")}.` : ""}${step.choice ? ` Give "${step.choice}" as the page calls it.` : ""}`;
  if (control && step.index !== undefined && !step.choice && choices.length > 0) throw new StepQuestion(message, { about: "control", step: step.index }, choices);
  throw new Error(message);
}

/** Runs in the page: what lies over the middle of a control, also when it is part of a component. Null when nothing does. */
function findCover(el: Element): Element | null {
  const up = (e: Element): Element | null => e.parentElement ?? ((e.getRootNode() as ShadowRoot).host as Element | undefined) ?? null;
  const holds = (a: Element, b: Element): boolean => {
    for (let e: Element | null = b; e; e = up(e)) if (e === a) return true;
    return false;
  };
  const box = el.getBoundingClientRect();
  const [x, y] = [box.left + box.width / 2, box.top + box.height / 2];
  let over = document.elementFromPoint(x, y);
  while (over?.shadowRoot) {
    const inner: Element | null = over.shadowRoot.elementFromPoint(x, y);
    if (!inner || inner === over) break;
    over = inner;
  }
  if (!over || holds(el, over) || holds(over, el)) return null;
  let cover: Element = over;
  let laid: Element | null = null;
  for (let e: Element | null = over; e && e !== document.body && !holds(e, el); e = up(e)) {
    cover = e;
    if (e.matches("[role=dialog], [role=alertdialog], [aria-modal=true], dialog") || getComputedStyle(e).position === "fixed") laid = e;
  }
  return laid ?? cover;
}

/** Runs in the page: the box over the middle of the page that a control stands in. A bar at its edge covers nothing. */
function findBox(el: Element): Element | null {
  let box = el.closest("[role=dialog], [role=alertdialog], [aria-modal=true], dialog");
  for (let e: Element | null = el; e && e !== document.body && !box; e = e.parentElement) if (getComputedStyle(e).position === "fixed") box = e;
  if (!box) return null;
  // Some apps stand in one such box as a whole. Then it lies over nothing, and what is pressed in it is what is done.
  const behind = [...document.body.querySelectorAll<HTMLElement>("*")].some((e) => !box!.contains(e) && !e.contains(box) && !e.matches("script, style, noscript, template") && e.checkVisibility() && Boolean(e.innerText?.trim()));
  if (!behind) return null;
  const over = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
  return over && box.contains(over) ? box : null;
}

/** A box over the page that was answered before, and how. Without a press it is passed by. */
export interface KnownCover {
  is: string;
  press?: string;
  /** Any number may stand in it. */
  anyNumber?: boolean;
}

interface Cover {
  /** Its mark, by which it is known again, and the one with any other numbers in it. */
  is: string;
  loose: string;
  text: string;
  /** What can be pressed on it. */
  choices: string[];
  /** Nothing in it can be read, seen or pressed. */
  isVeil: boolean;
  /** What can be pressed under this name. */
  find(name: string): ElementHandle<Element> | undefined;
}

/** What a box over the page says, also in its frames, and what can be pressed on it. */
async function readCover(at: Locator, find: (el: Element) => Element | null): Promise<Cover | null> {
  const box = (await at.evaluateHandle(find)).asElement();
  if (!box) return null;
  const frames = (await box.evaluate((e) => e.matches("iframe"))) ? [box] : await box.$$("iframe");
  const roots: Array<ElementHandle<Element>> = [box];
  const said = [
    await box.evaluate((e) => {
      // The text of a component does not count as text of what it stands in.
      const read = (root: Element): string[] => [(root as HTMLElement).innerText ?? "", ...[root, ...root.querySelectorAll("*")].flatMap((c) => (c.shadowRoot ? [...c.shadowRoot.children].flatMap(read) : []))];
      return read(e).join("\n");
    }),
  ];
  for (const frame of frames) {
    if (((await frame.boundingBox())?.height ?? 0) < 5) continue;
    const inside = await frame.contentFrame();
    const body = await inside?.$("body").catch(() => null);
    if (body) roots.push(body as ElementHandle<Element>);
    // One that cannot be read is known by where it comes from.
    const words = (await body?.evaluate((e) => (e as HTMLElement).innerText).catch(() => "")) ?? "";
    said.push(words.trim() ? words : `a frame of ${inside && URL.canParse(inside.url()) ? new URL(inside.url()).hostname || "this page" : "another site"}`);
  }
  // Not everything that a box says is text.
  for (const root of roots) said.push(...(await root.evaluate(readUnsaid).catch(() => ["something that cannot be read"])));
  const controls: Array<{ name: string; el: ElementHandle<Element> }> = [];
  for (const root of roots) {
    for (const el of (await root.$$(CONTROLS)).slice(0, 60)) {
      if (!(await el.isVisible().catch(() => false))) continue;
      const name = await el.evaluate((e) => (e.getAttribute("aria-label") || (e as HTMLElement).innerText || (e as HTMLInputElement).value || e.getAttribute("title") || "").replace(/\s+/g, " ").trim().slice(0, 120)).catch(() => "");
      if (name) controls.push({ name, el: el as ElementHandle<Element> });
    }
  }
  const text = said.filter((part) => part.trim()).join("\n").replace(/[^\S\n]+/g, " ").trim().slice(0, 100_000);
  return {
    is: boxMark(text),
    loose: looseBoxMark(text),
    text,
    choices: [...new Set(controls.map((c) => c.name))].slice(0, 20),
    isVeil: !text && controls.length === 0,
    find: (name) => controls.find((c) => isSame(c.name, name))?.el,
  };
}

/** Runs in the page: what a box shows that is no text of its own: pictures, fields, words of the style sheet, buttons without a name. */
function readUnsaid(root: Element): string[] {
  const all: Element[] = [];
  const gather = (e: Element) => {
    all.push(e, ...e.querySelectorAll("*"));
    for (const child of [e, ...e.querySelectorAll("*")]) if (child.shadowRoot) for (const inner of child.shadowRoot.children) gather(inner);
  };
  gather(root);
  const hasWords = Boolean((root as HTMLElement).innerText?.trim());
  const said: string[] = [];
  for (const e of all.slice(0, 3_000)) {
    const box = e.getBoundingClientRect();
    if (!e.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue;
    for (const part of ["::before", "::after"]) {
      const words = /"((?:[^"\\]|\\.)*[\p{L}\p{N}](?:[^"\\]|\\.)*)"/u.exec(getComputedStyle(e, part).content)?.[1];
      if (words) said.push(words);
    }
    if (box.width < 8 || box.height < 8) continue;
    const name = (e.getAttribute("alt") || e.getAttribute("aria-label") || e.getAttribute("title") || "").trim();
    // Beside words a picture without any is an ornament.
    if (e.matches("img, picture > img, video, canvas, object, embed") || (e.matches("svg") && !e.closest("button, a"))) said.push(...(name ? [`a picture: ${name}`] : hasWords ? [] : ["a picture"]));
    else if (e.matches("input:not([type=hidden]):not([type=submit]):not([type=button]), select, textarea, [contenteditable=true]")) said.push(`a field${name || e.getAttribute("placeholder") ? `: ${name || e.getAttribute("placeholder")}` : ""}`);
    else if (e.matches("input[type=submit], input[type=button]") && (e as HTMLInputElement).value) said.push(`a button: ${(e as HTMLInputElement).value}`);
    else if (e.matches("button, a[href], input[type=submit], input[type=button], [role=button], [onclick]") && !name && !(e as HTMLElement).innerText?.trim() && !e.querySelector("[alt]:not([alt=''])")) said.push("a button without a name");
    else if (!hasWords && /url\(/.test(getComputedStyle(e).backgroundImage)) said.push("a picture");
  }
  return said.slice(0, 40);
}

/** Whether a control stands in a box that is laid over the page, also one at its edge. */
export const isInBox = (at: Locator): Promise<boolean> =>
  at
    .evaluate((el) => {
      let box = el.closest("[role=dialog], [role=alertdialog], [aria-modal=true], dialog");
      for (let e: Element | null = el; e && e !== document.body && !box; e = e.parentElement) if (getComputedStyle(e).position === "fixed") box = e;
      return Boolean(box) && [...document.body.querySelectorAll<HTMLElement>("*")].some((e) => !box!.contains(e) && !e.contains(box) && !e.matches("script, style, noscript, template") && e.checkVisibility() && Boolean(e.innerText?.trim()));
    })
    .catch(() => false);

/** The box over the page that a control stands in, for one that is pressed before anything else was. */
export async function boxOf(at: Locator): Promise<KnownCover | null> {
  const box = await readCover(at, findBox).catch(() => null);
  const name = box && ((await at.evaluateAll(nameControls).catch(() => []))[0]?.name ?? "");
  return box ? { is: box.is, ...(name ? { press: name } : {}) } : null;
}

/** Playwright writes this down when it starts to press, so whatever goes wrong later, the press went out. */
const hasPressed = (err: unknown) => /performing (?:click|tap) action|click action done/.test(String(err));

const isKnownCover = (cover: Cover, covers: readonly KnownCover[]) => covers.find((c) => c.is === (c.anyNumber ? cover.loose : cover.is));
const MAX_SHOWN = 4_000;
const askAboutCover = (cover: Cover, why = "") => {
  const has = cover.choices.length > 0 ? ` It has: ${cover.choices.map((c) => `"${c.slice(0, 60)}"`).join(", ")}.` : "";
  const more = cover.text.length > MAX_SHOWN ? [`(It goes on for ${cover.text.length - MAX_SHOWN} more characters that are not shown here.)`] : [];
  const says = [...cover.text.slice(0, MAX_SHOWN).split("\n").map((line) => line.trim()).filter(Boolean), ...more];
  return new StepQuestion(`PAGE_ASKS: Something lies over the button${cover.text ? `: "${cover.text.replace(/\s+/g, " ").slice(0, 600)}"` : ""}.${why}${has}`, { about: "cover", is: cover.is, loose: cover.loose }, cover.choices, says);
};

export interface PressOptions {
  onPress?: () => void | Promise<void>;
  /** Called right before the button of a box over the page is pressed. Why it must not be pressed, or null. */
  beforeCover?: (button: ElementHandle<Element>) => Promise<string | null>;
  covers?: readonly KnownCover[];
  timeoutMs?: number;
}

/**
 * Presses a control once. Whether it can be pressed is tried out before, and after the press nothing is pressed again,
 * however long the site takes. A box over it that was answered before is answered in the same way, and once only. A new
 * one is asked about. Only a veil that shows nothing at all is passed by.
 */
export async function pressControl(page: Page, at: Locator, { onPress, beforeCover, covers = [], timeoutMs = 8_000 }: PressOptions = {}): Promise<void> {
  const tryIt = (timeout: number) => at.click({ trial: true, timeout }).then(() => null, (err: unknown) => err);
  // In the middle of the window no bar at its edge lies over it, and a question over the whole page still does.
  const toMiddle = () => at.evaluate((el) => el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" })).catch(() => {});
  await at.waitFor({ state: "visible", timeout: timeoutMs / 2 }).catch(() => {});
  await toMiddle();
  let failed = await tryIt(1_500);
  if (failed && /intercepts pointer events/.test(String(failed))) {
    // A box that is known is answered at once. Another one may go away by itself.
    const cover = await readCover(at, findCover).catch(() => null);
    if (!cover || (!cover.isVeil && !isKnownCover(cover, covers))) failed = await tryIt(timeoutMs / 2);
  } else if (failed) failed = await tryIt(timeoutMs / 2);
  if (failed && !/intercepts pointer events/.test(String(failed))) {
    failed = await tryIt(timeoutMs / 2);
    if (failed && !/intercepts pointer events/.test(String(failed))) throw failed;
  }
  const answered = new Set<string>();
  for (let n = 0; failed && n < 6; n++) {
    await toMiddle();
    let cover = await readCover(at, findCover);
    // Something without a word can be what a page shows while it loads.
    for (let i = 0; cover && !/[\p{L}\p{N}]/u.test(cover.text.replace(/^a (?:picture|button without a name)$/gm, "")) && cover.choices.length === 0 && i < (cover.isVeil ? 3 : 8); i++) {
      await page.waitForTimeout(500);
      cover = await readCover(at, findCover);
    }
    if (!cover) {
      failed = await tryIt(1_500);
      continue;
    }
    const known = isKnownCover(cover, covers);
    if (!known && !cover.isVeil) throw askAboutCover(cover);
    if (known?.press) {
      if (answered.has(cover.is)) throw new Error(`The box over the page stays although "${known.press}" was pressed on it.`);
      const button = cover.find(known.press);
      if (!button) throw askAboutCover(cover, ` It was answered with "${known.press}" before, and that is not there now.`);
      const refused = await beforeCover?.(button);
      if (refused) throw new Error(refused);
      answered.add(cover.is);
      await button.click({ timeout: 4_000, noWaitAfter: true }).catch((err: unknown) => {
        if (!hasPressed(err)) throw err;
      });
      // It is pressed once. Some boxes close only when the site has answered.
      for (const until = Date.now() + 12_000; (failed = await tryIt(700)) && Date.now() < until; ) {
        const now = await readCover(at, findCover);
        if (now && now.is !== cover.is && !now.isVeil) break;
      }
      continue;
    }
    // Nothing to answer, or somebody said to go on as it is.
    await noteChoice(at);
    await onPress?.();
    await at.evaluate((el) => (el as HTMLElement).click());
    return;
  }
  if (failed) throw failed;
  await noteChoice(at);
  await onPress?.();
  await at.click({ noWaitAfter: true, timeout: timeoutMs / 2 }).catch((err: unknown) => {
    if (!hasPressed(err)) throw err;
  });
}

/** Presses a key once in a field, without waiting for what the site does then. */
export async function pressKey(page: Page, at: Locator, key: string): Promise<void> {
  await at.focus({ timeout: 4_000 });
  await noteChoice(at);
  await page.keyboard.press(key);
}
