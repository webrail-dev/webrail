import type { Frame, JSHandle, Page } from "playwright";

/** Like `document.querySelectorAll`, but also looks inside open shadow roots, where many apps build their forms. */
function deepAll(selector: string): HTMLElement[] {
  const found: HTMLElement[] = [];
  const walk = (root: Document | ShadowRoot) => {
    found.push(...Array.from(root.querySelectorAll<HTMLElement>(selector)));
    for (const el of Array.from(root.querySelectorAll("*"))) if (el.shadowRoot) walk(el.shadowRoot);
  };
  walk(document);
  return found;
}

/** What somebody who sits before the page sees of a field or a button, and can do with it. Runs in the page. */
function asSeen() {
  const up = (el: Element): Element | null => el.assignedSlot ?? el.parentElement ?? (el.getRootNode() as ShadowRoot).host ?? null;

  /** Whether it can be seen, where the page stands now or after scrolling. Nobody scrolls to the left of a page or above it. */
  const isShown = (el: HTMLElement): boolean => {
    let { left, right, top, bottom } = el.getBoundingClientRect();
    if (right - left <= 4 || bottom - top <= 4 || !el.checkVisibility({ visibilityProperty: true })) return false;
    let opacity = 1;
    for (let at: Element | null = el; at; at = up(at)) {
      const style = getComputedStyle(at);
      opacity *= Number(style.opacity);
      if (at === el || !/auto|scroll/.test(style.overflow)) continue;
      // What was scrolled out of a box can be scrolled into it again.
      const box = at.getBoundingClientRect();
      [left, right, top, bottom] = [Math.min(left, box.left), Math.max(right, box.right), Math.min(top, box.top), Math.max(bottom, box.bottom)];
    }
    const page = document.scrollingElement ?? document.documentElement;
    const isOnPage = right + page.scrollLeft > 0 && bottom + page.scrollTop > 0 && left + page.scrollLeft < page.scrollWidth && top + page.scrollTop < page.scrollHeight;
    return isOnPage && opacity > 0.05;
  };

  /** The largest box around a field with nothing else in it to fill in or to press. What lies in it belongs to the field. */
  const ownBox = (el: HTMLElement): HTMLElement => {
    let box = el;
    for (let at = el.parentElement; at && at.querySelectorAll("input:not([type=hidden]), select, textarea, button, a, iframe, [role=button]").length < 2; at = at.parentElement) box = at;
    return box;
  };

  const isUnderClick = (el: HTMLElement): boolean => {
    const box = el.getBoundingClientRect();
    const [x, y] = [box.left + box.width / 2, box.top + box.height / 2];
    let hit = document.elementFromPoint(x, y);
    while (hit?.shadowRoot) {
      const inner: Element | null = hit.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === hit) break;
      hit = inner;
    }
    return ownBox(el).contains(hit) || Array.from((el as HTMLInputElement).labels ?? []).some((label) => label.contains(hit));
  };

  /**
   * Whether a person can use it: they see it, and a click in its middle lands on it, on its label or on what is
   * drawn over it in its own box, such as a hint. Where the click leads is seen only after it. This scrolls to it,
   * so it is not for a page that somebody else is looking at.
   */
  const isReached = (el: HTMLElement): boolean => {
    if (!isShown(el)) return false;
    /** What is cut off without a scroll bar stays where it is. Only a script could move it. */
    const fixed: Array<[Element, "scrollLeft" | "scrollTop", number]> = [];
    for (let at = up(el); at; at = up(at)) {
      const { overflowX, overflowY } = getComputedStyle(at);
      const moves = at === document.body ? (document.scrollingElement ?? at) : at;
      if (overflowX === "hidden") fixed.push([moves, "scrollLeft", moves.scrollLeft]);
      if (overflowY === "hidden") fixed.push([moves, "scrollTop", moves.scrollTop]);
    }
    return (["nearest", "center"] as const).some((block) => {
      el.scrollIntoView({ block, inline: block, behavior: "instant" });
      for (const [at, side, was] of fixed) if (at[side] !== was) at.scrollTo({ [side === "scrollLeft" ? "left" : "top"]: was, behavior: "instant" });
      return isUnderClick(el);
    });
  };

  /** Whether what is typed into it cannot be read on the screen. */
  const isMasked = (el: HTMLElement): boolean => !/^(?:none|)$/.test(getComputedStyle(el).getPropertyValue("-webkit-text-security")) || (el as HTMLInputElement).type === "password";

  /** The fields that take a password. Where one is made for it, another masked one is for something else, such as a customer number. */
  const passwordsAmong = (fields: HTMLInputElement[]): HTMLInputElement[] => {
    const own = fields.filter((el) => el.type === "password");
    return own.length > 0 ? own : fields.filter(isMasked);
  };

  /** What stands beside a field to say what it is for. */
  const labelOf = (el: HTMLInputElement): string =>
    (el.getAttribute("aria-label") || el.labels?.[0]?.textContent || el.placeholder || "").replace(/\s+/g, " ").trim().slice(0, 100);

  /** What a button says, or its picture. The same when a person presses it and when it is looked for again. */
  const pressLabel = (el: HTMLElement): string => {
    const image = el.querySelector("img[alt], svg title, [aria-label], [title]");
    // What a <button> has as its value is not shown to anybody.
    const own = el.matches("input[type=checkbox]") ? (el as HTMLInputElement).labels?.[0]?.innerText : el.matches("input") ? (el as HTMLInputElement).value : "";
    return (own || el.innerText || el.getAttribute("aria-label") || el.title || image?.getAttribute("alt") || image?.getAttribute("aria-label") || image?.getAttribute("title") || image?.textContent || "")
      .replace(/\s+/g, " ").trim().slice(0, 80);
  };

  /** Whether it stands in a box that lies over the page: something of the page is under it. A part of an app that has a place of its own on the screen lies over nothing. */
  const isOver = (el: HTMLElement): boolean => {
    const [x, y] = [innerWidth / 2, innerHeight / 2];
    let box: Element | null = null;
    for (let at: Element | null = el; at && at !== document.body; at = up(at)) {
      if (at.matches("dialog[open], [role=dialog], [role=alertdialog], [aria-modal=true]")) return true;
      const r = at.getBoundingClientRect();
      if (/^(?:fixed|absolute)$/.test(getComputedStyle(at).position) && r.left < x && r.right > x && r.top < y && r.bottom > y) box = at;
    }
    if (box === null) return false;
    const over = box.getBoundingClientRect();
    const isUnder = (o: HTMLElement) => {
      const r = o.getBoundingClientRect();
      return r.left < over.right && r.right > over.left && r.top < over.bottom && r.bottom > over.top;
    };
    return Array.from(document.body.querySelectorAll<HTMLElement>("*")).some((o) => !box.contains(o) && !o.contains(box) && o.childElementCount === 0 && Boolean(o.innerText?.trim() || o.matches("input, button")) && isShown(o) && isUnder(o));
  };

  /**
   * The accounts that a page which asks only for a password names beside it: an address, or `name` standing by itself.
   * They can stand in its text or in a field. The smallest box around the password that names any counts, and none
   * beyond `last`, so that an address at the foot of the page does not.
   */
  const accountsBeside = (password: HTMLElement, name = "", last?: Element): string[] => {
    const wanted = name.trim().toLowerCase();
    const namedIn = (at: Node): string[] => {
      if (at instanceof HTMLInputElement) return /^(?:text|email|tel|hidden)$/.test(at.type) ? read(at.value) : [];
      if (at.nodeType === Node.TEXT_NODE) {
        const named = read(at.nodeValue ?? "");
        return named.length > 0 && at.parentElement && isShown(at.parentElement) ? named : [];
      }
      if (at instanceof Element && at.matches('a[href^="mailto:"]')) return [];
      return [...Array.from(at.childNodes), ...((at as Element).shadowRoot ? [(at as Element).shadowRoot!] : [])].flatMap(namedIn);
    };
    const read = (text: string) => {
      const said = text.trim().toLowerCase();
      return wanted && said === wanted ? [wanted] : (said.match(/[^\s@<>()"',;:]+@[^\s@<>()"',;:]+\.[^\s@<>()"',;:.]+/g) ?? []);
    };
    for (let at = up(password); at; at = up(at)) {
      const named = namedIn(at);
      if (named.length > 0) return [...new Set(named)];
      if (at === last) break;
    }
    return [];
  };

  return { isShown, isReached, isMasked, passwordsAmong, labelOf, pressLabel, isOver, accountsBeside };
}

/** The same as source, for scripts that are put into a page in another way. */
export const AS_SEEN = `(${asSeen.toString()})()`;
export type AsSeen = ReturnType<typeof asSeen>;

export type DeepAll = typeof deepAll & AsSeen;

const DEEP_ALL = `Object.assign(${deepAll.toString()}, ${AS_SEEN})`;

/** Runs `fn` in the page with `deepAll` as its first argument, which also brings what `asSeen` gives. `fn` must not use anything else from outside. */
export function runInPage<R>(target: Page | Frame, fn: (deepAll: DeepAll) => R): Promise<R>;
export function runInPage<R, A>(target: Page | Frame, fn: (deepAll: DeepAll, arg: A) => R, arg: A): Promise<R>;
export function runInPage<R, A>(target: Page | Frame, fn: (deepAll: DeepAll, arg: A) => R, arg?: A): Promise<R> {
  const args = arg === undefined ? "" : `, ${JSON.stringify(arg)}`;
  return target.evaluate(`(${fn.toString()})(${DEEP_ALL}${args})`) as Promise<R>;
}

/** The same, for an answer that holds elements of the page. */
export function findInPage<R, A>(target: Page | Frame, fn: (deepAll: DeepAll, arg: A) => R, arg: A): Promise<JSHandle<R>> {
  return target.evaluateHandle(`(${fn.toString()})(${DEEP_ALL}, ${JSON.stringify(arg)})`) as Promise<JSHandle<R>>;
}
