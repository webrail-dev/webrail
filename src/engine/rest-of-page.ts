import type { JSHandle } from "playwright";
import { markOf, sameLine } from "../compiler/judging.js";
import type { Blueprint } from "../schema/blueprint.js";

/**
 * Everything that a page says apart from what stands beside a button. For whom something is done can stand anywhere: in
 * the bar at the top, in the way back to the list, at the side, in the title, in a card of its own. The comparison of what
 * stands beside a button leaves all of that out, because it changes for other reasons as well, so it is kept apart and
 * asked about apart.
 *
 * Each line is kept with its slot, the place in the page where it stands. A clock that changes says nothing about the name
 * beside it, so an answer lets go of the slots that were shown and of no other. What a page only draws, on a canvas, or
 * says by a colour alone, cannot be read.
 */
export type Kind = "words" | "drawn" | "tick" | "picture" | "frame";
type Said = [slot: string, kind: Kind, line: string];
interface HowToRead {
  at: number;
  /** All with the same name, by their number. */
  same: number[];
  typed: string;
  /** On what the action itself has chosen. */
  chosen: string;
  /** Under this name the page keeps what stands beside the button and was compared already. */
  beside: string;
  guard?: { mark: string; held: string; /** What has to stand there still when the press arrives. */ stood: string[] };
}

/**
 * Runs in the page: each line with its slot, in the order in which it stands there. With `guard` the button is watched
 * from this moment on: when the press arrives and something that stood there is gone, the press does not reach the page.
 */
export function readPage(all: Element[], { at, same, typed, chosen, beside, guard }: HowToRead): Said[] {
  const given = all[at]!;
  const lines: Said[] = [];
  const MOST = 5_000;
  let beyond = 0;
  let sum = 2166136261;
  const count = (text: string, from = 2166136261) => {
    let is = from;
    for (let i = 0; i < text.length; i++) is = Math.imul(is ^ text.charCodeAt(i), 16777619) >>> 0;
    return is;
  };
  const clean = (text: unknown) => String(text ?? "").replace(/\s+/g, " ").trim();
  const add = (slot: string, kind: Kind, text: unknown) => {
    const words = clean(text);
    if (!words) return;
    // A picture can be written into its own address. All of it counts, and only the beginning is kept.
    const line = words.length > 2_000 ? `${words.slice(0, 300)} … ${count(words)}` : words;
    if (lines.length < MOST) lines.push([slot, kind, line]);
    else [beyond, sum] = [beyond + 1, count(line, sum)];
  };
  const above = (e: Element) => e.parentElement ?? ((e.getRootNode() as ShadowRoot).host as Element | undefined) ?? null;
  const holds = (a: Element, b: Element) => {
    for (let e: Element | null = b; e; e = above(e)) if (e === a) return true;
    return false;
  };
  const known = (window as unknown as Record<string, { nodes: Set<Node>; options: Set<Element> } | undefined>)[beside];
  // A box that lies over the button is asked about by itself, with all that it says, before anything under it is pressed.
  // Which one that is shows only where the button will be when it is pressed.
  const isInView = () => {
    const place = given.getBoundingClientRect();
    const [x, y] = [place.left + place.width / 2, place.top + place.height / 2];
    return { x, y, is: x >= 0 && y >= 0 && x < innerWidth && y < innerHeight };
  };
  if (!isInView().is) given.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
  const over = (() => {
    const { x, y, is } = isInView();
    const top = is ? given.ownerDocument.elementFromPoint(x, y) : null;
    if (!top || holds(given, top) || holds(top, given)) return null;
    let laid: Element | null = null;
    for (let e: Element | null = top; e && e !== document.body && !holds(e, given); e = above(e)) if (e.matches("[role=dialog], [role=alertdialog], [aria-modal=true], dialog") || getComputedStyle(e).position === "fixed") laid = e;
    return laid;
  })();
  // Another entry with a button of this name can be about somebody else, as in a list, or be a card of the same person. By
  // looking nobody can tell. All of them are one slot, so that in a list anything new may stand after one yes.
  const entries = new Set<Element>();
  for (const i of same) {
    if (i === at) continue;
    let other = all[i]!;
    while (other.parentElement && !other.parentElement.contains(given)) other = other.parentElement;
    if (other !== all[i]) entries.add(other);
  }
  // The buttons of the other entries say only what this one says too. How many there are is no news about anybody.
  const alike = new Set(same.filter((i) => i !== at).map((i) => all[i]!).filter((e) => clean(e.textContent) === clean(given.textContent)));
  const numbers = new Map<string, number>();
  const next = (kind: string) => {
    numbers.set(kind, (numbers.get(kind) ?? -1) + 1);
    return `${kind}${numbers.get(kind)}`;
  };
  const isTicked = (e: Element) => (e.matches("input[type=checkbox], input[type=radio]") ? (e as HTMLInputElement).checked : e.matches("[aria-checked=true], [aria-pressed=true], [aria-selected=true], [aria-current]:not([aria-current=false])"));
  const addressOf = (address: string | null | undefined) => (address && !address.startsWith("blob:") ? address : "");
  const visit = (node: Node, slot: string): void => {
    if (node.nodeType === Node.TEXT_NODE) return known?.nodes.has(node) ? undefined : add(slot, "words", node.nodeValue);
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    const e = node as HTMLElement;
    // What the button itself says is compared with what stands beside it.
    if (e === given || e === over || (alike.has(e) && !isTicked(e)) || known?.options.has(e) || e.matches("script, style, noscript, template")) return;
    const view = e.ownerDocument.defaultView ?? window;
    const style = view.getComputedStyle(e);
    if (style.display === "none") return;
    const isEntry = entries.has(e) || slot === "entry";
    const kind = isEntry ? "" : e.matches("aside, [role=complementary]") ? "aside" : e.matches("nav, [role=navigation]") ? "nav" : e.matches("footer, [role=contentinfo]") ? "foot" : e.matches("header, [role=banner]") ? "head" : style.position === "fixed" ? "bar" : "";
    const own = isEntry ? "entry" : kind ? next(kind) : slot;
    const isShown = style.display === "contents" || e.checkVisibility({ opacityProperty: true, visibilityProperty: true });
    const addressesIn = (css: string) => {
      for (const [, address] of css.matchAll(/url\("([^"]+)"\)/g)) add(own, "picture", addressOf(address));
    };
    if (isShown) {
      const isBeside = known?.nodes.has(e) === true;
      if (!isBeside) for (const name of ["alt", "aria-label", "title"]) add(own, "words", e.getAttribute(name));
      add(own, "words", e.getAttribute("placeholder"));
      const isOwn = e.hasAttribute(chosen);
      if (style.backgroundImage !== "none" && !isOwn) addressesIn(style.backgroundImage);
      if (e.tagName === "IMG") add(own, "picture", addressOf((e as unknown as HTMLImageElement).currentSrc || e.getAttribute("src")));
      else if (e.matches("image, use")) add(own, "picture", addressOf(e.getAttribute("href") ?? e.getAttribute("xlink:href")));
      else if (e.matches("video[poster]")) add(own, "picture", addressOf(e.getAttribute("poster")));
      if (e.matches("input, textarea, select, progress, meter") && !e.hasAttribute(typed) && !isBeside) {
        const type = (e.getAttribute("type") ?? "").toLowerCase();
        if (e.tagName === "SELECT") add(own, "words", [...(e as unknown as HTMLSelectElement).selectedOptions].map((o) => o.text).join(" "));
        else if (!/^(?:password|hidden|file|checkbox|radio)$/.test(type)) add(own, "words", (e as HTMLInputElement).value);
      }
      // What the action has chosen is another one with other values. That something it has chosen is ticked is what counts.
      if (isTicked(e) && isOwn) add("chosen", "tick", "what this run has chosen");
      else if (isTicked(e)) add(own, "tick", e.getAttribute("aria-label") || [...((e as HTMLInputElement).labels ?? [])].map((l) => l.textContent).join(" ") || e.textContent || e.getAttribute("name") || "one without a name");
    }
    const drawn = (which: string) => {
      const { content } = view.getComputedStyle(e, which);
      if (!isShown || !content || content === "none" || content === "normal") return;
      addressesIn(content);
      // What a font draws for a sign is a picture without words.
      const words = content.replace(/url\("[^"]*"\)/g, "").replace(/^"|"$/g, "");
      if (/[\p{L}\p{N}]/u.test(words)) add(own, "drawn", words);
    };
    drawn("::before");
    if (e.matches("iframe, frame, object, embed")) {
      let inside: HTMLElement | null | undefined;
      try {
        inside = (e as unknown as HTMLIFrameElement).contentDocument?.body;
      } catch {
        inside = null;
      }
      const frame = isEntry ? own : next("frame");
      if (inside) visit(inside, frame);
      else if (isShown) add(frame, "frame", (e.getAttribute("src") ?? e.getAttribute("data") ?? "").split("#")[0]);
      return;
    }
    if (!e.matches("textarea, select, progress, meter")) {
      const seen = new Map<string, number>();
      const children = [...(e.shadowRoot?.childNodes ?? []), ...e.childNodes];
      const many = new Map<string, number>();
      for (const { nodeName } of children) many.set(nodeName, (many.get(nodeName) ?? 0) + 1);
      for (const child of children) {
        const tag = child.nodeName;
        const number = seen.get(tag) ?? 0;
        seen.set(tag, number + 1);
        // In a list, and in a row of boxes that is as good as one, the next entry belongs to the same slot as the others.
        visit(child, own === "entry" ? own : child.nodeType === Node.ELEMENT_NODE ? `${own}>${tag}${/^(?:LI|TR|DT|DD|OPTION)$/.test(tag) || many.get(tag)! >= 4 ? "" : number}` : own);
      }
    }
    drawn("::after");
  };
  add("title", "words", document.title);
  visit(document.body, "main");
  // A box that is ticked already is unticked by the press.
  const pressed = given.tagName === "LABEL" ? ((given as HTMLLabelElement).control ?? given) : given;
  if (isTicked(pressed)) add("pressed", "tick", "the one that is pressed");
  if (beyond > 0) lines.push(["beyond", "words", `${beyond} more, ${sum}`]);

  if (guard) {
    const live = window as unknown as Record<string, string>;
    const kinds = ["pointerdown", "mousedown", "pointerup", "mouseup", "click", "keydown", "keypress"];
    let isHeld: boolean | undefined;
    const check = (event: Event): void => {
      if (live[guard.held] !== guard.mark || !event.composedPath().includes(given)) return;
      // The mouse makes things appear, and nothing go away. Looked at once, when the press begins.
      if (isHeld === undefined) {
        const now = new Set(readPage(all, { at, same, typed, chosen, beside }).map((said) => said.join("\n")));
        isHeld = guard.stood.some((said) => !now.has(said));
      }
      if (isHeld) {
        event.preventDefault();
        event.stopImmediatePropagation();
        given.setAttribute(guard.held, guard.mark);
      }
      if (event.type === "click" || event.type === "keypress") for (const kind of kinds) window.removeEventListener(kind, check, { capture: true });
    };
    for (const kind of kinds) window.addEventListener(kind, check, { capture: true });
  }
  return lines;
}

/** Marks are short, so that a name cannot be found by trying, and many fit: four letters for the slot, six for the line. */
const [SLOT, LINE] = [4, 6];
const MOST = 3_000;
const slotMark = (slot: string) => markOf(`slot ${slot}`).slice(0, SLOT);
/** Where a name is looked for first. */
const ORDER = ["title", "pressed", "bar", "head", "aside", "nav", "foot", "frame", "main", "entry", "chosen", "beyond"];
const rankOf = (slot: string) => ORDER.indexOf(slot.split(">")[0]!.replace(/\d+$/, ""));

interface Line {
  slot: string;
  /** Its slot and what it says. */
  mark: string;
  kind: Kind;
  line: string;
  raw: string;
}
export interface Rest {
  lines: Line[];
}
/** What is kept: the lines that have to stand there still, in their order, and the slots where anything new may stand. */
interface Kept {
  lines: string[];
  beyond: string;
  any: Set<string>;
}
const cut = (text: string, size: number) => Array.from({ length: Math.floor(text.length / size) }, (_, i) => text.slice(i * size, (i + 1) * size));
function read(mark: string | undefined): Kept {
  const [all = "", any = ""] = (mark ?? "").split("|");
  const [lines = "", beyond = ""] = all.split("+");
  return { lines: cut(lines, SLOT + LINE), beyond, any: new Set(cut(any, SLOT)) };
}
const write = (lines: string[], beyond: string, any: Iterable<string>) => `${lines.join("")}${beyond ? `+${beyond}` : ""}|${[...new Set(any)].sort().join("")}`;
/** Of a page that says very much only that something further down has changed is kept, and not what. */
const beyondOf = (now: Rest) => (now.lines.length > MOST ? markOf(now.lines.slice(MOST).map((one) => one.mark).join("")).slice(0, 8) : "");
const says = (mark: string) => mark.slice(SLOT);

/**
 * Which lines stand there still, compared in their order as two versions of a text are. What only moved, because one more
 * line stands above it, is nothing new.
 */
function match(kept: string[], now: string[]): { stays: Set<number>; from: Map<number, number> } {
  const [a, b] = [kept.map(says), now.map(says)];
  const [stays, from] = [new Set<number>(), new Map<number, number>()];
  const pair = (i: number, j: number) => (stays.add(j), from.set(i, j));
  let [start, endA, endB] = [0, a.length, b.length];
  while (start < endA && start < endB && a[start] === b[start]) pair(start, start++);
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) pair(--endA, --endB);
  const [n, m] = [endA - start, endB - start];
  if (n === 0 || m === 0) return { stays, from };
  if (n * m > 6_000_000) {
    // Too much for an exact comparison: each one is looked for after the one before.
    for (let i = start, j = start; i < endA; i++) {
      const at = b.indexOf(a[i]!, j);
      if (at >= 0 && at < endB) [j] = [at + 1, pair(i, at)];
    }
    return { stays, from };
  }
  const best = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) best[i]![j] = a[start + i] === b[start + j] ? best[i + 1]![j + 1]! + 1 : Math.max(best[i + 1]![j]!, best[i]![j + 1]!);
  for (let i = 0, j = 0; i < n && j < m; ) {
    if (a[start + i] === b[start + j]) pair(start + i++, start + j++);
    else if (best[i + 1]![j]! >= best[i]![j + 1]!) i++;
    else j++;
  }
  return { stays, from };
}

/** What was typed by the action can be shown again in a title or a preview, and it is another value each time. */
const withoutEntered = (line: string, entered: string[]) => entered.reduce((text, value) => (value.length >= 2 ? text.split(value).join("<@>") : text === value ? "<@>" : text), line);

/** The rest of the page around one of the controls. */
export async function restOf(list: JSHandle<Element[]>, how: HowToRead, typedWords: string[]): Promise<Rest | null> {
  const said = await list.evaluate(readPage, how).catch(() => null);
  if (!said) return null;
  const entered = [...new Set(typedWords.map((value) => value.replace(/\s+/g, " ").trim()).filter(Boolean))].sort((a, b) => b.length - a.length);
  return {
    lines: said.flatMap(([slot, kind, whole]) => {
      const line = withoutEntered(whole, entered);
      const is = kind === "words" || kind === "drawn" ? sameLine(line) : line;
      return is ? [{ slot, kind, line, raw: [slot, kind, whole].join("\n"), mark: `${slotMark(slot)}${markOf(`rest ${kind} ${is}`).slice(0, LINE)}` }] : [];
    }),
  };
}
/** The mark of a page as it is now. */
export const markOfRest = (now: Rest): string => write(now.lines.slice(0, MOST).map((one) => one.mark), beyondOf(now), []);

/** What is new, what is gone, and what stands there still. */
function compare(saved: string | undefined, now: Rest) {
  const kept = read(saved);
  const seen = now.lines.slice(0, MOST);
  const { stays, from } = match(kept.lines, seen.map((one) => one.mark));
  const gone = kept.lines.filter((_, i) => !from.has(i));
  // Where something that had to stay is gone, what stands there instead is shown, also when anything new may stand there.
  const emptied = new Set(gone.map((mark) => mark.slice(0, SLOT)));
  const isFree = (one: Line) => kept.any.has(one.mark.slice(0, SLOT)) && !emptied.has(one.mark.slice(0, SLOT));
  // A value that changes is exchanged where it stood. In a list that goes on, entries leave and nothing new stands in their
  // place, between the same neighbours.
  const left = new Map<string, number>();
  const count = (slot: string, place: number, by: number) => void left.set(`${place} ${slot}`, (left.get(`${place} ${slot}`) ?? 0) + by);
  kept.lines.reduce((place, mark, i) => (from.has(i) ? place + 1 : (count(mark.slice(0, SLOT), place, 1), place)), 0);
  seen.reduce((place, one, i) => (stays.has(i) ? place + 1 : (count(one.mark.slice(0, SLOT), place, -1), place)), 0);
  const goesOn = new Set([...left].filter(([, n]) => n > 0).map(([at]) => at.split(" ")[1]!));
  return {
    kept,
    /** Lists that were let go once and go on. Asked about at each entry that leaves, they would stop every run for days. */
    rolled: new Set([...goesOn].filter((slot) => kept.any.has(slot))),
    stays: seen.filter((_, i) => stays.has(i)),
    fresh: seen.filter((one, i) => !stays.has(i) && !isFree(one)),
    gone,
    isBeyondSame: kept.beyond === beyondOf(now),
  };
}
export function isSameRest(saved: string | undefined, now: Rest): boolean {
  if (saved === undefined) return false;
  const { fresh, gone, isBeyondSame } = compare(saved, now);
  return fresh.length === 0 && gone.length === 0 && isBeyondSame;
}
/** What has to stand there still when the press arrives. */
export const standsNow = (saved: string | undefined, now: Rest): string[] => (saved === undefined ? now.lines : compare(saved, now).stays).map((one) => one.raw);

/**
 * Whether everything that has to stand there stands in the page as the site sent it, so that looking at that alone is
 * enough. `holds` looks only at what can be seen of it.
 */
export function standsInPage(saved: string | undefined, now: Rest, holds: (pieces: string[]) => boolean, ticks: number): boolean {
  if (saved === undefined || now.lines.length > MOST) return false;
  const lines = compare(saved, now).stays.filter((one) => !one.line.includes("<@>"));
  if (lines.some((one) => one.slot === "beyond") || lines.filter((one) => one.kind === "tick" && one.slot !== "pressed" && one.slot !== "chosen").length > ticks) return false;
  const isAddress = (one: Line) => one.kind === "picture" || one.kind === "frame";
  const hasAddress = ({ line }: Line) => holds([line]) || (URL.canParse(line) && holds([`${new URL(line).pathname}${new URL(line).search}`]));
  return lines.every((one) => !isAddress(one) || hasAddress(one)) && holds(lines.filter((one) => one.kind === "words" || one.kind === "drawn").map((one) => one.line));
}

export interface NewRest {
  /** What is shown: what stands there now and did not when it was saved. */
  shown: string[];
  /** How many lines are not shown. */
  more: number;
  /** Said about those, in words of our own. */
  about: string[];
  /** What is kept when it is right while exactly this stands there. */
  mark: string;
  /** What is kept when such words may change: only the slots that were shown as changed are let go. */
  markIfAny: string;
}
/**
 * What to ask about. An answer counts for what was shown, so the smallest slots come first: what does not fit is then the
 * rest of one long list, which is said, or slots of their own, of which nothing is let go and which the next question shows.
 */
export function newInRest(saved: string | undefined, now: Rest, most: number): NewRest {
  const { kept, rolled, stays, fresh } = compare(saved, now);
  const bySlot = new Map<string, Line[]>();
  for (const one of fresh) bySlot.set(one.mark.slice(0, SLOT), [...(bySlot.get(one.mark.slice(0, SLOT)) ?? []), one]);
  const slots = [...bySlot].sort(([, a], [, b]) => (fresh.length > most ? a.length - b.length : 0) || rankOf(a[0]!.slot) - rankOf(b[0]!.slot));
  const told: Line[] = [];
  const about: string[] = [];
  let [cut, later] = [0, 0];
  for (const [, lines] of slots) {
    const room = most - told.length;
    if (room <= 0) later += lines.length;
    else if (lines.length <= room) told.push(...lines);
    else {
      // A number alone names nobody, so those are what is left out.
      told.push(...[...lines.filter((one) => /\p{L}/u.test(one.line)), ...lines.filter((one) => !/\p{L}/u.test(one.line))].slice(0, room));
      cut = lines.length - room;
    }
  }
  if (cut > 0) about.push(`(${cut} more new lines in the same list are not shown, and a yes counts for them too)`);
  if (later > 0) about.push(`(${later} more new lines elsewhere are not shown, and are asked about next)`);
  if (rolled.size > 0) about.push("(a list here has changed again: after a yes anything may stand in that list)");
  const sign = { words: "", drawn: "", tick: "☑ ", picture: "picture ", frame: "frame " };
  const shown = [...new Set(told.map((one) => `${sign[one.kind]}${one.line}`))];
  // Nothing was kept before, so what stands there now is what was looked at.
  if (saved === undefined) return { shown, more: cut + later, about: cut + later > 0 ? [`(${cut + later} more lines are not shown)`] : [], mark: markOfRest(now), markIfAny: markOfRest(now) };
  const keep = (these: Line[], any: Iterable<string>) => {
    const all = new Set(these);
    return write(now.lines.slice(0, MOST).filter((one) => all.has(one)).map((one) => one.mark), beyondOf(now), any);
  };
  return {
    shown,
    more: cut + later,
    about,
    mark: keep([...stays, ...told], kept.any),
    // What is still there stays required, also in a slot that it shares with what may change: "Customer: Anna" and
    // "Changed: 10:22" can be two entries of one list. A list that goes on is let go with the second yes, which says so.
    markIfAny: keep(stays.filter((one) => !rolled.has(one.mark.slice(0, SLOT))), [...kept.any, ...told.map((one) => one.mark.slice(0, SLOT))]),
  };
}

/** An action for others goes without these marks: a page says something else to everybody. It is asked about once there. */
export function withoutRest(bp: Blueprint): Blueprint {
  if (!bp.tier2_dom?.steps.some((step) => "control" in step && step.control?.rest !== undefined)) return bp;
  const steps = bp.tier2_dom.steps.map((step) => {
    if (!("control" in step) || step.control?.rest === undefined) return step;
    const { rest: _rest, ...control } = step.control;
    return { ...step, control } as typeof step;
  });
  return { ...bp, tier2_dom: { ...bp.tier2_dom, steps } };
}

/** Whether something that this action sends was saved without the rest of the page, as every version until 1.4.7 did. */
export const isWithoutRest = (bp: Pick<Blueprint, "tier2_dom">): boolean =>
  Boolean(bp.tier2_dom?.shows) && bp.tier2_dom!.steps.some((step) => (step.action === "click" || (step.action === "press" && !/^(?:Tab|Escape)$/.test(step.key))) && step.control?.rest === undefined);
