import type { Page } from "playwright";
import { loadPage } from "../engine/bounded-dom.js";
import { extractEmbeddedStateObjects, extractFromNextData, getByPath, type ExtractedItem } from "../engine/extractor.js";
import { normalizeDomain } from "../registry/store.js";
import { findKnownList, leavesOf, listsOf, printRecords, printValue, readFoundList, type FieldRules, type FoundList } from "./find-records.js";

/**
 * The list a person sees decides what an action returns. The page is read as it is drawn: which rows
 * stand below each other, what each is called and where it leads. Then the answers of the site are
 * searched for exactly these rows. An answer that does not hold them is not the list, however much its
 * data looks like one.
 */

export interface ScreenRow {
  title: string;
  url?: string;
  /** Other prominent words of the row, in case the page and its data call it differently. */
  also?: string[];
}

export interface ScreenList {
  rows: ScreenRow[];
  /** Rows on the page, also those that were not read. */
  total: number;
  /** What the page calls the list. */
  label: string;
  /** The page calls it what the action is called, or the name of the action says nothing about it. */
  isNamed: boolean;
  /** The page calls it by every word of the action. */
  isExact?: boolean;
}

const MIN_ROWS = 2;
const MAX_ROWS = 20;
const READ_MS = 9_000;
/** A page is searched once, when it is saved, and some are a megabyte. */
const LOOK_MS = 5_000;

/** Words of an action name that say what is done and not with what. */
const DOING = /^(?:get|list|search|find|read|show|fetch|view|browse|open|all|my|the|new|newest|latest|recent|top|for|of|in|by|and|pages?|results?|items?|entries)$/;

function nounsOf(intent: string): string[] {
  return intent
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((w) => w.length >= 3 && !DOING.test(w))
    .map((w) => w.replace(/(?:ies|y)$/, "").replace(/s$/, ""));
}

/** Runs in the page. Finds groups of elements that are drawn like the rows of a list and rates them. */
function collectLists({ nouns, maxRows, isSearch, onlyTerm = false }: { nouns: string[]; maxRows: number; isSearch: boolean; onlyTerm?: boolean }) {
  // What was searched for stands in the address, whatever its place there is called, and the page says it again: in its
  // search field, or, when the action is a search, in its title or its heading. It is read together with the lists,
  // because a moment later the page can be another one.
  const lower = (t: string | null | undefined) => (t ?? "").replace(/\s+/g, " ").trim().toLowerCase();
  const inField = Array.from(document.querySelectorAll("input")).slice(0, 60).filter((i) => /^(?:search|text)$/.test(i.type)).flatMap((i) => [lower(i.value), lower(i.getAttribute("value"))]);
  const above = isSearch ? [document.title, ...Array.from(document.querySelectorAll("h1")).slice(0, 5).map((h) => h.textContent)].map(lower) : [];
  const isWhole = (text: string, part: string) => ` ${text.replace(/[^\p{L}\p{N}]+/gu, " ")} `.includes(` ${part.replace(/[^\p{L}\p{N}]+/gu, " ").trim()} `);
  const term = [...new URLSearchParams(location.search).values()]
    .map((v) => v.trim())
    .filter((v) => v.length >= 2 && v.length <= 80 && /\p{L}/u.test(v) && (inField.includes(lower(v)) || above.some((text) => isWhole(text, lower(v)))))
    .sort((a, b) => b.length - a.length)[0];
  const at = location.hostname;
  if (onlyTerm) return { at, term, lists: [] };
  /** Its words, to look for in the names of a list, without the ending of more than one. */
  const searched = (term ?? "").toLowerCase().split(/[^\p{L}\p{N}]+/u).filter((w) => w.length >= (/[a-z]/.test(w) ? 3 : 2)).map((w) => w.replace(/(?<=[a-z]{3})s$/, ""));
  const pageWidth = window.innerWidth || 1280;
  const drawn = (el: Element): DOMRect | null => {
    const r = el.getBoundingClientRect();
    if (r.width < 40 || r.height < 8 || r.right <= 0 || r.left >= pageWidth) return null;
    const s = getComputedStyle(el);
    return s.visibility === "hidden" || s.display === "none" || parseFloat(s.opacity || "1") === 0 ? null : r;
  };
  const tidy = (t: string | null | undefined) => (t ?? "").replace(/\s+/g, " ").trim();
  /** What a tab opens is content, also when the page puts it inside the row of tabs. */
  const inPlace = (el: Element, selector: string) => {
    const place = el.closest(selector);
    const panel = el.closest("[role=tabpanel]");
    return place !== null && !(panel !== null && panel !== place && place.contains(panel));
  };
  const here = location.href.replace(/#.*$/, "");
  const hrefOf = (e: Element | null | undefined) => {
    const href = (e as HTMLAnchorElement | null | undefined)?.href;
    // A link to the page itself opens something on it and leads nowhere.
    return typeof href === "string" && /^https?:/i.test(href) && href.replace(/#.*$/, "") !== here ? href : undefined;
  };
  /** Tabs and menus mark where the person is. */
  const isWayAround = (row: Element) =>
    row.matches("[aria-current]:not([aria-current=false])") ||
    row.querySelector("[aria-current]:not([aria-current=false])") !== null ||
    [row, ...Array.from(row.querySelectorAll("a[href]")).slice(0, 5)].some((a) => a.matches("a[href]") && !/^#/.test(a.getAttribute("href")!) && (a as HTMLAnchorElement).href === location.href);
  /** Words for programs that read a page aloud, such as "opens in a new tab". They take no room, so nobody sees them. */
  const isClipped = (e: Element): boolean => {
    const s = getComputedStyle(e);
    if (s.position !== "absolute" && s.position !== "fixed") return false;
    const r = e.getBoundingClientRect();
    return ((r.width <= 1.5 || r.height <= 1.5) && s.overflow !== "visible") || /^rect\((?:[01]px,? ?){4}\)$/.test(s.clip) || /^inset\((?:50|100)%/.test(s.clipPath);
  };
  const textOf = (e: Element): string => {
    const whole = tidy((e as HTMLElement).innerText ?? e.textContent);
    const clipped = Array.from(e.querySelectorAll("*")).slice(0, 40).filter(isClipped);
    if (clipped.length === 0) return whole;
    const walker = document.createTreeWalker(e, NodeFilter.SHOW_TEXT);
    let text = "";
    while (walker.nextNode()) if (!clipped.some((c) => c.contains(walker.currentNode))) text += walker.currentNode.nodeValue;
    return tidy(text) || whole;
  };
  const BLOCKS = "div,p,h1,h2,h3,h4,h5,h6,ul,ol,li,img,picture,section,article,table,br";
  type Name = { title: string; el: Element; rank: number };
  /** The words of a row, the most prominent first. */
  const namesOf = (row: Element): { names: Name[]; words: number } => {
    const names: Name[] = [];
    let words = 0;
    const walker = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
    const seen = new Set<Element>();
    for (let i = 0; i < 400 && walker.nextNode(); i++) {
      const el = walker.currentNode.parentElement;
      if (!el || /^(?:SCRIPT|STYLE|NOSCRIPT|TEMPLATE|OPTION|TITLE)$/i.test(el.tagName)) continue;
      const own = tidy(walker.currentNode.nodeValue);
      if (!own) continue;
      const link = el.closest("a[href]");
      const heading = el.closest("h1,h2,h3,h4,h5,h6,[role=heading]");
      // The whole of a name that is written in several pieces, such as one with a marked search word.
      // A link around a whole card is no name, and a heading can hold more than the name.
      const isLine = (e: Element | null): e is Element => e !== null && e !== row && row.contains(e) && !e.querySelector(BLOCKS);
      const inHeading = isLine(heading) ? heading : null;
      const isMost = !inHeading || tidy(link?.textContent).length * 2 >= tidy(inHeading.textContent).length;
      const holder: Element = isLine(link) && isMost ? link : (inHeading ?? el);
      if (seen.has(holder)) continue;
      seen.add(holder);
      const box = holder.getBoundingClientRect();
      if (box.width < 2 || box.height < 2) continue;
      const text = isClipped(holder) ? "" : textOf(holder);
      if (!text) continue;
      words += text.length;
      if (text.length < 2 || text.length > 300 || !/\p{L}/u.test(text)) continue;
      const s = getComputedStyle(el);
      const rank =
        parseFloat(s.fontSize || "14") +
        (parseInt(s.fontWeight || "400", 10) >= 600 ? 3 : 0) +
        (heading ? 4 : 0) +
        (link ? 3 : 0) +
        Math.min(text.length, 40) / 10 -
        (el.closest("button,[role=button],label,summary") ? 6 : 0) -
        (el.closest("pre,code") ? 5 : 0);
      names.push({ title: text, el: holder, rank });
    }
    return { names: names.sort((a, b) => b.rank - a.rank), words };
  };
  /** What a row is called, and where it leads. A date or an owner that many rows share is not the name. */
  const nameOf = (row: Element, names: Name[], isShared: (title: string) => boolean) => {
    let best = names.find((n) => !isShared(n.title)) ?? names[0];
    if (!best) return null;
    // Of two names that stand out alike, the one that leads deeper is the entry and the other its owner.
    const owner = hrefOf(best.el.closest("a[href]"));
    const inner = owner && names.find((n) => n.rank >= best!.rank - 4 && hrefOf(n.el.closest("a[href]"))?.startsWith(`${owner.replace(/\/+$/, "")}/`));
    if (inner) best = inner;
    const links = new Set(Array.from(row.querySelectorAll("a[href]"), (a) => hrefOf(a)).filter(Boolean));
    const url = hrefOf(best.el.closest("a[href]")) ?? hrefOf(best.el.querySelector("a[href]"));
    const near = !url && links.size === 1 ? [...links][0] : undefined;
    // The page can hide or add words that its source has.
    const also = [tidy(best.el.textContent), ...names.slice(0, 4).map((n) => n.title)].filter((t, i, all) => t !== best!.title && t.length <= 300 && all.indexOf(t) === i);
    return { title: best.title, ...(also.length > 0 ? { also } : {}), ...(url ? { url } : {}), ...(near ? { near } : {}) };
  };
  /** What a row is built of, to tell rows of one list from the parts of a page. */
  const buildOf = (row: Element) => {
    const out = new Set<string>();
    const all = row.querySelectorAll("*");
    for (let i = 0; i < all.length && i < 80; i++) {
      const e = all[i]!;
      out.add(`${e.parentElement === row ? "" : (e.parentElement?.tagName ?? "")}>${e.tagName}`);
      if (e.parentElement === row || e.parentElement?.parentElement === row) out.add(`${e.tagName}.${e.classList[0] ?? ""}`);
    }
    return out;
  };
  /** Parts of a page with a purpose of their own. What stands before one of them is the name of something else. */
  const OWN_PART = "nav,footer,header,aside,dialog,[role=navigation],[role=contentinfo],[role=banner],[role=complementary],[role=dialog],[role=alertdialog],[aria-modal=true]";
  /** Laid over the page, such as a word about cookies: a dialog, or a strip that stays where it is and is no whole page. */
  const isLaidOver = (el: Element): boolean => {
    for (let e: Element | null = el; e && e !== document.body; e = e.parentElement) {
      if (e.matches("dialog,[role=dialog],[role=alertdialog],[aria-modal=true]")) return true;
      const r = e.getBoundingClientRect();
      if (r.width * r.height < pageWidth * (window.innerHeight || 800) * 0.5 && getComputedStyle(e).position === "fixed") return true;
    }
    return false;
  };
  /** What stands over the list, or nothing when only the page has a name. */
  const labelOf = (box: Element): string => {
    for (let e: Element | null = box, up = 0; e && up < 5; e = e.parentElement, up++) {
      const own = tidy(e.getAttribute("aria-label"));
      if (own) return own.slice(0, 120);
      const by = e.getAttribute("aria-labelledby");
      const named = by ? document.getElementById(by.split(/\s+/)[0]!) : null;
      if (named) return tidy(named.textContent).slice(0, 120);
      if (e.matches(OWN_PART)) return "";
      for (let p = e.previousElementSibling, n = 0; p && n < 3; p = p.previousElementSibling, n++) {
        // The part before it can be the line before, and what stands there is the name of an entry.
        if (p.tagName === e.tagName && p.className && p.className === e.className) continue;
        const h = p.matches("h1,h2,h3,h4,h5,[role=heading]") ? p : p.querySelector("h1,h2,h3,h4,h5,[role=heading]");
        if (h && tidy(h.textContent)) return tidy(h.textContent).slice(0, 120);
      }
    }
    return "";
  };
  /** What stands below the main part of a page is its foot, whatever the page calls it. */
  // Some pages call a strip above the content their main part. Then most of the words stand elsewhere.
  const wordsIn = (e: Element | null) => tidy((e as HTMLElement | null)?.innerText).length;
  const mainPart = Array.from(document.querySelectorAll("main,[role=main]"))
    .filter((m) => wordsIn(m) >= wordsIn(document.body) * 0.25)
    .map((m) => m.getBoundingClientRect())
    .find((r) => r.height >= 200 && r.width >= pageWidth * 0.3);
  const isFoot = (box: Element) =>
    inPlace(box, "footer,[role=contentinfo]") || (mainPart !== undefined && !inPlace(box, "main,[role=main]") && box.getBoundingClientRect().top >= mainPart.bottom - 1);
  const pageName = tidy(document.querySelector("h1")?.textContent ?? document.title).slice(0, 120);

  const likenessOf = (a: Set<string>, b: Set<string>) => {
    if (a.size + b.size === 0) return 1;
    let both = 0;
    for (const x of a) if (b.has(x)) both++;
    return (2 * both) / (a.size + b.size);
  };

  const lists: Array<{ rows: Array<{ title: string; url?: string; also?: string[] }>; total: number; label: string; isAsked?: boolean; score: number; box: Element; parts: Element[] }> = [];
  const parents = document.body ? [document.body, ...Array.from(document.body.querySelectorAll("*")).slice(0, 25_000)] : [];
  for (const box of parents) {
    if (box.childElementCount < 2 || /^(?:SELECT|SVG|DATALIST|HEAD|TR|P|PRE|CODE)$/i.test(box.tagName)) continue;
    const kinds = new Map<string, Element[]>();
    for (let i = 0; i < box.children.length && i < 400; i++) {
      const c = box.children[i]!;
      const kind = `${c.tagName}|${c.getAttribute("role") ?? ""}`;
      const same = kinds.get(kind);
      if (same) same.push(c);
      else kinds.set(kind, [c]);
    }
    for (const [kind, group] of kinds) {
      // Headings and paragraphs that follow each other are a text. A list of links can be set in paragraphs.
      if (group.length < 2 || /^H[1-6]\|/.test(kind) || (/^P\|/.test(kind) && !group[0]!.querySelector("a[href]"))) continue;
      const boxes = group.flatMap((el) => {
        const r = drawn(el);
        return r ? [{ el, r }] : [];
      });
      if (boxes.length < 2) continue;
      // Rows of two sorts can take turns, such as a story and the line with its points.
      const sorts: Array<{ build: Set<string>; rows: Array<{ el: Element; r: DOMRect; like: number }> }> = [];
      for (const { el, r } of boxes) {
        const build = buildOf(el);
        let home: (typeof sorts)[number] | undefined;
        let like = 1;
        for (const sort of sorts) {
          const l = likenessOf(sort.build, build);
          if (l >= 0.5 && (!home || l > like)) (home = sort), (like = l);
        }
        if (home) home.rows.push({ el, r, like });
        else if (sorts.length < 6) sorts.push({ build, rows: [{ el, r, like: 1 }] });
      }
      for (const { rows: members } of sorts) {
        if (members.length < 2 || members.length < boxes.length * 0.2) continue;
        const read = members.slice(0, maxRows * 2);
        const worded = read.map(({ el, r }) => ({ el, r, ...namesOf(el) }));
        const rowsWith = new Map<string, number>();
        const placesOf = new Map<string, Set<string>>();
        for (const w of worded) for (const t of new Set(w.names.map((n) => n.title))) rowsWith.set(t, (rowsWith.get(t) ?? 0) + 1);
        for (const n of worded.flatMap((w) => w.names)) if (rowsWith.get(n.title)! > 1) placesOf.set(n.title, (placesOf.get(n.title) ?? new Set()).add(hrefOf(n.el.closest("a[href]")) ?? ""));
        // Two sellers can call their goods the same, and then each name leads to a place of its own. An owner leads to one.
        const isShared = (title: string) => {
          const many = rowsWith.get(title) ?? 1;
          return many > 1 && many > worded.length * 0.05 && !(many <= worded.length * 0.25 && (placesOf.get(title)?.size ?? 0) > 1);
        };
        const named = worded.flatMap(({ el, r, names, words }): Array<{ title: string; url?: string; near?: string; also?: string[]; words: number; el: Element; r: DOMRect }> => {
          const n = nameOf(el, names, isShared);
          return n ? [{ ...n, words, el, r }] : [];
        });
        // Places that somebody paid for look like entries on many pages.
        if (read.filter(({ el }) => el.matches("a[rel~=sponsored]") || el.querySelector("a[rel~=sponsored]") !== null).length > read.length / 2) continue;
        // An empty row between the others is no row, but most of a list has names, and different ones.
        if (named.length < 2 || named.length < read.length * 0.5) continue;
        // A menu marks one place. Questions that all carry the tag of this page are no menu.
        const marked = named.slice(0, 12).filter((n) => isWayAround(n.el)).length;
        if (marked > 0 && marked <= Math.max(1, named.length * 0.2)) continue;
        // The one link beside a name belongs to the entry when all rows have it, else it is something else.
        if (named.filter((n) => n.url ?? n.near).length >= named.length * 0.9) for (const n of named) n.url ??= n.near;
        if (new Set(named.map((n) => n.title.toLowerCase())).size < named.length * 0.7) continue;
        // The parts of a layout and the heads of a table stand side by side or differ in size; rows do not.
        const heights = named.map((n) => n.r.height).sort((a, b) => a - b);
        const usual = heights[heights.length >> 1]!;
        if (named.filter((n) => n.r.height <= usual * 3 && n.r.height >= usual / 3).length < named.length * 0.7) continue;
        const isStrip = named.every((n) => Math.abs(n.r.top - named[0]!.r.top) < 4);
        if (isStrip && !named.some((n) => n.url)) continue;
        if (named.length === 2 && heights[1]! > heights[0]! * 1.5) continue;
        const likeness = members.slice(1).reduce((sum, m) => sum + m.like, 0) / (members.length - 1);
        if (members.length === 2 && likeness < 0.8) continue;
        const area = named.reduce((sum, n) => sum + n.r.width * Math.min(n.r.height, 400), 0) * (members.length / read.length);
        const ownLabel = labelOf(box);
        const label = ownLabel || pageName;
        const place =
          inPlace(box, "nav,[role=navigation],[role=menu],[role=menubar],[role=tablist],[role=toolbar],[role=listbox]") ? 0.15
          : inPlace(box, "footer,[role=contentinfo],header,[role=banner],aside,[role=complementary]") ? 0.3
          : 1;
        // A menu or the foot of a page is a list only when that is what was asked for.
        const isAsked = nouns.some((n) => ownLabel.toLowerCase().includes(n));
        const isLegal = named.filter((n) => /^(?:terms (?:of|and|&)\b.{0,30}|(?:.{0,20} )?privacy (?:policy|rights|notice|choices)\b.*|cookie (?:policy|settings|preferences)|do not sell\b.*|imprint|impressum|\uC774\uC6A9\uC57D\uAD00|\uAC1C\uC778\uC815\uBCF4.{0,12})$/i.test(n.title)).length >= 2;
        // The heading of the whole page can stand right before them.
        if (isLegal && !nouns.some((n) => /^(?:links?|legal|polic|terms|privacy|foot|menu|nav)/.test(n))) continue;
        if ((place === 0.15 || isFoot(box)) && !isAsked) continue;
        if (members.length < 5 && !isAsked && isLaidOver(box)) continue;
        const about = `${label} ${named.slice(0, 5).map((n) => { try { return n.url ? new URL(n.url).pathname : ""; } catch { return ""; } }).join(" ")}`.toLowerCase();
        const share = nouns.length > 0 ? nouns.filter((n) => about.includes(n)).length / nouns.length : 0;
        // A list that is called by every word of the action is the one that was asked for.
        const isExact = nouns.length > 1 && nouns.every((n) => ownLabel.toLowerCase().includes(n));
        const fits = isExact ? 3 : share > 0 ? 1.2 + 0.4 * share : 1;
        const linked = named.filter((n) => n.url).length / named.length;
        const words = named.reduce((sum, n) => sum + Math.min(n.words, 400), 0) / named.length;
        // An advertisement can be the longer list while the results are still being drawn. A list of other searches says little.
        const isFound = words >= 30 && named.filter((n) => searched.some((w) => n.title.toLowerCase().includes(w))).length >= named.length * 0.5;
        const score = Math.sqrt(area) * Math.pow(likeness, 2) * (1 + Math.log2(members.length)) * (1 + linked) * Math.min(1, words / 15) * place * fits * (isFound ? 2.5 : 1);
        lists.push({
          rows: named.slice(0, maxRows).map(({ title, url, also }) => ({ title, ...(url ? { url } : {}), ...(also ? { also } : {}) })),
          total: members.length,
          label,
          isAsked,
          score,
          box,
          parts: named.map((n) => n.el),
        });
      }
    }
  }
  // Many shops set their products in lines of three or four, each line a part of its own. Together they are one list.
  const lines = new Map<string, typeof lists>();
  for (const list of lists) {
    if (list.total > 6 || list.rows.filter((r) => r.url).length < list.rows.length) continue;
    const kind = `${list.label}|${list.box.tagName}|${list.box.getAttribute("class") ?? ""}|${list.parts[0]?.tagName}`;
    lines.set(kind, [...(lines.get(kind) ?? []), list]);
  }
  for (const all of lines.values()) {
    const own = all.filter((l) => !all.some((other) => other !== l && other.box.contains(l.box)));
    const boxes = own.map((l) => l.box.getBoundingClientRect());
    // One below the other and as wide, or they are something else that looks alike.
    if (own.length < 2 || boxes.some((r) => Math.abs(r.width - boxes[0]!.width) > 8 || Math.abs(r.left - boxes[0]!.left) > 8)) continue;
    // Entries that all lead to one place are what a page puts there while it has nothing to show.
    const entries = own.flatMap((l) => l.rows);
    const rows = entries.filter((r, i) => entries.findIndex((other) => other.title === r.title) === i && entries.filter((other) => other.url === r.url && other.title !== r.title).length === 0);
    if (rows.length < 5) continue;
    const best = own.reduce((a, b) => (b.score > a.score ? b : a));
    const total = own.reduce((sum, l) => sum + l.total, 0);
    let around: Element = own[0]!.box;
    while (around.parentElement && !own.every((l) => around.contains(l.box))) around = around.parentElement;
    // The lines themselves look like the rows of a list as well, each with the name of its first entry.
    const asRows = lists.filter((l) => l.parts.length <= own.length && l.parts.every((part) => own.some((line) => part === line.box || part.contains(line.box))));
    lists.push({ ...best, rows: rows.slice(0, maxRows), total, box: around, parts: own.flatMap((l) => l.parts), score: Math.max(best.score * Math.sqrt(own.length) * ((1 + Math.log2(total)) / (1 + Math.log2(best.total))), ...asRows.map((l) => l.score + 1)) });
  }
  // Two or three big parts with a list in each, such as the tables of two leagues: the entries are inside. They lead
  // somewhere and the parts do not, unlike the plans of a price page and what is in them.
  for (const outer of lists.filter((l) => l.total <= 3 && !l.rows.some((r) => r.url))) {
    for (const inner of lists) {
      if (inner.total < 5 || inner.rows.filter((r) => r.url).length < inner.rows.length * 0.8 || !outer.parts.some((part) => part.contains(inner.box))) continue;
      inner.score = Math.max(inner.score, outer.score + 1);
      inner.label = outer.label;
    }
  }
  // The headings of a page look like a list as well. Under one of them stands the list that is called what was asked for.
  for (const inner of lists) {
    if (!inner.isAsked || inner.total < 5 || inner.rows.filter((r) => r.url).length < inner.rows.length * 0.8) continue;
    for (const outer of lists) if (!outer.isAsked && outer.parts.some((part) => part.contains(inner.box))) inner.score = Math.max(inner.score, outer.score + 1);
  }
  return { at, term, lists: lists.sort((a, b) => b.score - a.score).slice(0, 4).map(({ rows, total, label, score }) => ({ rows, total, label, score })) };
}

const isSearchIntent = (intent: string) => /(?:^|[^a-z])(?:search|find|look_?up)/i.test(intent);

/** By the time a page answers, it can be one of another site. What stands there has nothing to do with this one. */
const isAt = (found: { at?: string } | undefined, site?: string) => !site || !found?.at || normalizeDomain(found.at) === normalizeDomain(site);

/** What was searched for on this page, when the page says it itself. With `site`, only while the page is still there. */
export async function searchedOn(page: Page, intent: string, site?: string): Promise<string | undefined> {
  if (!page || typeof page.evaluate !== "function" || (typeof page.isClosed === "function" && page.isClosed())) return undefined;
  const found = await page.evaluate(collectLists, { nouns: [], maxRows: 0, isSearch: isSearchIntent(intent), onlyTerm: true }).catch(() => undefined);
  return isAt(found, site) ? found?.term : undefined;
}

/** The lists a page shows now, the main one first. Null when the page cannot be asked, or is no longer on `site`. */
export async function readScreenLists(page: Page, intent: string, site?: string): Promise<ScreenList[] | null> {
  if (!page || typeof page.evaluate !== "function" || (typeof page.isClosed === "function" && page.isClosed())) return null;
  let timer: NodeJS.Timeout | undefined;
  try {
    const asked = page.evaluate(collectLists, { nouns: nounsOf(intent), maxRows: MAX_ROWS, isSearch: isSearchIntent(intent) }).then((found) => (isAt(found, site) ? found?.lists : null));
    asked.catch(() => {});
    const lists = await Promise.race([
      asked,
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), READ_MS);
        timer.unref?.();
      }),
    ]);
    if (!Array.isArray(lists)) return null;
    const nouns = nounsOf(intent);
    return lists
      .filter((l) => Array.isArray(l?.rows) && l.rows.length >= MIN_ROWS)
      .map(({ rows, total, label }) => ({ rows, total, label, isNamed: nouns.length === 0 || nouns.some((n) => label.toLowerCase().includes(n)), isExact: nouns.length > 1 && nouns.every((n) => label.toLowerCase().includes(n)) }));
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Long pages draw their rows only when somebody comes to them. */
export async function lookThrough(page: Page): Promise<void> {
  if (!page || typeof page.evaluate !== "function") return;
  const walked = page
    .evaluate(async () => {
      const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
      const end = Math.min(document.documentElement.scrollHeight, window.innerHeight * 12);
      for (let y = 0; y < end; y += window.innerHeight * 0.8) {
        window.scrollTo(0, y);
        await pause(200);
      }
      window.scrollTo(0, 0);
      await pause(300);
    })
    .catch(() => {});
  await Promise.race([walked, new Promise((resolve) => setTimeout(resolve, 5_000).unref?.())]);
}

/** The words a page shows outside its menus and its foot. Null when it cannot be asked, or says nothing at all. */
export async function readPageWords(page: Page): Promise<string | null> {
  if (!page || typeof page.evaluate !== "function") return null;
  const text = await page
    .evaluate(() => {
      const around = "nav,[role=navigation],[role=menu],[role=menubar],footer,[role=contentinfo]";
      const words: string[] = [];
      const walker = document.createTreeWalker(document.body ?? document.documentElement, NodeFilter.SHOW_TEXT);
      for (let i = 0; i < 40_000 && walker.nextNode(); i++) {
        const el = walker.currentNode.parentElement;
        const text = (walker.currentNode.nodeValue ?? "").trim();
        if (!text || !el || el.closest(around) || /^(?:SCRIPT|STYLE|NOSCRIPT|TEMPLATE)$/i.test(el.tagName)) continue;
        if (el.getBoundingClientRect().height > 1) words.push(text);
      }
      return words.join(" ");
    })
    .catch(() => null);
  return typeof text === "string" && text.trim() ? tidyWords(text) : null;
}

const tidyWords = (text: string) => text.replace(/\s+/g, " ").trim().toLowerCase();

/** Whether the page says what the records are called. One entry alone is no list, but it stands there. */
export function areNamedIn(words: string, items: ExtractedItem[]): boolean {
  const names = items.slice(0, 10).map((i) => (typeof i.title === "string" ? tidyWords(i.title) : ""));
  return names.length > 0 && names.filter((n) => n.length > 1 && words.includes(n.slice(0, 80))).length * 2 >= names.length;
}

// ------------------------------------------------------------------------------ where the rows come from

/** How to read the rows of the screen out of one answer of the site. */
export interface ScreenRules {
  responseType: "json" | "html" | "nextdata";
  itemsPath?: string;
  itemSelector?: string;
  embeddedSource?: string;
  /** Set when some places of the list are empty: a run leaves those out. */
  dedupeBy?: "url";
  fields: FieldRules;
  items: ExtractedItem[];
}

/** An answer may start with a pinned entry or end in rows the screen does not show yet, but no more than that. */
const MIN_SHARE_ON_SCREEN = 0.6;

/** "Invoice 4 - $120" on the page is "Invoice 4" in the data. */
function startsRow(row: ScreenRow, value: unknown): boolean {
  if (typeof value !== "string" || value.trim().length < 4 || !/\p{L}/u.test(value)) return false;
  const said = row.title.toLowerCase();
  const name = value.trim().toLowerCase();
  return said.length > name.length && said.startsWith(name) && !/[\p{L}\p{N}]/u.test(said[name.length]!);
}

/**
 * Share of the first records that are rows of the screen, and of its rows that are among them. Every row
 * counts once, so the name of the site, which many rows can hold, is no list.
 */
function shareOnScreen(items: ExtractedItem[], rows: ScreenRow[], isRow: (item: ExtractedItem, row: ScreenRow) => boolean): number {
  const wanted = Math.min(rows.length, 10);
  const first = items.slice(0, wanted);
  if (first.length < Math.min(MIN_ROWS, rows.length)) return 0;
  const free = new Set(rows);
  let hits = 0;
  for (const item of first) {
    const row = [...free].find((r) => isRow(item, r));
    if (row) free.delete(row), hits++;
  }
  return Math.min(hits / first.length, hits / Math.ceil(wanted / 2));
}

const alike = (a: unknown, b: unknown) => a !== undefined && a !== null && b !== undefined && printValue(a) === printValue(b);

export function isOnScreen(items: ExtractedItem[], list: ScreenList): boolean {
  const isRow = (item: ExtractedItem, row: ScreenRow) =>
    alike(item.url, row.url) || [row.title, ...(row.also ?? [])].some((t) => alike(item.title, t)) || startsRow(row, item.title);
  return shareOnScreen(items, list.rows, isRow) >= MIN_SHARE_ON_SCREEN;
}

/** Rows read in the source, more than any page shows at once. */
const READ_ROWS = 500;

type Fit = (items: ExtractedItem[], list: ScreenList) => boolean;

/** Every row on the screen has a name, so a rule that finds none in one of the first rows reads them wrong. */
const areNamed = (items: ExtractedItem[]) => {
  const named = items.map((i) => i.title !== null && i.title !== undefined && i.title !== "");
  return items.length > 0 && named.slice(0, 10).every(Boolean) && named.filter(Boolean).length >= items.length * 0.8;
};

/** The records begin as the list on the screen does. */
const inOrder: Fit = (items, list) => areNamed(items) && isOnScreen(items, list);

/**
 * A page may put its rows in another order than its source, for example the newest first. Then all of them
 * are in there, and not much besides. Asked only when no answer has them in order, because one rule can also
 * catch several lists of a page at once.
 */
const inAnyOrder: Fit = (items, list) => {
  if (!areNamed(items)) return false;
  if (items.length > Math.max(60, list.total * 3)) return false;
  const names = new Set(items.flatMap((i) => [printValue(i.url), printValue(i.title)]).filter(Boolean));
  const rows = list.rows.slice(0, 10);
  return rows.length >= 5 && rows.filter((r) => names.has(printValue(r.url)) || names.has(printValue(r.title))).length >= rows.length * 0.8;
};

/** The same, and the records are called and linked as the rows are: not by the owner of each, nor all to one address. */
export function isSameAsScreen(items: ExtractedItem[], list: ScreenList): boolean {
  const isRow = (item: ExtractedItem, row: ScreenRow) =>
    alike(item.url, row.url) || ((alike(item.title, row.title) || startsRow(row, item.title)) && !(item.url && row.url));
  return shareOnScreen(items, list.rows, isRow) >= MIN_SHARE_ON_SCREEN;
}

/** How many of the first rows on the screen are among the records, called and linked as they are there. */
export const rowsFound = (items: ExtractedItem[], list: ScreenList): number =>
  list.rows.slice(0, 10).filter((row) => items.some((item) => (row.url && item.url ? alike(item.url, row.url) : alike(item.title, row.title)) && (alike(item.title, row.title) || startsRow(row, item.title)))).length;

/** Names from the data that stand inside the rows of the page, one for each row. */
function namesWithin(body: string, list: ScreenList): ExtractedItem[] {
  const rows = list.rows.slice(0, 10);
  let best: ExtractedItem[] = [];
  for (const { rows: records } of listsOf(JSON.parse(body))) {
    const values = new Map<string, string[]>();
    for (const record of records) {
      for (const { path, value } of leavesOf(record, 40)) if (typeof value === "string" && value.length <= 300) values.set(path, [...(values.get(path) ?? []), value]);
    }
    for (const of of values.values()) {
      const named = rows.flatMap((r) => {
        const title = of.find((v) => startsRow(r, v));
        return title ? [{ title }] : [];
      });
      if (named.length > best.length && new Set(named.map((n) => n.title)).size === named.length) best = named;
    }
  }
  return best.length >= Math.max(2, rows.length * MIN_SHARE_ON_SCREEN) ? best : [];
}

/** The rows as records to look for: by name and link, by link alone, then by the other words of each row. */
function* recordsOf(list: ScreenList): Generator<ExtractedItem[]> {
  const rows = list.rows.slice(0, 10);
  yield rows.map(({ title, url }): ExtractedItem => (url ? { title, url } : { title }));
  // Paid places between the entries lead elsewhere and are built differently, so the entries are also looked for alone.
  const placeOf = (r: ScreenRow) => {
    if (!r.url || !URL.canParse(r.url)) return "";
    const { host, pathname } = new URL(r.url);
    const parts = pathname.split("/").filter(Boolean);
    return parts.length > 1 ? `${host}/${parts[0]}` : host;
  };
  const places = new Map<string, ScreenRow[]>();
  for (const r of list.rows) if (placeOf(r)) places.set(placeOf(r), [...(places.get(placeOf(r)) ?? []), r]);
  const own = [...places.values()].sort((a, b) => b.length - a.length)[0] ?? [];
  if (own.length >= 5 && own.length < list.rows.length) yield own.slice(0, 10).map(({ title, url }) => ({ title, url: url! }));
  for (const at of [0, 1, 2, 3]) {
    const other = rows.flatMap((row) => (row.also?.[at] ? [{ row, title: row.also[at]! }] : []));
    if (other.length < Math.max(2, rows.length / 2) || !areNames(other)) continue;
    yield other.map(({ row: { url }, title }) => ({ title, ...(url ? { url } : {}) }));
  }
}

/**
 * Whether the other words of the rows can be their names. "3 hrs ago" and "5 hrs ago" differ only in their
 * numbers, and "Business" beside a headline says what sort of entry it is.
 */
function areNames(words: Array<{ row: ScreenRow; title: string }>): boolean {
  const kinds = new Set(words.map(({ title }) => title.toLowerCase().replace(/\p{N}+/gu, "#")));
  const long = words.filter(({ row, title }) => title.length * 2 >= Math.min(row.title.length, 60)).length;
  return kinds.size >= words.length * 0.7 && long >= words.length * 0.7;
}

/** The titles of the screen are in the answer. A rule that misses some of them is no reason to call the rows otherwise. */
const hasTitles = (items: ExtractedItem[], list: ScreenList): boolean => {
  const said = new Set(items.map((i) => printValue(i.title)).filter(Boolean));
  const rows = list.rows.slice(0, 10);
  return rows.filter((r) => said.has(printValue(r.title))).length >= Math.max(2, rows.length / 2);
};

/** Data often has only the number that ends a link: the part before it is the same for all rows. */
function linkFromPart(body: string, found: FoundList, list: ScreenList): FieldRules {
  if (found.fields.url || !found.fields.title?.path || !found.itemsPath) return {};
  const at = getByPath(JSON.parse(body), found.itemsPath);
  const titlePath = found.fields.title.path;
  const linkOf = new Map(list.rows.flatMap((r) => (r.url ? [[printValue(r.title), r.url] as const] : [])));
  const pairs = (Array.isArray(at) ? at : []).slice(0, 40).flatMap((row) => {
    const url = linkOf.get(printValue(getByPath(row, titlePath)));
    return url ? [{ url, leaves: leavesOf(row) }] : [];
  });
  if (pairs.length < 2) return {};
  for (const { path, value } of pairs[0]!.leaves) {
    const text = String(value);
    if (!/^[\w.~-]{1,120}$/.test(text) || !pairs[0]!.url.endsWith(`/${text}`)) continue;
    const before = pairs[0]!.url.slice(0, -text.length);
    const all = pairs.every(({ url, leaves }) => {
      const own = leaves.find((l) => l.path === path);
      return own !== undefined && url === `${before}${String(own.value)}`;
    });
    if (all) return { url: { path, transform: "url", urlPrefix: before, regexGroup: 1 } };
  }
  return {};
}

/**
 * The page can lead to the same entry by another address than its source. A row that holds one link and no
 * other, and not the link of its neighbours, still says where it leads.
 */
function onlyLink(body: string, itemSelector: string, pageUrl: string): FieldRules {
  const $ = loadPage(body);
  const rows = $(itemSelector).toArray().slice(0, 40);
  const links = rows.map((row) => new Set($(row).find("a[href]").addBack("a[href]").toArray().map((a) => $(a).attr("href")!.trim()).filter((h) => h && !/^(?:#|javascript:|mailto:|tel:)/i.test(h))));
  const own = links.flatMap((l) => (l.size === 1 && URL.canParse([...l][0]!, pageUrl) ? [[...l][0]!] : []));
  if (own.length < 2 || own.length < rows.length * 0.9 || links.some((l) => l.size > 1) || new Set(own).size < own.length * 0.9) return {};
  const self = rows.filter((row) => $(row).is("a[href]")).length;
  return { url: { selector: self === rows.length ? "@self" : "a[href]", attr: "href", transform: "url", regexGroup: 1 } };
}

function* recordsIn(body: string, list: ScreenList): Generator<ExtractedItem[]> {
  yield* recordsOf(list);
  const within = namesWithin(body, list);
  if (within.length > 0) yield within;
}

function inJson(body: string, list: ScreenList, pageUrl: string, fits: Fit): FoundList | null {
  for (const rows of recordsIn(body, list)) {
    const found = findKnownList({ body, contentType: "application/json", records: printRecords(rows), oldFields: {}, pageUrl, budgetMs: LOOK_MS });
    if (!found) continue;
    const full = { ...found, fields: { ...found.fields, ...linkFromPart(body, found, list) } };
    const items = readFoundList(full, body, pageUrl, READ_ROWS);
    if (fits(items, list)) return full;
    if (hasTitles(items, list)) return null;
  }
  return null;
}

/** Rules for the rows of the screen in one answer of the site, or nothing when they are not in it. */
/**
 * Some pages put empty samples of an entry before the real ones and never show them. They miss a mark that every entry
 * on the screen has, such as its place in the list.
 */
function withoutSamples(body: string, itemSelector: string, list: ScreenList): string {
  if (list.rows.length < 5 || itemSelector.includes(",")) return itemSelector;
  const $ = loadPage(body);
  const names = list.rows.map((row) => tidyWords(row.title));
  const nodes = $(itemSelector).toArray().slice(0, 40);
  const isShown = nodes.map((node) => {
    const words = tidyWords($(node).text());
    return names.some((name) => name.length > 3 && words.includes(name));
  });
  const first = isShown.indexOf(true);
  if (first < 1 || first > 5) return itemSelector;
  const marksOf = (node: (typeof nodes)[number]) => ("attribs" in node ? Object.keys(node.attribs).filter((name) => /^(?:id|data-[a-z][a-z-]{1,40})$/.test(name)) : []);
  const samples = new Set(nodes.slice(0, first).flatMap(marksOf));
  const shown = nodes.filter((_node, i) => isShown[i]).map(marksOf);
  const mark = shown[0]?.find((name) => !samples.has(name) && shown.every((marks) => marks.includes(name)));
  return mark ? `${itemSelector}[${mark}]` : itemSelector;
}

/**
 * A rule such as "main li" also fits the other lists of a page, and what is on offer beside it would pass for the
 * answer on a day when the list itself is missing. So it is bound to the place where the list stands: a class around
 * its entries, or on them, that nothing else on the page has.
 */
export function withinItsPlace(body: string, itemSelector: string, list: ScreenList): string {
  if (itemSelector.includes(",")) return itemSelector;
  const $ = loadPage(body);
  const names = new Set(list.rows.map((row) => tidyWords(row.title)).filter((name) => name.length > 3));
  const nodes = $(itemSelector).toArray().slice(0, READ_ROWS);
  type Node = (typeof nodes)[number];
  const isShown = (node: Node) => {
    const words = tidyWords($(node).text());
    return [...names].some((name) => words.includes(name));
  };
  const shown = nodes.filter(isShown);
  if (shown.length < 3) return itemSelector;
  const placeOf = (node: Node) => `${$(node).prop("tagName")}|${$(node).parent().prop("tagName")}.${$(node).parent().attr("class") ?? ""}`;
  // What is in the list can be on offer beside it as well. The place is where most of it stands.
  const perPlace = new Map<string, number>();
  for (const node of shown) perPlace.set(placeOf(node), (perPlace.get(placeOf(node)) ?? 0) + 1);
  const most = Math.max(...perPlace.values());
  const places = new Set([...perPlace].filter(([, n]) => n >= most * 0.5).map(([place]) => place));
  const inPlace = shown.filter((node) => places.has(placeOf(node)));
  const others = nodes.filter((node) => !places.has(placeOf(node)) && $(node).find("a[href]").length > 0);
  // One that names what it means is precise enough while nothing else fits it.
  if (others.length === 0 && /[.#[]/.test(itemSelector)) return itemSelector;
  const classesOf = (node: Node) => ($(node).attr("class") ?? "").split(/\s+/).filter((name) => /^[a-z][a-z0-9]*(?:[-_]{1,2}[a-z0-9]+)*$/i.test(name) && name.length >= 5 && name.length <= 60).slice(0, 40);
  const tag = itemSelector.split(/[\s>]+/).at(-1)!;
  const all = new Set(nodes.filter((node) => places.has(placeOf(node))));
  let tried = 0;
  for (let up = 0; up < 4; up++) {
    const around = inPlace.map((node) => (up === 0 ? node : $(node).parents().toArray()[up - 1])).filter((node) => node !== undefined);
    if (around.length < inPlace.length || around.some((node) => /^(?:body|html|main)$/i.test($(node).prop("tagName") ?? ""))) break;
    const common = classesOf(around[0]!).filter((name) => around.every((node) => $(node).hasClass(name)));
    for (const name of common) {
      // Pages exist with thousands of names.
      if (++tried > 20) return itemSelector;
      const bound = up === 0 ? `${tag}.${name}` : `.${name} ${tag}`;
      const found = $(bound).toArray();
      const isOnlyHere = $(`.${name}`).toArray().every((node) => all.has(node) || $(node).find(tag).toArray().some((inner) => all.has(inner)));
      if (isOnlyHere && found.length === all.size && found.every((node) => all.has(node))) return bound;
    }
  }
  return itemSelector;
}

/**
 * Menus and offers beside the list can be made of the same rows, and those have no name in the place where a row of the
 * list has it. When there are many of them, only the rows in the box of the list are meant.
 */
export function inItsBox(body: string, itemSelector: string, title: string | undefined, list: ScreenList): string {
  if (!title || title === "@self" || itemSelector.includes(",")) return itemSelector;
  const $ = loadPage(body);
  const rows = $(itemSelector).toArray().slice(0, READ_ROWS);
  type Node = (typeof rows)[number];
  const nameOf = (row: Node) => tidyWords($(row).find(title).first().text());
  if (rows.filter((row) => nameOf(row) !== "").length >= rows.length * 0.9) return itemSelector;
  const names = new Set(list.rows.map((row) => tidyWords(row.title)));
  const boxes = new Map<Node, Node[]>();
  for (const row of rows) {
    const box = $(row).parent().get(0) as Node | undefined;
    if (box) boxes.set(box, [...(boxes.get(box) ?? []), row]);
  }
  const shownIn = (inside: Node[]) => new Set(inside.map(nameOf).filter((name) => names.has(name))).size;
  const [box, inside] = [...boxes].sort((x, y) => shownIn(y[1]) - shownIn(x[1]))[0] ?? [];
  if (!box || !inside || shownIn(inside) < Math.min(3, names.size) || inside.filter((row) => nameOf(row) !== "").length < inside.length * 0.75) return itemSelector;
  const last = itemSelector.split(/[\s>]+/).at(-1)!;
  for (const name of ($(box).attr("class") ?? "").split(/\s+/).filter((one) => /^[a-z][\w-]{2,60}$/i.test(one)).slice(0, 20)) {
    const bound = `.${name} > ${last}`;
    if ($(`.${name}`).length === 1 && $(bound).length === inside.length) return bound;
  }
  const id = $(box).attr("id");
  return id && /^[a-z][\w-]{2,60}$/i.test(id) && $(`#${id} > ${last}`).length === inside.length ? `#${id} > ${last}` : itemSelector;
}

export function findOnScreen(answer: { body: string; json: boolean }, list: ScreenList, pageUrl: string): ScreenRules | null {
  return findFitting(answer, list, pageUrl, inOrder) ?? findFitting(answer, list, pageUrl, inAnyOrder);
}

function findFitting(answer: { body: string; json: boolean }, list: ScreenList, pageUrl: string, fits: Fit): ScreenRules | null {
  try {
    if (answer.json) {
      const found = inJson(answer.body, list, pageUrl, fits);
      return found && { responseType: "json", itemsPath: found.itemsPath!, fields: found.fields, items: readFoundList(found, answer.body, pageUrl, 20) };
    }
    let best: ScreenRules | null = null;
    for (const rows of recordsOf(list)) {
      const found = findKnownList({ body: answer.body, records: printRecords(rows), oldFields: {}, pageUrl, budgetMs: LOOK_MS });
      if (found?.itemSelector) found.itemSelector = withinItsPlace(answer.body, withoutSamples(answer.body, found.itemSelector, list), list);
      const read = found ? readFoundList(found, answer.body, pageUrl, READ_ROWS) : [];
      // Places that the page fills only when somebody comes to them have neither a name nor a link.
      const items = list.rows.every((r) => r.url) ? read.filter((i) => i.title || i.url) : read;
      const isPartlyDrawn = items.length < read.length;
      if (!found) continue;
      if (!fits(items, list)) {
        if (hasTitles(items, list)) break;
        continue;
      }
      const link = found.fields.url || !list.rows.some((r) => r.url) ? {} : onlyLink(answer.body, found.itemSelector!, pageUrl);
      const fields = { ...found.fields, ...link };
      best = {
        responseType: "html",
        itemSelector: found.itemSelector!,
        fields: { ...fields, text: { selector: "@self", transform: "trim", regexGroup: 1 } },
        items: link.url ? readFoundList({ ...found, fields }, answer.body, pageUrl, READ_ROWS).filter((i) => !isPartlyDrawn || i.title || i.url) : items,
        ...(isPartlyDrawn && fields.url ? { dedupeBy: "url" as const } : {}),
      };
      break;
    }
    if (best && (best.fields.url || !list.rows.some((r) => r.url))) return best;
    if (best && fits === inAnyOrder) return best;
    // Many pages carry their data as JSON and draw it only in the browser.
    const next = /<script[^>]{0,200}\bid=["']?__NEXT_DATA__["']?[^>]{0,200}>([\s\S]*?)<\/script>/i.exec(answer.body)?.[1];
    const carried = [
      ...(next ? [{ sourceId: "__NEXT_DATA__", json: next }] : []),
      ...extractEmbeddedStateObjects(answer.body).map(({ sourceId, data }) => ({ sourceId, json: JSON.stringify(data) })),
    ];
    for (const { sourceId, json } of carried) {
      const found = inJson(json, list, pageUrl, fits);
      if (!found) continue;
      const items = extractFromNextData(answer.body, found.itemsPath, found.fields, pageUrl, READ_ROWS, undefined, { embeddedSource: sourceId, isExactPath: true, allowAutoEnrich: false });
      if (fits(items, list)) return { responseType: "nextdata", embeddedSource: sourceId, itemsPath: found.itemsPath!, fields: found.fields, items };
    }
    return best;
  } catch {
    return null;
  }
}

/**
 * Whether a name asks for a list: "list_orders" and "search_jobs" do, "get_price" and "order_status" ask
 * for one thing. Undefined when the name does not say.
 */
export function asksForList(intent: string): boolean | undefined {
  const words = intent.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const last = words[words.length - 1] ?? "";
  if (/^(?:details?|profile|status|price|info|information|summary|overview|count|total|balance|page)$/.test(last)) return false;
  if (words.some((w) => /^(?:list|search|find|browse|feed|results|history|inbox|latest|newest|recent|trending)$/.test(w))) return true;
  if (/(?:[^su]|[aeio]u|ss?e|ie)s$/.test(last) && last.length > 3) return true;
  return /^(?:get|read|check|show|fetch|view|lookup)$/.test(words[0] ?? "") ? false : undefined;
}
