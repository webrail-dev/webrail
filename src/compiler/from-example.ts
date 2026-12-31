import { loadPage, type CheerioAnyNode } from "../engine/bounded-dom.js";
import { applyTransform, extractEmbeddedStateObjects, extractFromHtml, extractFromNextData, extractReadableElementText, getByPath, type ExtractedItem } from "../engine/extractor.js";
import { columnOver } from "../engine/table-columns.js";
import { isSafeCssSelector, isSafeRegex, type FieldExtractRule, type Tier1Http, isSensitiveSecretValue } from "../schema/blueprint.js";
import { isElement, leavesOf, listsOf, namesForAll, namesInside, objectsOf, readFoundList, type FieldRules, type FoundList } from "./find-records.js";

/**
 * Somebody has done it once: they gave something, such as a word or a page, and read an answer. What they gave and what
 * they read is all that is needed to do it again. Both are looked for in what went between the page and its site, and
 * the places where they stand are kept. Nothing here knows whether it is a search, a price or a balance, and nothing
 * is guessed: what cannot be found is said.
 */

/** The answer as it was read: one entry, or the first ones of a list in their order. Any facts, under any names. */
export type Example = Array<Record<string, string>>;
/** What was given, and may be something else next time. */
export type Given = Record<string, string>;

const MAX_ENTRIES = 5;
const MAX_FACTS = 8;
const LOOK_MS = 5_000;
const READ_ROWS = 500;
const MAX_ELEMENTS = 30_000;
/** In any script: whoever reads a page in another language calls its facts in that language. */
const NAME = /^(?!(?:constructor|prototype|__proto__)$)\p{L}[\p{L}\p{M}\p{N}_]{0,39}$/iu;

const tidy = (value: unknown): string => String(value ?? "").normalize("NFKC").replace(/\s+/g, " ").trim();
const nameOf = (name: string): string => tidy(name).replace(/[^\p{L}\p{M}\p{N}]+/gu, "_").replace(/^_+|_+$/g, "").slice(0, 40);

/** The example as it was given, or null when it says nothing. A plain text is what the entry is called. */
export function tidyExample(given: unknown): Example | null {
  const entries = (Array.isArray(given) ? given : [given]).slice(0, MAX_ENTRIES).flatMap((entry) => {
    const facts = typeof entry === "string" || typeof entry === "number" ? { title: entry } : entry;
    if (!facts || typeof facts !== "object") return [];
    const kept = Object.entries(facts as Record<string, unknown>).flatMap(([name, value]) => {
      const said = typeof value === "string" || typeof value === "number" ? tidy(value) : "";
      const as = nameOf(name);
      return said && said.length <= 500 && NAME.test(as) ? [[as, said] as const] : [];
    });
    return kept.length > 0 ? [Object.fromEntries(kept.slice(0, MAX_FACTS))] : [];
  });
  return entries.length > 0 ? entries : null;
}

/** The facts that every entry has. The others can be missing on the site as well. */
export const factsOf = (example: Example): string[] => Object.keys(example[0]!).filter((name) => example.every((entry) => entry[name] !== undefined));

/** A figure without its thousands, or nothing when the text is more than a figure with its sign or unit. */
function figureIn(text: string): number | undefined {
  const found = /^[^\d\p{L}]{0,4}(?:\p{Lu}{2,3}\s?)?(-?\d[\d.,\s]*)(?:[^\d\p{L}]{0,3}|\s?\p{L}{1,3})$/u.exec(text);
  if (!found) return undefined;
  const digits = found[1]!.replace(/\s/g, "");
  const last = Math.max(digits.lastIndexOf("."), digits.lastIndexOf(","));
  const decimals = last < 0 ? 0 : digits.length - last - 1;
  const isDecimal = last >= 0 && decimals !== 3 && digits.replace(/[^.,]/g, "").split(digits[last]!).length === 2;
  const value = Number(isDecimal ? `${digits.slice(0, last).replace(/[.,]/g, "")}.${digits.slice(last + 1)}` : digits.replace(/[.,]/g, ""));
  return Number.isFinite(value) ? value : undefined;
}

/** "$1,299.00" on the page is 1299 in the data. */
export function isSame(said: unknown, value: unknown): boolean {
  const [a, b] = [tidy(said).toLowerCase(), tidy(value).toLowerCase()];
  if (!a || !b) return false;
  if (a === b) return true;
  const [m, n] = [figureIn(tidy(said)), figureIn(tidy(value))];
  return m !== undefined && m === n;
}

/** Every fact of the example stands in what was read, entry by entry and in the same order. */
export function holdsExample(items: ExtractedItem[], example: Example): boolean {
  let from = 0;
  for (const entry of example) {
    const at = items.findIndex((item, i) => i >= from && Object.entries(entry).every(([name, value]) => isSame(value, item[name]) || (!factsOf(example).includes(name) && item[name] == null)));
    if (at < 0) return false;
    from = at + 1;
  }
  return true;
}

export interface Answer {
  kind: "html" | "json";
  body: string;
  url: string;
}
export interface FoundExample {
  rules: Pick<Tier1Http, "responseType" | "itemSelector" | "itemsPath" | "embeddedSource" | "isExactPath" | "fields">;
  items: ExtractedItem[];
  /** Facts of the example that do not stand there. */
  missing: string[];
  /** What the example does not settle. Whoever gave it can see it on the page, and nobody else. */
  doubts?: Doubt[];
  /** Other places that give the same for the example, by fact. Another page tells which one was meant. */
  others?: Record<string, FieldExtractRule[]>;
}
/**
 * The example fits two places that say something else further down, or a place that is empty in other entries. `entry` counts
 * from one, `beside` is what else stands in that entry.
 */
export type Doubt = { fact: string; entry: number; beside: Record<string, unknown> } & ({ either: [string, string] } | { emptyIn: number; of: number });

const plainRule = (name: string): FieldExtractRule => ({ transform: /^(?:url|link|href)$/i.test(name) || /_url$/i.test(name) ? "url" : "trim", regexGroup: 1 }) as FieldExtractRule;

/** Entries that are told apart by their first fact. Two of the same name say no more than one. */
function told(example: Example): Example {
  const first = factsOf(example).find((name) => new Set(example.map((e) => tidy(e[name]).toLowerCase())).size > 1);
  return first ? example.filter((e, i) => example.findIndex((o) => tidy(o[first]).toLowerCase() === tidy(e[first]).toLowerCase()) === i) : example;
}

const escaped = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const FIGURE = /^[^\s\w]?\d[\d.,]*%?$/;

/**
 * How to take a value out of a longer text, by what stands around it in every entry. Figures around it are another
 * figure next time, so they say nothing. One entry alone does not show what stays the same around a name, only around a
 * figure.
 */
function pieceOf(raws: string[], values: string[]): string | null {
  const at = raws.map((raw, i) => raw.toLowerCase().indexOf(values[i]!.toLowerCase()));
  if (at.some((i) => i < 0)) return null;
  const isFigure = values.every((value) => FIGURE.test(value));
  const before = raws.map((raw, i) => raw.slice(0, at[i]));
  const after = raws.map((raw, i) => raw.slice(at[i]! + values[i]!.length));
  // A line can name what it says: "Released: 1984-07-17". That name stays, whatever comes after it.
  const labels = raws.map((raw, i) => /(?:^|[\s,;|(])(\p{L}[\p{L} ]{1,30}):\s*$/u.exec(raw.slice(0, at[i]))?.[1]);
  if (labels[0] && labels.every((label) => label === labels[0]) && values.every((value) => !/\s/.test(value)) && raws.every((raw, i) => /^(?:[\s,;|)]|$)/.test(raw.slice(at[i]! + values[i]!.length)))) {
    const regex = `${escaped(labels[0])}:\\s*([^\\s,;|)]+)`;
    if (isSafeRegex(regex)) return regex;
  }
  // "8,849 metres" begins with the figure, and "1,849" does not begin with "849".
  if (isFigure && (before.some((text) => /[\d.,]$/.test(text)) || after.some((text) => /^[.,]?\d/.test(text)))) return null;
  // A figure beside it is another one next time, such as the year in "Income in 2024: $95,000".
  const plainOf = (text: string) => text.replace(/\d+/g, "#");
  const [heads, tails] = [before.map(plainOf), after.map(plainOf)];
  let head = heads[0]!.slice(-40);
  while (head && !heads.every((text) => text.endsWith(head))) head = head.slice(1);
  if (head.length < heads[0]!.length) head = head.replace(/^[\p{L}\p{N}]+/u, "") || head;
  let tail = tails[0]!.slice(0, 16);
  while (tail && !tails.every((text) => text.startsWith(tail))) tail = tail.slice(0, -1);
  tail = tail.replace(/#.*$/, "");
  const asPattern = (text: string) => escaped(text).replace(/#/g, "\\d+");
  const isAtStart = before.every((text) => !text.trim());
  const isAtEnd = after.every((text) => !text.trim());
  // Alone at the beginning or the end of a line, a word without a space is told by where it stands.
  const isWord = values.every((value) => !/\s/.test(value));
  if (!isFigure && raws.length < 2 && isWord && isAtStart && /^\s/.test(after[0]!)) return "^(\\S+)";
  if (!isFigure && raws.length < 2 && isWord && isAtEnd && /\s$/.test(before[0]!)) return "(\\S+)$";
  if (!isFigure && raws.length < 2) return null;
  if (!isAtStart && !/[^\s#]/.test(head)) return null;
  if (!isFigure && !isAtEnd && !tail.trim()) return null;
  const regex = `${isAtStart ? "^" : asPattern(head)}${isFigure ? "([^\\s\\w]?\\d[\\d.,]*%?)" : "(.+?)"}${isFigure ? "" : isAtEnd ? "$" : escaped(tail)}`;
  return isSafeRegex(regex) ? regex : null;
}

const isRead = (rule: FieldExtractRule, raws: unknown[], values: string[], pageUrl: string) => raws.every((raw, i) => isSame(values[i], applyTransform(raw, rule, pageUrl)));

type Others = Record<string, FieldExtractRule[]>;
type Unsettled = { fact: string; row: number; beside: Record<string, string>; either: [string, string] };
/** A way to read one fact. `cost`: how likely it is to read something else on another day. */
interface Way {
  rule: FieldExtractRule;
  cost: number;
  /** In which rows it finds something. */
  rows: Set<number>;
  /** What it finds in each of them. */
  values?: Map<number, string>;
  /** The element or the value that it was made for. */
  of: number;
}
const PIECE = 40;

/** The row of each entry, by all of its facts: one of them can stand there in another form. */
function rowsOf<Row>(rows: Row[], example: Example, holds: (row: Row, value: string) => boolean): Row[] | null {
  if (rows.length <= 1) return rows.length === 1 && example.length === 1 ? rows : null;
  const facts = factsOf(example);
  const own = example.map((entry) => {
    const rated = rows.map((row) => ({ row, n: facts.filter((name) => holds(row, entry[name]!)).length }));
    const most = Math.max(...rated.map(({ n }) => n));
    return most > 0 ? rated.find(({ n }) => n === most)!.row : undefined;
  });
  return own.some((row) => row === undefined) || new Set(own).size < own.length ? null : (own as Row[]);
}

/** The facts of a row are there together or not at all, so the ways that find something in the same rows belong together. */
function together(ways: Map<string, Way[]>): { fields: FieldRules; cost: number } {
  const all = [...ways.values()].filter((some) => some.length > 0);
  const inEach = new Map<number, number>();
  for (const some of all) for (const row of new Set(some.flatMap((way) => [...way.rows]))) inEach.set(row, (inEach.get(row) ?? 0) + 1);
  const common = new Set([...inEach].filter(([, n]) => n === all.length).map(([row]) => row));
  const fields: FieldRules = {};
  let cost = 0;
  for (const [name, some] of ways) {
    const rated = some.map((way) => ({ way, cost: way.cost + (20 * [...way.rows].filter((row) => !common.has(row)).length + 20 * [...common].filter((row) => !way.rows.has(row)).length) / Math.max(1, common.size) }));
    const best = rated.sort((a, b) => a.cost - b.cost)[0];
    if (best) (fields[name] = best.way.rule), (cost += best.cost);
  }
  return { fields, cost };
}

/** Where two ways that give the same for the example give something else for another entry. */
function eitherOr(ways: Map<string, Way[]>, fields: FieldRules, own: number[]): Unsettled[] {
  return [...ways].flatMap(([fact, some]) => {
    const taken = some.find((way) => way.rule === fields[fact]);
    if (!taken?.values) return [];
    for (const [row, value] of taken.values) {
      if (own.includes(row)) continue;
      const other = some.map((way) => way.values?.get(row)).find((is) => is !== undefined && !isSame(is, value) && !is.toLowerCase().includes(value.toLowerCase()) && !value.toLowerCase().includes(is.toLowerCase()));
      if (other === undefined) continue;
      const beside = Object.fromEntries([...ways].flatMap(([name, those]) => { const is = name === fact ? undefined : those.find((way) => way.rule === fields[name])?.values?.get(row); return is ? [[name, is.slice(0, 80)]] : []; }));
      return [{ fact, row, beside, either: [value.slice(0, 120), other.slice(0, 120)] as [string, string] }];
    }
    return [];
  });
}
/** The other ways to the same values, each place once or twice, so that one place with many names does not crowd out the rest. */
const othersOf = (ways: Map<string, Way[]>, fields: FieldRules): Others =>
  Object.fromEntries(
    [...ways].map(([fact, some]) => {
      const times = new Map<number, number>();
      const kept = [...some].sort((a, b) => a.cost - b.cost).filter((way) => way.rule !== fields[fact] && (times.set(way.of, (times.get(way.of) ?? 0) + 1), times.get(way.of)! <= 2));
      return [fact, kept.slice(0, 8).map((way) => way.rule)];
    }),
  );
/** The same word in other letters is mostly a name for programs: "bakerloo" beside "Bakerloo". */
const isOtherwise = (raws: unknown[], values: string[]): boolean => raws.some((raw, i) => tidy(raw) !== tidy(values[i]) && tidy(raw).toLowerCase() === tidy(values[i]).toLowerCase());

/** Ways to read each fact of the example out of the records at one place of the data. */
function factsInJson(rows: unknown[], example: Example, pageUrl: string): { fields: FieldRules; cost: number; own: number[]; unsettled: Unsettled[]; others: Others } | null {
  const holds = (row: unknown, value: string) => leavesOf(row).some((leaf) => isSame(value, leaf.value) || tidy(leaf.value).toLowerCase().includes(value.toLowerCase()));
  const own = rowsOf(rows, example, holds);
  if (!own) return null;
  const sample = rows.slice(0, 60);
  const ways = new Map<string, Way[]>();
  for (const name of factsOf(example)) {
    const values = example.map((entry) => entry[name]!);
    const some: Way[] = [];
    for (const [of, { path }] of leavesOf(own[0]).entries()) {
      const raws = own.map((row) => getByPath(row, path));
      const isWhole = raws.every((raw, i) => isSame(values[i], raw));
      const regex = isWhole ? undefined : pieceOf(raws.map(tidy), values);
      const rule = { ...plainRule(name), path, ...(regex ? { regex } : {}) } as FieldExtractRule;
      if (regex === null || !isRead(rule, raws, values, pageUrl)) continue;
      const last = path.split(".").pop()!.toLowerCase().replace(/[^a-z0-9]/g, "");
      const cost = (isWhole ? 0 : PIECE) + path.split(".").length + (last === name.toLowerCase().replace(/[^a-z0-9]/g, "") ? 0 : 1);
      const found = new Map(sample.flatMap((row, i) => { const is = applyTransform(getByPath(row, path), rule, pageUrl); return is === null ? [] : [[i, tidy(is)] as const]; }));
      some.push({ rule, cost: cost + (isWhole && isOtherwise(raws, values) ? 6 : 0), rows: new Set(found.keys()), values: found, of });
    }
    ways.set(name, some);
  }
  const best = together(ways);
  const at = own.map((row) => rows.indexOf(row));
  return { ...best, own: at, unsettled: eitherOr(ways, best.fields, at), others: othersOf(ways, best.fields) };
}

type Dom = ReturnType<typeof loadPage>;
type Node = Parameters<typeof namesInside>[0];
const nodesOf = (found: { toArray(): unknown[] }): Node[] => found.toArray().filter((node) => isElement(node as CheerioAnyNode)) as unknown as Node[];

/** Names that a site gives on purpose last longer than the place of an element among others. */
function costOf(selector: string): number {
  if (selector === "@self" || /^\[(?:itemprop|data-testid|data-test)=/.test(selector)) return 0;
  if (selector.includes(":nth-child")) return 8;
  if (/^h1$/.test(selector)) return 1;
  if (/[.#[]/.test(selector)) return /[.#][\w-]*\d[\w-]*[a-z]|[.#][\w-]*[a-z]\d[\w-]*[a-z]|\.(?:css|sc|jsx)-/i.test(selector) ? 5 : 2;
  return 4;
}

/** What a page itself writes beside a value, such as "Price" in the first cell of a line. */
function labelOf($: Dom, node: Node): string | undefined {
  const cell = nodesOf($(node as never).closest("td,dd"))[0];
  if (!cell) return undefined;
  const beside = $(cell as never).prevAll("th,dt,td").first();
  const label = tidy(beside.text()).replace(/\s*:$/, "");
  return label.length >= 2 && label.length <= 60 && /\p{L}/u.test(label) ? label : undefined;
}

/** By the nearest part around it that the site has given a name of its own, such as "#price b". */
function byNamedPart($: Dom, node: Node, own: string[]): string[] {
  for (let e = node.parent as Node | null, n = 0; e && isElement(e as CheerioAnyNode) && n < 14; e = e.parent as Node | null, n++) {
    const id = e.attribs?.id ?? "";
    if (!/^[A-Za-z][\w-]{0,40}$/.test(id) || /\d{4,}|[a-f\d]{8,}|:/.test(id) || $(`[id="${id}"]`).length !== 1) continue;
    return own.filter((selector) => selector !== "@self" && !selector.includes(":nth-child")).map((selector) => `#${id} ${selector}`).filter((selector) => isSafeCssSelector(selector) && $(selector).get(0) === (node as never));
  }
  return [];
}

/** Ways to read each fact of the example out of these rows of a page. */
function factsInHtml($: Dom, rows: Node[], texts: Map<Node, string>, example: Example, answer: Answer): { fields: FieldRules; cost: number; own: number[]; unsettled: Unsettled[]; others: Others } | null {
  const says = (text: string | undefined, value: string) => (text ?? "").includes(value.toLowerCase());
  const own = rowsOf(rows, example, (row, value) => says(texts.get(row), value));
  if (!own) return null;
  const rawOf = (row: Node, selector: string) => {
    const target = selector === "@self" ? $(row as never) : $(row as never).find(selector).first();
    return target.length === 0 ? "" : tidy(extractReadableElementText($, target));
  };
  const sample = rows.slice(0, 60);
  const most = rows.length === 1 ? 80 : 24;
  const ways = new Map<string, Way[]>();
  for (const name of factsOf(example)) {
    const values = example.map((entry) => entry[name]!);
    const some: Way[] = [];
    // The smallest element that says it stands for it, and not a box around it.
    const holding = [own[0]!, ...nodesOf($(own[0] as never).find("*"))].filter((node) => says(texts.get(node), values[0]!)).sort((a, b) => texts.get(a)!.length - texts.get(b)!.length);
    for (const [of, node] of holding.slice(0, 10).entries()) {
      const label = example.length === 1 && isSame(values[0], texts.get(node)) ? labelOf($, node) : undefined;
      if (label) {
        const rule = { ...plainRule(name), labelMatch: label } as FieldExtractRule;
        const read = extractFromHtml(answer.body, "body", undefined, { [name]: rule }, undefined, 1, undefined, { pageUrl: answer.url });
        if (isSame(values[0], read[0]?.[name])) some.push({ rule, cost: 1, rows: new Set([0]), of });
      }
      const named = namesInside(node, own[0]!);
      for (const selector of [...(example.length === 1 ? byNamedPart($, node, named) : []), ...named]) {
        const raws = own.map((row) => rawOf(row, selector));
        const isWhole = raws.every((raw, i) => isSame(values[i], raw));
        const regex = isWhole ? undefined : pieceOf(raws, values);
        const rule = { ...plainRule(name), selector, ...(regex ? { regex } : {}) } as FieldExtractRule;
        if (regex === null || !isRead(rule, raws, values, answer.url)) continue;
        const found = new Map(sample.flatMap((row, i) => { const is = applyTransform(rawOf(row, selector), rule, answer.url); return is === null ? [] : [[i, tidy(is)] as const]; }));
        some.push({ rule, cost: (isWhole ? 0 : PIECE) + costOf(selector) + (isWhole && isOtherwise(raws, values) ? 6 : 0), rows: new Set(found.keys()), values: found, of });
        if (some.length >= most) break;
      }
      if (some.length >= most) break;
    }
    ways.set(name, some);
  }
  const best = together(ways);
  const at = own.map((row) => rows.indexOf(row));
  return { ...best, own: at, unsettled: eitherOr(ways, best.fields, at), others: othersOf(ways, best.fields) };
}

/** Where each entry of a list leads: the first link in it that leads every entry elsewhere. */
function ownLinks(found: FoundList, answer: Answer): FieldRules {
  if (found.fields.url || !found.itemSelector || !/[^@]/.test(found.itemSelector)) return {};
  const $ = loadPage(answer.body);
  const rows = $(found.itemSelector).toArray().slice(0, 40);
  if (rows.length < 2) return {};
  const title = Object.values(found.fields).find((rule) => rule.selector && !rule.attr)?.selector;
  const ways = ["@self", ...(title && title !== "@self" ? [title, `${title} a`] : []), "a[href]"].filter((selector) => selector === "@self" || isSafeCssSelector(selector));
  for (const selector of ways) {
    const hrefs = rows.map((row) => (selector === "@self" ? $(row) : $(row).find(selector).first()).attr("href")?.trim()).filter((href) => href && !/^(?:#|javascript:|mailto:|tel:)/i.test(href));
    if (hrefs.length >= rows.length * 0.9 && new Set(hrefs).size >= hrefs.length * 0.9) return { url: { selector, attr: "href", transform: "url", regexGroup: 1 } as FieldExtractRule };
  }
  return {};
}

type Place = Pick<FoundList, "itemsPath" | "itemSelector"> & { fields: FieldRules; cost: number; unsettled?: Unsettled[]; others?: Others };
const asFound = (kind: "json" | "html", { itemsPath, itemSelector, fields }: Omit<Place, "cost">): FoundList => ({ responseType: kind, missing: [], matched: 0, ...(itemsPath === undefined ? {} : { itemsPath }), ...(itemSelector === undefined ? {} : { itemSelector }), fields }) as FoundList;

/** Facts that are there in some entries only. A row in another form looks like that, and so does something that is not known yet. */
function emptyOnes(items: ExtractedItem[], facts: string[]): Doubt[] {
  if (items.length < 3) return [];
  const isEmpty = (item: ExtractedItem, name: string) => item[name] === null || item[name] === undefined || String(item[name]).trim() === "";
  return facts.flatMap((fact) => {
    const all = items.flatMap((item, i) => (isEmpty(item, fact) ? [i] : []));
    const first = items[all[0] ?? -1];
    return first ? [{ fact, entry: all[0]! + 1, beside: Object.fromEntries(facts.filter((name) => !isEmpty(first, name)).map((name) => [name, String(first[name]).slice(0, 80)])), emptyIn: all.length, of: items.length }] : [];
  });
}

/** The place with more of the facts, and among those the one that costs less. */
const better = (a: Place | null, b: Place): Place => (!a || Object.keys(b.fields).length > Object.keys(a.fields).length || (Object.keys(b.fields).length === Object.keys(a.fields).length && b.cost < a.cost) ? b : a);

/**
 * The entries were read one after the other from the beginning, so they stand like that in the right place as well. What
 * lies before or between them is something else, and then it is another place.
 */
const strangersAmong = (own: number[], read: number[], count: number): number => {
  const [first, last] = [Math.min(...own), Math.max(...own)];
  const before = read.filter((i) => i < first).length;
  const between = read.filter((i) => i > first && i < last).length + 2 - count;
  return Math.min(5, before) * 2 + Math.min(10, Math.max(0, count < 2 ? 0 : between)) * 6;
};

/** Each list, or for one entry each object, in which every entry has a record of its own. */
function placeInJson(answer: Answer, example: Example, count: number): Place | null {
  const json: unknown = JSON.parse(answer.body);
  let best: Place | null = null;
  const until = Date.now() + LOOK_MS;
  for (const { path, rows } of example.length > 1 ? listsOf(json) : objectsOf(json)) {
    if (Date.now() > until) break;
    const found = factsInJson(rows, example, answer.url);
    if (!found || Object.keys(found.fields).length === 0) continue;
    best = better(best, { itemsPath: path, fields: found.fields, unsettled: found.unsettled, others: found.others, cost: found.cost + strangersAmong(found.own, rows.map((_, i) => i), count) + path.split(".").length / 10 });
  }
  return best;
}

/**
 * The smallest part of the page that says all facts of an entry stands in its row. A name can also stand under a picture
 * or in a menu, but not with all the rest beside it.
 */
function placeInHtml(answer: Answer, example: Example, count: number): Place | null {
  const facts = factsOf(example);
  const $ = loadPage(answer.body);
  $("script,style,noscript,template").remove();
  const all = nodesOf($("body, body *")).slice(0, MAX_ELEMENTS);
  const texts = new Map(all.map((node) => [node, tidy($(node as never).text()).toLowerCase()]));
  if (example.length === 1) {
    const found = factsInHtml($, all.slice(0, 1), texts, example, answer);
    return found && Object.keys(found.fields).length > 0 ? { itemSelector: "body", fields: found.fields, cost: found.cost, others: found.others } : null;
  }
  const up = (node: Node): Node | null => (node.parent && isElement(node.parent as CheerioAnyNode) ? (node.parent as Node) : null);
  const chainOf = (node: Node) => {
    const tags: string[] = [];
    for (let e: Node | null = node; e && tags.length < 12; e = up(e)) tags.push(e.tagName);
    return tags.join(">");
  };
  let best: Place | null = null;
  // Where not all facts stand in one row, the place with the most of them says which are missing.
  for (let most = facts.length; most > 0 && !best; most--) {
    const wanted = facts.slice(0, most);
    const smallest = example.map((entry) => {
      const says = (node: Node) => wanted.every((name) => texts.get(node)?.includes(entry[name]!.toLowerCase()));
      return all.filter((node) => says(node) && !(node.children as unknown as Node[]).some((child) => texts.has(child) && says(child)));
    });
    if (smallest.some((nodes) => nodes.length === 0)) continue;
    const until = Date.now() + LOOK_MS;
    const tried = new Set<string>();
    for (const first of smallest[0]!.slice(0, 40)) {
      if (Date.now() > until) break;
      // Rows of one list are built alike and stand at the same depth.
      const chain = chainOf(first);
      const kindOf = (node: Node) => `${node.tagName}.${(node.attribs?.class ?? "").trim().split(/\s+/)[0] ?? ""}`;
      let rows = [first];
      for (const nodes of smallest.slice(1)) {
        const free = nodes.filter((node) => !rows.includes(node));
        const next = free.find((node) => chainOf(node) === chain) ?? free.find((node) => kindOf(node) === kindOf(first) && node.attribs?.class);
        if (next) rows.push(next);
      }
      if (rows.length < example.length) continue;
      // A row can be larger than what says its facts, as long as each entry has one of its own.
      for (let level = 0; level < 8; level++) {
        for (const itemSelector of namesForAll(rows)) {
          if (tried.has(itemSelector) || tried.size > 120) continue;
          tried.add(itemSelector);
          const matches = nodesOf($(itemSelector));
          if (!rows.every((row) => matches.includes(row))) continue;
          const found = factsInHtml($, matches.slice(0, READ_ROWS), texts, example, answer);
          if (!found || Object.keys(found.fields).length === 0) continue;
          const read = readFoundList(asFound("html", { itemSelector, fields: found.fields }), answer.body, answer.url, READ_ROWS);
          const isWhole = read.filter((item) => Object.keys(found.fields).some((name) => item[name] != null)).length >= matches.length * 0.6;
          if (!isWhole) continue;
          const [name] = Object.keys(found.fields);
          const withFacts = read.flatMap((item, i) => (Object.keys(found.fields).every((fact) => item[fact] != null) ? [i] : []));
          const own = example.map((entry) => read.findIndex((item) => isSame(entry[name!], item[name!])));
          if (own.some((i) => i < 0)) continue;
          best = better(best, { itemSelector, fields: found.fields, unsettled: found.unsettled, others: found.others, // The same list can go on in rows that carry another class, such as the second half of a chart.
          cost: found.cost + strangersAmong(own, withFacts, count) + costOf(itemSelector.split(/[\s>]+/)[0]!) / 4 - level / 10 - Math.log2(1 + withFacts.length) });
        }
        const around = rows.map(up);
        if (around.some((node) => !node || /^(?:body|html)$/i.test(node.tagName)) || new Set(around).size < rows.length) break;
        rows = around as Node[];
      }
    }
  }
  return best;
}

/** With what the page writes over a column, for each place that only counts cells. The next table can have other columns. */
function withColumns<Of extends { rules: FoundExample["rules"]; others?: Others }>(found: Of, answer: Answer): Of {
  const { rules } = found;
  if (rules.responseType !== "html" || !rules.itemSelector || !/<t[dh]\b/i.test(answer.body)) return found;
  const $ = loadPage(answer.body);
  const rows = $(rules.itemSelector).toArray().slice(0, 30).map((row) => $(row));
  const named = (rule: FieldExtractRule): FieldExtractRule => {
    const column = rule.selector && !rule.column ? columnOver($, rows, rule.selector) : undefined;
    return column ? { ...rule, column } : rule;
  };
  const fields = Object.fromEntries(Object.entries(rules.fields).map(([name, rule]) => [name, named(rule)])) as FieldRules;
  return { ...found, rules: { ...rules, fields }, ...(found.others ? { others: Object.fromEntries(Object.entries(found.others).map(([name, some]) => [name, some.map(named)])) } : {}) };
}

/**
 * Looks for the example in one answer of the site. Between two looks one entry can go, such as a place that somebody paid
 * for. As long as two others stand there with all of their facts, that is the same list.
 */
export function lookFor(example: Example, answer: Answer): FoundExample | null {
  const found = lookForMost(example, answer);
  return found && withColumns(found, answer);
}

function lookForMost(example: Example, answer: Answer): FoundExample | null {
  const found = lookForAll(example, answer);
  if (found?.missing.length === 0 || example.length < 3) return found;
  for (let i = 0; i < example.length; i++) {
    const others = lookForAll(example.filter((_, j) => j !== i), answer);
    if (others?.missing.length === 0) return others;
  }
  return found;
}

/**
 * Where the values stand, said by whoever has looked at the source of the page. Then nothing is looked for: what stands
 * there is read and held against the example. So a page of a kind that nobody has seen needs no change of this program.
 */
export interface Where {
  /** One entry of a list, as a CSS selector, or the path of the list in data. Left out for a page about one thing. */
  entries?: string;
  /** Each fact inside of it: a selector or a path, or that with an attribute, or with a pattern whose first group is the value. */
  facts: Record<string, string | { at?: string; attr?: string; pattern?: string; label?: string }>;
}
export interface ReadWhere extends FoundExample {
  /** What stands at the places that were named. */
  got: ExtractedItem[];
  /** Why there is nothing, for each fact that has none. */
  empty: string[];
}

/** As it comes from a command line, where nothing has looked at its form. */
export function tidyWhere(said: unknown): Where | null {
  if (!isRecord(said) || !isRecord(said.facts)) return null;
  const word = (value: unknown) => (typeof value === "string" && value ? value : undefined);
  const facts: Where["facts"] = {};
  for (const [name, value] of Object.entries(said.facts)) {
    if (typeof value === "string") facts[name] = value;
    else if (isRecord(value)) facts[name] = Object.fromEntries(["at", "attr", "pattern", "label"].flatMap((key) => (word(value[key]) ? [[key, String(value[key])] as const] : [])));
  }
  return { ...(word(said.entries) ? { entries: said.entries as string } : {}), facts };
}

const whyNotSelector = (selector: string): string =>
  selector.length > 200 ? "it has more than 200 characters" : /:has\s*\(/i.test(selector) ? ':has() is not known here. Take a selector without it, or {"label": "the word beside the value"}' : "it takes at most one + or ~, two brackets inside of each other and six parts with commas";

/** Why it cannot be used as it is, or null. */
export function whyNotWhere(where: Where, example: Example): string | null {
  const without = factsOf(example).filter((name) => where.facts[name] === undefined);
  if (without.length > 0) return `where says nothing about ${without.join(", ")}`;
  for (const [name, said] of Object.entries(where.facts)) {
    const { at, pattern } = typeof said === "string" ? { at: said, pattern: undefined } : said;
    if (at && !isSafeCssSelector(at)) return `the place of ${name} cannot be used: ${whyNotSelector(at)}`;
    if (pattern && !isSafeRegex(pattern)) return `the pattern of ${name} could take too long on some pages. Take one with a single repeat, such as ([0-9.-]+) or ^([^;]+);. Spaces around a value are taken off anyway`;
  }
  return where.entries && !isSafeCssSelector(where.entries) ? `the place of the entries cannot be used: ${whyNotSelector(where.entries)}` : null;
}

/** What is wrong with a place at which nothing was found: the place itself, or the pattern for what stands there. */
function whyEmpty(rules: FoundExample["rules"], items: ExtractedItem[], missing: string[], answer: Answer): string[] {
  if (rules.responseType !== "html") return [];
  const $ = loadPage(answer.body);
  const row = $(rules.itemSelector!).first();
  return missing.flatMap((name) => {
    const rule = rules.fields[name]!;
    if (items.some((item) => item[name] !== null && item[name] !== undefined && item[name] !== "") || !rule.selector) return rule.labelMatch && items.every((item) => !item[name]) ? [`${name}: no value stands beside "${rule.labelMatch}"`] : [];
    const there = rule.selector === "@self" ? row : row.find(rule.selector).first();
    if (there.length === 0) return [`${name}: there is nothing at ${rule.selector}${rules.itemSelector === "body" ? "" : ` inside of ${rules.itemSelector}`}`];
    const text = tidy(rule.attr ? there.attr(rule.attr) : there.text());
    if (there.closest("svg").length > 0 && !/\bsvg\b/.test(rule.selector)) return [`${name}: it stands inside of a picture, so begin the place with svg: "svg ${rule.selector}"`];
    return [rule.regex && text ? `${name}: the pattern finds nothing in "${text.slice(0, 120)}"` : `${name}: the place is empty`];
  });
}

export function readWhere(example: Example, answer: Answer, where: Where): ReadWhere | null {
  const isJson = answer.kind === "json";
  const facts = factsOf(example);
  const fields = Object.fromEntries(
    facts.map((name) => {
      const { at, attr, pattern, label } = typeof where.facts[name] === "string" ? { at: where.facts[name], attr: undefined, pattern: undefined, label: undefined } : (where.facts[name] ?? {});
      if (label && !isJson) return [name, { ...plainRule(name), labelMatch: label, isLabelAnywhere: true, ...(pattern ? { regex: pattern } : {}) }];
      const rule = { ...plainRule(name), ...(pattern ? { regex: pattern } : {}) };
      return [name, isJson ? { ...rule, path: at ?? "$" } : { ...rule, selector: at ?? "@self", ...(attr ? { attr, ...(/^(?:href|src)$/i.test(attr) ? { transform: "url" as const } : {}) } : {}) }];
    }),
  ) as FoundExample["rules"]["fields"];
  const rules: FoundExample["rules"] = isJson ? { responseType: "json", itemsPath: where.entries ?? "$", fields } : { responseType: "html", itemSelector: where.entries ?? (Object.values(fields).some((rule) => /^(?:title|meta|head|link)\b/.test(rule.selector ?? "")) ? "html" : "body"), fields };
  try {
    const items = readFoundList({ ...rules, matched: 0, missing: [] } as FoundList, answer.body, answer.url, READ_ROWS);
    if (items.length === 0) {
      if (isJson) return null;
      const isThere = !where.entries || loadPage(answer.body)(where.entries).length > 0;
      return { rules, items, got: [], missing: facts, empty: isThere ? whyEmpty(rules, items, facts, answer) : [`there is nothing at ${where.entries}`] };
    }
    // One fact at a time, so that whoever wrote it knows which one to look at again.
    const missing = stillHolds(items, example) ? [] : facts.filter((name) => !stillHolds(items, example.map((entry) => ({ [name]: entry[name]! }))));
    return { ...withColumns({ rules }, answer), items, got: items.slice(0, 3), empty: whyEmpty(rules, items, missing, answer), doubts: example.length > 1 ? emptyOnes(items, facts) : [], missing: missing.length > 0 || stillHolds(items, example) ? missing : facts };
  } catch {
    return null;
  }
}

/** The same for another value of what was given, with or without what its page says. */
export interface Another {
  given: Given;
  example?: Example;
  /** Facts that its page does not have at all. */
  none?: string[];
}
const isRecord = (value: unknown): value is Record<string, unknown> => Boolean(value) && typeof value === "object" && !Array.isArray(value);
export function tidyAnother(said: unknown): Another | null {
  if (!isRecord(said) || !isRecord(said.given)) return null;
  const given = Object.fromEntries(Object.entries(said.given).flatMap(([name, value]) => (typeof value === "string" || typeof value === "number" ? [[name, String(value)]] : [])));
  if (Object.keys(given).length === 0) return null;
  const example = said.example === undefined ? null : tidyExample(said.example);
  const none = isRecord(said.example) ? Object.entries(said.example).flatMap(([name, value]) => (value === null ? [nameOf(name)] : [])) : [];
  return { given, ...(example ? { example } : {}), ...(none.length > 0 ? { none } : {}) };
}
const asOther = (i: number, fact: string) => `other_${i}_${fact}`;
/** The rules with the other places beside them, to read all of them in one go. */
export const withOthers = (fields: FieldRules, others: Others = {}): FieldRules =>
  ({ ...fields, ...Object.fromEntries(Object.entries(others).flatMap(([fact, rules]) => (fields[fact] ? rules.map((rule, i) => [asOther(i, fact), rule]) : []))) }) as FieldRules;
const isNothing = (value: unknown): boolean => value === null || value === undefined || String(value).trim() === "";

export interface Settled {
  fields: FieldRules;
  /** Facts for which no place says what the page of the other one says. */
  wrong: string[];
  open: Array<{ fact: string; either: [string, string] }>;
  /** Facts that say something for a thing that does not exist as well. */
  alsoForNothing: string[];
}
/**
 * Which place is right for the other one too. What its page says decides. Without that, the places can only be compared. Among
 * those that are right, one that is empty for a thing that does not exist is better than one that is not.
 */
export function settle(fields: FieldRules, others: Others = {}, read: ExtractedItem[], about: { example?: Example; none?: string[]; /** What was read for a thing that does not exist. */ nothing?: ExtractedItem[] } = {}): Settled {
  const settled = { ...fields };
  const [wrong, open, alsoForNothing] = [[] as string[], [] as Settled["open"], [] as string[]];
  for (const fact of Object.keys(fields)) {
    const names = [fact, ...(others[fact] ?? []).map((_, i) => asOther(i, fact))];
    const isSaid = about.example?.every((entry) => entry[fact] !== undefined) === true;
    const isRight = (name: string): boolean =>
      about.none?.includes(fact)
        ? read.every((item) => isNothing(item[name]))
        : !isSaid || stillHolds(read.map((item) => ({ [fact]: item[name] ?? null })) as ExtractedItem[], about.example!.map((entry) => ({ [fact]: entry[fact]! })));
    const right = names.filter(isRight);
    if (right.length === 0) {
      wrong.push(fact);
      continue;
    }
    const isEmptyForNothing = (name: string) => (about.nothing ?? []).every((item) => isNothing(item[name]));
    // Without the word of its page, a place that says something else for the other one may be the wrong one.
    const alike = isSaid || about.none?.includes(fact) ? right : right.filter((name) => read.every((item) => tidy(item[name] ?? "") === tidy(item[fact] ?? "")));
    const taken = alike.find(isEmptyForNothing) ?? right[0]!;
    if (taken !== fact) settled[fact] = others[fact]![names.indexOf(taken) - 1]!;
    if (!isEmptyForNothing(taken)) alsoForNothing.push(fact);
    if (isSaid || about.none?.includes(fact)) continue;
    for (const item of read) {
      const is = tidy(item[fact] ?? "");
      const other = names.map((name) => tidy(item[name] ?? "")).find((value) => value && !isSame(value, is) && !(is && (value.toLowerCase().includes(is.toLowerCase()) || is.toLowerCase().includes(value.toLowerCase()))));
      if (other === undefined) continue;
      open.push({ fact, either: [is.slice(0, 120), other.slice(0, 120)] });
      break;
    }
  }
  return { fields: settled, wrong, open, alsoForNothing };
}

/** What the settled place says, out of an entry that was read with all places. */
export function valueOf(item: ExtractedItem, fact: string, saved: FieldRules, settled: FieldRules, others: Others = {}): ExtractedItem[string] {
  const i = settled[fact] === saved[fact] ? -1 : (others[fact] ?? []).indexOf(settled[fact]!);
  return (i < 0 ? item[fact] : item[asOther(i, fact)]) ?? null;
}

/** The doubts in words, for the agent that has the page before it. */
export const inWords = (doubts: Doubt[] = []): string[] =>
  doubts.slice(0, 8).map((doubt) => {
    const at = `entry ${doubt.entry}${Object.keys(doubt.beside).length > 0 ? ` (${JSON.stringify(doubt.beside).slice(0, 200)})` : ""}`;
    return "either" in doubt
      ? `${doubt.fact}: the example fits two places. In ${at} one says "${doubt.either[0]}" and the other "${doubt.either[1]}". The first one is taken now.`
      : `${doubt.fact} is empty in ${doubt.emptyIn} of ${doubt.of} entries, first in ${at}.`;
  });

const AROUND = 260;
/**
 * Without anything that looks like a key, such as the one of a form or of a sign-in. Names of classes stay, because they are
 * what an agent points with.
 */
const withoutKeys = (source: string): string => source.replace(/(\b(?:class|id|for|aria-[a-z]+)="[^"]*")|[A-Za-z0-9._~+=-]{10,}/g, (part, name) => (name || !isSensitiveSecretValue(part) ? part : "…"));

/** The source around the values, for whoever is to say where they stand. */
export function sourceAround(example: Example, answers: Array<Answer & { name: string }>, names: string[]): Array<{ from: string; address: string; shows: string[] }> {
  const wanted = example.slice(0, 2).flatMap((entry) => names.flatMap((name) => (entry[name] ? [{ name, value: tidy(entry[name]) }] : [])));
  return answers
    .flatMap(({ name: from, kind, body, url }) => {
      const shows: string[] = [];
      if (kind === "json") {
        try {
          for (const { path, value } of leavesOf(JSON.parse(body) as unknown, 4_000)) {
            if (shows.length >= 8) break;
            const is = wanted.find((w) => isSame(w.value, value));
            if (is) shows.push(`${is.name}: ${path} = ${JSON.stringify(value).slice(0, 80)}`);
          }
        } catch {
          return [];
        }
      } else {
        const plain = body.replace(/\s+/g, " ").replace(/ (?:style|srcset|d|data-[\w-]+)="[^"]{60,}"/g, "");
        const lower = plain.toLowerCase();
        for (const { name, value } of wanted) {
          const at = [value, value.replace(/&/g, "&amp;")].map((v) => lower.indexOf(v.toLowerCase())).find((i) => i >= 0) ?? -1;
          if (at >= 0 && shows.length < 8) shows.push(`${name}: …${withoutKeys(plain.slice(Math.max(0, at - AROUND), at))}${plain.slice(at, at + value.length)}${withoutKeys(plain.slice(at + value.length, at + value.length + 60))}…`);
        }
      }
      return shows.length > 0 ? [{ from, address: withoutKeys(url), shows }] : [];
    })
    .slice(0, 2);
}

/** The same for a new answer: one entry of three or more may have gone. */
export const stillHolds = (items: ExtractedItem[], example: Example): boolean =>
  holdsExample(items, example) || (example.length > 2 && example.some((_, i) => holdsExample(items, example.filter((_e, j) => j !== i))));

function lookForAll(example: Example, answer: Answer): FoundExample | null {
  const facts = factsOf(example);
  const entries = told(example);
  const give = (rules: FoundExample["rules"], items: ExtractedItem[], { unsettled = [], others }: Pick<Place, "unsettled" | "others"> = {}): FoundExample => ({
    rules,
    items,
    missing: facts.filter((name) => !rules.fields[name]),
    ...(others ? { others } : {}),
    doubts: [...unsettled.map(({ fact, row, beside, either }) => ({ fact, entry: row + 1, beside, either })), ...(example.length > 1 ? emptyOnes(items, facts.filter((name) => rules.fields[name])) : [])],
  });
  const found: FoundExample[] = [];
  try {
    if (answer.kind === "json") {
      const place = placeInJson(answer, entries, example.length);
      if (place) found.push(give({ responseType: "json", itemsPath: place.itemsPath!, fields: place.fields }, readFoundList(asFound("json", place), answer.body, answer.url, READ_ROWS), place));
    } else {
      const place = placeInHtml(answer, entries, example.length);
      if (place) {
        const fields = { ...place.fields, ...(entries.length > 1 ? ownLinks(asFound("html", place), answer) : {}) };
        found.push(give({ responseType: "html", itemSelector: place.itemSelector!, fields }, readFoundList(asFound("html", { ...place, fields }), answer.body, answer.url, READ_ROWS), place));
      }
      if (found[0]?.missing.length !== 0) {
        // Many pages carry their data along and draw it only in the browser.
        const next = /<script[^>]{0,200}\bid=["']?__NEXT_DATA__["']?[^>]{0,200}>([\s\S]*?)<\/script>/i.exec(answer.body)?.[1];
        const carried = [...(next ? [{ sourceId: "__NEXT_DATA__", json: next }] : []), ...extractEmbeddedStateObjects(answer.body).map(({ sourceId, data }) => ({ sourceId, json: JSON.stringify(data) }))];
        for (const { sourceId, json } of carried.slice(0, 12)) {
          const inside = placeInJson({ kind: "json", body: json, url: answer.url }, entries, example.length);
          if (!inside) continue;
          const rules = { responseType: "nextdata" as const, embeddedSource: sourceId, itemsPath: inside.itemsPath!, isExactPath: true, fields: inside.fields };
          found.push(give(rules, extractFromNextData(answer.body, rules.itemsPath, rules.fields, answer.url, READ_ROWS, undefined, { embeddedSource: sourceId, isExactPath: true, allowAutoEnrich: false }), inside));
        }
      }
    }
  } catch {
    // What was found before it stands.
  }
  // Read again it has to be the same answer, or the place is not the right one.
  const right = found.filter(({ items, missing }) => holdsExample(items, entries.map((entry) => Object.fromEntries(Object.entries(entry).filter(([name]) => !missing.includes(name))))));
  return right.sort((a, b) => a.missing.length - b.missing.length)[0] ?? null;
}

/** An address or a body in which what was given can be something else, and which of it stands there. */
export function withPlaces(address: string, given: Given): { template: string; used: string[] } {
  const url = new URL(address);
  const used = new Set<string>();
  const placeOf = (value: string): string | null => {
    const [name] = Object.entries(given).find(([, one]) => tidy(one).toLowerCase() === tidy(value).toLowerCase()) ?? [];
    if (name) used.add(name);
    return name ? `{{${name}}}` : null;
  };
  const decoded = (part: string) => {
    try {
      return decodeURIComponent(part.replace(/\+/g, " "));
    } catch {
      return part;
    }
  };
  /** "pasta-" in a path holds "pasta", and "antipasta" does not. A number beside a word is a word of its own: "rfc9110". */
  const placeWithin = (part: string): string => {
    for (const [name, one] of Object.entries(given)) {
      const value = one.trim();
      if (value.length < 3) continue;
      for (const sent of new Set([encodeURIComponent(value), encodeURIComponent(value).replace(/%20/g, "+")])) {
        const at = part.toLowerCase().indexOf(sent.toLowerCase());
        if (at < 0) continue;
        const [before, after] = [part.slice(0, at), part.slice(at + sent.length)];
        const goesOn = (left: string, right: string) => /\p{L}{2}$/u.test(left + right) || /\p{N}{2}$/u.test(left + right);
        if (goesOn(decoded(before).slice(-1), value.slice(0, 1)) || goesOn(value.slice(-1), decoded(after).slice(0, 1))) continue;
        used.add(name);
        return `${before}{{${name}}}${after}`;
      }
    }
    return part;
  };
  const path = url.pathname.split("/").map((part) => placeOf(decoded(part)) ?? placeWithin(part)).join("/");
  const query = url.search.slice(1).split("&").filter(Boolean).map((pair) => {
    const at = pair.indexOf("=");
    return at < 0 ? pair : `${pair.slice(0, at)}=${placeOf(decoded(pair.slice(at + 1))) ?? placeWithin(pair.slice(at + 1))}`;
  });
  return { template: `${url.origin}${path}${query.length > 0 ? `?${query.join("&")}` : ""}`, used: [...used] };
}

/** The same for a body that is sent, whether it is written as JSON or as a form. */
export function bodyWithPlaces(body: string, given: Given): { template: string; used: string[] } {
  const used = new Set<string>();
  const nameFor = (value: unknown) => Object.entries(given).find(([, one]) => tidy(one).toLowerCase() === tidy(value).toLowerCase())?.[0];
  const placed = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(placed);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, inner]) => [key, placed(inner)]));
    const name = typeof value === "string" ? nameFor(value) : undefined;
    if (name) used.add(name);
    return name ? `{{${name}}}` : value;
  };
  try {
    const json: unknown = JSON.parse(body);
    if (json && typeof json === "object") return { template: JSON.stringify(placed(json)), used: [...used] };
  } catch {
    // It is a form.
  }
  const template = body.split("&").map((pair) => {
    const at = pair.indexOf("=");
    const name = at < 0 ? undefined : nameFor(new URLSearchParams(pair).values().next().value);
    if (name) used.add(name);
    return name ? `${pair.slice(0, at)}={{${name}}}` : pair;
  });
  return { template: template.join("&"), used: [...used] };
}
