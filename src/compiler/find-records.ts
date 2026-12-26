import crypto from "node:crypto";
import type { Cheerio, CheerioAPI } from "cheerio";
import { loadPage, type CheerioAnyNode } from "../engine/bounded-dom.js";
import {
  applyTransform,
  encodeJsonKeySegment,
  extractFromHtml,
  extractFromJson,
  extractReadableElementText,
  type ExtractedItem,
} from "../engine/extractor.js";
import { isSafeCssSelector, type FieldExtractRule, type Tier1Http } from "../schema/blueprint.js";

/**
 * Finds a known list again after its page changed. An action remembers fingerprints of the records it
 * returned last; wherever those records are now, in new markup or in another answer of the site, the rules
 * that read them can be written anew. Nothing is guessed: without the records there is no new rule.
 */

/** One record as it was last seen: field name to fingerprint of its value. Never the value itself. */
export type RecordPrint = Record<string, string>;

export type FieldRules = Record<string, FieldExtractRule>;

export interface FoundList {
  responseType: "json" | "html";
  itemsPath?: string;
  itemSelector?: string;
  fields: FieldRules;
  /** Records of the past that the new rules return. */
  matched: number;
  /** Fields the action had that could not be found again. */
  missing: string[];
}

const MAX_RECORDS = 10;
const MAX_ELEMENTS = 20_000;
const MAX_TEXT = 300;
const MAX_ELEMENTS_PER_RECORD = 1_500;
const MAX_ROWS = 60;

const VISIT_PARAM = /^(?:_|utm_|mc_|pf_rd_|pd_rd_)|^(?:gclid|fbclid|msclkid|srsltid|sid|sessionid|session_id|ref|ref_|referrer|source|trk|tracking|qid|sr|position|pos)$/i;

/** How long one page may be searched. Its author decides how much work it is, and everything else waits. */
const SEARCH_MS = 1_500;
let stopAt = Infinity;
class OutOfTime extends Error {}
function tick(): void {
  if (Date.now() > stopAt) throw new OutOfTime();
}

function clean(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

/** An address without the counters and visit numbers that a site hangs on its links, new for every answer. */
export function withoutVisit(address: string): string {
  if (!/^https?:\/\//i.test(address) || !URL.canParse(address)) return address;
  const url = new URL(address);
  for (const name of [...url.searchParams.keys()]) if (VISIT_PARAM.test(name)) url.searchParams.delete(name);
  return url.toString();
}

/** The same value on an old and a new page has the same fingerprint, whatever its case, host prefix or anchor. */
export function printValue(value: unknown): string | undefined {
  if (value === null || value === undefined) return undefined;
  let text = clean(String(value));
  if (!text) return undefined;
  if (/^https?:\/\//i.test(text)) {
    try {
      const url = new URL(withoutVisit(text));
      text = `${url.hostname.replace(/^www\./i, "")}${url.pathname.replace(/\/+$/, "")}${url.search}`;
    } catch {
      // keep the text as it is
    }
  }
  return crypto.createHash("sha256").update(text.toLowerCase()).digest("hex").slice(0, 16);
}

const YES = printValue(true);
const NO = printValue(false);

export function printRecords(items: ExtractedItem[], max = MAX_RECORDS): RecordPrint[] {
  return items.slice(0, max).flatMap((item) => {
    const print: RecordPrint = {};
    for (const [name, value] of Object.entries(item)) {
      const p = printValue(value);
      if (p) print[name] = p;
    }
    return Object.keys(print).length > 0 ? [print] : [];
  });
}

/** How large the numbers of a record were, in steps of a tenth. Votes and views move, but not far. */
export type RecordSizes = Record<string, number>;
const SIZE_STEPS = 10;
export const MAX_STEPS_APART = 3;
/** Never by its size: a wrong price is worse than none. */
const EXACT_ONLY = /price|cost|amount|total|salary|rent|fee|fare|msrp|pay|wage|sale|rate|discount|value|bid|offer|budget|revenue|balance|id$|year|number$/i;

function sizeOf(value: unknown): number | undefined {
  const n = typeof value === "number" ? value : typeof value === "string" && /^\d{1,15}(?:\.\d+)?$/.test(value.trim()) ? Number(value) : NaN;
  return Number.isFinite(n) && n >= 5 ? Math.round(Math.log(n) * SIZE_STEPS) : undefined;
}

/** In the order of `printRecords`. */
export function sizeRecords(items: ExtractedItem[], max = MAX_RECORDS): RecordSizes[] {
  return items.slice(0, max).flatMap((item) => {
    if (!Object.values(item).some((value) => printValue(value))) return [];
    const sizes: RecordSizes = {};
    for (const [name, value] of Object.entries(item)) {
      const size = EXACT_ONLY.test(name) ? undefined : sizeOf(value);
      if (size !== undefined) sizes[name] = size;
    }
    return [sizes];
  });
}

export const isNearSize = (before: number | undefined, value: unknown): boolean => {
  const now = sizeOf(value);
  return before !== undefined && now !== undefined && Math.abs(now - before) <= MAX_STEPS_APART;
};

/** "stars" and `class="star-count"`, "votes" and "12 votes": the page calls the number what the field is called. */
function isNamedLike(field: string, ...labels: Array<string | undefined>): boolean {
  const stem = field.toLowerCase().replace(/[^a-z]/g, "").replace(/(?:count|counts|number|num|total)$/, "").slice(0, 5).replace(/s$/, "");
  return stem.length >= 3 && labels.some((label) => label?.toLowerCase().replace(/[^a-z]/g, "").includes(stem));
}

/** Enough numbers of clearly different size, nearly all of them where they were: no other number does that. */
const isFoundBySize = (sizes: number[], near: number): boolean =>
  sizes.length >= 4 && Math.max(...sizes) - Math.min(...sizes) >= 3 * MAX_STEPS_APART && near / sizes.length >= 0.8;

/** Fields that tell records apart, the most telling first. A price or a language is shared by many. */
function identityFields(records: RecordPrint[]): string[] {
  const names = new Set(records.flatMap((r) => Object.keys(r)));
  const rank = (n: string) => (n === "url" ? 0 : n === "title" ? 1 : 2);
  return [...names]
    .filter((name) => {
      const values = records.map((r) => r[name]).filter(Boolean);
      if (values.some((v) => v === YES || v === NO)) return false;
      return values.length >= Math.min(2, records.length) && new Set(values).size >= Math.ceil(values.length * 0.8);
    })
    .sort((a, b) => rank(a) - rank(b));
}

/** What is looked for in every record. Two jobs can be called the same, and still each has its name. */
const soughtIn = (records: RecordPrint[]): string[] => [...identityFields(records).slice(0, 2), ...(records.some((r) => r.title) ? ["title"] : [])];

/** How many of the old records an answer contains, compared by the field that tells them apart best. */
export function countKnown(records: RecordPrint[], items: ExtractedItem[]): number {
  if (records.length === 1) {
    const [only] = records;
    const names = Object.keys(only!);
    return items.some((i) => share(names.filter((n) => printValue(i[n]) === only![n]).length, names.length) >= 0.5) ? 1 : 0;
  }
  let best = 0;
  for (const name of identityFields(records).slice(0, 4)) {
    const now = new Set(items.map((i) => printValue(i[name])).filter(Boolean));
    best = Math.max(best, records.filter((r) => r[name] && now.has(r[name])).length);
  }
  return best;
}

/**
 * The list itself returns at least half of the old records, and they stand close together. An article that
 * happens to link to the same entries has them scattered among everything else it links to.
 */
export function isSameList(records: RecordPrint[], items: ExtractedItem[], minDensity = 0.15): boolean {
  if (records.length === 0) return false;
  const matched = countKnown(records, items);
  const enough = Math.max(Math.min(2, records.length), Math.ceil(records.length / 2));
  if (matched < enough) return false;
  if (records.length === 1) return true;
  // One field at a time: a company of the first entry may well come up again further down.
  return identityFields(records)
    .slice(0, 4)
    .some((name) => {
      const known = new Set(records.map((r) => r[name]).filter(Boolean));
      const at = items.flatMap((item, i) => (known.has(printValue(item[name]) ?? "") ? [i] : []));
      const found = new Set(at.map((i) => printValue(items[i]![name]))).size;
      return found >= enough && found / (at.at(-1)! + 1) >= minDensity;
    });
}

/**
 * Whether a list holds more than the one that is known. The rules of a repair can be wider than they should be: they give
 * all known entries and rows of something else after them. `total` is how many there were. A memory from before 1.4.5 has
 * none, and there one with room left tells it. A list can have grown since then. With `isAlone` there is no answer for other
 * inputs to compare it with, so nobody can tell a new entry from one of another list, and none may be more.
 */
export function holdsMore(known: { records: RecordPrint[]; total?: number; isCut?: boolean }, items: ExtractedItem[], isAlone = false): boolean {
  const was = known.total ?? (!known.isCut && known.records.length < MAX_RECORDS ? known.records.length : undefined);
  return was !== undefined && items.length > (isAlone ? was : Math.ceil(was * 1.5) + 1);
}

/**
 * Rows that are not what was asked for: they stand there for two different inputs, and they were not in the answer that was
 * right before. A box with things that sell well can look like the list itself.
 */
export function strangersIn(known: { records: RecordPrint[] }, forKnown: ExtractedItem[], forOthers: ExtractedItem[]): number {
  const names = identityFields(known.records).slice(0, 4);
  const mark = (item: ExtractedItem): string => JSON.stringify(names.map((name) => printValue(item[name]) ?? ""));
  const were = new Set(known.records.map((r) => JSON.stringify(names.map((name) => r[name] ?? ""))));
  const others = new Set(forOthers.map(mark));
  return forKnown.map(mark).filter((is) => others.has(is) && !were.has(is)).length;
}

function share(part: number, whole: number): number {
  return whole === 0 ? 0 : part / whole;
}

/** A field counts as found when it gives the old value for most records. Counters move, so not for all. */
function isFieldFound(hits: number, known: number): boolean {
  return hits >= 1 && share(hits, known) >= (known >= 4 ? 0.3 : 0.5);
}

// ---------------------------------------------------------------------------------------------- JSON

interface Leaf {
  path: string;
  value: unknown;
}

export function leavesOf(row: unknown, limit = 250): Leaf[] {
  const out: Leaf[] = [];
  const walk = (value: unknown, path: string, depth: number) => {
    if (out.length >= limit || depth > 5) return;
    if (Array.isArray(value)) {
      value.slice(0, 2).forEach((v, i) => walk(v, path ? `${path}.${i}` : String(i), depth + 1));
    } else if (value && typeof value === "object") {
      for (const [key, v] of Object.entries(value)) {
        if (/^(?:__proto__|constructor|prototype)$/.test(key)) continue;
        const part = encodeJsonKeySegment(key);
        walk(v, path ? `${path}.${part}` : part, depth + 1);
      }
    } else if (value !== null && value !== undefined && path) out.push({ path, value });
  };
  walk(row, "", 0);
  return out;
}

export function listsOf(json: unknown): Array<{ path: string; rows: unknown[] }> {
  const out: Array<{ path: string; rows: unknown[] }> = [];
  const walk = (value: unknown, path: string, depth: number) => {
    if (out.length >= 200 || depth > 8 || !value || typeof value !== "object") return;
    if (Array.isArray(value)) {
      const rows = value.filter((v) => v && typeof v === "object");
      if (rows.length > 0) out.push({ path: path || "$", rows: rows.slice(0, MAX_ROWS) });
      // The parts of a page often stand in one array, each with a list of its own.
      if (path) value.slice(0, value.length <= 30 ? 30 : 3).forEach((v, i) => walk(v, `${path}.${i}`, depth + 1));
      return;
    }
    // Records can also be filed under their ids instead of standing in a row.
    const filed = Object.entries(value);
    const isId = (key: string) => key.length >= 4 && /^[\w:-]+$/.test(key) && /\d/.test(key);
    if (filed.length >= 2 && filed.every(([key, v]) => isId(key) && v && typeof v === "object" && !Array.isArray(v))) {
      out.push({ path: path ? `${path}.*` : "*", rows: filed.slice(0, MAX_ROWS).map(([, v]) => v) });
    }
    for (const [key, v] of filed) {
      if (/^(?:__proto__|constructor|prototype)$/.test(key)) continue;
      const part = encodeJsonKeySegment(key);
      walk(v, path ? `${path}.${part}` : part, depth + 1);
    }
  };
  walk(json, "", 0);
  return out;
}

/** For an action that returns one thing: the answer itself, and each object in it. */
export function objectsOf(json: unknown): Array<{ path: string; rows: unknown[] }> {
  const out: Array<{ path: string; rows: unknown[] }> = [];
  const walk = (value: unknown, path: string, depth: number) => {
    if (out.length >= 100 || depth > 4 || !value || typeof value !== "object") return;
    if (!Array.isArray(value)) out.push({ path: path || "$", rows: [value] });
    for (const [key, v] of Object.entries(value).slice(0, 60)) {
      if (/^(?:__proto__|constructor|prototype)$/.test(key)) continue;
      const part = encodeJsonKeySegment(key);
      walk(v, path ? `${path}.${part}` : part, depth + 1);
    }
  };
  walk(json, "", 0);
  return out;
}

/** The old rule without the part that says where the value is. */
function conversionOf(rule: FieldExtractRule | undefined): FieldExtractRule {
  const { path: _p, fallbackPaths: _fp, selector: _s, fallbackSelectors: _fs, labelMatch: _l, column: _c, attr: _a, joinAll: _j, ...rest } =
    rule ?? { transform: "trim", regexGroup: 1 };
  return rest;
}

/** The old conversion, and the same without its pattern: new markup often has the bare value. */
function conversions(name: string, rule: FieldExtractRule | undefined): FieldExtractRule[] {
  const old = conversionOf(rule ?? { transform: /url$/i.test(name) ? "url" : "trim", regexGroup: 1 });
  const { regex, ...plain } = old;
  return regex ? [old, plain] : [old];
}

/** 2 when the last part of a path is the old one, 1 when it is the name of the field. */
function nameLikeness(path: string, field: string, oldPath: string | undefined): number {
  const last = (p: string) => p.split(".").filter((x) => !/^\d+$/.test(x)).pop()?.toLowerCase().replace(/[_-]/g, "") ?? "";
  if (oldPath && last(path) === last(oldPath)) return 2;
  return last(path) === field.toLowerCase().replace(/[_-]/g, "") ? 1 : 0;
}

function findInJson(body: string, records: RecordPrint[], oldFields: FieldRules, pageUrl: string, sizes: RecordSizes[]): FoundList | null {
  let json: unknown;
  try {
    json = JSON.parse(body);
  } catch {
    return null;
  }
  const identities = identityFields(records);
  let best: FoundList | null = null;
  for (const { path, rows } of records.length === 1 ? objectsOf(json) : listsOf(json)) {
    tick();
    const leaves = rows.map((row) => leavesOf(row));
    const convert = (name: string) => conversions(name, oldFields[name]);
    /** Rows by record, joined through one field that tells records apart. */
    let join: { rowOf: Map<number, number>; name: string; path: string; rule: FieldExtractRule } | null = null;
    for (const name of identities.slice(0, 4)) {
      const wanted = new Map(records.flatMap((r, i) => (r[name] ? [[r[name], i] as const] : [])));
      for (const rule of convert(name)) {
        const hits = new Map<string, Map<number, number>>();
        leaves.forEach((row, rowIndex) => {
          tick();
          for (const leaf of row) {
            const record = wanted.get(printValue(applyTransform(leaf.value, rule, pageUrl)) ?? "");
            if (record === undefined) continue;
            const found = hits.get(leaf.path) ?? new Map<number, number>();
            if (!found.has(record)) found.set(record, rowIndex);
            hits.set(leaf.path, found);
          }
        });
        for (const [leafPath, rowOf] of hits) {
          if (!join || rowOf.size > join.rowOf.size) join = { rowOf, name, path: leafPath, rule };
        }
      }
    }
    if (!join || join.rowOf.size < Math.min(2, records.length)) continue;
    if (best && join.rowOf.size < best.matched) continue;
    const fields: FieldRules = {};
    const missing: string[] = [];
    for (const name of new Set([...Object.keys(oldFields), ...soughtIn(records)])) {
      const known = [...join.rowOf].filter(([record]) => records[record]![name]);
      if (known.length === 0) {
        // Empty in every record we remember, so nothing is lost by keeping its rule.
        if (oldFields[name]?.path) fields[name] = oldFields[name]!;
        continue;
      }
      let top = null as { hits: number; alike: number; rule: FieldExtractRule } | null;
      for (const rule of convert(name)) {
        const votes = new Map<string, number>();
        for (const [record, row] of known) {
          for (const leaf of leaves[row]!) {
            if (printValue(applyTransform(leaf.value, rule, pageUrl)) === records[record]![name]) {
              votes.set(leaf.path, (votes.get(leaf.path) ?? 0) + 1);
            }
          }
        }
        for (const [leafPath, hits] of votes) {
          const alike = nameLikeness(leafPath, name, oldFields[name]?.path);
          const closer = top?.hits === hits && (alike > top.alike || (alike === top.alike && leafPath.length < top.rule.path!.length));
          if (!top || hits > top.hits || closer) top = { hits, alike, rule: { ...rule, path: leafPath } };
        }
      }
      // "true" stands in many places: only one with a fitting name counts.
      const vague = known.every(([record]) => [YES, NO].includes(records[record]![name]));
      const rowOf = new Map(known);
      const bySize = () => {
        const sized = known.filter(([record]) => sizes[record]?.[name] !== undefined);
        const rule = conversionOf(oldFields[name]);
        if (rule.transform !== "number") return undefined;
        const votes = new Map<string, number>();
        for (const [record] of sized) {
          for (const leaf of leaves[rowOf.get(record)!]!) {
            if (isNearSize(sizes[record]![name], applyTransform(leaf.value, rule, pageUrl))) votes.set(leaf.path, (votes.get(leaf.path) ?? 0) + 1);
          }
        }
        const fit = [...votes].filter(([, near]) => isFoundBySize(sized.map(([record]) => sizes[record]![name]!), near));
        const same = fit.filter(([path]) => nameLikeness(path, name, oldFields[name]?.path) > 0);
        const alike = fit.filter(([path]) => isNamedLike(name, path));
        const only = same.length === 1 ? same[0] : alike.length === 1 ? alike[0] : undefined;
        return only ? { ...rule, path: only[0] } : undefined;
      };
      if (top && isFieldFound(top.hits, known.length) && !(vague && top.alike === 0)) fields[name] = top.rule;
      else {
        const found = oldFields[name] && bySize();
        if (found) fields[name] = found;
        else if (oldFields[name]) missing.push(name);
      }
    }
    if (Object.keys(fields).length === 0) continue;
    // One value of a single record can stand anywhere; most of them together cannot.
    if (records.length === 1 && share(Object.keys(fields).length, Object.keys(records[0]!).length) < 0.5) continue;
    const list: FoundList = { responseType: "json", itemsPath: path, fields, matched: join.rowOf.size, missing };
    if (!best || list.matched > best.matched || list.missing.length < best.missing.length) best = list;
  }
  return best;
}

// ---------------------------------------------------------------------------------------------- HTML

type Element = Extract<CheerioAnyNode, { tagName: string }>;

const NOT_CONTENT = "script, style, noscript, svg, template";
const STATE_CLASS = /^(?:active|selected|current|first|last|odd|even|open|hidden|show|visible|is-|has-|js-)/i;
/** Made by a build step: gone with the next release of the site. */
const BUILD_CLASS = /(?:^|[-_])(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{5,}$|^(?:css|sc|jsx|emotion)-/i;

export function isElement(node: CheerioAnyNode | null | undefined): node is Element {
  return Boolean(node && "tagName" in node && typeof (node as Element).tagName === "string");
}

/** Text of an element, or nothing when it is longer than a value would be. */
export function shortText(el: Element, max = MAX_TEXT): string | undefined {
  let text = "";
  const stack: CheerioAnyNode[] = [...el.children].reverse();
  while (stack.length > 0) {
    const node = stack.pop()!;
    if (node.type === "text") text += (node as unknown as { data: string }).data;
    else if ("children" in node) {
      text += " ";
      stack.push(...[...node.children].reverse());
    }
    if (text.length > max * 3) return undefined;
  }
  text = clean(text);
  return text && text.length <= max ? text : undefined;
}

function classesOf(el: Element): string[] {
  return (el.attribs?.class ?? "").slice(0, 2_000).split(/\s+/).slice(0, 40).filter((c) => /^[A-Za-z_][\w-]*$/.test(c) && !STATE_CLASS.test(c));
}

function parentOf(el: Element): Element | undefined {
  return isElement(el.parent as CheerioAnyNode) ? (el.parent as Element) : undefined;
}

/** The places where one record's value may stand inside its element. */
function valuesOf($: CheerioAPI, el: Element): Array<{ attr?: string; raw: string; regex?: string }> {
  const out: Array<{ attr?: string; raw: string }> = [];
  for (const attr of ["href", "src", "id", "datetime", "content", "title", "aria-label", "alt", "value", "data-src", "data-price", "data-id", "data-value"]) {
    const raw = el.attribs?.[attr];
    if (raw && raw.length <= 2_000) out.push({ attr, raw });
  }
  if (shortText(el, 6_000)) out.push({ raw: extractReadableElementText($, $(el)) });
  return out;
}

/** Numbers and names inside a link: an order number often stands nowhere else on the page. */
function partsOfLink(el: Element): Array<{ attr: string; raw: string; regex: string }> {
  const href = el.attribs?.href;
  if (!href || href.length > 500) return [];
  return [...href.matchAll(/([?&][a-z_-]{1,20}=)([\w-]{2,64})/gi)].slice(0, 8).map(([, before, value]) => ({ attr: "href", raw: href, regex: `${before!.slice(1)}(${/^\d+$/.test(value!) ? "\\d+" : "[\\w-]+"})` }));
}

/** Whether the site itself says what stands there. Boxes around it hold the same words only until something is added. */
export const isNamedBySite = (selector: string | undefined): boolean => /^\[(?:itemprop|data-testid|data-test)="[^"]*"\]$/.test(selector ?? "");

/** Ways to name an element inside its record, from sturdy to loose. */
export function namesInside(el: Element, record: Element): string[] {
  if (el === record) return ["@self"];
  const tag = el.tagName.toLowerCase();
  const names: string[] = [];
  const saidOf = (of: Element, attrs: string[]) =>
    attrs.flatMap((attr) => (/^[\w -]{1,60}$/.test(of.attribs?.[attr] ?? "") ? [`[${attr}="${of.attribs![attr]}"]`] : []));
  names.push(...saidOf(el, ["itemprop", "data-testid", "data-test", "rel"]));
  const classes = classesOf(el).sort((a, b) => Number(BUILD_CLASS.test(a)) - Number(BUILD_CLASS.test(b)));
  for (const c of classes.slice(0, 4)) names.push(`${tag}.${c}`);
  const parent = parentOf(el);
  if (parent && parent !== record) {
    // A link in the box that is called the title is the one of the title, also where a row has another link before it.
    for (const said of saidOf(parent, ["itemprop", "data-testid", "data-test"])) names.push(`${said} ${tag}`);
    for (const c of classesOf(parent).slice(0, 3)) names.push(`${parent.tagName.toLowerCase()}.${c} ${tag}`);
    names.push(`${parent.tagName.toLowerCase()} ${tag}`);
  }
  names.push(tag);
  // Values without a name of their own: the kind of link they are, then their place in the row.
  const inLink = tag === "a" ? el : parent?.tagName.toLowerCase() === "a" ? parent : undefined;
  const kind = /\/([a-z][a-z_-]{1,30}\?[a-z_-]{1,20}=)/i.exec(inLink?.attribs?.href ?? "")?.[1];
  if (kind) names.push(`a[href*="${kind}"]`);
  // "/org/repo/stargazers": what such a link is for stands at its end.
  const end = /\/([a-z][a-z_-]{3,30})\/?$/i.exec(inLink?.attribs?.href ?? "")?.[1];
  if (end && /^[\d.,]+[km]?$/i.test(shortText(el) ?? "")) names.push(`a[href$="/${end}"]`);
  const place: string[] = [];
  for (let e: Element | undefined = el; e && e !== record && place.length < 4; e = parentOf(e)) {
    const [named] = classesOf(e).filter((c) => !BUILD_CLASS.test(c));
    if (named && e !== el) {
      place.unshift(`${e.tagName.toLowerCase()}.${named}`);
      break;
    }
    const siblings = (e.parent && "children" in e.parent ? e.parent.children : []).filter((c) => isElement(c as CheerioAnyNode));
    place.unshift(`${e.tagName.toLowerCase()}:nth-child(${siblings.indexOf(e as never) + 1})`);
  }
  if (place.length > 0) names.push(place.join(" > "));
  return names.filter(isSafeCssSelector);
}

/** Selectors that could stand for all given elements at once. */
export function namesForAll(els: Element[]): string[] {
  const tags = new Set(els.map((e) => e.tagName.toLowerCase()));
  if (tags.size !== 1) return [];
  const tag = [...tags][0]!;
  const common = classesOf(els[0]!)
    .filter((c) => els.every((e) => classesOf(e).includes(c)))
    .sort((a, b) => Number(BUILD_CLASS.test(a)) - Number(BUILD_CLASS.test(b)));
  const own: string[] = common.slice(0, 5).map((c) => `${tag}.${c}`);
  if (common.length >= 2) own.push(`${tag}.${common[0]}.${common[1]}`);
  for (const attr of ["data-testid", "data-test", "itemtype", "role", "itemprop"]) {
    const value = els[0]!.attribs?.[attr];
    if (value && /^[\w:/. -]{1,80}$/.test(value) && els.every((e) => e.attribs?.[attr] === value)) own.push(`${tag}[${attr}="${value}"]`);
  }
  const under: string[] = [];
  let parent = parentOf(els[0]!);
  for (let up = 0; parent && up < 4; up++) {
    const p = parent;
    const inner = up === 0 ? ">" : " ";
    const name = p.tagName.toLowerCase();
    if (/^[A-Za-z][\w-]*$/.test(p.attribs?.id ?? "")) under.push(`#${p.attribs!.id} ${inner} ${tag}`);
    for (const c of classesOf(p).slice(0, 3)) under.push(`${name}.${c} ${inner} ${tag}`);
    if (up === 0 && /^(?:ul|ol|tbody|main|channel|feed|rss)$/.test(name)) under.push(`${name} > ${tag}`);
    parent = parentOf(p);
  }
  return [...own, ...under, tag].map((s) => s.replace(/\s+/g, " ")).filter(isSafeCssSelector);
}

function findInHtml(body: string, records: RecordPrint[], oldFields: FieldRules, pageUrl: string, sizes: RecordSizes[]): FoundList | null {
  const isXml = /^<(?:rss|feed|\?xml)\b/i.test(body.trimStart());
  const $ = loadPage(body, { xml: isXml });
  if (!isXml) $(NOT_CONTENT).remove();
  const identities = identityFields(records).slice(0, 4);
  if (identities.length === 0) return null;

  const wanted = new Map<string, Array<{ record: number; name: string }>>();
  records.forEach((r, record) => {
    for (const name of identities) {
      if (r[name]) wanted.set(r[name]!, [...(wanted.get(r[name]!) ?? []), { record, name }]);
    }
  });
  const url: FieldExtractRule = { transform: "url", regexGroup: 1 };
  const oldUrl = conversionOf(oldFields.url ?? url);

  /** Groups of places that are built alike: the same field at the same depth of the same tags. */
  const groups = new Map<string, Map<number, Element[]>>();
  let looked = 0;
  $("*").each((_i, node) => {
    if (++looked > MAX_ELEMENTS) return false;
    tick();
    if (!isElement(node)) return undefined;
    const prints = new Set<string>();
    const href = node.attribs?.href;
    if (href) {
      for (const rule of [url, oldUrl]) {
        const p = printValue(applyTransform(href, rule, pageUrl));
        if (p) prints.add(p);
      }
    }
    const text = node.children.length <= 12 ? shortText(node) : undefined;
    const p = text && printValue(text);
    if (p) prints.add(p);
    for (const print of prints) {
      for (const { record, name } of wanted.get(print) ?? []) {
        const chain: string[] = [];
        for (let e: Element | undefined = node; e && chain.length < 12; e = parentOf(e)) chain.push(e.tagName);
        const key = `${name}|${chain.join(">")}`;
        const group = groups.get(key) ?? new Map<number, Element[]>();
        const places = group.get(record) ?? [];
        if (places.length < 6) places.push(node);
        group.set(record, places);
        groups.set(key, group);
      }
    }
    return undefined;
  });

  const ranked = [...groups.values()].filter((g) => g.size >= Math.min(2, records.length)).sort((a, b) => b.size - a.size).map(inOnePlace);
  let best: FoundList | null = null;
  for (const group of ranked.slice(0, 8)) {
    if (best && (group.size < best.matched || best.missing.length === 0)) break;
    const found = rulesFor($, group, records, oldFields, pageUrl, sizes);
    if (!found) continue;
    const items = extractFromHtml(body, found.itemSelector!, undefined, found.fields, undefined, MAX_ROWS, undefined, { pageUrl });
    const matched = countKnown(records, items);
    if (matched < Math.min(2, records.length)) continue;
    if (!best || matched > best.matched || (matched === best.matched && found.missing.length < best.missing.length)) {
      best = { ...found, matched };
    }
  }
  return best;
}

/** A menu often repeats what the list shows. The records of one list stand in one box, so take them from there. */
function inOnePlace(group: Map<number, Element[]>): Map<number, Element> {
  const first = new Map([...group].map(([record, places]) => [record, places[0]!]));
  if ([...group.values()].every((places) => places.length === 1)) return first;
  const inside = new Map<Element, Map<number, Element>>();
  let best: { box: Map<number, Element>; depth: number } | null = null;
  for (const [record, places] of group) {
    for (const place of places) {
      for (let e: Element | undefined = place; e; e = parentOf(e)) {
        const box = inside.get(e) ?? new Map<number, Element>();
        if (!box.has(record)) box.set(record, place);
        inside.set(e, box);
      }
    }
  }
  for (const [el, box] of inside) {
    let depth = 0;
    for (let e: Element | undefined = el; e; e = parentOf(e)) depth++;
    if (!best || box.size > best.box.size || (box.size === best.box.size && depth > best.depth)) best = { box, depth };
  }
  return best && best.box.size === group.size ? best.box : first;
}

function rulesFor(
  $: CheerioAPI,
  group: Map<number, Element>,
  records: RecordPrint[],
  oldFields: FieldRules,
  pageUrl: string,
  sizes: RecordSizes[],
): Omit<FoundList, "matched"> | null {
  // A record reaches up to the last element that holds no other record.
  const inside = new Map<Element, number>();
  for (const el of group.values()) {
    for (let e: Element | undefined = el; e; e = parentOf(e)) inside.set(e, (inside.get(e) ?? 0) + 1);
  }
  const boxes = new Map<number, Element>();
  for (const [record, el] of group) {
    if (records.length === 1) {
      const page = $("body").get(0) ?? $.root().children().get(0);
      if (isElement(page as CheerioAnyNode)) boxes.set(record, page as Element);
      continue;
    }
    let box = el;
    for (let p = parentOf(box); p && inside.get(p) === 1 && !/^(?:body|html)$/i.test(p.tagName); p = parentOf(box)) box = p;
    boxes.set(record, box);
  }
  const all = [...boxes.values()];

  const fields: FieldRules = {};
  const missing: string[] = [];
  const names = new Set([...Object.keys(oldFields), ...soughtIn(records)]);
  for (const name of names) {
    const known = [...boxes].filter(([record]) => records[record]![name]);
    const old = oldFields[name];
    if (known.length === 0) {
      // Empty in every record we remember, so nothing is lost by keeping its rule.
      if (old?.selector) fields[name] = old;
      continue;
    }
    let top = null as { hits: number; rule: FieldExtractRule } | null;
    const tried = new Set<string>();
    const others: FieldExtractRule[] = [];
    const hitsOf = (rule: FieldExtractRule) =>
      known.filter(([r, b]) => {
        tick();
        return printValue(readField($, $(b), rule, pageUrl)) === records[r]![name];
      });
    for (const conversion of conversions(name, old)) {
      for (const [record, box] of known) {
        // Cards of one list can be built in two or three ways: look at one more of those not covered yet.
        if (top && hitsOf(top.rule).some(([r]) => r === record)) continue;
        const nodes = [box, ...$(box).find("*").toArray().slice(0, MAX_ELEMENTS_PER_RECORD)].filter(isElement);
        for (const node of nodes) {
          tick();
          for (const { attr, raw, regex } of [...valuesOf($, node), ...(conversion.regex || conversion.transform === "url" ? [] : partsOfLink(node))]) {
            const asked = regex ? { ...conversion, regex, regexGroup: 1 } : conversion;
            if (printValue(applyTransform(raw, asked, pageUrl)) !== records[record]![name]) continue;
            for (const selector of namesInside(node, box)) {
              const id = `${asked.regex ?? ""}|${attr ?? ""}|${selector}`;
              if (tried.has(id) || tried.size > 900) continue;
              tried.add(id);
              const rule: FieldExtractRule = { ...asked, selector, ...(attr ? { attr } : {}) };
              const hits = hitsOf(rule).length;
              others.push(rule);
              const wasAttr = Boolean(old?.attr) === Boolean(attr);
              const better =
                !top ||
                hits > top.hits ||
                (hits === top.hits && wasAttr && Boolean(old?.attr) !== Boolean(top.rule.attr)) ||
                (hits === top.hits && attr === top.rule.attr && asked.regex === top.rule.regex && isNamedBySite(selector) && !isNamedBySite(top.rule.selector));
              if (better) top = { hits, rule };
            }
          }
        }
        if (top && top.hits === known.length) break;
      }
      if (top && top.hits === known.length) break;
    }
    if (top && isFieldFound(top.hits, known.length)) fields[name] = withFallbacks(top.rule, others, known.length, hitsOf);
    else if (old) {
      const found = bySize($, name, known.map(([record, box]) => ({ box, size: sizes[record]?.[name] })), conversionOf(old), pageUrl);
      if (found) fields[name] = found;
      else missing.push(name);
    }
  }
  // The link inside of what the site calls the title is the one of the title, whatever else a row links to.
  const { title, url } = fields;
  if (title && url && !title.attr && !url.regex && isNamedBySite(title.selector) && !isNamedBySite(url.selector)) {
    const inTitle: FieldExtractRule = { ...url, selector: `${title.selector} a`, attr: "href", fallbackSelectors: undefined };
    const right = (rule: FieldExtractRule) => [...boxes].filter(([r, b]) => records[r]!.url && printValue(readField($, $(b), rule, pageUrl)) === records[r]!.url).length;
    if (right(inTitle) >= Math.max(1, right(url))) fields.url = inTitle;
  }
  // Every card of the list has these; a selector that also catches other boxes shows by their absence.
  const main = ["url", "title"].filter((n) => fields[n]);
  if (main.length === 0) main.push(...Object.keys(fields).slice(0, 1));
  if (main.length === 0) return null;

  if (records.length === 1) {
    const enough = share(Object.keys(fields).length, Object.keys(records[0]!).length) >= 0.5;
    // The first of several that look the same is the right one here by chance. On a page that has none of its own, the first is
    // somebody else's. So one fact at least has to stand at a place that the page has only once, whatever its number in a row.
    const isOnlyOne = Object.values(fields).some((rule) => {
      if (!rule.selector || rule.selector === "@self" || /:nth-|:first|:last/.test(rule.selector)) return false;
      return $(rule.selector).toArray().filter((node) => isElement(node) && $(node).text().trim() !== "").length === 1;
    });
    if (!isOnlyOne) return null;
    return enough ? { responseType: "html", itemSelector: all[0]!.tagName.toLowerCase(), fields, missing } : null;
  }
  let best = null as { selector: string; good: number } | null;
  for (const selector of namesForAll(all)) {
    tick();
    const matches = $(selector).toArray().filter(isElement);
    if (!all.every((box) => matches.includes(box))) continue;
    const sample = matches.slice(0, MAX_ROWS);
    const good = Math.min(...main.map((n) => share(sample.filter((m) => readField($, $(m), fields[n]!, pageUrl) !== null).length, sample.length)));
    const closer = best && good === best.good && BUILD_CLASS.test(best.selector) && !BUILD_CLASS.test(selector);
    if (!best || good > best.good + 0.05 || closer) best = { selector, good };
  }
  if (!best || best.good < 0.6) return null;
  return { responseType: "html", itemSelector: best.selector, fields, missing };
}

/** A counter whose values have all moved: the one place in every record with a number of about the old size. */
function bySize($: CheerioAPI, name: string, known: Array<{ box: Element; size: number | undefined }>, conversion: FieldExtractRule, pageUrl: string): FieldExtractRule | null {
  const sized = known.flatMap(({ box, size }) => (size === undefined ? [] : [{ box, size }]));
  if (sized.length < 4 || conversion.transform !== "number") return null;
  const nearOf = (rule: FieldExtractRule) => sized.filter(({ box, size }) => isNearSize(size, readField($, $(box), rule, pageUrl))).length;
  /** `around`: how much text stands with the number. The number alone is meant, not the row it is in. */
  const fit: Array<{ rule: FieldExtractRule; around: number }> = [];
  const tried = new Set<string>();
  for (const { box, size } of sized.slice(0, 3)) {
    for (const node of $(box).find("*").toArray().slice(0, MAX_ELEMENTS_PER_RECORD).filter(isElement)) {
      tick();
      for (const { attr, raw, regex } of valuesOf($, node)) {
        if (regex || !isNearSize(size, applyTransform(raw, conversion, pageUrl))) continue;
        const { class: names, title, href } = node.attribs ?? {};
        if (!isNamedLike(name, names, title, node.attribs?.["aria-label"], href?.split("/").pop(), raw.slice(0, 40), parentOf(node)?.attribs?.class)) continue;
        for (const selector of namesInside(node, box)) {
          const id = `${attr ?? ""}|${selector}`;
          // A loose name such as `i` may mean the number before this one.
          if (tried.has(id) || tried.size > 300 || $(box).find(selector).get(0) !== node) continue;
          tried.add(id);
          const rule: FieldExtractRule = { ...conversion, selector, ...(attr ? { attr } : {}) };
          if (isFoundBySize(sized.map((s) => s.size), nearOf(rule))) fit.push({ rule, around: raw.length });
        }
      }
    }
  }
  // Two numbers of the same size side by side cannot be told apart, so then it is neither.
  const readsOf = (rule: FieldExtractRule) => sized.map(({ box }) => readField($, $(box), rule, pageUrl));
  if (fit.length === 0) return null;
  const { rule } = fit.reduce((best, one) => (one.around < best.around ? one : best));
  const reads = readsOf(rule);
  const isSameNumber = (other: FieldExtractRule) => readsOf(other).filter((n, i) => n === reads[i]).length >= sized.length * 0.8;
  return fit.every((one) => isSameNumber(one.rule)) ? rule : null;
}

/** Adds the ways to read a field in those records where the main one finds nothing. */
function withFallbacks(
  rule: FieldExtractRule,
  others: FieldExtractRule[],
  all: number,
  hitsOf: (rule: FieldExtractRule) => Array<[number, Element]>,
): FieldExtractRule {
  const covered = new Set(hitsOf(rule).map(([r]) => r));
  const fallbacks: string[] = [];
  while (covered.size < all && fallbacks.length < 3) {
    let best = { selector: "", gain: [] as number[] };
    for (const other of others) {
      if (other.attr !== rule.attr || other.regex !== rule.regex || other.selector === rule.selector || other.selector === "@self") continue;
      const gain = hitsOf(other).map(([r]) => r).filter((r) => !covered.has(r));
      if (gain.length > best.gain.length) best = { selector: other.selector!, gain };
    }
    if (best.gain.length === 0) break;
    fallbacks.push(best.selector);
    for (const r of best.gain) covered.add(r);
  }
  if (fallbacks.length === 0) return rule;
  // Where the main one reads something else, and not nothing, the others would never have their turn. Then they go first.
  const inTurn = (selectors: string[]): FieldExtractRule => ({ ...rule, selector: selectors[0]!, fallbackSelectors: selectors.slice(1) });
  const [mainFirst, mainLast] = [inTurn([rule.selector!, ...fallbacks]), inTurn([...fallbacks, rule.selector!])];
  return hitsOf(mainLast).length > hitsOf(mainFirst).length ? mainLast : mainFirst;
}

function readField($: CheerioAPI, box: Cheerio<any>, rule: FieldExtractRule, pageUrl: string): string | number | boolean | null {
  for (const selector of [rule.selector!, ...(rule.fallbackSelectors ?? [])]) {
    const target = selector === "@self" ? box : box.find(selector).first();
    const raw = target.length === 0 ? undefined : rule.attr ? target.attr(rule.attr) : extractReadableElementText($, target);
    if (raw?.trim()) return applyTransform(raw, rule, pageUrl);
  }
  return null;
}

// -------------------------------------------------------------------------------------------- Either

/** Looks for the known records in one answer of the site and writes the rules that read them there. */
export function findKnownList(opts: {
  body: string;
  contentType?: string;
  records: RecordPrint[];
  /** Sizes of the numbers in the same records, to find counters again that have moved. */
  sizes?: RecordSizes[];
  oldFields: FieldRules;
  pageUrl: string;
  budgetMs?: number;
}): FoundList | null {
  const records = opts.records.slice(0, MAX_RECORDS);
  if (records.length === 0 || !opts.body) return null;
  stopAt = Date.now() + (opts.budgetMs ?? SEARCH_MS);
  const looksJson = /json/i.test(opts.contentType ?? "") || /^\s*[[{]/.test(opts.body);
  try {
    return looksJson
      ? findInJson(opts.body, records, opts.oldFields, opts.pageUrl, opts.sizes ?? [])
      : findInHtml(opts.body, records, opts.oldFields, opts.pageUrl, opts.sizes ?? []);
  } catch {
    return null;
  } finally {
    stopAt = Infinity;
  }
}

/** What the found rules return, read the way a run reads it. */
export function readFoundList(found: FoundList, body: string, pageUrl: string, limit: number): ExtractedItem[] {
  return found.responseType === "json"
    ? extractFromJson(body, found.itemsPath, found.fields, pageUrl, limit, undefined, { allowAutoEnrich: false })
    : extractFromHtml(body, found.itemSelector!, undefined, found.fields, undefined, limit, undefined, { pageUrl });
}

/** Only the place and the rules change; address, headers and everything else of the request stay. */
export function withFoundList(t1: Tier1Http, found: FoundList): Tier1Http {
  const { itemsPath: _path, itemSelector: _selector, fallbackItemSelectors: _fallbacks, ...rest } = t1;
  return {
    ...rest,
    responseType: found.responseType,
    ...(found.itemsPath ? { itemsPath: found.itemsPath } : {}),
    ...(found.itemSelector ? { itemSelector: found.itemSelector } : {}),
    fields: found.fields,
  };
}
