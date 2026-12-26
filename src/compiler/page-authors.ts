import { loadPage, type CheerioAnyNode } from "../engine/bounded-dom.js";
import { MAX_STEPS_APART, type RecordPrint, type RecordSizes } from "./find-records.js";

/**
 * Tells what a site says on its pages from what its visitors wrote there. A comment can hold the same links as
 * the list above it, and whoever wrote it can change it tomorrow. So what goes to everybody is read only from
 * rows that show that the code of the site made them.
 */

type Page = ReturnType<typeof loadPage>;
type Node = CheerioAnyNode;

/** Parts of a site where visitors publish their own pages. */
export const WRITTEN_BY_PEOPLE = /(?:^|\/)(?:u|users?|members?|profiles?|people|authors?|~[\w-]+|@[\w-]+)(?:\/|$)/i;

const words = (text: string): Set<string> => new Set(text.split(" "));
const COMMENT_WORDS = words("comment comments commentlist commenter reply replies review reviews reviewer testimonial testimonials guestbook disqus");
/** "comment-count" and "has-comments" say something about comments; they do not hold any. */
const ABOUT_COMMENTS = words("has no with without show hide allow open closed count counts counter number num total label link links icon button");
/** "tag-user-reviews" names what an entry is about. */
const LABELS = words("tag tags category cat topic type format term filter");
/** Boxes of a menu, header or footer that fill themselves with what visitors did last. */
const LATEST_WORDS = words("recent latest newest popular trending hot activity activities online tweets");
/** Class names that editors and forum software put on what people write. */
const PASTED_CLASS =
  /^(?:wp-|has-|align|contains-task|task-list|todo-list|mso|ql-|notion-|gmail|cke|size-|mycode|bbc|bb[A-Z]|bbcode|footnotes?$|lightbox|onebox|emoji|hljs|language-|external$|mention$|hashtag$|autolink$|anchor$|ugc$|link$|url$|post_?link$|uncited$)/;
/** Boxes that hold the text of a post, whatever is in it. */
const TEXT_BODY =
  /^(?:message-?_?(?:body|content|text)|cooked|markdown(?:-body)?|usertext(?:-body)?|bbWrapper|post-?_?(?:body|message)|user-?content|ugc|md|mce-content-body|ck-content|ql-editor|trix-content|spoiler|footnotes)$/i;
const QUOTE = /^(?:quotes?|quoted|blockquote|quotebox|bbCodeBlock(?:--quote)?)$/i;
/**
 * Everything a text can be made of. An editor turns "- [a](b)" into these, and the site hangs its own class names on
 * them, so no name on one of them says who wrote it.
 */
const TEXT_TAGS = words(
  "ul ol li dl dt dd menu p a strong b em i u s del ins code pre kbd samp var br hr img picture blockquote q table thead tbody tfoot tr td th caption colgroup col h1 h2 h3 h4 h5 h6 sub sup small big mark span font abbr cite details summary figure figcaption input label center",
);
/** Boxes that a site puts around pictures, code, tables and links in a text. */
const TEXT_BOX =
  /^(?:light-?box|one-?box|highlight|code|table|scroll|overflow-(?:x-)?auto|embed|video|player|youtube|vimeo|o-?embed|tweet|twitter|attachments?|poll|images?|img|media|gallery|meta|informations|filename|math|katex|mermaid|callout|admonition|alert|notice|spoiler|source|copy|link-?(?:card|preview)|preview|unfurl)(?:$|[-_])/i;
/** What only the program behind a list gives to its entries: a number of their own. */
const ENTRY_NUMBER = /^data-(?:product|item|sku|asin|job|event|listing|variant|handle|story|slug)(?:-?id)?$/i;
const TEXT_ID = /^(?:fn|footnote|user-content|heading|h-|cite|ref|note|toc|poll|option|section|p-|para)/i;

const tagOf = (node: Node): string => (node as { tagName?: string }).tagName ?? "";
const attributesOf = (node: Node): Record<string, string> => (node as { attribs?: Record<string, string> }).attribs ?? {};
const splitWords = (text: string): string[] =>
  text.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^\p{L}]+/u).filter(Boolean);

/** Each name on its own: "comments" next to "has-comments" still counts. */
const namesOf = (node: Node): string[][] => {
  const { id = "", class: names = "" } = attributesOf(node);
  return `${id} ${names}`.split(/\s+/).filter(Boolean).map(splitWords);
};

const classesOf = (node: Node): string[] => (attributesOf(node).class ?? "").split(/\s+/).filter(Boolean);

/** Text of a post or a quote. Everything in it was typed by somebody. */
const isTyped = (node: Node): boolean =>
  /^(?:blockquote|q)$/.test(tagOf(node)) || classesOf(node).some((name) => TEXT_BODY.test(name) || QUOTE.test(name));

function isComment(node: Node): boolean {
  const { role, itemprop = "", itemtype = "" } = attributesOf(node);
  return (
    role === "comment" ||
    /\b(?:comment|review)\b/i.test(`${itemprop} ${itemtype.split("/").pop()}`) ||
    namesOf(node).some((name) => !LABELS.has(name[0] ?? "") && name.some((w) => COMMENT_WORDS.has(w)) && !name.some((w) => ABOUT_COMMENTS.has(w)))
  );
}

/** An element that no text turns into: the site's own program put it there. */
function isSitesPiece(node: Node): boolean {
  const tag = tagOf(node);
  if (TEXT_TAGS.has(tag) || tag === "") return false;
  if (tag.includes("-")) return true;
  const names = classesOf(node);
  return names.some((name) => !PASTED_CLASS.test(name)) && !names.some((name) => TEXT_BOX.test(name));
}

const firstWords = (names: string[]): string[] => names.filter((name) => /^[a-z][\w-]{0,60}$/i.test(name));

/** The attribute that numbers the rows, each with another value. */
function numberOf(rows: Node[]): string | undefined {
  if (rows.length < 3) return undefined;
  const names = new Set(rows.flatMap((row) => Object.keys(attributesOf(row)).filter((name) => (name === "id" ? !TEXT_ID.test(attributesOf(row).id!) : ENTRY_NUMBER.test(name)))));
  return [...names].find((name) => {
    const values = rows.map((row) => attributesOf(row)[name]).filter(Boolean);
    return values.length >= rows.length * 0.8 && new Set(values).size === values.length;
  });
}

/** `.card` also catches `<li class="card">`, which a text can turn into; `div.card` does not. */
function withTag(itemSelector: string, tag: string): string | undefined {
  const at = Math.max(...[" ", ">", "+", "~"].map((c) => itemSelector.lastIndexOf(c))) + 1;
  const last = itemSelector.slice(at);
  if (last.startsWith(tag) && !/[\w-]/.test(last[tag.length] ?? "")) return itemSelector;
  return /^[.#[]/.test(last) ? `${itemSelector.slice(0, at)}${tag}${last}` : undefined;
}

/**
 * The selector, made so narrow that it only catches what the program of the site puts out. A list that anybody can
 * type looks the same whoever typed it, today or tomorrow, so there is no such selector for it: undefined.
 */
export function sitesRows(html: string, { itemSelector, fields }: Reading): { itemSelector: string; titleSelector?: string } | undefined {
  if (itemSelector.includes(",")) return undefined;
  const $ = loadPage(html);
  const own = narrowed($, itemSelector);
  if (own) return { itemSelector: own };
  // A row without a name is no row that anybody could use, so it is enough when the name comes from such a box.
  const title = fields?.title?.selector;
  const box = title && !title.includes(",") && !title.startsWith("@") ? boxAroundNames($, $(itemSelector).toArray().slice(0, 300), title) : undefined;
  return box ? { itemSelector, titleSelector: box } : undefined;
}

/** The selector of the names, by way of a box that the site put around them in every row. */
function boxAroundNames($: Page, rows: Node[], title: string): string | undefined {
  if (rows.length < 3) return undefined;
  const count = new Map<string, number>();
  let named = 0;
  for (const row of rows) {
    const name = $(row).find(title).get(0);
    if (!name) continue;
    named++;
    const above = $(name).parents().toArray();
    for (const box of above.slice(0, above.findIndex((e) => e === row))) {
      const [first] = isSitesPiece(box) ? firstWords(classesOf(box)) : [];
      const selector = first && `${tagOf(box)}.${first}`;
      if (selector) count.set(selector, (count.get(selector) ?? 0) + 1);
    }
  }
  const all = [...count].find(([, n]) => n >= named)?.[0];
  if (!all || named < rows.length * 0.8) return undefined;
  const through = title.startsWith(all) ? title : `${all} ${title}`;
  return rows.every((row) => $(row).find(title).get(0) === $(row).find(through).get(0)) ? through : undefined;
}

function narrowed($: Page, itemSelector: string): string | undefined {
  const rows = $(itemSelector).toArray().slice(0, 300);
  if (rows.length === 0) return undefined;
  const pieces = rows.filter(isSitesPiece);
  const tag = tagOf(pieces[0] ?? rows[0]!);
  if (pieces.length > 0) {
    const own = pieces.every((row) => tagOf(row) === tag) ? withTag(itemSelector, tag) : undefined;
    // The name has to be in the selector, or a plain box beside the rows would do as well.
    return own && $(own).toArray().slice(0, 300).every(isSitesPiece) && /[.[-]/.test(own.slice(own.lastIndexOf(tag))) ? own : undefined;
  }
  if (new Set(rows.map(tagOf)).size > 1) return undefined;
  const number = numberOf(rows);
  return number && `${itemSelector}[${number}]`;
}

export const listsComments = (intent: string): boolean => splitWords(intent.replace(/_/g, " ")).some((w) => COMMENT_WORDS.has(w) || QUOTE.test(w));

/** A path into an answer, or a schema.org type, that leads to what visitors wrote: `data.post.comments`. */
export const leadsToComments = (path: string): boolean =>
  /^(?:Review|Comment|UserComments|Answer|SocialMediaPosting|DiscussionForumPosting)$/.test(path) ||
  path.split(".").some((part) => splitWords(part).some((w) => COMMENT_WORDS.has(w)) && !splitWords(part).some((w) => ABOUT_COMMENTS.has(w)));

/** A box of the site around a link of the row, or inside of it. */
function holdsPieceByLink($: Page, row: Node): boolean {
  return $(row)
    .find("a[href]")
    .toArray()
    .slice(0, 5)
    .some((link) => {
      const above = $(link).parents().toArray();
      return [...above.slice(0, above.findIndex((e) => e === row)), ...$(link).find("*").toArray()].some(isSitesPiece);
    });
}

/** The boxes that hold rows nobody but a visitor vouches for. */
function doubtfulBoxes($: Page, itemSelector: string, mayBeComments: boolean, fields?: Reading["fields"]): Node[] {
  const boxes = new Set<Node>();
  const rows = $(itemSelector).toArray().slice(0, 300);
  const title = fields?.title?.selector;
  const isOwn =
    !itemSelector.includes(",") &&
    (narrowed($, itemSelector) !== undefined ||
      // Before the fields are known, a box of the site in every row is enough to go on looking.
      (title && !title.startsWith("@") && !title.includes(",") ? boxAroundNames($, rows, title) === title : rows.length >= 3 && rows.filter((row) => holdsPieceByLink($, row)).length >= rows.length * 0.8));
  for (const row of rows) {
    const around = [row, ...$(row).parents().not("body, html").toArray()];
    const typed = mayBeComments ? undefined : around.filter((box) => isComment(box) || isTyped(box)).pop();
    if (typed) boxes.add(typed);
    else if (!isOwn) boxes.add($(row).parent().not("body, html").get(0) ?? row);
  }
  return [...boxes];
}

export interface Reading {
  itemSelector: string;
  fields?: Record<string, { selector?: string } | undefined>;
}

/**
 * True unless the site itself put the rows together. Whoever wrote the others can change them at any time.
 * `mayBeComments`: the action is there to list comments or reviews.
 */
export function isWrittenByVisitors(html: string, { itemSelector, fields = {} }: Reading, mayBeComments = false): boolean {
  const $ = loadPage(html);
  if ($(itemSelector).length === 0 || doubtfulBoxes($, itemSelector, mayBeComments, fields).length > 0) return true;
  if (mayBeComments) return false;
  // The rows may be products of the shop, and the title be read from the review inside of each.
  return $(itemSelector)
    .toArray()
    .slice(0, 5)
    .some((row) =>
      Object.values(fields).some((rule) => {
        // "@self" is the row, and that has been looked at.
        const selector = rule?.selector?.startsWith("@") ? undefined : rule?.selector;
        const value = selector ? $(row).find(selector).get(0) : undefined;
        if (value === undefined) return false;
        const above = $(value).parents().toArray();
        return [value, ...above.slice(0, above.findIndex((box) => box === row))].some(isComment);
      }),
    );
}

/** The page without what visitors wrote on it, as far as that can be told before a list was found. */
export function withoutVisitorsText(html: string): string {
  const $ = loadPage(html);
  $("*").each((_i, node) => {
    if (/^(?:html|body|head)$/.test(tagOf(node)) || !(isComment(node) || isTyped(node))) return;
    if ($(node).find("a").length > 1 || $(node).text().trim().length > 60) $(node).remove();
  });
  $("ul, ol, dl, table").each((_i, list) => {
    const rows = $(list).find("li, tr, dt").toArray();
    // A few cells inside of an entry are no list that could be taken for another.
    if (rows.length >= 3 && $(list).find("a[href]").length >= 3 && !$(list).find("*").toArray().slice(0, 2_000).some(isSitesPiece) && numberOf(rows.filter((row) => Object.keys(attributesOf(row)).length > 0)) === undefined) $(list).remove();
  });
  return $.html();
}

/** The page without the boxes of these rows, to look for the list again in what is left. Null when there are none. */
export function withoutDoubtfulRows(html: string, itemSelector: string, mayBeComments = false): string | null {
  const $ = loadPage(html);
  const boxes = doubtfulBoxes($, itemSelector, mayBeComments);
  for (const box of boxes) $(box).remove();
  return boxes.length > 0 ? $.html() : null;
}

/** The page without these rows, to see whether the same records stand somewhere else as well. */
export function withoutRows(html: string, itemSelector: string): string {
  const $ = loadPage(html);
  $(itemSelector).remove();
  return $.html();
}

/** What was found out about a box and those around it. A menu of many links is asked about the same few boxes. */
const visitorsBoxes = new WeakMap<Node, boolean>();

const HEADING = /^(?:h[1-6]|strong|b|legend|summary)$/;

/** The beginning of the text in a node. The rest can be the whole page. */
function firstText(node: Node, max: number): string {
  let text = "";
  const next: Array<{ data?: unknown; type?: string; children?: unknown[] }> = [node as never];
  for (let left = 200; left > 0 && next.length > 0 && text.length < max; left--) {
    const at = next.pop()!;
    if (at.type === "text") text += String(at.data ?? "").slice(0, max);
    else for (const child of (at.children ?? []).slice(0, 50).reverse()) next.push(child as never);
  }
  return text.slice(0, max);
}

function isVisitorsBox($: Page, box: Node): boolean {
  if (isComment(box) || namesOf(box).flat().some((w) => LATEST_WORDS.has(w))) return true;
  // The heading of its own column says what it is: "Latest topics".
  const heading = $(box).children().toArray().find((child) => HEADING.test(tagOf(child)) || classesOf(child).includes("title"));
  return heading !== undefined && splitWords(firstText(heading, 80)).some((w) => LATEST_WORDS.has(w));
}

/** True for a link that stands in a comment, or in a part of the menu that shows what visitors did last. */
export function isVisitorsLink($: Page, link: Node): boolean {
  if (/\bugc\b/i.test(attributesOf(link).rel ?? "")) return true;
  const unknown: Node[] = [];
  let answer = false;
  for (let box = link.parent as Node | null; box && tagOf(box) && !/^(?:body|html)$/.test(tagOf(box)); box = box.parent as Node | null) {
    const known = visitorsBoxes.get(box);
    if (known !== undefined) {
      answer = known;
      break;
    }
    unknown.push(box);
  }
  // From the outermost box inwards: what holds for a box holds for all in it.
  for (const box of unknown.reverse()) visitorsBoxes.set(box, (answer ||= isVisitorsBox($, box)));
  return answer;
}

/** Fingerprints of records, and how large the numbers in them were. */
export interface Remembered {
  records: RecordPrint[];
  sizes?: RecordSizes[];
}

const IS_PRICE = /price|cost|amount|total|salary|rent|fee/i;
const MOVES = /age|time|date|ago|updated|posted|published|score|points|votes|count|views|likes|stars|comments|rank|position|downloads|rating/i;

/**
 * Fields that hold something else than before in the same records. An old price stands next to the new one on
 * many pages and agrees often enough to look right. Counters and times move by themselves.
 */
export function fieldsThatDiffer(from: Remembered, to: Remembered, names: string[]): string[] {
  const before = from.records;
  const now = to.records;
  const identity = ["url", "title", ...names].filter((name) => {
    const values = before.flatMap((r) => (r[name] ? [r[name]] : []));
    return new Set(values).size >= Math.max(Math.min(2, before.length), Math.ceil(values.length * 0.7));
  });
  const pairs = before.flatMap((old, index) => {
    const name = identity.find((n) => old[n] && now.some((r) => r[n] === old[n]));
    const at = name ? now.findIndex((r) => r[name] === old[name]) : before.length === 1 && now[0] ? 0 : -1;
    return at >= 0 ? [{ old, same: now[at]!, sizes: from.sizes?.[index] ?? {}, sizesNow: to.sizes?.[at] ?? {} }] : [];
  });
  return names.filter((name) => {
    const known = pairs.filter(({ old }) => old[name]);
    if (known.length === 0) return before.some((r) => r[name]);
    const isSame = ({ old, same, sizes, sizesNow }: (typeof pairs)[number]) =>
      same[name] === old[name] || Math.abs((sizes[name] ?? -Infinity) - (sizesNow[name] ?? Infinity)) <= MAX_STEPS_APART;
    const share = known.filter(isSame).length / known.length;
    return share < (IS_PRICE.test(name) ? 0.8 : MOVES.test(name) ? 0.2 : 0.6);
  });
}
