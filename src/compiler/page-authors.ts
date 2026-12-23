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
/** Many themes wrap whole pages of the site in these as well. There a row needs a name of its own. */
const TEXT_OR_PAGE = /^(?:prose|post-?_?(?:content|text)|rich-?text|entry-?content)$/i;
const QUOTE = /^(?:quotes?|quoted|blockquote|quotebox|bbCodeBlock(?:--quote)?)$/i;
/** Attributes that programs give to entries. Forums use others for lists and quotes. */
const ENTRY_ATTRIBUTE = /^data-(?:test|qa|cy|product|item|sku|asin|component|card|key|index|variant|handle|job|event|listing|result|track|analytics|gtm|ga|hook)/i;
/** Names a piece of an entry has. Links and pictures in people's text get names as well, but not these. */
const PIECE = words("title name product card item price heading headline job event company date");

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

/** An element that the code of the site has given a name. What people write mostly comes without. */
function isNamed(node: Node): boolean {
  const attributes = attributesOf(node);
  if (/\bugc\b/i.test(attributes.rel ?? "") || /^h[1-6]$/.test(tagOf(node))) return false;
  return (
    (Boolean(attributes.id) && !/^(?:fn|footnote|user-content|heading|h-|cite|ref)/i.test(attributes.id!)) ||
    Object.keys(attributes).some((name) => ENTRY_ATTRIBUTE.test(name)) ||
    Boolean(attributes.itemtype) ||
    classesOf(node).some((name) => !PASTED_CLASS.test(name))
  );
}

/** Pieces with the same name in nearly every row: `<li><div class="card">`, `<tr><td class="title">`. */
function haveSamePieces($: Page, rows: Node[]): boolean {
  if (rows.length < 3) return false;
  const count = new Map<string, number>();
  for (const row of rows) {
    const names = new Set<string>();
    for (const piece of $(row).find("*").toArray().slice(0, 60)) {
      if (!isNamed(piece)) continue;
      const isBox = /^(?:div|td|section|article|figure)$/.test(tagOf(piece));
      for (const name of classesOf(piece)) if (!PASTED_CLASS.test(name) && (isBox || splitWords(name).some((w) => PIECE.has(w)))) names.add(name);
    }
    for (const name of names) count.set(name, (count.get(name) ?? 0) + 1);
  }
  return [...count.values()].some((n) => n >= rows.length * 0.8);
}

const standsInText = ($: Page, row: Node): boolean =>
  $(row).parents().toArray().some((box) => classesOf(box).some((name) => TEXT_OR_PAGE.test(name)));

/**
 * True for a row that the site itself put together: the row has a name, or stands in a list or table that has
 * one. A name further out does not count, because a comment stands in a box of the site as well.
 */
function isBuiltBySite($: Page, row: Node): boolean {
  if (isNamed(row)) return true;
  if (standsInText($, row)) return false;
  for (let list = $(row).parent().get(0); list && /^(?:ul|ol|dl|table|tbody|thead|menu)$/.test(tagOf(list)); list = $(list).parent().get(0)) {
    if (isNamed(list)) return true;
  }
  return false;
}

export const listsComments = (intent: string): boolean => splitWords(intent.replace(/_/g, " ")).some((w) => COMMENT_WORDS.has(w) || QUOTE.test(w));

/** A path into an answer, or a schema.org type, that leads to what visitors wrote: `data.post.comments`. */
export const leadsToComments = (path: string): boolean =>
  /^(?:Review|Comment|UserComments|Answer|SocialMediaPosting|DiscussionForumPosting)$/.test(path) ||
  path.split(".").some((part) => splitWords(part).some((w) => COMMENT_WORDS.has(w)) && !splitWords(part).some((w) => ABOUT_COMMENTS.has(w)));

/** The boxes that hold rows nobody but a visitor vouches for. */
function doubtfulBoxes($: Page, itemSelector: string, mayBeComments: boolean): Node[] {
  const boxes = new Set<Node>();
  const rows = $(itemSelector).toArray().slice(0, 300);
  const bare = new Map<Node, Node[]>();
  for (const row of rows) {
    const around = [row, ...$(row).parents().not("body, html").toArray()];
    const typed = mayBeComments ? undefined : around.filter((box) => isComment(box) || isTyped(box)).pop();
    if (typed) boxes.add(typed);
    else if (!isBuiltBySite($, row)) {
      const parent = $(row).parent().not("body, html").get(0) ?? row;
      bare.set(parent, [...(bare.get(parent) ?? []), row]);
    }
  }
  for (const [parent, group] of bare) if (standsInText($, group[0]!) || !haveSamePieces($, group)) boxes.add(parent);
  return [...boxes];
}

export interface Reading {
  itemSelector: string;
  fields?: Record<string, { selector?: string }>;
}

/**
 * True unless the site itself put the rows together. Whoever wrote the others can change them at any time.
 * `mayBeComments`: the action is there to list comments or reviews.
 */
export function isWrittenByVisitors(html: string, { itemSelector, fields = {} }: Reading, mayBeComments = false): boolean {
  const $ = loadPage(html);
  if (doubtfulBoxes($, itemSelector, mayBeComments).length > 0) return true;
  if (mayBeComments) return false;
  // The rows may be products of the shop, and the title be read from the review inside of each.
  return $(itemSelector)
    .toArray()
    .slice(0, 5)
    .some((row) =>
      Object.values(fields).some(({ selector }) => {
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
    if (rows.length > 0 && !rows.some((row) => isBuiltBySite($, row)) && !haveSamePieces($, rows)) $(list).remove();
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
  const identity = ["url", "title", ...names].filter((name) => new Set(before.flatMap((r) => (r[name] ? [r[name]] : []))).size >= Math.min(2, before.length));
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
