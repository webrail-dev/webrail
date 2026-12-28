import type { NamedControl } from "../engine/named-control.js";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getUserConfigPath } from "../config/user-config.js";
import type { ShownLines } from "../engine/press-watch.js";
import type { Locator } from "playwright";
import type { Tier2Dom } from "../schema/blueprint.js";

/**
 * What is known goes on. What is new is asked once, and the answer is remembered.
 *
 * Nothing here knows what words mean. Whether "sold out" is a no is for whoever asked for the action to say, which is
 * an agent that can read. Webrail only knows what stood on the page when it had worked, and whether today is the same.
 * Where it cannot know, because something was too long to read or the site has not answered, that is new as well.
 */

export type Entered = Array<{ input: string; value: string }>;
export const enteredFrom = (params: Record<string, unknown>): Entered => Object.entries(params).flatMap(([input, value]) => (String(value ?? "").trim() ? [{ input, value: String(value) }] : []));

export const markOf = (text: string): string => crypto.createHash("sha256").update(`webrail:${text}`).digest("hex").slice(0, 16);
/** Without what looks different from one day to the next: capitals, signs and spaces. */
export const plain = (text: string): string => text.toLowerCase().normalize("NFKC").replace(/[^\p{L}\p{N}\p{M}]+/gu, " ").trim();

/** "✅" and "❌" say more than the words beside them. "™" is only a way of writing. */
const signsIn = (text: string): string => [...new Set(text.match(/\p{So}/gu) ?? [])].filter((sign) => !/[™®©℠]/.test(sign)).join("");
/** Two lines that say the same, to the number and the sign. */
export const sameLine = (text: string): string => `${plain(text)} ${signsIn(text)}`.trim();

const asWord = (text: string) => ` ${text} `;
const NUMBER = /\p{N}+(?:[.,:/-]\p{N}+)*/gu;
/** Any number is a number. Only none at all is something else: "Cart (0)" is no "Cart (1)". */
const withoutNumbers = (text: string) => plain(text.replace(NUMBER, (n) => (/[^0.,:/-]/.test(n) ? "1" : "0"))).replace(/(?<!\S)1(?: 1)+(?!\S)/g, "1");
const isNumber = (text: string) => /^\s*\d+(?:[.,]\d+)*\s*$/.test(text);
/** Stands for a number that was entered, or for the name of the thing, in letters that no page has. */
const holder = (i: number) => `qxnumber${String.fromCharCode(97 + i)}xq`;
const NAME = "qxnamexq";
/** The name as it was read, with its own numbers, whatever signs stand between its words. */
function withoutName(line: string, heading: string): string {
  const words = plain(heading).split(" ");
  if (!/\p{L}/u.test(heading) || heading.length > 200) return line;
  return line.normalize("NFKC").replace(new RegExp(`(?<![\\p{L}\\p{N}])${words.join("[^\\p{L}\\p{N}\\p{M}]+")}(?![\\p{L}\\p{N}])`, "giu"), ` ${NAME} `);
}

/**
 * The same line for other values, another product and another day: what was entered, what the page is about, and numbers
 * are open. With `isExact`, a number that was entered has to come back as it was entered.
 */
export function patternOf(line: string, entered: Entered, heading = "", isExact = false): string {
  const counted = isExact ? entered.filter((e) => isNumber(e.value)).slice(0, 20) : [];
  const name = withoutNumbers(heading);
  const held = withoutName(line, heading).replace(/(?<![\p{L}\p{N}])\p{N}+(?:[.,:/-]\p{N}+)*(?![\p{L}\p{N}])/gu, (n) => {
    const i = counted.findIndex((e) => e.value.trim() === n);
    return i < 0 ? n : ` ${holder(i)} `;
  });
  let text = asWord(withoutNumbers(held));
  const open = [...entered.map((e) => [withoutNumbers(e.value), `<${e.input}>`] as const), [name, "<@>"] as const].filter(([value]) => /\p{L}/u.test(value)).sort((a, b) => b[0].length - a[0].length);
  for (const [value, input] of open) text = text.replaceAll(asWord(value), asWord(input));
  text = text.trim().replace(/1(?: 1)*/g, "#");
  counted.forEach((e, i) => (text = text.replaceAll(holder(i), `<${e.input}>`)));
  return text.replaceAll(NAME, "<@>");
}

type Path = Pick<Tier2Dom, "shows" | "seen">;

export type Verdict =
  | { is: "worked"; said: string[] }
  /** The page says what it said when it had not worked. */
  | { is: "failed"; said: string[] }
  /** Something stands there that never stood there before, or what has to stand there does not. */
  | { is: "new"; lines: string[]; isProofBack: boolean };

/** The new lines of a page, without those in the cards of other things that a shop shows beside. */
export function linesToJudge(news: ShownLines): string[] {
  const aside = new Set(news.aside);
  return [...new Set([...news.main, ...news.side])].filter((line) => !aside.has(line));
}

/** What a page says and what another one says that was opened after it. */
export const bothSay = (a: ShownLines, b: ShownLines): ShownLines => ({
  main: [...a.main, ...b.main],
  side: [...a.side, ...b.side],
  aside: [...(a.aside ?? []), ...(b.aside ?? [])],
  frame: [...(a.frame ?? []), ...(b.frame ?? [])],
  boxes: [...(a.boxes ?? []), ...(b.boxes ?? [])],
  spots: { ...a.spots, ...b.spots },
  cards: { ...a.cards, ...b.cards },
  named: [...(a.named ?? []), ...(b.named ?? [])],
  stood: a.stood ?? b.stood,
  heading: a.heading,
  facts: [...new Set([...(a.facts ?? []), ...(b.facts ?? [])])],
  sends: a.sends,
  hosts: a.hosts,
  unsure: [...new Set([...(a.unsure ?? []), ...(b.unsure ?? [])])],
});

/** What was asked of the site and how it answered is no line of the page, and no page can say it. */
const markOfFact = (fact: string) => markOf(`fact: ${fact}`);
export const isKnownFact = (path: Path, fact: string): boolean => path.seen?.worked.includes(markOfFact(fact)) ?? false;
const markOfSent = (name: string) => markOf(`sent: ${name}`);
export const marksOfSent = (news: ShownLines): string[] => [...new Set((news.sends ?? []).map(markOfSent))].slice(0, 20);
/** Whether the page has sent already what it sent each time that it had worked. */
export const hasSent = (path: Path, news: ShownLines): boolean => {
  const sent = marksOfSent(news);
  return (path.seen?.sends ?? []).every((is) => sent.includes(is));
};
/** Whether everything has been sent by now that was sent when it was done the first time. */
export const hasSentAll = (path: Path, news: ShownLines): boolean => {
  const sent = marksOfSent(news);
  return hasSent(path, news) && (path.seen?.later ?? []).every((is) => sent.includes(is));
};
/** Another host that did something for the site when it was saved. */
export const markOfHost = (host: string): string => markOf(`host: ${host}`);
export const NOT_SENT = "The page did not send what it sent each time when this worked.";

/**
 * A line that repeats what the page said before the press, such as the color that was chosen: "Color: Black". It is
 * known by the words around that and by the boxes it stands in, one of which has to have a name of its own.
 */
function repeats(line: string, stood: string): string | undefined {
  if (line.length > 120) return undefined;
  let left = line.normalize("NFKC");
  let said = "";
  for (let n = 0; n < 3 && plain(left); n++) {
    // Where a word can begin, also in "ColorBlack", as the page puts two boxes side by side.
    const starts = [...left.matchAll(/(?<![\p{L}\p{N}])[\p{L}\p{N}]|(?<=\p{Ll})\p{Lu}|(?<=\p{L})\p{N}|(?<=\p{N})\p{L}/gu)].map((m) => m.index);
    // "Size: M" is short, and the end of a word that is as short can be anything.
    const isWhole = (i: number) => i === 0 || !/[\p{L}\p{N}]/u.test(left[i - 1]!);
    // A number that also stood there says nothing: "0 reviews" does not explain "In your bag: 0".
    const hasNumber = (text: string) => /(?:^|\s)\p{N}+(?:\s|$)/u.test(plain(text));
    const from = starts.find((i) => !hasNumber(left.slice(i)) && plain(left.slice(i)).length >= (isWhole(i) ? 1 : 3) && stood.includes(asWord(plain(left.slice(i)))));
    if (from === undefined) break;
    said = `<was>${said}`;
    left = left.slice(0, from);
  }
  return said ? `${withoutNumbers(left)}${said}` : undefined;
}

/** Every way in which a line can be known. The first one, and the one by what it repeats, are remembered when it is new. */
function formsIn(news: ShownLines, entered: Entered): (line: string) => { exact: string; loose: string; /** One for each place where it stands, and none when it repeats nothing. */ was(): string[] } {
  const named = new Set(news.named);
  let stood: string | undefined;
  return (line) => {
    const signs = signsIn(line);
    const signed = (is: string) => (signs ? `${is} ${signs}`.trim() : is);
    if (named.has(line)) return { exact: "<@>", loose: "<@>", was: () => [] };
    return {
      exact: signed(patternOf(line, entered, news.heading, true)),
      loose: signed(patternOf(line, entered, news.heading)),
      was: () => {
        const spots = news.spots?.[line];
        const is = spots && news.stood?.length ? repeats(line, (stood ??= ` ${news.stood.join(" \n ")} `)) : undefined;
        return is ? spots!.map((spot) => signed(`${is} at ${spot}`)) : [];
      },
    };
  };
}

const cardMark = (at: string) => markOf(`card ${at}`);

export const boxMark = (text: string): string => markOf(`box ${sameLine(text)}`);
/** The same box with other numbers in it, such as the time that is left. */
export const looseBoxMark = (text: string): string => markOf(`any ${patternOf(text, [])} ${signsIn(text)}`);

export function judge(path: Path, news: ShownLines, entered: Entered): Verdict {
  const forms = formsIn(news, entered);
  // A box that was answered before can come at any moment. What it says is known.
  const covers = path.seen?.covers ?? [];
  const inBox = new Set((news.boxes ?? []).filter((box) => covers.some((c) => (c.anyNumber ? c.is === looseBoxMark(box) : c.is === boxMark(box)))).flatMap((box) => box.split("\n").map(sameLine)));
  // Somebody who can read has said that these cards show other things each time.
  const beside = new Set(path.seen?.beside);
  const isBeside = (line: string) => beside.size > 0 && news.cards?.[line] !== undefined && beside.has(cardMark(news.cards[line]));
  const lines = linesToJudge(news).filter((line) => !inBox.has(sameLine(line)) && !isBeside(line)).map((line) => ({ line, ...forms(line) })).filter(({ exact }) => exact);
  const [worked, failed, frame] = [new Set(path.seen?.worked), new Set(path.seen?.failed), new Set(news.frame)];
  const no = lines.filter(({ exact, loose }) => failed.has(markOf(exact)) || failed.has(markOf(loose)));
  if (no.length > 0) return { is: "failed", said: no.map((l) => l.line) };
  const back = lines.filter(({ exact, loose }) => (path.shows ?? []).some((words) => [exact, loose].some((is) => asWord(is).includes(asWord(words)))));
  const isKnown = ({ exact, loose, was }: (typeof lines)[number]) => {
    if (worked.has(markOf(exact)) || worked.has(markOf(loose))) return true;
    const all = was();
    return all.length > 0 && all.every((is) => worked.has(markOf(is)));
  };
  const asked = new Set<string>();
  const unknown = [
    ...(news.facts ?? []).filter((fact) => !worked.has(markOfFact(fact))),
    ...(news.unsure ?? []),
    ...(hasSent(path, news) ? [] : [NOT_SENT]),
    // "Row 1" and "Row 2" are one thing to ask about.
    ...lines.filter((l) => !frame.has(l.line) && !isKnown(l) && !asked.has(l.exact) && asked.add(l.exact)).map((l) => l.line),
  ];
  if (back.length > 0 && unknown.length === 0) {
    // First the words that say so, then what is about the thing that was asked for, then the rest.
    const about = lines.filter(({ exact }) => /<[^>]+>/.test(exact));
    return { is: "worked", said: [...new Set([...back, ...about, ...lines.filter(({ line }) => !frame.has(line))].map((l) => l.line))].slice(0, 12) };
  }
  return { is: "new", lines: unknown, isProofBack: back.length > 0 };
}

export interface MarkedLine {
  /** Its marks, any of which makes it known. */
  is: string[];
  text: string;
  /** It is about what was asked of the site, and no words of the page. */
  isFact?: boolean;
  /** Mark of the card of another thing that it stands in. */
  card?: string;
}

/** Every new line with its marks, and what was asked of the site. */
export function markLines(news: ShownLines, entered: Entered): MarkedLine[] {
  const forms = formsIn(news, entered);
  return [
    ...linesToJudge(news).map((text) => ({ text, ...forms(text) })).flatMap(({ text, exact, was }) => (exact ? [{ is: [exact, ...was()].map(markOf), text, ...(news.cards?.[text] ? { card: cardMark(news.cards[text]) } : {}) }] : [])),
    ...(news.facts ?? []).map((text) => ({ is: [markOfFact(text)], text, isFact: true })),
  ].slice(0, 3_000);
}

/** What the page itself says that is new. */
export const newWords = (news: ShownLines): string[] => markLines(news, []).flatMap((l) => (l.isFact ? [] : [l.text]));

/** The words that somebody quoted as proof, open for other values. Undefined when they are not new on the page. */
export function proofOf(lines: string[], words: string, entered: Entered, heading = ""): string | undefined {
  const wanted = asWord(plain(words));
  if (!wanted.trim() || !lines.some((line) => asWord(plain(line)).includes(wanted))) return undefined;
  // The name of the thing itself, also when only the first words of it were quoted.
  if (heading && (plain(words) === heading || (heading.startsWith(asWord(plain(words)).trimStart()) && plain(words).length >= 4))) return "<@>";
  const proof = patternOf(words, entered, heading, true).slice(0, 200);
  // What was entered stands on a page that refused it as well.
  return /\p{L}/u.test(proof.replace(/<[^>]*>/g, "")) || proof === "<@>" ? proof : undefined;
}

// ---- the answer to a request that goes without a page

const MAX_ANSWER = 200_000;
const MAX_PIECES = 1_500;
/** A made-up name for a thing, such as "cart_8f3a21": it is another one each time and says nothing. */
export const isMadeUp = (value: string) => !/\s/.test(value) && value.length >= 6 && /\d/.test(value) && /\p{L}/u.test(value);

const INLINE_TAG = /^<\/?(?:a|b|i|em|u|strong|span|mark|small)\b/i;
/** The end of a tag. A ">" in the value of an attribute does not end it. */
function endOfTag(source: string, open: number): number {
  let quote = "";
  for (let i = open + 1; i < source.length; i++) {
    const c = source[i]!;
    if (quote) {
      if (c === quote) quote = "";
    } else if (c === ">") return i;
    else if ((c === '"' || c === "'") && source[i - 1] === "=") quote = c;
  }
  return -1;
}

/** A page that comes as an answer: its tags, what stands in them, and its scripts. */
function readHtml(source: string): Array<{ tag?: string; text?: string; script?: string; within: string }> {
  const parts: Array<{ tag?: string; text?: string; script?: string; within: string }> = [];
  const lower = source.toLowerCase();
  let within = "";
  for (let at = 0; at < source.length; ) {
    const open = source.indexOf("<", at);
    const text = source.slice(at, open < 0 ? source.length : open);
    if (text.trim()) parts.push({ text, within });
    if (open < 0) break;
    if (source.startsWith("<!--", open)) {
      const end = source.indexOf("-->", open + 4);
      if (end < 0) break;
      at = end + 3;
      continue;
    }
    const end = endOfTag(source, open);
    if (end < 0) {
      parts.push({ script: source.slice(open, open + 2_000), within });
      break;
    }
    const tag = source.slice(open, end + 1);
    parts.push({ tag, within });
    if (!INLINE_TAG.test(tag)) within = tag;
    const skipped = /^<(script|style|noscript|template)\b/i.exec(tag)?.[1]?.toLowerCase();
    if (!skipped) {
      at = end + 1;
      continue;
    }
    const close = lower.indexOf(`</${skipped}`, end);
    const inside = source.slice(end + 1, close < 0 ? source.length : close);
    if (skipped === "script" && inside.trim()) parts.push({ script: inside, within: tag });
    at = close < 0 ? source.length : close;
  }
  return parts;
}

const decode = (text: string) =>
  text.replace(/&(nbsp|amp|lt|gt|quot|apos|rsquo|lsquo|ndash|mdash|hellip|copy|reg|#x?[\da-f]{1,6});/gi, (all, name: string) => {
    const known: Record<string, string> = { nbsp: " ", amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", rsquo: "'", lsquo: "'", ndash: "\u2013", mdash: "\u2014", hellip: "\u2026", copy: "\u00a9", reg: "\u00ae" };
    if (!name.startsWith("#")) return known[name.toLowerCase()] ?? all;
    const code = /^#x/i.test(name) ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10);
    return code === 39 ? "'" : code > 31 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff) ? String.fromCodePoint(code) : " ";
  });

/** What a person would read of a page, line by line. */
function linesOfText(body: string): string[] {
  let text = "";
  for (const part of readHtml(body.slice(0, MAX_ANSWER))) text += part.text ?? (part.tag && !INLINE_TAG.test(part.tag) ? "\n" : "");
  return decode(text).split("\n").map((l) => l.replace(/\s+/g, " ").trim()).filter(Boolean);
}

interface Piece {
  /** Where it stands in the data. */
  slot?: string;
  /** What it says, to the letter. */
  exact: string;
  /** What it is like, for something that is another one each time. */
  shape: string;
  /** Both again without what was entered: "Menu 3" is still the menu when 3 of something are wanted. */
  plainly?: { exact: string; shape: string };
  said: string;
}

/** How a site answered, beside the words of the answer. */
export interface AnsweredAs {
  status?: number;
  /** The address that the answer came from in the end. */
  url?: string;
}

const NO_END = "the answer is longer than what can be compared";

/** What an answer says, piece by piece. Of data, where each piece stands is part of it; of a page, what it stands in. */
function piecesOf(body: string, entered: Entered, as: AnsweredAs = {}): { pieces: Piece[]; isCut: boolean } {
  const pieces = new Map<string, Piece>();
  let isCut = body.length > MAX_ANSWER;
  const add = (piece: Piece) => {
    if (pieces.size >= MAX_PIECES && !pieces.has(piece.exact)) isCut = true;
    else pieces.set(piece.exact, piece);
  };
  /** What was entered is open. Everything else counts as it is. */
  const values = entered.map((e) => [e.value.trim(), `<${e.input}>`] as const).filter(([v]) => v.length > 0).sort((a, b) => b[0].length - a[0].length);
  const tidy = (said: string) => said.normalize("NFKC").replace(/\s+/g, " ").trim();
  const exactOf = (said: string) => {
    let text = tidy(said);
    for (const [value, input] of values) {
      for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + input.length)) {
        const isWord = !/[\p{L}\p{N}]/u.test(text[at - 1] ?? " ") && !/[\p{L}\p{N}]/u.test(text[at + value.length] ?? " ");
        if (isWord) text = `${text.slice(0, at)}${input}${text.slice(at + value.length)}`;
        else at += value.length;
      }
    }
    return text;
  };
  const shapeOf = (said: string, given = entered) => (isMadeUp(said.trim()) ? "<id>" : `${/^\s*-\s*\d/.test(said) ? "-" : ""}${patternOf(said, given, "", true)} ${signsIn(said)}`.trim());
  /** What is said in one place, in both ways when something that was entered is in it. */
  const formsOf = (before: string, said: string, like = before): Pick<Piece, "exact" | "shape" | "plainly"> => {
    const exact = exactOf(said);
    const as = { exact: `${before}${exact}`, shape: `${like}${shapeOf(said)}` };
    return exact === tidy(said) ? as : { ...as, plainly: { exact: `${before}${tidy(said)}`, shape: `${like}${shapeOf(said, [])}` } };
  };
  /** Code and tags, where only the numbers and the made-up names are open. */
  const codeOf = (code: string) => code.replace(/[\w-]{6,}/g, (word) => (isMadeUp(word) ? "<id>" : word)).replace(/\d+(?:\.\d+)*/g, "#");
  if (as.status !== undefined) add({ exact: `status ${as.status}`, shape: `status ${as.status}`, said: `it was answered with ${as.status}` });
  if (as.url && URL.canParse(as.url)) {
    const { pathname } = new URL(as.url);
    add({ exact: `at ${exactOf(pathname)}`, shape: `at ${codeOf(pathname)}`, said: `it came from ${pathname.slice(0, 200)}` });
  }
  const source = body.slice(0, MAX_ANSWER);
  const addHtml = (html: string, slot: string) => {
    for (const { tag, text, script, within } of readHtml(html)) {
      const code = (tag ?? script)?.replace(/\s+/g, " ").trim();
      if (code !== undefined) add({ exact: `${slot}${tag ? "tag" : "script"} ${code}`, shape: `${slot}${tag ? "tag" : "script"} ${codeOf(code)}`, said: tag ? "the page is built in another way" : "a script of the page is another one" });
      else {
        const said = decode(text!).replace(/\s+/g, " ").trim();
        if (said) add({ ...(slot ? { slot } : {}), ...formsOf(`${slot}${within}|`, said, `${slot}${codeOf(within)}|`), said });
      }
    }
  };
  let data: unknown;
  try {
    data = JSON.parse(isCut ? "" : source);
  } catch {
    if (/^\s*</.test(source)) addHtml(source, "");
    else for (const line of source.split("\n").map((l) => l.replace(/\s+/g, " ").trim()).filter(Boolean)) add({ ...formsOf("", line), said: line.slice(0, 400) });
    return { pieces: [...pieces.values()], isCut };
  }
  let steps = 0;
  const walk = (node: unknown, at: string, depth: number): void => {
    if (depth > 60 || ++steps > 50_000) return void (isCut = true);
    if (Array.isArray(node)) return node.length === 0 ? add({ slot: at, exact: `${at}[]`, shape: `${at}[]`, said: `${at.replace(/^\./, "") || "the answer"} is empty` }) : node.forEach((n) => walk(n, `${at}[]`, depth + 1));
    if (node && typeof node === "object") return Object.entries(node).forEach(([key, value]) => walk(value, `${at}.${/^\d+$|^[0-9a-f-]{16,}$/i.test(key) ? "#" : key}`, depth + 1));
    if (typeof node === "string" && /<\w+[^>]*>/.test(node)) return addHtml(node, `${at}=`);
    const said = String(node);
    const kind = typeof node === "string" ? '"' : "";
    const forms = typeof node === "number" || typeof node === "string" ? formsOf(`${at}=${kind}`, said) : { exact: `${at}=${said}`, shape: `${at}=${said}` };
    add({ slot: at, ...forms, said: `${at.replace(/^\./, "")}: ${said}`.slice(0, 400) });
  };
  walk(data, "", 0);
  return { pieces: [...pieces.values()], isCut };
}

const EMPTY_ANSWER = { always: [], known: [], open: [], fixed: [], shown: [] };
export interface SeenAnswer {
  /** Marks of what each answer had, whatever value it was. */
  always: string[];
  /** Marks of everything that any answer said, to the letter. */
  known: string[];
  /** Marks of places where it was another value each time. */
  open: string[];
  /** Marks of places where the same value came back. Another one there means something. */
  fixed: string[];
  /** Marks of places whose words stood on the page as well. Only those are given to anybody. */
  shown: string[];
}

/**
 * What one more answer adds, from a run where the page showed that it had worked. `isSame` when it said nothing new. A
 * value is open only once it was another one: until then "code: 409" is not "code: 200".
 */
export function learnAnswer(seen: SeenAnswer | undefined, body: string, entered: Entered, as: AnsweredAs = {}, pageLines: string[] = []): { seen: SeenAnswer; isSame: boolean } {
  const { pieces, isCut } = piecesOf(body, entered, as);
  const now = pieces.map((p) => ({ is: markOf(p.exact), like: markOf(p.shape), ...(p.plainly ? { is2: markOf(p.plainly.exact), like2: markOf(p.plainly.shape) } : {}) }));
  const likes = [...new Set(now.flatMap((p) => [p.like, ...("like2" in p ? [p.like2!] : [])]))];
  const page = pageLines.map((line) => asWord(plain(line)));
  const onPage = [...new Set(pieces.flatMap((p) => (p.slot !== undefined && plain(p.said.replace(/^[^:]*: /, "")).length >= 2 && page.some((line) => line.includes(asWord(plain(p.said.replace(/^[^:]*: /, ""))))) ? [markOf(`slot ${p.slot}`)] : [])))];
  if (!seen) return { seen: { ...EMPTY_ANSWER, always: likes, known: now.map((p) => p.is), shown: onPage }, isSame: false };
  const old = { ...EMPTY_ANSWER, ...seen };
  const [known, open, fixed, always] = [new Set(old.known), new Set(old.open), new Set(old.fixed), new Set(old.always)];
  for (const p of now) if (known.has(p.is)) fixed.add(p.like);
  let isSame = !isCut;
  for (const p of now) {
    if (known.has(p.is) || (p.is2 !== undefined && known.has(p.is2))) continue;
    const varies = [p.like, p.like2].find((like) => like !== undefined && !fixed.has(like) && (always.has(like) || open.has(like)));
    if (varies) open.add(varies);
    else isSame = false;
  }
  const slots = new Set(pieces.flatMap((p) => (p.slot === undefined ? [] : [markOf(`slot ${p.slot}`)])));
  return {
    seen: {
      always: old.always.filter((m) => likes.includes(m)),
      known: [...new Set([...old.known, ...now.map((p) => p.is)])].slice(-3_000),
      open: [...open].filter((m) => !fixed.has(m)).slice(0, MAX_PIECES),
      fixed: [...fixed].slice(0, MAX_PIECES),
      shown: old.shown.filter((m) => !slots.has(m) || onPage.includes(m)),
    },
    isSame,
  };
}

/** Everything new on the page, for somebody who has to say whether it worked. What is asked about is only a part of it. */
export const pageSays = (news: ShownLines): string[] => {
  const frame = new Set(news.frame);
  return linesToJudge(news).filter((line) => !frame.has(line)).slice(0, 40).map((line) => line.slice(0, 200));
};

/** Whether a page that comes as an answer has the words that say that it worked. Written by a script, they are not in it. */
export function tellsIt(body: string, shows: string[], entered: Entered): boolean {
  return !/^\s*</.test(body) || linesOfText(body).some((line) => [patternOf(line, entered), patternOf(line, entered, "", true)].some((is) => shows.some((words) => asWord(is).includes(asWord(words)))));
}

/** What an answer says that none said before. Empty when it is the same as when it worked. */
export function newInAnswer(seen: SeenAnswer, body: string, entered: Entered, shows: string[] = [], as: AnsweredAs = {}): string[] {
  const { pieces, isCut } = piecesOf(body, entered, as);
  if (isCut) return [NO_END];
  const [known, open, fixed] = [new Set(seen.known), new Set(seen.open), new Set(seen.fixed)];
  const isKnown = (p: { exact: string; shape: string }) => known.has(markOf(p.exact)) || (open.has(markOf(p.shape)) && !fixed.has(markOf(p.shape)));
  const more = pieces.filter((p) => !isKnown(p) && !(p.plainly && isKnown(p.plainly))).map((p) => p.said);
  if (more.length > 0) return [...new Set(more)];
  // A page can leave out a tip of the day. What must not be missing is what says that it worked; of data that is all of it.
  const likes = new Set(pieces.flatMap((p) => [markOf(p.shape), ...(p.plainly ? [markOf(p.plainly.shape)] : [])]));
  const isWhole = /^\s*</.test(body) && shows.length > 0 ? tellsIt(body, shows, entered) : seen.always.every((m) => likes.has(m));
  return isWhole ? [] : ["something is missing that was always there"];
}

/** The part of an answer that a person would want to see. Of data only what the page showed as well. */
export function saidInAnswer(seen: SeenAnswer, body: string, entered: Entered): string {
  const said = /^\s*</.test(body)
    ? linesOfText(body).filter((line) => /<\w+>/.test(patternOf(line, entered, "", true)))
    : piecesOf(body, entered).pieces.flatMap((p) => (p.slot !== undefined && seen.shown.includes(markOf(`slot ${p.slot}`)) && /\p{L}/u.test(p.said) ? [p.said] : []));
  return [...new Set(said.filter((line) => line.length <= 200))].slice(0, 8).join(" · ").slice(0, 600);
}

// ---- asking

export type Question = {
  id: string;
  at: number;
  blueprintId: string;
} & (
  | { about: "result"; /** Of which steps. */ of: string; isProofBack: boolean; /** What was shown to whoever answers, and nothing else. */ lines: Array<{ is: string[]; text?: string; card?: string }>; /** What was sent this time. */ sent: string[]; entered: Entered; heading?: string }
  | AskedCover
  | ({ of: string } & AskedControl)
);
interface AskedCover {
  about: "cover";
  is: string;
  /** Its mark with any other numbers in it. */
  loose: string;
  /** Nothing was pressed yet, so it is about the site and not about what is being done. */
  isAtStart?: true;
}
interface AskedControl {
  about: "control";
  step: number;
  /** Each one with that name is told by what it stands with. */
  same?: Array<{ says: string; row?: string; around?: string; near?: string; place?: string; spot?: string; /** What else the page says: when it is right only with that, and when such words may change. */ rest?: string; restIfAny?: string }>;
  /** It was asked on another page than the one it was saved on, so only where it stands can be the same. */
  isElsewhere?: boolean;
  /** There is only one, and it stands with something else than before. */
  isOnly?: boolean;
  /** Its row is the same, and something else stands around it. */
  isMoved?: boolean;
  /** The same stands beside it, and the rest of the page says something else. */
  isRest?: boolean;
  /** How it is known, when nothing was kept about it in the action itself. */
  control?: NamedControl;
}
/** The steps that a question is about. When they were changed since, it is about something else. */
export const markOfSteps = (tier2: Pick<Tier2Dom, "steps">): string =>
  markOf(JSON.stringify(tier2.steps.map((s) => [s.action, "control" in s ? (s.control ?? null) : null, "key" in s ? s.key : null, "choice" in s ? s.choice : null])));

type Asked = Question extends infer Q ? (Q extends Question ? Omit<Q, "id" | "at"> : never) : never;

export interface Answer {
  id: string;
  /** Of a result: whether it worked. Of a box over the page: true to go on without answering it. Of a button: false when it is not needed any more, true when it is this one whatever stands beside it. */
  yes?: boolean;
  /** Of a result: the words on the page that say so, without anything about one person. */
  words?: string;
  /** Of a box or a missing button: what to press. */
  press?: string;
  /** Of a result: some of the new lines are other things that the page shows beside, and those change each time. */
  beside?: boolean;
  /** The numbers in the name of the button, or in the box, may be any others from now on. */
  anyNumber?: boolean;
}

/** The same for every agent that can answer. */
export const ANSWER_FIELDS = {
  yes: "Of a result: whether it worked. Of a box over the page: true to go on without answering it. Of a button: false when it is not needed any more, true when it is the right one whatever stands beside it",
  words: "Of a result: the words on the page that say so, the same for everybody (no names)",
  beside: "Of a result that worked: true when new lines are only other things that the page shows beside it, such as suggestions or articles, and change each time. Those in small cards with a link and a picture are not asked about again",
  press: "What to press, one of the choices",
  anyNumber: "True when only a number changes from time to time in the name of the button, as in 'Cart (2)', or in the box, as in the time that is left. Never for a number that says how many are deleted, sent or paid",
  about: "Your answer to the 'question' of an earlier result. It is remembered with the action. After an answer about a result nothing is run; otherwise give the same params again and the action goes on",
} as const;

const KEPT_MS = 24 * 60 * 60_000;
/** One file for each, because several programs can ask at the same time. */
const questionsFolder = () => path.join(path.dirname(getUserConfigPath()), "questions");
const fileOf = (id: string) => path.join(questionsFolder(), `${id.replace(/\W/g, "")}.json`);

function clearOld(): void {
  for (const name of fs.readdirSync(questionsFolder())) {
    const file = path.join(questionsFolder(), name);
    if (Date.now() - fs.statSync(file).mtimeMs > KEPT_MS) fs.unlinkSync(file);
  }
}

export function keepQuestion(question: Question): void {
  fs.mkdirSync(questionsFolder(), { recursive: true, mode: 0o700 });
  fs.writeFileSync(fileOf(question.id), JSON.stringify(question), { mode: 0o600 });
}

/** Keeps what is asked until somebody answers. The words of a page are kept for as long as that and no longer. */
export function ask(question: Asked): string {
  const id = `q_${crypto.randomBytes(5).toString("hex")}`;
  try {
    keepQuestion({ ...question, id, at: Date.now() } as Question);
    clearOld();
  } catch {
    // Without it the question can still be read, and is asked again next time.
  }
  return id;
}

export function readQuestion(id: string): Question | undefined {
  try {
    const found = JSON.parse(fs.readFileSync(fileOf(id), "utf8")) as Question;
    return found.id === id && Date.now() - found.at < KEPT_MS ? found : undefined;
  } catch {
    return undefined;
  }
}

/** The action was saved under another name than the one that was asked about. */
export function renameQuestion(id: string, blueprintId: string): boolean {
  const found = readQuestion(id);
  if (found) keepQuestion({ ...found, blueprintId });
  return found !== undefined;
}

/** It was answered, so it cannot be answered again. */
export function closeQuestion(id: string): void {
  fs.rmSync(fileOf(id), { force: true });
}

/** A step cannot go on by itself, because something is there that nobody has answered yet. */
export class StepQuestion extends Error {
  /** The only control that has the name, when something else stands beside it now. To look at, and never to press. */
  only?: Locator;
  constructor(
    message: string,
    readonly asked: AskedCover | AskedControl,
    readonly choices: string[],
    /** Everything that the box says. */
    readonly says?: string[],
  ) {
    super(message);
    this.name = "StepQuestion";
  }
}

/** What is done with a box from now on. */
export const boxFrom = (question: Pick<AskedCover, "is" | "loose">, answer: Answer) => ({ is: answer.anyNumber ? question.loose : question.is, ...(answer.anyNumber ? { anyNumber: true } : {}), ...(answer.press ? { press: answer.press.trim().slice(0, 120) } : {}) });

const EMPTY = { worked: [], failed: [], covers: [], sends: [], later: [], hosts: [], beside: [] };
/** The action with the answer in it, or why the answer does not fit. */
export function applyAnswer(tier2: Tier2Dom, question: Question, answer: Answer): Tier2Dom | string {
  const seen = { ...EMPTY, ...tier2.seen };
  if (question.about !== "cover" && question.of !== markOfSteps(tier2)) return "The steps of this action were changed after this was asked, so the answer does not fit any more. Run it again to be asked anew.";
  if (question.about === "result") {
    if (answer.yes === undefined) return "Say yes: true or false.";
    const words = answer.words?.trim();
    const texts = question.lines.flatMap((l) => l.text ?? []);
    const proof = words ? proofOf(texts, words, question.entered, question.heading) : undefined;
    // The words that say so are known already. What was asked about is only the rest.
    if (words && !proof && !(answer.yes && question.isProofBack)) return `These words cannot be used: "${words}". Take words that are new on the page and the same for everybody. It said: ${texts.slice(0, 12).map((t) => `"${t}"`).join(", ")}.`;
    if (!answer.yes) {
      // Only what was pointed at is a no. The rest stood there by chance.
      const no = words ? question.lines.filter((l) => l.text && asWord(plain(l.text)).includes(asWord(plain(words)))).flatMap((l) => l.is.slice(0, 1)) : [];
      return { ...tier2, seen: { ...seen, failed: [...new Set([...seen.failed, ...no])].slice(-200) } };
    }
    const cards = answer.beside ? [...new Set(question.lines.flatMap((l) => l.card ?? []))] : [];
    if (!question.isProofBack && !proof) return "Which words on the page say that it worked? Give them as words.";
    return {
      ...tier2,
      ...(proof ? { shows: [...new Set([proof, ...(tier2.shows ?? [])])].slice(0, 5) } : {}),
      seen: {
        ...seen,
        worked: [...new Set([...seen.worked, ...question.lines.flatMap((l) => l.is)])].slice(-3_000),
        beside: [...new Set([...seen.beside, ...cards])].slice(-20),
        // It worked without the rest, so the rest does not tell anything.
        sends: seen.sends.filter((is) => question.sent.includes(is)),
      },
    };
  }
  if (question.about === "cover") {
    if (!answer.press && !answer.yes) return "Say what to press on it, or yes: true to go on without answering it.";
    const cover = boxFrom(question, answer);
    return { ...tier2, seen: { ...seen, covers: [...seen.covers.filter((c) => c.is !== question.is && c.is !== question.loose), cover].slice(-20) } };
  }
  const step = tier2.steps[question.step];
  const known = step && step.action !== "goto" && "selector" in step ? ((step as { control?: NamedControl }).control ?? question.control) : undefined;
  if (!step || !known) return "This step is not there any more.";
  if (answer.yes === false && !answer.press) {
    const isLast = !tier2.steps.slice(question.step + 1).some((s) => s.action === "click" || s.action === "press");
    return isLast ? "The last press is what the action does, so it cannot be left out." : { ...tier2, steps: tier2.steps.filter((_, i) => i !== question.step) };
  }
  const withControl = (control: NamedControl) => ({ ...tier2, steps: tier2.steps.map((s, i) => (i === question.step ? ({ ...s, control } as typeof s) : s)) });
  // Only the rest of the page was asked about. What stands beside it stays as it is known, whatever is answered.
  if (question.isRest && (answer.yes || answer.press)) {
    const now = question.same?.[0];
    if (answer.press && now?.says !== answer.press.trim()) return `Say "yes": true, or press: "${now?.says ?? ""}".`;
    return withControl({ ...known, rest: answer.press ? now?.rest : now?.restIfAny });
  }
  // What was new in the rest of the page was shown with the question, so the answer is about that too. What was not shown
  // stays as it was.
  const meant = question.isMoved ? question.same?.find((one) => one.row === known.row) : question.same?.find((one) => one.restIfAny !== undefined);
  const shownRest = meant?.restIfAny;
  const anyRest = shownRest === undefined ? {} : { rest: shownRest };
  if (question.isElsewhere && (answer.press || answer.yes)) {
    const one = answer.press ? question.same?.find((s) => s.says === answer.press!.trim()) : question.isOnly ? question.same?.[0] : undefined;
    if (!one?.spot && !one?.row) return `Say which one, as it stands among the choices: ${(question.same ?? []).map((s) => `"${s.says}"`).join(", ")}.`;
    // On the page it was saved on, everything stays as it was.
    const control = one.spot ? { ...known, spots: [...new Set([...(known.spots ?? []), one.spot])].slice(-20) } : { ...known, rows: [...new Set([...(known.rows ?? []), one.row!])].slice(-50) };
    return { ...tier2, steps: tier2.steps.map((s, i) => (i === question.step ? ({ ...s, control } as typeof s) : s)) };
  }
  if (answer.yes && !answer.press && question.isMoved) {
    // The same row, whatever stands around it.
    const { around: _around, ...rest } = known;
    return withControl({ ...rest, ...anyRest });
  }
  if (answer.yes && !answer.press && question.isOnly) {
    // Whatever stands beside it, it is this one. That says nothing about the other buttons of the action: what stands beside
    // them now has not been shown to anybody. The next customer of a queue is there only after the first press.
    const { row: _row, around: _around, near: _near, place: _place, entry: _entry, ...rest } = known;
    return withControl({ ...rest, freely: true, ...anyRest });
  }
  if (!answer.press) return "Say which one to press, or yes: false to leave it out.";
  if (question.same) {
    const one = question.same.find((s) => s.says === answer.press!.trim());
    if (!one) return `Say which one, as it stands among the choices: ${question.same.map((s) => `"${s.says}"`).join(", ")}.`;
    // One of several was chosen, so from now on it is not known by being the only one.
    const { near: _near, row: _row, around: _around, place: _place, alone, ...rest } = known;
    const control = { ...rest, ...(alone && question.same.length === 1 ? { alone } : {}), ...(one.near ? { near: one.near } : {}), ...(one.row ? { row: one.row } : {}), ...(one.around ? { around: one.around } : {}), ...(one.place && !rest.entry ? { place: one.place } : {}), ...(one.rest ? { rest: one.rest } : {}) };
    return { ...tier2, steps: tier2.steps.map((s, i) => (i === question.step ? ({ ...s, control } as typeof s) : s)) };
  }
  const control = { ...known, name: answer.press.trim().slice(0, 120), ...(answer.anyNumber ? { anyNumber: true } : {}) };
  delete control.near;
  delete control.row;
  delete control.around;
  delete control.place;
  return { ...tier2, steps: tier2.steps.map((s, i) => (i === question.step ? ({ ...s, control } as typeof s) : s)) };
}
