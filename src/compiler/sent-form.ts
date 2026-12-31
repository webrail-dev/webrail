import type * as cheerio from "cheerio";
import { loadPage } from "../engine/bounded-dom.js";
import { isSafeCssSelector, type FieldExtractRule, type InputParam, type PreFlightStep } from "../schema/blueprint.js";

/** What is needed of a page that was seen while somebody filled in a form. */
interface SeenPage {
  url: string;
  html: string;
  method?: string;
}

const MAX_PAGE = 1_800_000;
export const TOKEN_NAME = /csrf|xsrf|token|nonce|authenticity|viewstate|eventvalidation|form_?(?:build_)?(?:id|key)|signature|timestamp/i;
/** Long, and mixed the way no word is. */
const looksRandom = (value: string): boolean => value.length >= 16 && !/\s/.test(value) && /\d/.test(value) && /[a-z]/i.test(value);
const PLAIN_NAME = /^[\w.:$[\]-]{1,80}$/;

/** Every single value that a request carries, with the names it is sent under. */
function valuesOf(body: string | undefined, contentType: string | undefined): Map<string, Set<string>> {
  const found = new Map<string, Set<string>>();
  const add = (name: string, value: string) => {
    if (value.length >= 6) (found.get(value) ?? found.set(value, new Set()).get(value)!).add(name);
  };
  if (!body) return found;
  if (/json/i.test(contentType ?? "") || /^\s*[[{]/.test(body)) {
    const walk = (node: unknown, name: string, depth: number): void => {
      if (typeof node === "string") add(name, node);
      else if (node && typeof node === "object" && depth < 8) for (const [key, value] of Object.entries(node)) walk(value, key, depth + 1);
    };
    try {
      walk(JSON.parse(body), "", 0);
    } catch {
      return found;
    }
  } else for (const [name, value] of new URLSearchParams(body)) add(name, value);
  return found;
}

export interface PageTokens {
  /** Reads the page of the form again, right before sending. */
  step: PreFlightStep;
  tokens: Array<{ value: string; asParam: string; /** Only in the field of this name. */ name?: string }>;
  /** Headers of the request that carry one of them. */
  headers: Record<string, string>;
  /** The form stood on the page of one thing, a product for example. Which one is for the caller to say. */
  item?: { input: string; description: string };
  /** Fields that were left as the page had them. */
  defaults?: Record<string, string>;
}

/** The fields of a request that is sent the way a form is. */
function fieldsOf(body: string | undefined, contentType: string | undefined): Map<string, string> {
  if (!body || /json/i.test(contentType ?? "") || /^\s*[[{]/.test(body)) return new Map();
  return new Map(new URLSearchParams(body));
}

/**
 * "Add to cart" sends the number of the product that stands hidden in its page. Kept as it is, it would always be the
 * same product; as an input, nobody would know it. So the page of the product is the input, and the number is read there.
 */
function itemOf($: cheerio.CheerioAPI, pageUrl: string, sent: Map<string, string>, tokens: PageTokens["tokens"]): Pick<PageTokens, "item" | "defaults"> & { url: string; extract: PreFlightStep["extract"]; tokens: PageTokens["tokens"] } | null {
  const extract: PreFlightStep["extract"] = [];
  const own: PageTokens["tokens"] = [];
  $('input[type="hidden"][name][value], button[name][value], input[type="submit"][name][value]').each((_i, el) => {
    const name = $(el).attr("name") ?? "";
    const value = $(el).attr("value") ?? "";
    if (extract.length >= 6 || sent.get(name) !== value || !/\d/.test(value) || !PLAIN_NAME.test(name) || TOKEN_NAME.test(name) || own.some((t) => t.name === name) || tokens.some((t) => t.value === value)) return;
    const tag = (el as { tagName?: string }).tagName ?? "input";
    const selector = [`${tag}[name="${name}"]`, `form ${tag}[name="${name}"]`].find((s) => isSafeCssSelector(s) && $(s).first().get(0) === el);
    if (!selector) return;
    const asParam = `form_${name.replace(/\W+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40)}`;
    extract.push({ source: "html_input", selectorOrPath: selector, regexGroup: 1, asParam });
    own.push({ value, asParam, name });
  });
  if (own.length === 0) return null;
  const address = new URL(pageUrl);
  const parts = address.pathname.split("/");
  const isOne = (value: string) => own.some((t) => t.value === value);
  const asked = [...address.searchParams].find(([, value]) => isOne(value));
  let at = asked ? -1 : parts.findIndex(isOne);
  if (!asked && at < 0) {
    const last = parts.map((p, i) => (p ? i : -1)).filter((i) => i > 0).at(-1) ?? -1;
    if (last > 1 && /[\d-]/.test(parts[last]!) && parts[last]!.length >= 4) at = last;
  }
  if (!asked && at < 0) return null;
  const before = asked ? asked[0].replace(/_?id$/i, "") : (parts.slice(1, at).reverse().find((p) => /^[a-z][a-z_-]{2,20}$/i.test(p)) ?? "");
  const input = /^[a-z][a-z_-]{2,20}$/i.test(before) ? before.toLowerCase().replace(/ies$/, "y").replace(/([^s])s$/, "$1").replace(/-/g, "_") : "page";
  const example = asked ? asked[1] : decodeURIComponent(parts[at]!);
  const url = asked ? `${address.origin}${address.pathname}?${asked[0]}={{${input}}}` : `${address.origin}${parts.map((p, i) => (i === at ? `{{${input}}}` : p)).join("/")}`;
  const defaults: Record<string, string> = {};
  $("input[name], select[name]").each((_i, el) => {
    const $el = $(el);
    const name = $el.attr("name") ?? "";
    const isList = (el as { tagName?: string }).tagName === "select";
    if (/^(?:hidden|password|checkbox|radio|file|submit|button)$/i.test($el.attr("type") ?? "")) return;
    const value = isList ? ($el.find("option[selected]").attr("value") ?? $el.find("option").first().attr("value")) : $el.attr("value");
    if (value && sent.get(name) === value && value.length <= 40) defaults[name] ??= value;
  });
  return { url, extract, tokens: own, defaults, item: { input, description: `Which one: the part of its page address, for example ${example} in ${address.origin}${address.pathname}${asked ? `?${asked[0]}=${asked[1]}` : ""}` } };
}

/**
 * Many forms carry something the page handed out for this one visit, in a hidden field or in a header. Sent again
 * it is refused, so it is read anew each time.
 */
export function findPageTokens(
  pages: SeenPage[],
  sent: { url: string; body?: string; contentType?: string; headers?: Record<string, string> },
): PageTokens | null {
  const inBody = valuesOf(sent.body, sent.contentType);
  const inHeaders = new Map(Object.entries(sent.headers ?? {}).filter(([name, value]) => TOKEN_NAME.test(name) && value.length >= 6).map(([name, value]) => [value, name.toLowerCase()]));
  const fields = fieldsOf(sent.body, sent.contentType);
  if (inBody.size === 0 && inHeaders.size === 0 && fields.size === 0) return null;
  const { host } = new URL(sent.url);
  let best: PageTokens | null = null;
  for (const page of [...pages].reverse()) {
    if ((page.method ?? "GET") !== "GET" || !URL.canParse(page.url) || new URL(page.url).host !== host) continue;
    const $ = loadPage(page.html.slice(0, MAX_PAGE));
    const extract: PreFlightStep["extract"] = [];
    const tokens: PageTokens["tokens"] = [];
    const headers: Record<string, string> = {};
    const take = (value: string, source: "html_meta" | "html_input", selector: string): void => {
      if (extract.length >= 12 || tokens.some((t) => t.value === value) || !isSafeCssSelector(selector)) return;
      const asParam = `csrfToken${tokens.length > 0 ? tokens.length + 1 : ""}`;
      extract.push({ source, selectorOrPath: selector, regexGroup: 1, asParam });
      tokens.push({ value, asParam });
      const header = inHeaders.get(value);
      if (header) headers[header] = `{{${asParam}}}`;
    };
    $('input[type="hidden"][name][value]').each((_i, el) => {
      const name = $(el).attr("name") ?? "";
      const value = $(el).attr("value") ?? "";
      const isSent = inBody.get(value)?.has(name) || inHeaders.has(value);
      if (!isSent || !PLAIN_NAME.test(name) || !(TOKEN_NAME.test(name) || looksRandom(value))) return;
      const plain = `input[name="${name}"]`;
      const action = $(el).closest("form").attr("action") ?? "";
      // Two forms on a page can each have their own.
      const selector = [plain, ...(/^[\w./:-]{1,100}$/.test(action) ? [`form[action="${action}"] ${plain}`] : [])].find((s) => isSafeCssSelector(s) && $(s).first().get(0) === el);
      if (selector) take(value, "html_input", selector);
    });
    $("meta[name][content]").each((_i, el) => {
      const name = $(el).attr("name") ?? "";
      const value = $(el).attr("content") ?? "";
      if (PLAIN_NAME.test(name) && TOKEN_NAME.test(name) && (inBody.has(value) || inHeaders.has(value))) take(value, "html_meta", `meta[name="${name}"]`);
    });
    const item = fields.size > 0 ? itemOf($, page.url, fields, tokens) : null;
    const all = [...tokens, ...(item?.tokens ?? [])];
    if (all.length > (best?.tokens.length ?? 0)) {
      best = {
        step: { method: "GET", urlTemplate: item?.url ?? page.url, extract: [...extract, ...(item?.extract ?? [])].slice(0, 12) },
        tokens: all,
        headers,
        ...(item ? { item: item.item, defaults: item.defaults } : {}),
      };
    }
  }
  return best;
}

/** What the caller has to say, and what may stay as the page had it. */
export function inputsOfForm(found: PageTokens, inputs: Record<string, InputParam>): Record<string, InputParam> {
  const all = { ...inputs };
  for (const [name, value] of Object.entries(found.defaults ?? {})) if (all[name]) all[name] = { ...all[name], required: false, default: value };
  return found.item ? { [found.item.input]: { type: "string", required: true, description: found.item.description }, ...all } : all;
}

/** Puts the placeholders where the values of that one visit stood. */
export function withPageTokens(body: string, contentType: string | undefined, tokens: PageTokens["tokens"]): string {
  const placeholder = new Map(tokens.filter((t) => !t.name).map((t) => [t.value, `{{${t.asParam}}}`]));
  if (/json/i.test(contentType ?? "") || /^\s*[[{]/.test(body)) {
    let text = body;
    for (const [value, name] of placeholder) text = text.split(JSON.stringify(value)).join(JSON.stringify(name));
    return text;
  }
  // Piece by piece: some values can be placeholders already, and those stay as they are.
  return body
    .split("&")
    .map((pair) => {
      const at = pair.indexOf("=");
      const value = at < 0 ? "" : (new URLSearchParams(`v=${pair.slice(at + 1)}`).get("v") ?? "");
      const name = at < 0 ? "" : (new URLSearchParams(`v=${pair.slice(0, at)}`).get("v") ?? "");
      const own = tokens.find((t) => t.name === name && t.value === value);
      const known = own ? `{{${own.asParam}}}` : at < 0 ? undefined : placeholder.get(value);
      return known ? `${pair.slice(0, at)}=${known}` : pair;
    })
    .join("&");
}

const DONE =
  /\b(?:thank(?:s| you)|received|success(?:ful(?:ly)?)?|submitted|confirm(?:ed|ation)|created|saved|sent|completed?|registered|recorded|added|updated|booked|scheduled|placed|reserved|posted|published|changed|deleted|removed|accepted|subscribed|gracias|enviad[oa]|recibid[oa]|merci|envoy[ée]e?|danke|gesendet|erhalten|obrigad[oa])\b|\uC811\uC218|\uC644\uB8CC|\uAC10\uC0AC|(?:\uB4F1\uB85D|\uC804\uC1A1|\uC800\uC7A5|\uC2E0\uCCAD|\uC608\uC57D|\uC8FC\uBB38|\uCD94\uAC00|\uBCC0\uACBD|\uC0AD\uC81C|\uBC1C\uC1A1)(?:\uB418|\uD588|\uD558\uC600)|\uB2F4(?:\uC558|\uACBC)|\uBCF4\uB0C8|\u3042\u308A\u304C\u3068\u3046|\u5B8C\u4E86|\u53D7\u3051\u4ED8\u3051|\u6210\u529F|\u5DF2\u63D0\u4EA4/i;
const NOT_DONE =
  /\b(?:error|invalid|incorrect|required|failed|failure|unable|could not|cannot|can't|not (?:found|valid|allowed|sent|saved)|try again|please (?:enter|fill|correct|check|select|complete|provide)|missing|expired|denied|problem|went wrong)\b|\uC624\uB958|\uC2E4\uD328|\uC798\uBABB|\uC785\uB825\uD574|\uC120\uD0DD\uD574|\uD544\uC218|\uB9CC\uB8CC|\uB2E4\uC2DC \uC2DC\uB3C4|\u30A8\u30E9\u30FC|\u5931\u6557|\u9519\u8BEF|\u5931\u8D25/i;

/** The page says that it was done. */
export const saysDone = (line: string): boolean => DONE.test(line) && !NOT_DONE.test(line);
/** The page says that something is missing or wrong. */
export const saysNo = (line: string): boolean => NOT_DONE.test(line) && !DONE.test(line);

const words = (text: string): string => text.replace(/\s+/g, " ").trim();
const escapeRegex = (text: string): string => text.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

export interface Confirmation {
  fields: Record<string, FieldExtractRule>;
  title: string;
}

/**
 * The sentence a site shows when it took a form. It is recognised by its words, because a form that was refused
 * comes back with the same look and the same status.
 */
export function findConfirmation(html: string, before: SeenPage | undefined, entered: Iterable<string>): Confirmation | null {
  const $ = loadPage(html.slice(0, MAX_PAGE));
  $("script, style, noscript, template, svg, nav, footer, select, option, textarea, button, label").remove();
  const shown = new Set<string>();
  if (before) {
    const $before = loadPage(before.html.slice(0, MAX_PAGE));
    $before("script, style, noscript, template, svg").remove();
    $before("h1, h2, h3, h4, p, div, section, li, td, span, strong, b, em, legend, caption").each((_i, el) => {
      const text = words($before(el).text());
      if (text.length <= 300) shown.add(text);
    });
  }
  const hasForm = $("form").toArray().some((form) => $(form).find('input:not([type="hidden"]):not([type="submit"]):not([type="search"])').length > 0);
  const isBlock = "h1, h2, h3, h4, p, div, section, article, ul, ol, table, form, main";
  const texts = $("h1, h2, h3, h4, [role=status], [role=alert], p, div, section, article, main, td, li, strong, b, span, center, font")
    .toArray()
    .filter((el) => $(el).find(isBlock).length === 0)
    .map((el) => ({ el, text: words($(el).text()), isHeading: /^h[1-4]$/i.test((el as { tagName?: string }).tagName ?? "") }))
    .filter(({ text }) => text.length >= 3 && text.length <= 400 && /\p{L}/u.test(text) && !shown.has(text));
  if (texts.some(({ text }) => NOT_DONE.test(text) && !DONE.test(text)) && (hasForm || !texts.some(({ text }) => DONE.test(text)))) return null;
  const said = texts.filter(({ text }) => DONE.test(text) && !NOT_DONE.test(text));
  // A page without such a word counts when it shows what was entered, as the page of a new order does.
  const names = [...entered].map(words).filter((v) => v.length >= 3);
  const isAboutIt = !hasForm && texts.some(({ text }) => names.some((name) => text.includes(name)));
  const chosen = said.find((t) => t.isHeading) ?? said[0] ?? (isAboutIt ? texts.find((t) => t.isHeading) : undefined);
  if (!chosen) return null;

  const fixed = fixedPart(chosen.text, names);
  const selector = selectorFor($, chosen.el);
  if (!fixed || !selector) return null;
  // The page of the form must not pass for its own confirmation when it comes back.
  if (before && words(loadPage(before.html.slice(0, MAX_PAGE))(selector).first().text()).includes(fixed)) return null;
  const others = texts.filter((t) => t.el !== chosen.el && t.text !== chosen.text && !NOT_DONE.test(t.text));
  const more = others.find((t) => /\d/.test(t.text) || DONE.test(t.text)) ?? (chosen.text === fixed ? others[0] : chosen);
  const moreSelector = more ? selectorFor($, more.el) : null;
  return {
    title: chosen.text,
    fields: {
      title: { selector, transform: "trim", regex: escapeRegex(fixed), regexGroup: 0 },
      ...(moreSelector ? { message: { selector: moreSelector, transform: "trim", regexGroup: 1 } } : {}),
    },
  };
}

/** The longest piece that says the same for everybody: without what was typed in, and without numbers. */
function fixedPart(text: string, entered: Iterable<string>): string | null {
  let rest = text;
  for (const value of [...entered].map(words).filter((v) => v.length >= 2).sort((a, b) => b.length - a.length)) {
    rest = rest.split(new RegExp(escapeRegex(value), "i")).join("\u0000");
  }
  const pieces = rest
    .split(/\u0000|\S*\d\S*/)
    .map((piece) => piece.trim())
    .filter((piece) => (piece.match(/\p{L}/gu)?.length ?? 0) >= 3)
    .map((piece) => (piece.length > 60 ? piece.slice(0, 60).replace(/\s\S*$/, "") : piece));
  return pieces.sort((a, b) => Number(DONE.test(b)) - Number(DONE.test(a)) || b.length - a.length)[0] ?? null;
}

function selectorFor($: cheerio.CheerioAPI, el: ReturnType<cheerio.Cheerio<never>["toArray"]>[number] | unknown): string | null {
  const own = (node: unknown): string[] => {
    const $node = $(node as never);
    const tag = ((node as { tagName?: string }).tagName ?? "").toLowerCase();
    if (!/^[a-z][a-z0-9]*$/.test(tag)) return [];
    const id = $node.attr("id") ?? "";
    const classes = ($node.attr("class") ?? "").split(/\s+/).filter((c) => /^[a-z][a-z_-]{2,40}$/i.test(c));
    const role = $node.attr("role") ?? "";
    return [
      ...(/^[a-z][a-z_-]{1,40}$/i.test(id) ? [`#${id}`] : []),
      ...(/^(?:status|alert)$/.test(role) ? [`[role="${role}"]`] : []),
      ...classes.slice(0, 3).map((c) => `${tag}.${c}`),
      tag,
    ];
  };
  const mine = own(el);
  const around = $(el as never).parents().toArray().slice(0, 4).flatMap((p) => own(p).slice(0, 2));
  const all = [...mine, ...around.flatMap((p) => mine.map((m) => `${p} ${m}`))];
  return all.find((s) => isSafeCssSelector(s) && $(s).first().get(0) === el) ?? null;
}
