import type { NextPage, PaginationConfig } from "../schema/blueprint.js";
import { loadPage } from "./bounded-dom.js";
import { isStateChangingGetUrl, namesSideEffect } from "./safety-policy.js";
import { getByPath, type ExtractedItem } from "./extractor.js";

/** Following a list over several pages: how the next request is found in the page that was just read. */

/** Names under which answers hold the address of the next page. */
export const NEXT_URL_NAME_RE = /^(?:next|next_?url|next_?page(?:_?url)?|@odata\.nextLink|nextLink)$/i;

/** Links that say of themselves that they are the next page. */
export const NEXT_LINK_SELECTORS = [
  'link[rel="next"]',
  'a[rel="next"]',
  'a[rel="nofollow next"]',
  "a.next",
  "li.next > a",
  'a[aria-label="Next page"]',
  'a[aria-label="Next"]',
];

/** Names of a "where to continue" token in an answer, with the parameters that usually take it. */
export const CURSOR_NAMES: Array<[RegExp, string[]]> = [
  [/^next_?page_?token$/i, ["pageToken", "page_token"]],
  [/^(?:next_?cursor|cursor_?next)$/i, ["cursor", "next_cursor"]],
  [/^end_?cursor$/i, ["after", "cursor"]],
  [/^next_?token$/i, ["next_token", "nextToken", "token"]],
  [/^continuation(?:_?token)?$/i, ["continuation", "continuationToken"]],
  [/^after$/i, ["after"]],
  [/^next_?max_?id$/i, ["max_id"]],
  [/^cursor$/i, ["cursor"]],
];

/** True when the next page is looked for where sites put it, and not behind any other link of the site. */
export function isUsualNextPage(nextPage: NextPage): boolean {
  const parts = "path" in nextPage ? nextPage.path.split(/(?<!\\)\./).map((part) => part.replace(/\\/g, "")) : [];
  const [name = "", parent = ""] = parts.reverse();
  switch (nextPage.from) {
    case "link_header":
      return true;
    case "json_cursor":
      return CURSOR_NAMES.some(([known]) => known.test(name));
    case "json_url":
      return NEXT_URL_NAME_RE.test(name) || (name === "href" && NEXT_URL_NAME_RE.test(parent));
    case "html_link":
      // Word for word: a longer selector can mean any other link of the page.
      return NEXT_LINK_SELECTORS.includes(nextPage.selector);
  }
}

/**
 * The address of a list may contain any word; what changes on the way to its next page may not be an
 * operation. For an action that nobody has reviewed, many more words count as one.
 */
function leadsToAChange(next: URL, current: URL, unreviewed: boolean): boolean {
  const changed = next.pathname === current.pathname ? `/list${next.search}` : `${next.pathname}${next.search}`;
  return isStateChangingGetUrl(next.origin + changed) || (unreviewed && namesSideEffect(changed));
}

export interface PageResponse {
  body: string;
  headers: Record<string, string>;
  /** Address the page was read from. */
  url: string;
}

export interface NextRequest {
  params?: Record<string, string | number>;
  /** Replaces the action's own address when the site hands out the next one itself. */
  url?: string;
}

export function itemKey(item: ExtractedItem, dedupeBy?: string): string {
  return String((dedupeBy ? item[dedupeBy] : undefined) ?? item.url ?? item.title ?? JSON.stringify(item));
}

/** A next link is followed only on the same host, never over a weaker connection, and never to an operation. */
export function resolveNextUrl(raw: unknown, currentUrl: string, unreviewed = false): string | null {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    const current = new URL(currentUrl);
    const next = new URL(raw.trim(), current);
    if (next.hostname !== current.hostname || next.username || next.password) return null;
    if (leadsToAChange(next, current, unreviewed)) return null;
    // Some APIs behind a proxy name themselves with http.
    next.protocol = current.protocol;
    next.port = current.port;
    next.hash = "";
    return next.toString() === current.toString() ? null : next.toString();
  } catch {
    return null;
  }
}

export function nextUrlFromLinkHeader(header: string | undefined): string | undefined {
  return header?.match(/<([^>]*)>\s*;[^,]*\brel="?next"?/i)?.[1];
}

export function nextUrlFromHtml(html: string, selector: string): string | undefined {
  return loadPage(html)(selector).first().attr("href");
}

export function readJsonPath(body: string, path: string): unknown {
  try {
    return getByPath(JSON.parse(body), path);
  } catch {
    return undefined;
  }
}

/** The request for page `index` (the first page is 0), or null at the end of the list. */
export function findNextRequest(
  spec: { pagination?: PaginationConfig; nextPage?: NextPage },
  index: number,
  page: PageResponse,
  opts: { firstValue?: unknown; stride?: number; unreviewed?: boolean } = {},
): NextRequest | null {
  const { pagination, nextPage } = spec;
  if (pagination) {
    const given = Number(opts.firstValue);
    // A caller who asked for page 3 continues with page 4.
    const start = opts.firstValue !== undefined && opts.firstValue !== "" && Number.isFinite(given) ? given : pagination.startValue;
    const step = pagination.type === "offset_param" ? (opts.stride ?? pagination.pageSize) : 1;
    return { params: { [pagination.paramName]: start + index * step } };
  }
  if (!nextPage) return null;
  if (nextPage.from === "json_cursor") {
    const cursor = readJsonPath(page.body, nextPage.path);
    const usable = (typeof cursor === "string" && cursor.trim() !== "") || typeof cursor === "number";
    // The value goes into a parameter that the action names, which may be the one that says what to do.
    if (!usable || resolveNextUrl(`?action=${encodeURIComponent(String(cursor))}`, page.url, opts.unreviewed) === null) return null;
    return { params: { [nextPage.param]: cursor as string | number } };
  }
  const raw =
    nextPage.from === "json_url"
      ? readJsonPath(page.body, nextPage.path)
      : nextPage.from === "link_header"
        ? nextUrlFromLinkHeader(page.headers.link)
        : nextUrlFromHtml(page.body, nextPage.selector);
  const url = resolveNextUrl(raw, page.url, opts.unreviewed);
  return url ? { url } : null;
}
