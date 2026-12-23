import { loadPage } from "../engine/bounded-dom.js";
import {
  buildRequestUrl,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  getByPath,
  verifyOutput,
  type ExtractedItem,
} from "../engine/extractor.js";
import { executeHttp } from "../engine/http-client.js";
import { isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import {
  CURSOR_NAMES,
  findNextRequest,
  itemKey,
  NEXT_LINK_SELECTORS,
  NEXT_URL_NAME_RE,
  nextUrlFromHtml,
  nextUrlFromLinkHeader,
  readJsonPath,
  resolveNextUrl,
  type PageResponse,
} from "../engine/paging.js";
import { isEffectiveWriteBlueprint, MAX_EXTRACTION_LIMIT } from "../engine/safety-policy.js";
import { sanitizeBlueprint, type Blueprint, type NextPage, type PaginationConfig } from "../schema/blueprint.js";

/**
 * Finds out how a compiled list continues on its second page and saves that with the action, but only
 * after the second page really returned other records of the same kind.
 */

type Params = Record<string, string | number | boolean>;
type Request = NonNullable<Blueprint["tier1_http"]>;

/** Requests for a second page before giving up. Most sites need one. */
const MAX_TRIES = 3;
const MAX_PAGES = 10;

const PAGE_PARAMS = ["page", "p", "pg", "paged", "pageNumber", "page_number", "pageNo", "page_no", "pageIndex", "currentPage"];
const OFFSET_PARAMS = ["offset", "start", "skip", "from", "startIndex", "start_index"];
const SIZE_PARAM_RE = /^(?:limit|per_?page|page_?size|size|count|rows|hits_?per_?page|take|resources\[limit\])$/i;

export interface PagingContext {
  params?: Params;
  timeoutMs?: number;
  offline?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** An answer that was just read, so that the first page is not asked for again. */
  firstPage?: PageResponse;
}

interface Attempt {
  spec: { pagination?: PaginationConfig; nextPage?: NextPage };
  t1: Request;
}

function extractItems(t1: Request, page: PageResponse): ExtractedItem[] {
  const { itemsPath, fields, dedupeBy } = t1;
  switch (t1.responseType) {
    case "json":
      return extractFromJson(page.body, itemsPath, fields, page.url, MAX_EXTRACTION_LIMIT, dedupeBy);
    case "jsonld":
      return extractFromJsonLd(page.body, t1.jsonLdType, itemsPath, fields, page.url, MAX_EXTRACTION_LIMIT, dedupeBy);
    case "nextdata":
      return extractFromNextData(page.body, itemsPath, fields, page.url, MAX_EXTRACTION_LIMIT, dedupeBy, {
        embeddedSource: t1.embeddedSource,
        isExactPath: t1.isExactPath,
      });
    case "html":
      return extractFromHtml(page.body, t1.itemSelector ?? "", t1.fallbackItemSelectors, fields, page.url, MAX_EXTRACTION_LIMIT, dedupeBy, {
        editorialFilter: t1.editorialFilter,
        pageUrl: page.url,
      });
    default:
      return [];
  }
}

/** Every scalar next to the list, with its path: that is where answers put totals, cursors and links. */
function scalarsAround(body: string): Array<{ name: string; path: string; value: string | number | boolean }> {
  const found: Array<{ name: string; path: string; value: string | number | boolean }> = [];
  const visit = (node: unknown, path: string, depth: number): void => {
    if (depth > 3 || !node || typeof node !== "object" || Array.isArray(node) || found.length > 200) return;
    for (const [name, value] of Object.entries(node)) {
      const at = path ? `${path}.${name.replace(/[\\.]/g, "\\$&")}` : name.replace(/[\\.]/g, "\\$&");
      if (value !== null && typeof value === "object") visit(value, at, depth + 1);
      else if (value !== null && value !== undefined && value !== "") found.push({ name, path: at, value });
    }
  };
  try {
    visit(JSON.parse(body), "", 0);
  } catch {
    // not JSON
  }
  return found;
}

/** The same request with `name` taken from a placeholder instead of a fixed value. */
function withParam(bp: Blueprint, name: string): { placeholder: string; t1: Request } {
  const t1 = bp.tier1_http!;
  const existing = /^\{\{\s*([a-zA-Z0-9_]+)\s*\}\}$/.exec(t1.queryParams?.[name] ?? "")?.[1];
  let placeholder = existing ?? (name.replace(/[^a-zA-Z0-9_]+/g, "_").replace(/^_+|_+$/g, "") || "page");
  if (!existing && Object.hasOwn(bp.inputs, placeholder)) placeholder = `${placeholder}_position`;
  const [address = "", query] = t1.urlTemplate.split("?");
  const kept = (query ?? "").split("&").filter((part) => part && decodeURIComponent(part.split("=")[0]!) !== name);
  return {
    placeholder,
    t1: {
      ...t1,
      urlTemplate: kept.length > 0 ? `${address}?${kept.join("&")}` : address,
      queryParams: { ...t1.queryParams, [name]: `{{${placeholder}}}` },
    },
  };
}

/** `fixed`: the request named its position already, so the first one stays exactly what it was. */
function pageAttempt(bp: Blueprint, name: string, start: number, fixed: boolean): Attempt {
  const { placeholder: paramName, t1 } = withParam(bp, name);
  const explicitStart = fixed ? { explicitStart: true } : {};
  return {
    t1,
    spec: { pagination: { type: "page_param", paramName, startValue: start, pageSize: 10, maxPages: MAX_PAGES, ...explicitStart } },
  };
}

function offsetAttempt(bp: Blueprint, name: string, start: number, size: number, fixed: boolean): Attempt | null {
  if (size < 1 || size > 100) return null;
  const { placeholder: paramName, t1 } = withParam(bp, name);
  const explicitStart = fixed ? { explicitStart: true } : {};
  return {
    t1,
    spec: { pagination: { type: "offset_param", paramName, startValue: start, pageSize: size, maxPages: MAX_PAGES, ...explicitStart } },
  };
}

/** A next address that only counts up one parameter is saved as that parameter, which every client understands. */
function countingParam(currentUrl: string, nextUrl: string): { name: string; from: number | undefined; to: number } | null {
  const [current, next] = [new URL(currentUrl), new URL(nextUrl)];
  if (current.pathname.replace(/\/$/, "") !== next.pathname.replace(/\/$/, "")) return null;
  const changed = [...new Set([...current.searchParams.keys(), ...next.searchParams.keys()])].filter(
    (name) => current.searchParams.get(name) !== next.searchParams.get(name),
  );
  const [name] = changed;
  if (changed.length !== 1 || !name) return null;
  const [before, after] = [current.searchParams.get(name), next.searchParams.get(name)];
  if (!after || !/^\d{1,9}$/.test(after) || (before && !/^\d{1,9}$/.test(before))) return null;
  return { name, from: before ? Number(before) : undefined, to: Number(after) };
}

function attemptFromNextUrl(bp: Blueprint, page: PageResponse, nextUrl: string, link: NextPage): Attempt {
  const counting = countingParam(page.url, nextUrl);
  if (counting) {
    const { name, from, to } = counting;
    const step = to - (from ?? 0);
    if (PAGE_PARAMS.includes(name) || (from !== undefined && step === 1) || (from === undefined && to === 2)) {
      return pageAttempt(bp, name, to - 1, from !== undefined);
    }
    const offset = step > 1 ? offsetAttempt(bp, name, from ?? 0, step, from !== undefined) : null;
    if (offset) return offset;
  }
  return { spec: { nextPage: link }, t1: bp.tier1_http! };
}

/** Ways the list could continue, the ones the site states itself first. */
function listAttempts(bp: Blueprint, page: PageResponse, rawCount: number): Attempt[] {
  const t1 = bp.tier1_http!;
  const attempts: Array<Attempt | null> = [];
  const isJson = t1.responseType === "json";
  const scalars = isJson ? scalarsAround(page.body) : [];

  const fromHeader = resolveNextUrl(nextUrlFromLinkHeader(page.headers.link), page.url);
  if (fromHeader) attempts.push(attemptFromNextUrl(bp, page, fromHeader, { from: "link_header", maxPages: MAX_PAGES }));
  for (const { name, path, value } of scalars) {
    // `links.next.href` and `next` both name the next page.
    const parent = path.split(".").at(-2) ?? "";
    if (!NEXT_URL_NAME_RE.test(name) && !(name === "href" && NEXT_URL_NAME_RE.test(parent))) continue;
    const looksLikeUrl = typeof value === "string" && /^(?:https?:\/\/|\/|\?)/.test(value);
    const url = looksLikeUrl ? resolveNextUrl(value, page.url) : null;
    if (url) attempts.push(attemptFromNextUrl(bp, page, url, { from: "json_url", path, maxPages: MAX_PAGES }));
  }
  for (const [nameRe, params] of CURSOR_NAMES) {
    const cursor = scalars.find((s) => nameRe.test(s.name) && typeof s.value !== "boolean" && !/^https?:/.test(String(s.value)));
    if (!cursor) continue;
    for (const param of params.slice(0, 2)) {
      const { placeholder, t1: request } = withParam(bp, param);
      attempts.push({ t1: request, spec: { nextPage: { from: "json_cursor", path: cursor.path, param: placeholder, maxPages: MAX_PAGES } } });
    }
    break;
  }
  if (!isJson) {
    for (const selector of NEXT_LINK_SELECTORS) {
      const url = resolveNextUrl(nextUrlFromHtml(page.body, selector), page.url);
      if (!url) continue;
      attempts.push(attemptFromNextUrl(bp, page, url, { from: "html_link", selector, maxPages: MAX_PAGES }));
      break;
    }
    // Numbered links without a "next": the lowest one that counts up from here.
    const $ = loadPage(page.body);
    const counted = $("a[href]")
      .toArray()
      .slice(0, 3000)
      .flatMap((a) => {
        const url = resolveNextUrl($(a).attr("href"), page.url);
        const counting = url ? countingParam(page.url, url) : null;
        const isPaging = counting && (PAGE_PARAMS.includes(counting.name) || OFFSET_PARAMS.includes(counting.name));
        return isPaging && counting.to > (counting.from ?? 0) ? [{ url: url!, to: counting.to }] : [];
      })
      .sort((a, b) => a.to - b.to)
      // Page 1 is often linked too, and it is the page we are on.
      .find(({ url, to }) => to !== 1 || countingParam(page.url, url)?.from === 0);
    if (counted) attempts.push(attemptFromNextUrl(bp, page, counted.url, { from: "link_header", maxPages: MAX_PAGES }));
    return attempts.filter((a) => a !== null);
  }

  const value = (names: string[]) => scalars.find((s) => names.some((n) => n.toLowerCase() === s.name.toLowerCase()));
  const total = Number(value(["total", "total_count", "totalCount", "totalResults", "nbHits", "numFound", "totalItems"])?.value);
  const isLastPage =
    scalars.some((s) => /^(?:has_?more|has_?next(?:_?page)?|more)$/i.test(s.name) && s.value === false) ||
    (Number.isFinite(total) && total <= rawCount);
  if (isLastPage) return attempts.filter((a) => a !== null);

  // A position that is already in the request, or that the answer reports.
  const asked = new URL(page.url).searchParams;
  const position = (names: string[]) => {
    const name = names.find((n) => /^\d{1,9}$/.test(asked.get(n) ?? ""));
    return name ? { name, at: Number(asked.get(name)), fixed: true } : undefined;
  };
  const reported = (names: string[]) => {
    const s = value(names);
    return s && /^\d{1,9}$/.test(String(s.value)) ? { name: s.name, at: Number(s.value), fixed: false } : undefined;
  };
  const pagePosition = position(PAGE_PARAMS) ?? reported(["page", "current_page", "currentPage", "pageNumber"]);
  const offsetPosition = position(OFFSET_PARAMS) ?? reported(["offset", "skip", "start", "startIndex"]);
  if (offsetPosition) attempts.push(offsetAttempt(bp, offsetPosition.name, offsetPosition.at, rawCount, offsetPosition.fixed));
  if (pagePosition) {
    const name = /^current_?page$/i.test(pagePosition.name) ? "page" : pagePosition.name;
    attempts.push(pageAttempt(bp, name, pagePosition.at, pagePosition.fixed));
  }
  // A full page and a parameter for its size: try the usual name, counting from 0 and from 1.
  const size = [...asked].find(([name]) => SIZE_PARAM_RE.test(name));
  const saysThereIsMore = Number(page.headers["x-wp-totalpages"] ?? page.headers["x-total-pages"]) > 1 || total > rawCount;
  if (!pagePosition && !offsetPosition && ((size && rawCount >= Number(size[1])) || saysThereIsMore)) {
    attempts.push(pageAttempt(bp, "page", 0, false), pageAttempt(bp, "page", 1, false));
  }
  return attempts.filter((a) => a !== null);
}

/** Different records with the same fields: not the first page again, not an empty or unrelated one. */
function continuesList(bp: Blueprint, first: ExtractedItem[], second: ExtractedItem[]): boolean {
  if (second.length === 0 || !verifyOutput(second, { ...bp.outputContract, minItems: 1 }, second.length).valid) return false;
  const { dedupeBy } = bp.tier1_http!;
  const known = new Set(first.map((item) => itemKey(item, dedupeBy)));
  const added = second.filter((item) => !known.has(itemKey(item, dedupeBy))).length;
  if (added < Math.max(1, second.length / 2)) return false;
  const isFilled = (item: ExtractedItem, field: string): boolean => item[field] !== undefined && item[field] !== null && item[field] !== "";
  return Object.keys(bp.tier1_http!.fields)
    .filter((field) => first.every((item) => isFilled(item, field)))
    .every((field) => second.filter((item) => isFilled(item, field)).length >= second.length / 2);
}

/** Returns the action with its paging rule, or the action unchanged when the list has one page or none was proven. */
export async function addPaging(bp: Blueprint, ctx: PagingContext = {}): Promise<Blueprint> {
  const t1 = bp.tier1_http;
  if (
    !t1 ||
    t1.method !== "GET" ||
    t1.pagination ||
    t1.nextPage ||
    t1.responseType === "binary" ||
    t1.preFlight?.length ||
    t1.vaultBindings?.length ||
    bp.sessionRequired ||
    isEffectiveWriteBlueprint(bp)
  ) {
    return bp;
  }
  const params: Params = {};
  for (const [name, def] of Object.entries(bp.inputs)) {
    const value = ctx.params?.[name] ?? def.default ?? def.example;
    if (value !== undefined) params[name] = value;
    else if (def.required) return bp;
  }
  params.limit ??= ctx.params?.limit ?? 10;

  const read = async (request: Request, extra: Params, nextUrl?: string): Promise<PageResponse | null> => {
    const url = nextUrl ?? buildRequestUrl(request.urlTemplate, request.queryParams, { ...params, ...extra });
    if (ctx.firstPage && url === ctx.firstPage.url) return ctx.firstPage;
    const res = await executeHttp({
      url,
      method: "GET",
      headers: request.headers ?? {},
      impersonate: request.impersonate,
      timeoutMs: ctx.timeoutMs ?? 4000,
      enforcePublicHost: !isLocalhostAllowedByEnv(),
      offline: ctx.offline,
      actionKind: "read",
      policyCheck: ctx.policyCheck,
    });
    return res.status === 200 ? { body: res.body, headers: res.headers, url: res.finalUrl || url } : null;
  };

  try {
    const page = await read(t1, {});
    if (!page) return bp;
    const first = extractItems(t1, page);
    // One record is a detail page, not a list.
    if (first.length < 2) return bp;
    const list = t1.responseType === "json" ? (t1.itemsPath ? getByPath(JSON.parse(page.body), t1.itemsPath) : readJsonPath(page.body, "$")) : null;
    const rawCount = Array.isArray(list) ? list.length : first.length;

    for (const attempt of listAttempts(bp, page, rawCount).slice(0, MAX_TRIES)) {
      const next = findNextRequest(attempt.spec, 1, page);
      const second = next && (await read(attempt.t1, next.params ?? {}, next.url).catch(() => null));
      if (!second || !continuesList(bp, first, extractItems(t1, second))) continue;
      return sanitizeBlueprint({ ...bp, tier1_http: { ...attempt.t1, ...attempt.spec } });
    }
  } catch {
    // The action works for its first page; that must not fail because the second is unusual.
  }
  return bp;
}
