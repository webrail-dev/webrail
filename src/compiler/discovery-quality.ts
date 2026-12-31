import { isListOfJobs, looksLikeJobs } from "./job-boards.js";
import type { ExtractedItem } from "../engine/extractor.js";
import { judgeSubject, type RecordKind } from "./intent-subject.js";

/**
 * Decides whether automatically discovered items are the records a caller asked for, or page furniture
 * (menus, category tiles, page headings, an unrelated feed) that merely has the right shape.
 *
 * `verifyOutput` only checks that required fields are filled, so a navigation menu passes it. Saving such
 * a result would replay the wrong data on every later run, so discovery treats it as "not found" instead.
 */
export type DiscoveryQualityCode =
  | "navigation_links"
  | "category_links"
  | "page_sections"
  | "unrelated_feed"
  | "different_subject";

export type DiscoveryQuality =
  | { ok: true }
  | { ok: false; code: DiscoveryQualityCode; reason: string; suggestion?: string };

export interface DiscoveryQualityInput {
  items: ExtractedItem[];
  intent: string;
  /** URL the caller asked for (not the feed or API URL discovery ended up using). */
  requestedUrl: string;
  /** CSS selector or JSON path the items came from. */
  source?: string;
  /** Set when the items came from a feed the page merely links to. */
  linkedFeed?: { pageHtml: string };
  /** What the source is known to serve, e.g. a shop platform's product feed. */
  sourceKind?: RecordKind;
}

const OK: DiscoveryQuality = { ok: true };

/** Intents that ask for a set of records. Anything else (page summaries, docs, FAQs) keeps its own rules. */
const RECORD_LIST_INTENT_RE =
  /^(?:list|search|find|browse|top|latest|recent|newest|new|trending|popular|featured|upcoming|all|discover|lookup)(?:_|$)|^(?:get|fetch|read|show|scrape|extract)_(?:all|list|top|latest|recent|new|trending|popular|items|products|listings|results|jobs|events|articles|posts|stories|news|companies|datasets|courses|books|movies|recipes|deals|offers)(?:_|$)/i;

/** Names that promise several records. `browse_docs` may be answered by an overview of the page itself. */
const ASKS_FOR_SEVERAL_RE = /^(?:list|top|latest|recent|newest|trending|popular|all)(?:_|$)/i;

/** The caller explicitly wants navigation or taxonomy, so category links are the right answer. */
const TAXONOMY_INTENT_RE =
  /(?:categor|collection|department|section|topic|tag|genre|menu|navigation|nav_|link|sitemap|director|state|countr|cit(?:y|ies)|location|brand)/i;

/** What stands at the end of every page of a site, and nowhere else. */
const LEGAL_TITLE_RE = /^(?:terms\b.{0,30}|.{0,20}privacy\b.{0,30}|cookies?\b.{0,20}|do not (?:sell|share)\b.*|accessibility.{0,15}|legal.{0,15}|imprint|impressum|\uC774\uC6A9\uC57D\uAD00|\uAC1C\uC778\uC815\uBCF4.{0,12})$/i;

const FEED_INTENT_RE = /(?:blog|post|news|article|stor(?:y|ies)|feed|rss|announcement|update|press|release|changelog|headline)/i;

const NAV_TITLE_RE =
  /^(?:home|buy|rent|sell|shop|store|stores|browse|search|advanced search|about(?: us)?|contact(?: us)?|help(?: cent(?:er|re))?|support|faqs?|careers|jobs|blog|news|press|login|log in|sign in|sign up|register|account|my account|cart|basket|wishlist|menu|more|all|categories|departments|deals|sale|gift cards?|services|resources|products|solutions|pricing|company|privacy(?: policy)?|terms(?: of (?:use|service))?|sitemap|languages?|catalogs?|site map|accessibility)$/i;

const NAV_PATH_TOKENS = new Set([
  "nav", "navs", "navbar", "navigation", "menu", "menus", "header", "headers", "footer", "footers",
  "breadcrumb", "breadcrumbs", "sitemap", "megamenu", "sidenav",
]);

const CATEGORY_SEGMENT_RE =
  /^(?:c|cat|cats|category|categories|cls(?:_[a-z0-9]+)*|collections?|departments?|dept|shop|browse|b|topics?|tags?|genres?|sections?|help)$/i;

const HEADING_SELECTOR_RE = /^(?:main |body )?h[1-6](?:\s*,\s*(?:main |body )?h[1-6])*$/i;

function text(v: unknown): string {
  return typeof v === "string" ? v.replace(/\s+/g, " ").trim() : "";
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)]!;
}

function parse(raw: unknown, base: string): URL | null {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    return new URL(raw, base);
  } catch {
    return null;
  }
}

function segments(u: URL): string[] {
  return u.pathname.split("/").filter(Boolean);
}

/** Words of a JSON path or camelCase key: `pageHeaderProps.links` -> page, header, props, links. */
function pathTokens(source: string): string[] {
  return source
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .map((t) => t.toLowerCase())
    .filter(Boolean);
}

/** A field beyond title/url/image that a real record carries and a menu entry does not. */
function hasRecordDetail(item: ExtractedItem): boolean {
  for (const [key, value] of Object.entries(item)) {
    if (key === "title" || key === "url" || key === "image" || key === "imageUrl" || key === "id") continue;
    if (value === null || value === undefined || value === "") continue;
    if (key === "summary" || key === "description") {
      if (text(value).length >= 20) return true;
      continue;
    }
    return true;
  }
  return false;
}

function ratio(count: number, total: number): number {
  return total === 0 ? 0 : count / total;
}

/** The part of the check that also applies to search results: is this the kind of record that was asked for? */
export function assessSubject(input: DiscoveryQualityInput): DiscoveryQuality {
  const subject = judgeSubject(input);
  if (subject.verdict !== "different" && isListOfJobs(input.intent) && input.items.length > 0 && !looksLikeJobs(input.items)) {
    // In another language only the links can say it: each position has a page of its own.
    const pages = new Set(input.items.map((it) => (typeof it.url === "string" ? it.url.replace(/[?#].*$/, "") : "")).filter((u) => u.split("/").length > 4));
    if (subject.verdict !== "match" || pages.size < input.items.length * 0.8) return { ok: false, code: "different_subject", reason: "what the page lists are not open positions" };
  }
  if (subject.verdict !== "different") return OK;
  return {
    ok: false,
    code: "different_subject",
    reason: subject.found
      ? `the list there is of ${subject.found}, not ${subject.requested}`
      : `its public front page has no ${subject.requested}`,
    ...(subject.suggestion ? { suggestion: subject.suggestion } : {}),
  };
}

export function assessDiscoveryQuality(input: DiscoveryQualityInput): DiscoveryQuality {
  const items = input.items.slice(0, 12);
  if (items.length === 0) return OK;
  const intent = input.intent.trim();
  const subject = assessSubject(input);
  if (!subject.ok) return subject;
  if (items.slice(0, 6).filter((it) => LEGAL_TITLE_RE.test(text(it.title).trim())).length >= 2) {
    return { ok: false, code: "navigation_links", reason: "only the links at the end of the page were found" };
  }
  if (!RECORD_LIST_INTENT_RE.test(intent)) return OK;

  let requested: URL;
  try {
    requested = new URL(input.requestedUrl);
  } catch {
    return OK;
  }
  const requestedSegments = segments(requested);
  const isRoot = requestedSegments.length === 0;

  // The whole page read as one record: its title, not a list of anything.
  if (input.source === "html" && items.length === 1 && ASKS_FOR_SEVERAL_RE.test(intent)) {
    return { ok: false, code: "page_sections", reason: "only the page's own title was found, not a list" };
  }

  // 1) A feed the page only links to: on /companies, the company blog is not a list of companies.
  if (input.linkedFeed && !isRoot && !FEED_INTENT_RE.test(`${intent} ${requested.pathname}`)) {
    const page = input.linkedFeed.pageHtml.toLowerCase();
    const first = requestedSegments[0]!.toLowerCase();
    const related = items.filter((it) => {
      const u = parse(it.url, input.requestedUrl);
      const segs = u ? segments(u) : [];
      if (segs[0]?.toLowerCase() === first) return true;
      const slug = segs[segs.length - 1]?.toLowerCase() ?? "";
      const title = text(it.title).toLowerCase().slice(0, 40);
      return (slug.length >= 6 && page.includes(slug)) || (title.length >= 14 && page.includes(title));
    }).length;
    if (related < Math.min(2, items.length)) {
      return {
        ok: false,
        code: "unrelated_feed",
        reason: `the page only links to a feed that does not match ${requested.pathname}`,
      };
    }
  }
  if (input.linkedFeed) return OK;

  const wantsTaxonomy = TAXONOMY_INTENT_RE.test(intent);
  const source = input.source ?? "";
  const titles = items.map((it) => text(it.title));
  const urls = items.map((it) => parse(it.url, input.requestedUrl));
  const withUrl = urls.filter(Boolean).length;
  const medianTitle = median(titles.map((t) => t.length));
  const detailed = ratio(items.filter(hasRecordDetail).length, items.length);
  const priced = items.some((it) => it.price !== null && it.price !== undefined && it.price !== "");

  // "Over 1,000 homes" stands above the list, and the list itself was not there yet.
  const isHeadline = (t: string) => /^(?:search )?results\b|\b\d[\d,.]*\+?\s+(?:results?|matches|homes|stays|hotels|places|properties|listings|items|products|jobs|events)\b/i.test(t);
  if (/^[^,]*\bh[1-6](?:\s*,[^,]*\bh[1-6])*$/i.test(source) && !priced && items.length < 6 && titles.some(isHeadline)) {
    return { ok: false, code: "page_sections", reason: "only the headline above a list was found, not the list" };
  }

  // 2) Headings of one page ("Plan for your trip", "Explore by state") are its outline, not records.
  if (HEADING_SELECTOR_RE.test(source) && !priced) {
    const families = new Map<string, number>();
    for (const u of urls) {
      if (!u) continue;
      const key = `${u.hostname}/${segments(u)[0] ?? ""}`;
      families.set(key, (families.get(key) ?? 0) + 1);
    }
    const sameFamily = ratio(Math.max(0, ...families.values()), items.length);
    const looksLikeRecords = ratio(withUrl, items.length) >= 0.8 && (sameFamily >= 0.6 || medianTitle >= 32);
    if (!looksLikeRecords) {
      return { ok: false, code: "page_sections", reason: "only the page's own section headings were found" };
    }
  }

  if (wantsTaxonomy || priced) return OK;

  // 3) JSON that lives under a header, menu or footer key.
  const tokens = pathTokens(source);
  if (!/^[a-z]+[.#[ ]|^\[/i.test(source) || source.includes("Props")) {
    if (tokens.some((t) => NAV_PATH_TOKENS.has(t)) && medianTitle <= 32) {
      return { ok: false, code: "navigation_links", reason: "only the site's navigation menu was found" };
    }
  }

  // 4) Links into categories, unless the caller asked for that very category index.
  const requestedKeys = new Set(requestedSegments.map((s) => s.toLowerCase()));
  const categoryLinks = urls.filter((u) => {
    if (!u) return false;
    const first = segments(u).find((s) => !/^[a-z]{2}(?:-[a-z]{2})?$/i.test(s) || CATEGORY_SEGMENT_RE.test(s));
    return Boolean(first && CATEGORY_SEGMENT_RE.test(first) && !requestedKeys.has(first.toLowerCase()));
  }).length;
  if (ratio(categoryLinks, items.length) >= 0.6) {
    return { ok: false, code: "category_links", reason: "only links to category pages were found" };
  }

  // 5) Short labels with nothing else attached.
  const navTitles = ratio(titles.filter((t) => NAV_TITLE_RE.test(t)).length, items.length);
  if (detailed < 0.4 && (navTitles >= 0.4 || (isRoot && medianTitle <= 20))) {
    return { ok: false, code: "navigation_links", reason: "only short menu links were found" };
  }
  return OK;
}

/** One line for a person or an agent: what happened and what to try next. */
export function describeLowQuality(quality: Extract<DiscoveryQuality, { ok: false }>, domain: string): string {
  const next =
    quality.code !== "different_subject"
      ? "Use the URL of the page that shows the list itself (for example a search or category results page)."
      : quality.suggestion
        ? `Ask for \`${quality.suggestion}\` instead, or use the URL of the page you meant.`
        : "Use the URL of the page you meant; if it needs a login, sign in first with `webrail login <url>`.";
  return `Reached ${domain}, but ${quality.reason}, so nothing was saved. ${next}`;
}
