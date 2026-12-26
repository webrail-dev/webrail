import { loadPage } from "../engine/bounded-dom.js";
import { getRegistrableDomain } from "../engine/public-suffix.js";

/**
 * A site that does not want programs on its pages often keeps a place for them, and says where: a refusal that names
 * its interface, or a page that lists its feeds. Those are asked before any browser is opened.
 * Nothing here is known about a single site; every address comes from the site itself.
 */

const isSameSite = (url: string, page: string): boolean => {
  const [a, b] = [new URL(url).hostname, new URL(page).hostname];
  return a === b || (getRegistrableDomain(a) !== null && getRegistrableDomain(a) === getRegistrableDomain(b));
};

const words = (text: string): string[] => text.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 2);

/**
 * Addresses of the interface a refusal points to ("programmatic access is limited to our API"), for the thing that was
 * asked for: the same words and the same question as the page, below the version the site names.
 */
export function interfaceNamedIn(refusal: string, asked: { url: string; intent: string }): string[] {
  const $ = loadPage(refusal.slice(0, 500_000));
  if (!/\bAPIs?\b/.test($("body").text())) return [];
  const page = new URL(asked.url);
  const roots = new Set<string>();
  $("a[href]").each((_i, el) => {
    const href = $(el).attr("href") ?? "";
    if (!URL.canParse(href, asked.url)) return;
    const to = new URL(href, asked.url);
    // ".../developers/documentation/api/v1" is about ".../api/v1".
    const version = /\/api\/v\d+(?=\/|$)/i.exec(to.pathname)?.[0];
    if (version && to.protocol === "https:" && isSameSite(to.href, asked.url) && to.hostname === page.hostname) roots.add(`${to.origin}${version}`);
  });
  const things = [...new Set([...page.pathname.split("/").filter((part) => /^[a-z][a-z_-]{2,30}$/i.test(part) && !/^(?:search|browse|index|list|results?)$/i.test(part)), ...words(asked.intent).filter((w) => !/^(?:list|get|search|find|latest|recent|top|all|new)$/.test(w))])].slice(0, 2);
  return [...roots].slice(0, 2).flatMap((root) => things.flatMap((thing) => [`${root}/${thing}.json${page.search}`, `${root}/${thing}${page.search}`])).slice(0, 4);
}

/**
 * The part of a news site that was asked for: "technology" of `/section/technology`. Empty for its front page, which has
 * no path at all. Null when the address says more than the name of a part: then no feed is the same list.
 */
export function sectionOf(url: string): string | null {
  const { pathname } = new URL(url);
  const parts = pathname.replace(/\/index\.html?$/i, "/").split("/").filter(Boolean);
  if (parts.length === 0) return "";
  if (parts.length > 1 && /^[a-z]{2}(?:-[a-z]{2})?$/i.test(parts[0]!)) parts.shift();
  while (parts.length > 1 && /^(?:sections?|category|categories|topics?|tags?|news)$/i.test(parts[0]!)) parts.shift();
  return parts.length === 1 && /^[a-z][a-z-]{1,30}$/i.test(parts[0]!) ? parts[0]!.toLowerCase() : null;
}

/** Of the feeds a site lists, the one for the asked part, or for its front page when no part was asked for. */
export function feedFor(listOfFeeds: string, pageUrl: string, section: string | null): string | null {
  if (section === null) return null;
  const plain = (text: string) => text.toLowerCase().replace(/[^a-z]/g, "");
  const wanted = section ? [plain(section)] : ["homepage", "home", "topstories", "top", "frontpage", "latest", "all", "news"];
  const $ = loadPage(listOfFeeds.slice(0, 1_500_000));
  const feeds = $("a[href]").toArray().flatMap((el) => {
    const href = $(el).attr("href") ?? "";
    if (!URL.canParse(href, pageUrl)) return [];
    const url = new URL(href, pageUrl);
    if (url.protocol !== "https:" || !isSameSite(url.href, pageUrl) || !/\.(?:xml|rss|atom)$|\/(?:rss|feed|atom)\/?$/i.test(url.pathname)) return [];
    const parts = url.pathname.split("/").filter((part) => part && !/^(?:rss|feed|atom)$/i.test(part));
    return [{ url: url.href, names: [plain((parts.at(-1) ?? "").replace(/\.\w+$/, "")), plain($(el).text())] }];
  });
  for (const name of wanted) {
    const exact = feeds.find((feed) => feed.names.includes(name));
    if (exact) return exact.url;
  }
  return null;
}
