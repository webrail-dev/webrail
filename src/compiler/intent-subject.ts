import type { ExtractedItem } from "../engine/extractor.js";

/**
 * Checks that a list is of the kind its name promises: `list_invoices` must not hold a shop's products.
 *
 * It only refuses on clear evidence. An unfamiliar name such as `list_sneakers` is left alone, because the
 * person who asked knows better than a word list.
 */
export type RecordKind =
  | "product" | "job" | "article" | "event" | "recipe" | "course" | "review" | "movie" | "game" | "book"
  | "paper" | "video" | "podcast" | "repository" | "property" | "question" | "company" | "dataset"
  | "invoice" | "order" | "payment" | "shipment" | "account" | "customer" | "message";

interface KindRule {
  plural: string;
  /** Singular words that name this kind in an action name. */
  words: string[];
  /** Directory names such records live under, e.g. `/products/red-mug`. */
  path?: RegExp;
}

const KINDS: Record<RecordKind, KindRule> = {
  product: { plural: "products", words: ["product", "merchandise"], path: /^(?:products?|shop|store|item|dp|pdp|p|sku)$/ },
  job: { plural: "jobs", words: ["job", "career", "vacancy", "opening"], path: /^(?:.*-)?(?:jobs?|careers?|vacanc(?:y|ies)|openings?)$/ },
  article: {
    plural: "articles",
    words: ["article", "news", "post", "story", "blog", "headline", "press", "announcement"],
    path: /^(?:.*-)?(?:news|blogs?|articles?|story|stories|posts?|press|press-releases?)$/,
  },
  event: { plural: "events", words: ["event", "meetup", "webinar", "conference", "concert"], path: /^events?$/ },
  recipe: { plural: "recipes", words: ["recipe"], path: /^recipes?$/ },
  course: { plural: "courses", words: ["course", "lesson"], path: /^(?:courses?|learn|specializations)$/ },
  review: { plural: "reviews", words: ["review", "testimonial"], path: /^reviews?$/ },
  movie: { plural: "movies", words: ["movie", "film"], path: /^(?:movies?|films?|title|m)$/ },
  game: { plural: "games", words: ["game"], path: /^games?$/ },
  book: { plural: "books", words: ["book", "ebook"], path: /^(?:e?books?|works)$/ },
  paper: { plural: "papers", words: ["paper", "preprint"], path: /^(?:papers?|abs)$/ },
  video: { plural: "videos", words: ["video"], path: /^(?:videos?|watch)$/ },
  podcast: { plural: "podcasts", words: ["podcast", "episode"], path: /^(?:podcasts?|episodes?)$/ },
  repository: { plural: "repositories", words: ["repository", "repo"] },
  property: { plural: "properties", words: ["property", "apartment", "rental"], path: /^(?:propert(?:y|ies)|homedetails|apartments?)$/ },
  question: { plural: "questions", words: ["question"], path: /^questions?$/ },
  company: { plural: "companies", words: ["company", "startup"], path: /^(?:compan(?:y|ies)|startups?)$/ },
  dataset: { plural: "datasets", words: ["dataset"], path: /^datasets?$/ },
  invoice: { plural: "invoices", words: ["invoice", "bill"], path: /^(?:invoices?|bills?|billing)$/ },
  order: { plural: "orders", words: ["order", "purchase"], path: /^(?:orders?|purchases?)$/ },
  payment: { plural: "payments", words: ["payment", "payout", "transaction"], path: /^(?:payments?|payouts?|transactions?)$/ },
  shipment: { plural: "shipments", words: ["shipment", "delivery"], path: /^(?:shipments?|deliver(?:y|ies)|tracking)$/ },
  account: { plural: "accounts", words: ["account"], path: /^accounts?$/ },
  customer: { plural: "customers", words: ["customer", "client", "contact"], path: /^(?:customers?|clients?|contacts?)$/ },
  message: { plural: "messages", words: ["message", "inbox"], path: /^(?:messages?|inbox)$/ },
};

const MORE_RECORDS = new Set(
  ("item deal offer discount topic thread category collection brand release update incident outage status version package library model tool app plugin theme template " +
    "study trial filing report document guide tutorial docs photo image album song track playlist show channel city country place restaurant hotel flight trip store location " +
    "price rate stock coin market score match team player standing league author agency grant award member feature change changelog").split(" "),
);

/** True when the last word of an action's name is what sites everywhere call their records, and no name of its own. */
export function isRecordName(intent: string): boolean {
  const last = wordsOf(intent).at(-1) ?? "";
  return MORE_RECORDS.has(last) || (Object.keys(KINDS) as RecordKind[]).some((k) => !PERSONAL.has(k) && KINDS[k].words.includes(last));
}

/** `list`, `newest`: what is done, and not with what. */
export const isActionWord = (word: string): boolean => ACTION_WORDS.has(word);
const VERBS = ["list", "search", "find", "get", "fetch", "read", "show", "browse"];
export const isVerb = (word: string): boolean => VERBS.includes(word);
/** What sites everywhere call their records, and what can be done with them: `book`, `recipe`, `newest`. In the singular. */
export const isCommonWord = (word: string): boolean => MORE_RECORDS.has(word) || MORE_RECORDS.has(`${word}s`) || ACTION_WORDS.has(word) || Object.values(KINDS).some((kind) => kind.words.includes(word));

/** Records that belong to one person or company. A site's public front page never lists them. */
const PERSONAL = new Set<RecordKind>(["invoice", "order", "payment", "shipment", "account", "customer", "message"]);

/** Kinds that really are sold in shops or written up as posts, so finding the general kind is fine. */
const SOLD_AS_PRODUCT = new Set<RecordKind>(["book", "game", "movie", "course", "review", "property", "recipe", "video", "podcast"]);
const WRITTEN_AS_ARTICLE = new Set<RecordKind>(["recipe", "review", "event", "movie", "game", "book", "paper", "video", "podcast", "question", "course", "company"]);

const SCHEMA_KINDS: Record<string, RecordKind> = {
  Product: "product", JobPosting: "job", Article: "article", NewsArticle: "article", BlogPosting: "article",
  Event: "event", Recipe: "recipe", Movie: "movie", Book: "book", Course: "course",
};

/** Kinds that always leave a trace in links or markup, so a front page without one does not list them. */
const LEAVES_A_TRACE = new Set<RecordKind>([...PERSONAL, "job"]);

export interface SubjectInput {
  intent: string;
  items: ExtractedItem[];
  /** URL the caller asked for. */
  requestedUrl: string;
  /** Selector, JSON path or schema.org type the records came from. */
  source?: string;
  /** What the source is known to serve, e.g. a shop platform's product feed. */
  sourceKind?: RecordKind;
}

export type SubjectVerdict =
  | { verdict: "match" | "unknown" }
  | { verdict: "different"; requested: string; found?: string; suggestion?: string };

export function singular(word: string): string {
  if (word === "news" || word === "press") return word;
  if (word === "movies") return "movie";
  return word.replace(/ies$/, "y").replace(/(?<![su])s$/, "");
}

function wordsOf(intent: string): string[] {
  return intent.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).map(singular);
}

/** The things an action is about, in the singular: "list_cat_breeds" is about a cat and a breed. */
export function subjectWords(intent: string): Set<string> {
  return new Set(wordsOf(intent).filter((word) => word.length > 2 && !ACTION_WORDS.has(word)));
}

const ACTION_WORDS = new Set([
  "list", "search", "find", "get", "fetch", "read", "show", "browse", "top", "latest", "recent", "new", "newest",
  "all", "item", "result", "page", "data", "frontpage", "home", "record", "entry", "feed", "by", "for", "of", "and",
]);

function directories(raw: unknown, base: string): string[] {
  if (typeof raw !== "string" || !raw) return [];
  try {
    return new URL(raw, base).pathname.toLowerCase().split("/").filter(Boolean).slice(0, -1);
  } catch {
    return [];
  }
}

/** A schema.org type named outright or in an `itemtype` selector. A plain `article` tag says nothing. */
function kindFromSchema(source: string): RecordKind | undefined {
  const type = /schema\.org\/([A-Za-z]+)/.exec(source)?.[1] ?? /^([A-Z][A-Za-z]+)$/.exec(source)?.[1];
  return type && Object.hasOwn(SCHEMA_KINDS, type) ? SCHEMA_KINDS[type] : undefined;
}

/** News sites often file stories by date or section, but the address still spells out the headline. */
function looksLikeHeadlines(items: ExtractedItem[], base: string): boolean {
  const written = items.filter((item) => {
    if (item.price !== null && item.price !== undefined && item.price !== "") return false;
    if (typeof item.url !== "string" || String(item.title ?? "").length < 30) return false;
    try {
      const path = new URL(item.url, base).pathname;
      const slug = path.split("/").filter(Boolean).pop() ?? "";
      return /\/20\d\d\/\d{1,2}\//.test(path) || slug.split("-").length >= 7;
    } catch {
      return false;
    }
  }).length;
  return written / items.length >= 0.6;
}

function kindFromLinks(items: ExtractedItem[], base: string): RecordKind | undefined {
  const counts = new Map<RecordKind, number>();
  for (const item of items) {
    const dirs = directories(item.url, base);
    // The most specific directory wins: /shop/jobs/12 is a job.
    for (const dir of dirs.reverse()) {
      const kind = (Object.keys(KINDS) as RecordKind[]).find((k) => KINDS[k].path?.test(dir));
      if (!kind) continue;
      counts.set(kind, (counts.get(kind) ?? 0) + 1);
      break;
    }
  }
  const [best] = [...counts].sort((a, b) => b[1] - a[1]);
  return best && best[1] / items.length >= 0.6 ? best[0] : undefined;
}

/**
 * For a page that nobody named: only the site and the name of an action are known, and its front page was read.
 * "list_issues" is then answered only by something that is called issues. The front page of a service behind a
 * sign-in is an advertisement, and its sentences are no issues.
 */
export function isCalledSo(input: SubjectInput): boolean {
  const subjects = wordsOf(input.intent).filter((w) => w.length >= 3 && !ACTION_WORDS.has(w));
  if (subjects.length === 0) return true;
  const { verdict } = judgeSubject(input);
  if (verdict !== "unknown") return verdict === "match";
  // What sites everywhere call products, jobs or articles was looked at above, by links and markup.
  return (Object.keys(KINDS) as RecordKind[]).some((k) => KINDS[k].words.some((w) => subjects.includes(w)));
}

export function judgeSubject(input: SubjectInput): SubjectVerdict {
  const items = input.items.slice(0, 12);
  if (items.length === 0) return { verdict: "unknown" };
  const words = wordsOf(input.intent);
  const subjects = words.filter((w) => w.length >= 3 && !ACTION_WORDS.has(w));
  if (subjects.length === 0) return { verdict: "unknown" };
  const requested = (Object.keys(KINDS) as RecordKind[]).filter((k) => KINDS[k].words.some((w) => words.includes(w)));

  const source = (input.source ?? "").toLowerCase();
  const fromLinks =
    kindFromLinks(items, input.requestedUrl) ??
    (looksLikeHeadlines(items, input.requestedUrl) ? ("article" as const) : undefined);
  const fromSource = input.sourceKind ?? kindFromSchema(input.source ?? "");
  const found = fromLinks ?? fromSource;
  if (found && requested.includes(found)) return { verdict: "match" };

  const pagePath = (() => {
    try {
      return new URL(input.requestedUrl).pathname.toLowerCase();
    } catch {
      return "/";
    }
  })();
  // `/`, `/en/` and `/us/en/` are all front pages.
  // Each part of its own: "/jobs" and "/shop" are no two languages.
  const isFrontPage = pagePath.split("/").filter(Boolean).length <= 2 && pagePath.split("/").filter(Boolean).every((part) => /^[a-z]{2}(?:[-_][a-z]{2})?$/.test(part));
  const named = (text: string) => subjects.some((s) => text.includes(s));
  const inLinks = items.filter((it) => named(directories(it.url, input.requestedUrl).join("/"))).length;
  if (inLinks / items.length >= 0.5 || named(source)) return { verdict: "match" };
  if (requested.length === 0) return { verdict: "unknown" };

  const personal = requested.some((k) => PERSONAL.has(k));
  const label = KINDS[requested[requested.length - 1]!].plural;
  if (found) {
    const compatible = requested.some(
      (k) =>
        (found === "product" && SOLD_AS_PRODUCT.has(k)) ||
        // What a bookshop sells are books.
        (k === "product" && (found === "book" || found === "game" || (SOLD_AS_PRODUCT.has(found) && items.some((it) => it.price !== null && it.price !== undefined && it.price !== "")))) ||
        (found === "article" && WRITTEN_AS_ARTICLE.has(k)),
    );
    // On a page someone chose, an order may well link to its products, so links alone prove nothing there.
    const linksMayMislead = personal && !isFrontPage && !fromSource;
    if (!compatible && !linksMayMislead) {
      return { verdict: "different", requested: label, found: KINDS[found].plural, suggestion: `list_${KINDS[found].plural}` };
    }
  }
  if (isFrontPage && requested.every((k) => LEAVES_A_TRACE.has(k))) {
    return { verdict: "different", requested: label };
  }
  return { verdict: "unknown" };
}
