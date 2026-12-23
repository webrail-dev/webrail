/**
 * Deterministic, zero-LLM Top-N filtering, relevance ranking, and diversity selection engine.
 *
 * Designed to scan up to INTERNAL_SCAN_LIMIT (10,000) extracted items locally in <1-3ms,
 * rank them deterministically without alphabetical-bias truncation, and return only the
 * highest-signal Top-N slice to the calling LLM/agent alongside honest truncation metadata.
 */

export const INTERNAL_SCAN_LIMIT = 10_000;

export type SortMode =
  | "relevance"
  | "price_asc"
  | "price_desc"
  | "newest"
  | "source_order";

export interface RankableFields {
  title?: string;
  secondary?: string[];
  url?: string;
  price?: number | null;
  inStock?: boolean | null;
  timestamp?: string | number | null;
  /** Optional grouping key for diversity interleaving (e.g., role family / department). */
  bucketKey?: string;
}

export interface RankOptions<T> {
  query?: string;
  limit: number;
  offset?: number;
  sortBy?: SortMode;
  /**
   * When true under `relevance` sorting, interleaves distinct buckets (e.g. job role families)
   * within the same relevance tier so broad queries like "engineer" return diverse roles
   * instead of 10 near-duplicate alphabetical rows.
   */
  diversify?: boolean;
  /**
   * Matching strictness for multi-token queries:
   * - "strict" (default): <=3 tokens require ALL tokens; 4+ tokens require >=60%.
   * - "relaxed": <=2 tokens require >=1 token; 3+ tokens require >=50%.
   */
  matchMode?: "strict" | "relaxed" | "score_only";
  getFields: (item: T) => RankableFields;
}

export interface SelectionMeta {
  totalScanned: number;
  totalMatched: number;
  returned: number;
  offset: number;
  hasMore: boolean;
  scanLimit: number;
  strategy: string;
}

export interface RankedSelection<T> {
  items: T[];
  scores: number[];
  meta: SelectionMeta;
}

const STOPWORDS = new Set([
  "the",
  "and",
  "for",
  "with",
  "from",
  "under",
  "best",
  "cheap",
  "buy",
  "new",
  "of",
  "in",
  "at",
  "to",
  "on",
  "or",
  "by",
]);

const GENERIC_BUCKET_WORDS = new Set([
  "senior",
  "staff",
  "principal",
  "lead",
  "junior",
  "sr",
  "jr",
  "intern",
  "associate",
  "head",
  "director",
  "manager",
  "member",
  "of",
  "the",
  "and",
  "for",
]);

const MAX_QUERY_WORDS = 50;

export function tokenizeQuery(text: string): string[] {
  const raw = text
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((w) => w.length >= 2 && !STOPWORDS.has(w));
  // Every word is compared with every item, so a pasted document must not become the query.
  return Array.from(new Set(raw)).slice(0, MAX_QUERY_WORDS);
}

export function stemToken(tok: string): string {
  if (tok.length > 4 && tok.endsWith("ies")) return tok.slice(0, -3) + "y";
  if (tok.length > 3 && tok.endsWith("es") && !tok.endsWith("ses")) {
    // Keep words like "sales" safe while stemming "watches" / "boxes" if needed
    return tok.slice(0, -1);
  }
  if (tok.length > 3 && tok.endsWith("s") && !tok.endsWith("ss")) {
    return tok.slice(0, -1);
  }
  return tok;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hasWordBoundaryMatch(haystack: string, needle: string): boolean {
  if (!haystack || !needle) return false;
  // ASCII fast path for word boundaries; Unicode strings fall back to includes
  if (/^[a-z0-9\s-]+$/i.test(needle)) {
    return new RegExp(`(?:^|[^a-z0-9])${escapeRegExp(needle)}(?:$|[^a-z0-9])`, "i").test(
      haystack,
    );
  }
  return haystack.includes(needle);
}

function cleanUrlForMatching(url?: string): string {
  if (!url) return "";
  return url.split("?")[0].split("#")[0].toLowerCase();
}

export function parseTimestampMs(raw?: string | number | null): number | null {
  if (raw === null || raw === undefined || raw === "") return null;
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return raw < 1e12 ? raw * 1000 : raw;
  }
  if (typeof raw === "string") {
    const parsed = Date.parse(raw);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

/**
 * Derive a role/topic diversity bucket from an item's title so alphabetical boards
 * (e.g., 25 "Applied AI Engineer, ..." listings) interleave cleanly with "Research Engineer",
 * "Software Engineer", "Security Engineer", etc.
 */
export function deriveDiversityBucket(title?: string, explicitBucket?: string): string {
  if (explicitBucket && explicitBucket.trim()) {
    return explicitBucket.trim().toLowerCase();
  }
  if (!title) return "other";
  // Take text before first comma / dash / pipe / paren (e.g., "Applied AI Engineer, Startups" -> "Applied AI Engineer")
  const primary = title.split(/[,|(\-–—]/)[0].trim().toLowerCase();
  const words = primary
    .split(/[^\p{L}\p{N}]+/u)
    .filter((w) => w.length >= 2 && !GENERIC_BUCKET_WORDS.has(w));
  if (words.length === 0) return primary || "other";
  return words.slice(0, 2).join(" ");
}

interface ScoredCandidate<T> {
  item: T;
  originalIndex: number;
  score: number;
  price: number | null;
  timestampMs: number | null;
  bucket: string;
}

/**
 * Deterministic BM25-lite + Corpus IDF + Field-Weighted Relevance + Optional Diversity Interleaving.
 */
export function rankAndSelectItems<T>(
  items: T[],
  opts: RankOptions<T>,
): RankedSelection<T> {
  const totalScanned = items.length;
  const limit = Math.max(1, opts.limit);
  const offset = Math.max(0, opts.offset ?? 0);
  const rawQuery = opts.query?.trim() ?? "";
  const phrase = rawQuery.toLowerCase();
  const tokens = rawQuery ? tokenizeQuery(rawQuery) : [];
  const effectiveSort: SortMode =
    opts.sortBy ?? (rawQuery ? "relevance" : "source_order");

  if (totalScanned === 0) {
    return {
      items: [],
      scores: [],
      meta: {
        totalScanned: 0,
        totalMatched: 0,
        returned: 0,
        offset,
        hasMore: false,
        scanLimit: INTERNAL_SCAN_LIMIT,
        strategy: effectiveSort,
      },
    };
  }

  // Extract normalized fields once per item
  const prepared = items.map((item, idx) => {
    const f = opts.getFields(item);
    const title = (f.title ?? "").trim();
    const titleLower = title.toLowerCase();
    const secondaryText = (f.secondary ?? [])
      .filter((s): s is string => typeof s === "string" && s.trim().length > 0)
      .join(" ")
      .toLowerCase();
    const cleanUrl = cleanUrlForMatching(f.url);
    const fullBlob = `${titleLower} ${secondaryText} ${cleanUrl}`.trim();
    const titleWordCount = titleLower
      ? titleLower.split(/\s+/).filter(Boolean).length
      : 0;
    return {
      item,
      originalIndex: idx,
      title,
      titleLower,
      secondaryText,
      cleanUrl,
      fullBlob,
      titleWordCount,
      price: f.price ?? null,
      inStock: f.inStock ?? null,
      timestampMs: parseTimestampMs(f.timestamp),
      bucket: deriveDiversityBucket(title, f.bucketKey),
    };
  });

  // 1) Compute real Corpus IDF for each query token across all scanned items (<0.5ms)
  const tokenDf = new Map<string, number>();
  const tokenStems = tokens.map((tok) => ({ tok, stem: stemToken(tok) }));
  if (tokenStems.length > 0) {
    for (const { tok, stem } of tokenStems) {
      let df = 0;
      for (const p of prepared) {
        if (p.fullBlob.includes(tok) || (stem !== tok && p.fullBlob.includes(stem))) {
          df++;
        }
      }
      tokenDf.set(tok, df);
    }
  }

  // Compute timestamp span for subtle recency bonus (0..4 pts) when timestamps exist
  let minTs = Number.POSITIVE_INFINITY;
  let maxTs = Number.NEGATIVE_INFINITY;
  for (const p of prepared) {
    if (p.timestampMs !== null) {
      if (p.timestampMs < minTs) minTs = p.timestampMs;
      if (p.timestampMs > maxTs) maxTs = p.timestampMs;
    }
  }
  const tsSpan = maxTs > minTs ? maxTs - minTs : 0;

  // 2) Filter & Score candidates
  const matchMode = opts.matchMode ?? "strict";
  const requiredTokens =
    tokenStems.length === 0
      ? 0
      : matchMode === "strict"
        ? tokenStems.length <= 3
          ? tokenStems.length
          : Math.ceil(tokenStems.length * 0.6)
        : tokenStems.length <= 2
          ? 1
          : Math.ceil(tokenStems.length * 0.5);

  const candidates: ScoredCandidate<T>[] = [];
  const N = totalScanned;

  for (const p of prepared) {
    let score = 0;

    if (rawQuery) {
      const phraseInTitle = phrase.length > 0 && p.titleLower.includes(phrase);
      const phraseInSecondary =
        phrase.length > 0 && p.secondaryText.includes(phrase);
      const phraseInUrl = phrase.length > 0 && p.cleanUrl.includes(phrase);
      const phraseMatched = phraseInTitle || phraseInSecondary || phraseInUrl;

      let matchedCount = 0;
      let titleScore = 0;
      let otherScore = 0;

      for (const { tok, stem } of tokenStems) {
        const df = tokenDf.get(tok) ?? 0;
        // Standard Lucene/BM25 smooth IDF (always > 0; rarer terms weigh strictly more)
        const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));

        const inTitleExact = p.titleLower.includes(tok);
        const inTitleStem = !inTitleExact && stem !== tok && p.titleLower.includes(stem);
        const inSecondary =
          p.secondaryText.includes(tok) ||
          (stem !== tok && p.secondaryText.includes(stem));
        const inUrl =
          p.cleanUrl.includes(tok) || (stem !== tok && p.cleanUrl.includes(stem));

        if (inTitleExact || inTitleStem || inSecondary || inUrl) {
          matchedCount++;
        }

        if (inTitleExact) {
          titleScore += hasWordBoundaryMatch(p.titleLower, tok)
            ? idf * 12
            : idf * 8.5;
        } else if (inTitleStem) {
          titleScore += idf * 7.5;
        } else if (inSecondary) {
          otherScore += idf * 4;
        } else if (inUrl) {
          otherScore += idf * 2;
        }
      }

      const passesFilter =
        tokenStems.length === 0
          ? phraseMatched
          : phraseMatched || matchedCount >= requiredTokens;

      if (matchMode !== "score_only" && !passesFilter) continue;

      // Exact phrase bonuses (title > secondary)
      if (p.titleLower === phrase) {
        titleScore += 120;
      } else if (phraseInTitle) {
        titleScore += 60;
        if (hasWordBoundaryMatch(p.titleLower, phrase)) titleScore += 15;
        if (p.titleLower.startsWith(phrase)) titleScore += 10;
      } else if (phraseInSecondary) {
        otherScore += 25;
      }

      // BM25-style title length normalization: concise, on-point titles outrank bloated accessory spam
      const lengthNorm = 1 + 0.04 * Math.max(0, p.titleWordCount - 4);
      score = titleScore / lengthNorm + otherScore;

      // Token coverage completeness bonus (reward matching 100% of query tokens)
      if (tokenStems.length > 1) {
        score += (matchedCount / tokenStems.length) * 15;
      }
    }

    // Small quality tie-breakers that never override strong relevance differences
    if (p.inStock === true) score += 3;
    else if (p.inStock === false) score -= 3;

    if (p.timestampMs !== null && tsSpan > 0) {
      score += ((p.timestampMs - minTs) / tsSpan) * 4;
    }

    candidates.push({
      item: p.item,
      originalIndex: p.originalIndex,
      score: Number(score.toFixed(4)),
      price: p.price,
      timestampMs: p.timestampMs,
      bucket: p.bucket,
    });
  }

  // 3) Sort deterministically according to requested strategy
  let strategyLabel: string = effectiveSort;

  if (effectiveSort === "price_asc") {
    candidates.sort((a, b) => {
      const pa = a.price ?? Number.POSITIVE_INFINITY;
      const pb = b.price ?? Number.POSITIVE_INFINITY;
      if (pa !== pb) return pa - pb;
      if (b.score !== a.score) return b.score - a.score;
      return a.originalIndex - b.originalIndex;
    });
  } else if (effectiveSort === "price_desc") {
    candidates.sort((a, b) => {
      const pa = a.price ?? Number.NEGATIVE_INFINITY;
      const pb = b.price ?? Number.NEGATIVE_INFINITY;
      if (pa !== pb) return pb - pa;
      if (b.score !== a.score) return b.score - a.score;
      return a.originalIndex - b.originalIndex;
    });
  } else if (effectiveSort === "newest") {
    candidates.sort((a, b) => {
      const ta = a.timestampMs ?? Number.NEGATIVE_INFINITY;
      const tb = b.timestampMs ?? Number.NEGATIVE_INFINITY;
      if (ta !== tb) return tb - ta;
      if (b.score !== a.score) return b.score - a.score;
      return a.originalIndex - b.originalIndex;
    });
  } else if (effectiveSort === "source_order") {
    candidates.sort((a, b) => a.originalIndex - b.originalIndex);
  } else {
    // Relevance sort (BM25-lite + IDF)
    candidates.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      return a.originalIndex - b.originalIndex;
    });
    strategyLabel = opts.diversify ? "bm25_lite_idf_diverse" : "bm25_lite_idf";

    if (opts.diversify && candidates.length > 2) {
      const diversified = interleaveByRelevanceBand(candidates, 12);
      candidates.length = 0;
      candidates.push(...diversified);
    }
  }

  // 4) Paginate with offset + limit and attach honest metadata
  const sliced = candidates.slice(offset, offset + limit);
  const totalMatched = candidates.length;
  const returned = sliced.length;

  return {
    items: sliced.map((c) => c.item),
    scores: sliced.map((c) => c.score),
    meta: {
      totalScanned,
      totalMatched,
      returned,
      offset,
      hasMore: offset + returned < totalMatched,
      scanLimit: INTERNAL_SCAN_LIMIT,
      strategy: strategyLabel,
    },
  };
}

/**
 * Group candidates into coarse relevance bands (width `bandSize`) so high-scoring exact
 * matches ALWAYS stay on top, then round-robin across distinct `bucket` keys inside each band
 * so broad queries (e.g. "engineer" on an alphabetical job board) return diverse roles.
 */
function interleaveByRelevanceBand<T>(
  sorted: ScoredCandidate<T>[],
  bandSize: number,
): ScoredCandidate<T>[] {
  const result: ScoredCandidate<T>[] = [];
  let i = 0;

  while (i < sorted.length) {
    const bandAnchor = sorted[i].score;
    const band: ScoredCandidate<T>[] = [];
    while (i < sorted.length && bandAnchor - sorted[i].score <= bandSize) {
      band.push(sorted[i]);
      i++;
    }

    if (band.length <= 2) {
      result.push(...band);
      continue;
    }

    // Preserve first-seen bucket order (highest-scoring bucket goes first)
    const buckets = new Map<string, ScoredCandidate<T>[]>();
    for (const entry of band) {
      const list = buckets.get(entry.bucket);
      if (list) list.push(entry);
      else buckets.set(entry.bucket, [entry]);
    }

    const queues = Array.from(buckets.values());
    let round = 0;
    let remaining = band.length;
    while (remaining > 0) {
      for (const q of queues) {
        if (round < q.length) {
          result.push(q[round]);
          remaining--;
        }
      }
      round++;
    }
  }

  return result;
}
