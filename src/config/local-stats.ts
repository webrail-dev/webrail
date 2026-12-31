import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { WEBRAIL } from "./own-command.js";
import { withExclusiveFileLock } from "./user-config.js";

export interface LocalUsageStats {
  version: 1;
  firstUsedAt: string;
  lastUsedAt: string;
  totalCalls: number;
  directCalls: number;
  browserCalls: number;
  healedCalls: number;
  vcrReplayCalls: number;
  verifiedWriteCalls: number;
  totalLatencyMs: number;
  estimatedMsSaved: number;
  estimatedTokensSaved: number;
  estimatedUsdSaved: number;
  uniqueDomainHashes: string[];
  ciHintShown?: boolean;
  guardrailHintShown?: boolean;
}

export interface LocalStatSample {
  domain: string;
  mode: "direct" | "browser" | "healed" | "cache" | "dry_run" | "failed" | "blocked";
  latencyMs: number;
  vcrReplay?: boolean;
  postActionVerified?: boolean;
  /** Chromium time measured for the same task, when a real browser was run next to it. */
  measuredBrowserMs?: number;
  /** Input tokens measured for the page a browser agent would have to read. */
  measuredBrowserTokens?: number;
  /** Tokens returned by webrail (subtracted from raw input tokens for honest net savings). */
  outputTokens?: number;
}

/**
 * The one savings model. Lifetime totals (`recordLocalExecutionStat`) and every
 * per-run figure shown to a user (`estimateRunSavings`) are computed from these
 * constants and nothing else, so a lifetime total is always the exact sum of
 * the per-run figures that were shown.
 *
 *   browser step cost = input tokens x input price + reply tokens x output price
 *   browser step time = measured Chromium time, or the default when not measured
 *   input tokens      = measured page tokens, or the default when not measured
 */
export const DEFAULT_BROWSER_RAM_MB = 300;

export const SAVINGS_MODEL = Object.freeze({
  usdPerMillionInputTokens: 3,
  usdPerMillionOutputTokens: 15,
  replyTokensPerStep: 400,
  defaultBrowserInputTokens: 28_000,
  defaultBrowserStepMs: 10_000,
  defaultBrowserRamMb: DEFAULT_BROWSER_RAM_MB,
  /** When webrail itself had to open a browser, only this share of a browser + LLM step is counted as avoided. */
  fallbackShare: 0.6,
  fallbackBrowserStepMs: 4_000,
});

export interface RunSavingsInput {
  mode: string;
  latencyMs: number;
  /** Failed runs are never counted. Defaults to true. */
  ok?: boolean;
  vcrReplay?: boolean;
  measuredBrowserMs?: number;
  measuredBrowserTokens?: number;
  /** Tokens returned by webrail (subtracted from browser input tokens for honest net token savings). */
  outputTokens?: number;
}

export interface RunSavingsEstimate {
  /** False when the run adds nothing to lifetime totals (failed, cached, dry run). */
  counted: boolean;
  browserMs: number;
  browserMsMeasured: boolean;
  browserTokens: number;
  browserTokensMeasured: boolean;
  browserUsd: number;
  webrailMs: number;
  savedMs: number;
  savedTokens: number;
  savedUsd: number;
}

function round4(n: number): number {
  return Number(n.toFixed(4));
}

/** Normalizes raw HTML token metrics across legacy (`rawHtmlTokensEst`) and V2 (`rawHtmlEstimatedTokens`) shapes. */
export function normalizeRawHtmlTokens(
  metrics?: { rawHtmlEstimatedTokens?: unknown; rawHtmlTokensEst?: unknown } | null,
): number {
  if (!metrics) return 0;
  const raw = metrics.rawHtmlEstimatedTokens ?? metrics.rawHtmlTokensEst;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.round(n) : 0;
}

export interface RunSavingsPayload extends RunSavingsEstimate {
  webrailUsd: number;
  savedPct: number;
}

/** Formats a `RunSavingsEstimate` with `webrailUsd` and `savedPct` consistently across CLI, MCP, and Studio. */
export function toRunSavingsPayload(
  est: RunSavingsEstimate,
  webrailUsd = 0,
): RunSavingsPayload {
  const w = Number.isFinite(webrailUsd) && webrailUsd > 0 ? round4(webrailUsd) : 0;
  const effectiveSavedUsd = est.counted ? Math.max(0, round4(est.savedUsd - w)) : 0;
  const savedPct =
    est.counted && est.browserUsd > 0
      ? Number((Math.min(1, Math.max(0, effectiveSavedUsd / est.browserUsd)) * 100).toFixed(1))
      : 0;
  return { ...est, savedUsd: effectiveSavedUsd, webrailUsd: w, savedPct };
}

/** Estimated LLM cost of one browser-agent step that reads `inputTokens` tokens. */
export function estimateBrowserStepUsd(inputTokens: number): number {
  const tokens = Number.isFinite(inputTokens) && inputTokens > 0 ? inputTokens : 0;
  return round4(
    (tokens * SAVINGS_MODEL.usdPerMillionInputTokens) / 1_000_000 +
      (SAVINGS_MODEL.replyTokensPerStep * SAVINGS_MODEL.usdPerMillionOutputTokens) / 1_000_000,
  );
}

/** What one run saved against a browser + LLM step, by the single savings model. */
export function estimateRunSavings(input: RunSavingsInput): RunSavingsEstimate {
  const latencyMs = Math.max(0, Math.round(Number.isFinite(input.latencyMs) ? input.latencyMs : 0));
  const ok = input.ok !== false;
  const uncountedMode =
    input.mode === "cache" ||
    input.mode === "dry_run" ||
    input.mode === "blocked" ||
    input.mode === "failed";
  const fast = ok && !uncountedMode && (input.vcrReplay === true || input.mode === "direct");
  const fallback = ok && !uncountedMode && !fast && (input.mode === "browser" || input.mode === "healed");
  const counted = fast || fallback;
  const share = fast ? 1 : fallback ? SAVINGS_MODEL.fallbackShare : 0;

  const tokensMeasured =
    typeof input.measuredBrowserTokens === "number" &&
    Number.isFinite(input.measuredBrowserTokens) &&
    input.measuredBrowserTokens > 0;
  const baseTokens = tokensMeasured
    ? Math.round(input.measuredBrowserTokens as number)
    : SAVINGS_MODEL.defaultBrowserInputTokens;
  const returnedTokens =
    typeof input.outputTokens === "number" &&
    Number.isFinite(input.outputTokens) &&
    input.outputTokens > 0
      ? Math.round(input.outputTokens)
      : 0;
  const netAvoidedTokens = Math.max(0, baseTokens - returnedTokens);

  const msMeasured =
    typeof input.measuredBrowserMs === "number" &&
    Number.isFinite(input.measuredBrowserMs) &&
    input.measuredBrowserMs > 0;
  const browserMs = msMeasured
    ? Math.round(input.measuredBrowserMs as number)
    : fallback
      ? SAVINGS_MODEL.fallbackBrowserStepMs
      : SAVINGS_MODEL.defaultBrowserStepMs;

  const browserTokens = baseTokens;
  const browserUsd = estimateBrowserStepUsd(baseTokens);
  const savedTokens = counted ? Math.round(netAvoidedTokens * share) : 0;
  const netAvoidedUsd =
    netAvoidedTokens > 0 ? estimateBrowserStepUsd(netAvoidedTokens) : 0;
  const savedUsd = counted && savedTokens > 0 ? round4(netAvoidedUsd * share) : 0;
  return {
    counted,
    browserMs,
    browserMsMeasured: msMeasured,
    browserTokens,
    browserTokensMeasured: tokensMeasured,
    browserUsd,
    webrailMs: latencyMs,
    savedMs: counted ? Math.max(0, browserMs - latencyMs) : 0,
    savedTokens,
    savedUsd,
  };
}

const MAX_DOMAIN_HASHES = 5_000;

export function getLocalStatsPath(): string {
  if (process.env.WEBRAIL_STATS_PATH) {
    return path.resolve(process.env.WEBRAIL_STATS_PATH);
  }
  return path.join(os.homedir(), ".webrail", "stats.json");
}

function createEmptyStats(nowIso: string): LocalUsageStats {
  return {
    version: 1,
    firstUsedAt: nowIso,
    lastUsedAt: nowIso,
    totalCalls: 0,
    directCalls: 0,
    browserCalls: 0,
    healedCalls: 0,
    vcrReplayCalls: 0,
    verifiedWriteCalls: 0,
    totalLatencyMs: 0,
    estimatedMsSaved: 0,
    estimatedTokensSaved: 0,
    estimatedUsdSaved: 0,
    uniqueDomainHashes: [],
  };
}

export function loadLocalStats(filePath = getLocalStatsPath()): LocalUsageStats {
  try {
    if (!fs.existsSync(filePath)) {
      return createEmptyStats(new Date().toISOString());
    }
    const raw = JSON.parse(fs.readFileSync(filePath, "utf-8")) as Partial<LocalUsageStats>;
    const now = new Date().toISOString();
    return {
      version: 1,
      firstUsedAt: typeof raw.firstUsedAt === "string" ? raw.firstUsedAt : now,
      lastUsedAt: typeof raw.lastUsedAt === "string" ? raw.lastUsedAt : now,
      totalCalls: typeof raw.totalCalls === "number" ? raw.totalCalls : 0,
      directCalls: typeof raw.directCalls === "number" ? raw.directCalls : 0,
      browserCalls: typeof raw.browserCalls === "number" ? raw.browserCalls : 0,
      healedCalls: typeof raw.healedCalls === "number" ? raw.healedCalls : 0,
      vcrReplayCalls: typeof raw.vcrReplayCalls === "number" ? raw.vcrReplayCalls : 0,
      verifiedWriteCalls: typeof raw.verifiedWriteCalls === "number" ? raw.verifiedWriteCalls : 0,
      totalLatencyMs: typeof raw.totalLatencyMs === "number" ? raw.totalLatencyMs : 0,
      estimatedMsSaved: typeof raw.estimatedMsSaved === "number" ? raw.estimatedMsSaved : 0,
      estimatedTokensSaved: typeof raw.estimatedTokensSaved === "number" ? raw.estimatedTokensSaved : 0,
      estimatedUsdSaved: typeof raw.estimatedUsdSaved === "number" ? raw.estimatedUsdSaved : 0,
      uniqueDomainHashes: Array.isArray(raw.uniqueDomainHashes)
        ? raw.uniqueDomainHashes.filter((h): h is string => typeof h === "string").slice(0, MAX_DOMAIN_HASHES)
        : [],
      ciHintShown: raw.ciHintShown === true,
      guardrailHintShown: raw.guardrailHintShown === true,
    };
  } catch {
    return createEmptyStats(new Date().toISOString());
  }
}

export function resetLocalStats(filePath = getLocalStatsPath()): void {
  try {
    fs.lstatSync(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return;
    }
    throw err;
  }
  withExclusiveFileLock(filePath, () => {
    try {
      fs.unlinkSync(filePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        return;
      }
      throw err;
    }
  });
}

function hashDomain(domain: string): string {
  const clean = domain.toLowerCase().trim().replace(/^www\./, "");
  return crypto.createHash("sha256").update(clean).digest("hex").slice(0, 12);
}

export function recordLocalExecutionStat(
  sample: LocalStatSample,
  filePath = getLocalStatsPath(),
): void {
  if (process.env.WEBRAIL_DISABLE_STATS === "1" || process.env.WEBRAIL_DISABLE_STATS === "true") {
    return;
  }
  if (process.env.VITEST === "true" && !process.env.WEBRAIL_STATS_PATH) {
    return;
  }
  if (
    sample.mode === "failed" ||
    sample.mode === "blocked" ||
    sample.mode === "dry_run" ||
    sample.mode === "cache"
  ) {
    return;
  }
  try {
    withExclusiveFileLock(filePath, () => {
      const now = new Date().toISOString();
      const stats = loadLocalStats(filePath);
      if (stats.totalCalls === 0) {
        stats.firstUsedAt = now;
      }
      stats.lastUsedAt = now;
      stats.totalCalls += 1;
      stats.totalLatencyMs += Math.max(0, Math.round(sample.latencyMs));

      if (sample.vcrReplay) {
        stats.vcrReplayCalls += 1;
      } else if (sample.mode === "direct") {
        stats.directCalls += 1;
      } else if (sample.mode === "browser" || sample.mode === "healed") {
        stats.browserCalls += 1;
        if (sample.mode === "healed") {
          stats.healedCalls += 1;
        }
      }
      const saved = estimateRunSavings({
        mode: sample.mode,
        latencyMs: sample.latencyMs,
        vcrReplay: sample.vcrReplay,
        measuredBrowserMs: sample.measuredBrowserMs,
        measuredBrowserTokens: sample.measuredBrowserTokens,
        outputTokens: sample.outputTokens,
      });
      stats.estimatedMsSaved += saved.savedMs;
      stats.estimatedTokensSaved += saved.savedTokens;
      stats.estimatedUsdSaved = round4(stats.estimatedUsdSaved + saved.savedUsd);

      if (sample.postActionVerified) {
        stats.verifiedWriteCalls += 1;
      }

      const dh = hashDomain(sample.domain);
      if (!stats.uniqueDomainHashes.includes(dh) && stats.uniqueDomainHashes.length < MAX_DOMAIN_HASHES) {
        stats.uniqueDomainHashes.push(dh);
      }

      fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
      const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(stats, null, 2) + "\n", {
        encoding: "utf-8",
        mode: 0o600,
      });
      fs.renameSync(tmp, filePath);
    });
  } catch {
    // Stats persistence must never interfere with execution
  }
}

/**
 * Replaces the estimate already counted for one run with a better one (for
 * example after a real browser was timed for the same task). Only the totals
 * move, by `next - previous`; call counts are left alone.
 */
export function reviseLocalSavings(
  previous: RunSavingsEstimate,
  next: RunSavingsEstimate,
  filePath = getLocalStatsPath(),
): void {
  if (process.env.WEBRAIL_DISABLE_STATS === "1" || process.env.WEBRAIL_DISABLE_STATS === "true") {
    return;
  }
  if (process.env.VITEST === "true" && !process.env.WEBRAIL_STATS_PATH) {
    return;
  }
  const dMs = next.savedMs - previous.savedMs;
  const dTokens = next.savedTokens - previous.savedTokens;
  const dUsd = next.savedUsd - previous.savedUsd;
  if (dMs === 0 && dTokens === 0 && dUsd === 0) return;
  try {
    withExclusiveFileLock(filePath, () => {
      const stats = loadLocalStats(filePath);
      stats.estimatedMsSaved = Math.max(0, stats.estimatedMsSaved + dMs);
      stats.estimatedTokensSaved = Math.max(0, stats.estimatedTokensSaved + dTokens);
      stats.estimatedUsdSaved = Math.max(0, round4(stats.estimatedUsdSaved + dUsd));
      fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
      const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(stats, null, 2) + "\n", {
        encoding: "utf-8",
        mode: 0o600,
      });
      fs.renameSync(tmp, filePath);
    });
  } catch {
    // Stats persistence must never interfere with execution
  }
}

export function consumeMilestoneTip(
  opts: { actionKind?: "read" | "write" } = {},
  filePath = getLocalStatsPath(),
): string | undefined {
  if (
    process.env.WEBRAIL_DISABLE_STATS === "1" ||
    process.env.WEBRAIL_DISABLE_STATS === "true"
  ) {
    return undefined;
  }
  if (process.env.VITEST === "true" && !process.env.WEBRAIL_STATS_PATH) {
    return undefined;
  }
  try {
    return withExclusiveFileLock(filePath, () => {
      const stats = loadLocalStats(filePath);
      let tip: string | undefined;
      if (opts.actionKind === "write" && !stats.guardrailHintShown) {
        stats.guardrailHintShown = true;
        tip =
          `Tip: set daily write limits or Slack approval alerts via \`${WEBRAIL} dashboard --tab team\`.`;
      } else if (stats.directCalls >= 5 && !stats.ciHintShown) {
        stats.ciHintShown = true;
        tip =
          `Tip: pin schemas into CI with \`${WEBRAIL} init-ci\` or inspect savings & private vault with \`${WEBRAIL} dashboard\`.`;
      }
      if (!tip) return undefined;
      fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
      const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(stats, null, 2) + "\n", {
        encoding: "utf-8",
        mode: 0o600,
      });
      fs.renameSync(tmp, filePath);
      return tip;
    });
  } catch {
    return undefined;
  }
}

export function formatDurationCompact(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const sec = ms / 1000;
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const min = sec / 60;
  if (min < 60) return `${min.toFixed(1)}m`;
  return `${(min / 60).toFixed(2)}h`;
}

export function formatSavingsReceipt(stats: LocalUsageStats): string {
    if (stats.totalCalls === 0) {
      return [
        "webrail local stats: no calls accelerated yet.",
        `Try: ${WEBRAIL} run github.com get_repository --owner anthropics --repo claude-code`,
      ].join("\n");
    }
  const avgMs = Math.round(stats.totalLatencyMs / Math.max(1, stats.totalCalls));
  const tokensK =
    stats.estimatedTokensSaved >= 1_000_000
      ? `${(stats.estimatedTokensSaved / 1_000_000).toFixed(2)}M`
      : `${Math.round(stats.estimatedTokensSaved / 1_000)}k`;
  const lines = [
    "webrail local savings summary (stored locally on this machine, zero PII)",
    `  Calls accelerated : ${stats.totalCalls} (${stats.directCalls} direct HTTP, ${stats.vcrReplayCalls} VCR replay, ${stats.browserCalls} browser fallback)`,
    `  Unique sites      : ${stats.uniqueDomainHashes.length}`,
    `  Average latency   : ${avgMs}ms`,
    `  Verified writes   : ${stats.verifiedWriteCalls}`,
    `  Est. time saved   : ${formatDurationCompact(stats.estimatedMsSaved)} (vs ~10s/step browser + LLM baseline)`,
    `  Est. LLM saved    : ~${tokensK} tokens (~$${stats.estimatedUsdSaved.toFixed(2)})`,
  ];
  return lines.join("\n");
}
