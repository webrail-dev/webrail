import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

export interface LocalUsageStats {
  version: 1;
  firstUsedAt: string;
  lastUsedAt: string;
  totalCalls: number;
  directCalls: number;
  browserCalls: number;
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
  mode: "direct" | "browser" | "healed" | "dry_run" | "failed" | "blocked";
  latencyMs: number;
  vcrReplay?: boolean;
  postActionVerified?: boolean;
}

const DEFAULT_BROWSER_BASELINE_MS = 10_000;
const DEFAULT_TOKENS_SAVED_PER_DIRECT = 28_000;
const DEFAULT_USD_SAVED_PER_DIRECT = 0.09;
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
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch {
    // Ignore filesystem errors when resetting local stats
  }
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
  if (sample.mode === "failed" || sample.mode === "blocked") {
    return;
  }
  try {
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
      stats.estimatedMsSaved += Math.max(0, DEFAULT_BROWSER_BASELINE_MS - sample.latencyMs);
      stats.estimatedTokensSaved += DEFAULT_TOKENS_SAVED_PER_DIRECT;
      stats.estimatedUsdSaved = Number(
        (stats.estimatedUsdSaved + DEFAULT_USD_SAVED_PER_DIRECT).toFixed(4),
      );
    } else if (sample.mode === "direct") {
      stats.directCalls += 1;
      stats.estimatedMsSaved += Math.max(0, DEFAULT_BROWSER_BASELINE_MS - sample.latencyMs);
      stats.estimatedTokensSaved += DEFAULT_TOKENS_SAVED_PER_DIRECT;
      stats.estimatedUsdSaved = Number(
        (stats.estimatedUsdSaved + DEFAULT_USD_SAVED_PER_DIRECT).toFixed(4),
      );
    } else if (sample.mode === "browser" || sample.mode === "healed") {
      stats.browserCalls += 1;
      stats.estimatedMsSaved += Math.max(0, 4_000 - sample.latencyMs);
      stats.estimatedTokensSaved += Math.round(DEFAULT_TOKENS_SAVED_PER_DIRECT * 0.6);
      stats.estimatedUsdSaved = Number(
        (stats.estimatedUsdSaved + DEFAULT_USD_SAVED_PER_DIRECT * 0.6).toFixed(4),
      );
    }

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
    const stats = loadLocalStats(filePath);
    let tip: string | undefined;
    if (opts.actionKind === "write" && !stats.guardrailHintShown) {
      stats.guardrailHintShown = true;
      tip =
        "Tip: set daily write limits or Slack approval alerts via `npx webrail dashboard --tab team`.";
    } else if (stats.directCalls >= 5 && !stats.ciHintShown) {
      stats.ciHintShown = true;
      tip =
        "Tip: pin schemas into CI with `npx webrail init-ci` or inspect savings & private vault with `npx webrail dashboard`.";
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
        'Try: npx webrail run github.com get_repository --owner anthropics --repo claude-code',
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
