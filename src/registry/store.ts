import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  BlueprintSchema,
  sanitizeBlueprint,
  type Blueprint,
} from "../schema/blueprint.js";

export class BlueprintRegistry {
  private readonly dir: string;
  private readonly cache = new Map<string, Blueprint>();

  constructor(dir: string) {
    this.dir = dir;
    fs.mkdirSync(this.dir, { recursive: true });
    this.loadAll();
  }

  private filePathFor(id: string): string {
    const safe = id.replace(/[^a-zA-Z0-9._-]/g, "__");
    return path.join(this.dir, `${safe}.json`);
  }

  loadAll(): void {
    this.cache.clear();
    if (!fs.existsSync(this.dir)) return;
    for (const entry of fs.readdirSync(this.dir)) {
      if (!entry.endsWith(".json")) continue;
      const full = path.join(this.dir, entry);
      try {
        const raw = JSON.parse(fs.readFileSync(full, "utf-8"));
        const bp = sanitizeBlueprint(BlueprintSchema.parse(raw));
        this.cache.set(bp.id, bp);
      } catch {
        // Skip malformed file rather than crashing registry boot
      }
    }
  }

  get(domain: string, intent: string): Blueprint | undefined {
    const normalized = normalizeDomain(domain);
    const exact = this.cache.get(`${normalized}/${intent}`);
    if (exact) return exact;
    for (const bp of this.cache.values()) {
      if (normalizeDomain(bp.domain) === normalized && bp.intent === intent) {
        return bp;
      }
    }
    return undefined;
  }

  list(filter?: { domain?: string; intent?: string }): Blueprint[] {
    const all = Array.from(this.cache.values());
    if (!filter) return all;
    return all.filter((bp) => {
      if (
        filter.domain &&
        !normalizeDomain(bp.domain).includes(normalizeDomain(filter.domain))
      ) {
        return false;
      }
      if (filter.intent && !bp.intent.includes(filter.intent)) {
        return false;
      }
      return true;
    });
  }

  save(bp: Blueprint): Blueprint {
    const clean = sanitizeBlueprint({
      ...bp,
      domain: normalizeDomain(bp.domain),
      id: `${normalizeDomain(bp.domain)}/${bp.intent}`,
      updatedAt: new Date().toISOString(),
    });
    this.cache.set(clean.id, clean);
    const fp = this.filePathFor(clean.id);
    const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(clean, null, 2) + "\n", "utf-8");
    fs.renameSync(tmp, fp);
    return clean;
  }

  delete(domain: string, intent: string): boolean {
    const id = `${normalizeDomain(domain)}/${intent}`;
    const existed = this.cache.delete(id);
    const fp = this.filePathFor(id);
    if (fs.existsSync(fp)) {
      fs.unlinkSync(fp);
      return true;
    }
    return existed;
  }

  recordTelemetry(
    bp: Blueprint,
    update: {
      mode: "direct" | "browser" | "healed";
      latencyMs: number;
      healed: boolean;
      directFailed?: boolean;
    },
  ): Blueprint {
    const t = bp.telemetry;
    const now = new Date().toISOString();
    const nextRuns = t.runs + 1;
    const isDirect = update.mode === "direct";
    const isBrowser = update.mode === "browser";
    const nextTier1Hits = t.tier1Hits + (isDirect ? 1 : 0);
    const nextTier2Fallbacks = t.tier2Fallbacks + (isBrowser ? 1 : 0);
    const nextHeals = t.heals + (update.healed ? 1 : 0);
    const nextAvgTier1Ms = isDirect
      ? Math.round(
          (t.avgTier1Ms * t.tier1Hits + update.latencyMs) /
            Math.max(1, nextTier1Hits),
        )
      : t.avgTier1Ms;

    const nextFailStreak = isDirect
      ? 0
      : update.directFailed
        ? t.directFailStreak + 1
        : t.directFailStreak;
    const preferredMode: "direct" | "browser" =
      isDirect
        ? "direct"
        : nextFailStreak >= 2 && bp.tier2_dom
          ? "browser"
          : t.preferredMode;

    return this.save({
      ...bp,
      telemetry: {
        runs: nextRuns,
        tier1Hits: nextTier1Hits,
        tier2Fallbacks: nextTier2Fallbacks,
        heals: nextHeals,
        avgTier1Ms: nextAvgTier1Ms,
        preferredMode,
        directFailStreak: nextFailStreak,
        lastDirectProbeAt:
          isDirect || update.directFailed ? now : t.lastDirectProbeAt,
        lastVerifiedAt: now,
      },
    });
  }
}

export function normalizeDomain(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/")[0];
}
