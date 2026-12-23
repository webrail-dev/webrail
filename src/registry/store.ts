import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  BlueprintSchema,
  sanitizeBlueprint,
  scrubBlueprintPaymentPci,
  type Blueprint,
} from "../schema/blueprint.js";
import {
  releaseOwnedLockFile,
  resolveMonotonicVisibility,
  tryReclaimDeadLockFile,
} from "../engine/safety-policy.js";

export interface BlueprintRegistryScope {
  registryOrigin?: string;
  orgId?: string;
  /** Hides user contributions that no maintainer has approved (used where runs share one server process). */
  reviewedOnly?: boolean;
}

export class BlueprintRegistry {
  readonly dir: string;
  private readonly cache = new Map<string, Blueprint>();
  private scope?: BlueprintRegistryScope;

  constructor(dir: string, scope?: BlueprintRegistryScope) {
    this.dir = dir;
    this.scope = scope;
    fs.mkdirSync(this.dir, { recursive: true });
    this.loadAll();
  }

  setScope(scope?: BlueprintRegistryScope): void {
    this.scope = scope;
  }

  private matchesScope(bp: Blueprint, requestedOrgId?: string): boolean {
    if (this.scope?.reviewedOnly && bp.catalogTrust) return false;
    if (bp.visibility !== "private") return true;
    const effectiveOrg = requestedOrgId ?? this.scope?.orgId;
    if (effectiveOrg) {
      // Strictly isolate org-scoped lookups: NEVER return another org's OR an unowned private blueprint.
      return bp.orgId === effectiveOrg;
    }
    // Unscoped local context may access only unowned local private blueprints (never org-owned ones).
    return !bp.orgId;
  }

  private filePathFor(id: string, bp?: Pick<Blueprint, "visibility" | "orgId">): string {
    const safe = id.replace(/[^a-zA-Z0-9._-]/g, "__");
    if (bp?.visibility === "private" && bp.orgId) {
      const safeOrg = bp.orgId.replace(/[^a-zA-Z0-9._-]/g, "__");
      const orgDir = path.join(this.dir, ".org-private", safeOrg);
      fs.mkdirSync(orgDir, { recursive: true, mode: 0o700 });
      return path.join(orgDir, `${safe}.json`);
    }
    return path.join(this.dir, `${safe}.json`);
  }

  private cacheKeyFor(bp: Pick<Blueprint, "id" | "visibility" | "orgId">): string {
    if (bp.visibility === "private" && bp.orgId) {
      return `org:${bp.orgId}:${bp.id}`;
    }
    return bp.id;
  }

  loadAll(): void {
    this.cache.clear();
    if (!fs.existsSync(this.dir)) return;
    const loadDir = (dirPath: string) => {
      if (!fs.existsSync(dirPath)) return;
      for (const entry of fs.readdirSync(dirPath)) {
        if (!entry.endsWith(".json")) continue;
        const full = path.join(dirPath, entry);
        try {
          const raw = JSON.parse(fs.readFileSync(full, "utf-8"));
          const bp = sanitizeBlueprint(BlueprintSchema.parse(raw));
          this.cache.set(this.cacheKeyFor(bp), bp);
        } catch {
          // Skip malformed file rather than crashing registry boot
        }
      }
    };
    loadDir(this.dir);
    const orgPrivateRoot = path.join(this.dir, ".org-private");
    if (fs.existsSync(orgPrivateRoot)) {
      for (const sub of fs.readdirSync(orgPrivateRoot)) {
        const subDir = path.join(orgPrivateRoot, sub);
        try {
          if (fs.statSync(subDir).isDirectory()) {
            loadDir(subDir);
          }
        } catch {
          // ignore
        }
      }
    }
  }

  get(domain: string, intent: string, opts?: { orgId?: string }): Blueprint | undefined {
    const normalized = normalizeDomain(domain);
    const id = `${normalized}/${intent}`;
    const activeOrg = opts?.orgId ?? this.scope?.orgId;
    if (activeOrg) {
      const orgExact = this.cache.get(`org:${activeOrg}:${id}`);
      if (orgExact) return orgExact;
    }
    const exact = this.cache.get(id);
    if (exact && this.matchesScope(exact, activeOrg)) return exact;
    for (const bp of this.cache.values()) {
      if (
        normalizeDomain(bp.domain) === normalized &&
        bp.intent === intent &&
        this.matchesScope(bp, activeOrg)
      ) {
        return bp;
      }
    }
    return undefined;
  }

  list(filter?: { domain?: string; intent?: string; orgId?: string }): Blueprint[] {
    const all = Array.from(this.cache.values()).filter((bp) =>
      this.matchesScope(bp, filter?.orgId),
    );
    if (!filter) return all;
    const domain = filter.domain && normalizeDomain(filter.domain);
    return all.filter((bp) => {
      if (domain && !normalizeDomain(bp.domain).includes(domain)) {
        return false;
      }
      if (filter.intent && !bp.intent.includes(filter.intent)) {
        return false;
      }
      return true;
    });
  }

  getScopeOrgId(): string | undefined {
    return this.scope?.orgId;
  }

  private withFileLock<T>(fp: string, fn: () => T): T {
    const lockPath = `${fp}.lock`;
    const lockToken = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString("hex")}`;
    fs.mkdirSync(path.dirname(fp), { recursive: true });
    let acquired = false;
    const deadline = Date.now() + 2000;
    while (!acquired) {
      try {
        const fd = fs.openSync(lockPath, "wx", 0o600);
        try {
          fs.writeSync(fd, `${lockToken}\n`);
        } finally {
          fs.closeSync(fd);
        }
        acquired = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== "EEXIST") throw err;
        if (tryReclaimDeadLockFile(lockPath, 10_000)) {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error(`BLUEPRINT_LOCK_TIMEOUT: could not acquire lock for ${path.basename(fp)}`);
        }
        const buf = new Int32Array(new SharedArrayBuffer(4));
        Atomics.wait(buf, 0, 0, 5);
      }
    }
    try {
      return fn();
    } finally {
      if (acquired) {
        releaseOwnedLockFile(lockPath, lockToken);
      }
    }
  }

  save(bp: Blueprint): Blueprint {
    const normalizedDomain = normalizeDomain(bp.domain);
    const orgId =
      bp.visibility === "private"
        ? (bp.orgId ?? this.scope?.orgId)
        : undefined;
    const clean = sanitizeBlueprint(
      scrubBlueprintPaymentPci({
        ...bp,
        domain: normalizedDomain,
        id: `${normalizedDomain}/${bp.intent}`,
        orgId,
        updatedAt: new Date().toISOString(),
      }),
    );
    const fp = this.filePathFor(clean.id, clean);
    return this.withFileLock(fp, () => {
      this.cache.set(this.cacheKeyFor(clean), clean);
      const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(clean, null, 2) + "\n", {
        encoding: "utf-8",
        mode: clean.visibility === "private" ? 0o600 : 0o644,
      });
      fs.renameSync(tmp, fp);
      return clean;
    });
  }

  /**
   * Atomically saves a blueprint ONLY if no blueprint for `(domain, intent)` currently exists
   * in memory or on disk (checked while holding the per-blueprint file lock).
   * Used by implicit auto-compilation so existing learned, healed, curated, private, or
   * user-edited blueprints are NEVER silently overwritten.
   */
  saveIfAbsent(bp: Blueprint): Blueprint | null {
    const normalizedDomain = normalizeDomain(bp.domain);
    const orgId =
      bp.visibility === "private"
        ? (bp.orgId ?? this.scope?.orgId)
        : undefined;
    const clean = sanitizeBlueprint(
      scrubBlueprintPaymentPci({
        ...bp,
        domain: normalizedDomain,
        id: `${normalizedDomain}/${bp.intent}`,
        orgId,
        updatedAt: new Date().toISOString(),
      }),
    );
    const fp = this.filePathFor(clean.id, clean);
    return this.withFileLock(fp, () => {
      const cacheKey = this.cacheKeyFor(clean);
      if (
        this.get(clean.domain, clean.intent, { orgId }) ||
        this.cache.has(cacheKey) ||
        fs.existsSync(fp)
      ) {
        return null;
      }
      this.cache.set(cacheKey, clean);
      const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(clean, null, 2) + "\n", {
        encoding: "utf-8",
        mode: clean.visibility === "private" ? 0o600 : 0o644,
      });
      fs.renameSync(tmp, fp);
      return clean;
    });
  }

  /** Drops an action from memory only; the file on disk stays. */
  forget(domain: string, intent: string): void {
    this.cache.delete(`${normalizeDomain(domain)}/${intent}`);
  }

  delete(domain: string, intent: string, opts?: { orgId?: string }): boolean {
    const id = `${normalizeDomain(domain)}/${intent}`;
    const activeOrg = opts?.orgId ?? this.scope?.orgId;
    if (activeOrg) {
      const orgKey = `org:${activeOrg}:${id}`;
      const existing = this.cache.get(orgKey);
      if (existing) {
        this.cache.delete(orgKey);
        const fp = this.filePathFor(id, existing);
        if (fs.existsSync(fp)) fs.unlinkSync(fp);
        return true;
      }
    }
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
    // Atomic cross-instance file-locked CAS / Lost-Update & Monotonic Visibility Guard:
    // Acquire the SAME file lock as `save()` BEFORE reading disk so concurrent telemetry writes
    // and concurrent `save(..., visibility: 'private')` NEVER race or lose increments!
    const key = this.cacheKeyFor(bp);
    const id = `${normalizeDomain(bp.domain)}/${bp.intent}`;
    const lockTargetFp = this.filePathFor(id, bp);
    return this.withFileLock(lockTargetFp, () => {
      let latest = this.cache.get(key) ?? bp;
      for (const cached of this.cache.values()) {
        if (cached.id === id && (cached.orgId ?? "") === (bp.orgId ?? "")) {
          if (
            cached.version > latest.version ||
            (cached.version === latest.version &&
              (cached.visibility === "private" && latest.visibility !== "private")) ||
            (cached.version === latest.version && cached.updatedAt > latest.updatedAt)
          ) {
            latest = cached;
          }
        }
      }
      try {
        const fp = this.filePathFor(latest.id, latest);
        if (fs.existsSync(fp)) {
          const disk = sanitizeBlueprint(
            BlueprintSchema.parse(JSON.parse(fs.readFileSync(fp, "utf-8"))),
          );
          if (
            disk.version > latest.version ||
            (disk.version === latest.version &&
              ((disk.visibility === "private" && latest.visibility !== "private") ||
                disk.updatedAt >= latest.updatedAt ||
                disk.telemetry.runs > latest.telemetry.runs))
          ) {
            latest = disk;
          }
        }
      } catch {
        // fall back to in-memory latest
      }

      const latestWins =
        latest.version > bp.version ||
        (latest.version === bp.version &&
          ((latest.visibility === "private" && bp.visibility !== "private") ||
            latest.updatedAt >= bp.updatedAt ||
            latest.telemetry.runs >= bp.telemetry.runs));
      const base = latestWins ? latest : bp;
      const mergedVisibility = resolveMonotonicVisibility(latest.visibility, bp.visibility);
      const isStaleVersion = latest.version > bp.version;
      const t = base.telemetry;
      const now = new Date().toISOString();
      const nextRuns = Math.max(t.runs, latest.telemetry.runs) + 1;
      const isDirect = update.mode === "direct";
      const isBrowser = update.mode === "browser";
      const nextTier1Hits = Math.max(t.tier1Hits, latest.telemetry.tier1Hits) + (isDirect ? 1 : 0);
      const nextTier2Fallbacks =
        Math.max(t.tier2Fallbacks, latest.telemetry.tier2Fallbacks) + (isBrowser ? 1 : 0);
      const nextHeals = Math.max(t.heals, latest.telemetry.heals) + (update.healed ? 1 : 0);
      const nextAvgTier1Ms = isDirect
        ? Math.round(
            (t.avgTier1Ms * t.tier1Hits + update.latencyMs) /
              Math.max(1, nextTier1Hits),
          )
        : t.avgTier1Ms;

      const nextFailStreak = isStaleVersion
        ? t.directFailStreak
        : isDirect
          ? 0
          : update.directFailed
            ? t.directFailStreak + 1
            : t.directFailStreak;
      const preferredMode: "direct" | "browser" = isStaleVersion
        ? t.preferredMode
        : isDirect
          ? "direct"
          : nextFailStreak >= 2 && base.tier2_dom
            ? "browser"
            : t.preferredMode;

      const normalizedDomain = normalizeDomain(base.domain);
      const orgId =
        mergedVisibility === "private"
          ? (base.orgId ?? this.scope?.orgId)
          : undefined;
      const clean = sanitizeBlueprint({
        ...base,
        domain: normalizedDomain,
        id: `${normalizedDomain}/${base.intent}`,
        orgId,
        visibility: mergedVisibility,
        updatedAt: now,
        telemetry: {
          runs: nextRuns,
          tier1Hits: nextTier1Hits,
          tier2Fallbacks: nextTier2Fallbacks,
          heals: nextHeals,
          avgTier1Ms: nextAvgTier1Ms,
          preferredMode,
          directFailStreak: nextFailStreak,
          lastDirectProbeAt:
            !isStaleVersion && (isDirect || update.directFailed)
              ? now
              : t.lastDirectProbeAt,
          lastVerifiedAt: now,
        },
      });
      this.cache.set(this.cacheKeyFor(clean), clean);
      const fp = this.filePathFor(clean.id, clean);
      const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(clean, null, 2) + "\n", {
        encoding: "utf-8",
        mode: clean.visibility === "private" ? 0o600 : 0o644,
      });
      fs.renameSync(tmp, fp);
      return clean;
    });
  }
}

export function normalizeDomain(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .split("/", 1)[0]!;
}
