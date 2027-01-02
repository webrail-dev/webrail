import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  BlueprintSchema,
  sanitizeBlueprint,
  scrubBlueprintPaymentPci,
  withoutPlainPassword,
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

/** A file that was replaced or written anew has another state. Undefined where there is none. */
function stateOf(fp: string): string | undefined {
  const stat = fs.statSync(fp, { throwIfNoEntry: false });
  return stat && `${stat.ino} ${stat.mtimeMs} ${stat.size}`;
}

export class BlueprintRegistry {
  readonly dir: string;
  private readonly cache = new Map<string, Blueprint>();
  /** The file of each action in memory, and which state of it that is. An older version can have given it another name. */
  private readonly readAs = new Map<string, { fp: string; state: string }>();
  /** The same by file, also for those that could not be read. */
  private readonly seen = new Map<string, string>();
  private dirReadAs?: string;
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

  /** Other programs on this computer save and repair as well. What counts is the file, and it is read again when it is another one. */
  private asSaved(key: string, bp: Blueprint): Blueprint | undefined {
    const known = this.readAs.get(key);
    if (!known) return bp;
    const { fp } = known;
    const now = stateOf(fp);
    if (now === known.state) return bp;
    try {
      if (now === undefined) {
        this.cache.delete(key);
        return undefined;
      }
      const other = withoutPlainPassword(this.read(fp));
      // Made private or given to a team meanwhile, it stands in another place.
      if (this.cacheKeyFor(other) !== key) return bp;
      this.keep(other, now, fp);
      return other;
    } catch {
      // A file that cannot be read says nothing.
      return bp;
    }
  }

  /** What other programs have saved, changed or taken away since the folder was read. A folder that is as it was costs one look. */
  private lookAgain(): void {
    const now = stateOf(this.dir);
    if (now === undefined || now === this.dirReadAs) return;
    this.dirReadAs = now;
    const there = new Set<string>();
    for (const name of fs.readdirSync(this.dir)) {
      if (!name.endsWith(".json")) continue;
      const fp = path.join(this.dir, name);
      there.add(fp);
      const state = stateOf(fp);
      if (state !== undefined && this.seen.get(fp) !== state) this.readInto(fp, state);
    }
    for (const [key, { fp }] of this.readAs) {
      if (key.startsWith("org:") || there.has(fp)) continue;
      this.cache.delete(key);
      this.readAs.delete(key);
    }
  }

  /** Nothing, where the file cannot be read: one of them does not keep the others from being used. */
  private readInto(fp: string, state = stateOf(fp)): void {
    try {
      const saved = this.read(fp);
      const bp = withoutPlainPassword(saved);
      if (bp !== saved) this.rewriteWithoutPassword(fp);
      this.keep(bp, state, fp);
    } catch {
      if (state !== undefined) this.seen.set(fp, state);
    }
  }

  private keep(bp: Blueprint, state?: string, fp = this.filePathFor(bp.id, bp)): void {
    const key = this.cacheKeyFor(bp);
    const now = state ?? stateOf(fp);
    this.cache.set(key, bp);
    if (now === undefined) return void this.readAs.delete(key);
    this.readAs.set(key, { fp, state: now });
    this.seen.set(fp, now);
  }

  loadAll(): void {
    this.cache.clear();
    this.readAs.clear();
    this.seen.clear();
    this.dirReadAs = stateOf(this.dir);
    if (!fs.existsSync(this.dir)) return;
    const loadDir = (dirPath: string) => {
      if (!fs.existsSync(dirPath)) return;
      for (const entry of fs.readdirSync(dirPath)) {
        if (!entry.endsWith(".json")) continue;
        this.readInto(path.join(dirPath, entry));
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

  private read(fp: string): Blueprint {
    return sanitizeBlueprint(BlueprintSchema.parse(JSON.parse(fs.readFileSync(fp, "utf-8"))));
  }

  private write(fp: string, bp: Blueprint): void {
    const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(bp, null, 2) + "\n", {
      encoding: "utf-8",
      mode: bp.visibility === "private" ? 0o600 : 0o644,
    });
    fs.renameSync(tmp, fp);
  }

  private rewriteWithoutPassword(fp: string): void {
    try {
      this.withFileLock(fp, () => this.write(fp, withoutPlainPassword(this.read(fp))));
    } catch {
      // A folder that cannot be written keeps the file. What is run from it asks for the password anyway.
    }
  }

  get(domain: string, intent: string, opts?: { orgId?: string }): Blueprint | undefined {
    return this.saved(domain, intent, opts);
  }

  /** What is really saved under this name. A runner that was made for one action puts its own `get` in front of this. */
  saved(domain: string, intent: string, opts?: { orgId?: string }): Blueprint | undefined {
    const normalized = normalizeDomain(domain);
    const id = `${normalized}/${intent}`;
    const activeOrg = opts?.orgId ?? this.scope?.orgId;
    if (activeOrg) {
      const key = `org:${activeOrg}:${id}`;
      const known = this.cache.get(key);
      const orgExact = known && this.asSaved(key, known);
      if (orgExact) return orgExact;
    }
    const known = this.cache.get(id);
    const exact = known && this.asSaved(id, known);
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
    this.lookAgain();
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
        ...withoutPlainPassword(bp),
        domain: normalizedDomain,
        id: `${normalizedDomain}/${bp.intent}`,
        orgId,
        updatedAt: new Date().toISOString(),
      }),
    );
    const fp = this.filePathFor(clean.id, clean);
    return this.withFileLock(fp, () => {
      this.setAside(fp, clean.id);
      this.write(fp, clean);
      const before = this.readAs.get(this.cacheKeyFor(clean))?.fp;
      if (before !== undefined && before !== fp) fs.rmSync(before, { force: true });
      this.keep(clean);
      return clean;
    });
  }

  /** What another version of webrail has written, or another action whose name becomes the same file, is kept beside it. */
  private setAside(fp: string, id: string): void {
    if (!fs.existsSync(fp)) return;
    try {
      const there = this.read(fp);
      if (`${normalizeDomain(there.domain)}/${there.intent}` === id) return;
    } catch {
      // It cannot be read here.
    }
    fs.renameSync(fp, `${fp}.kept`);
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
        ...withoutPlainPassword(bp),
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
      this.write(fp, clean);
      this.keep(clean);
      return clean;
    });
  }

  /** An action that another program on this computer has saved after this one had read the folder. */
  savedMeanwhile(domain: string, intent: string): Blueprint | undefined {
    const fp = this.filePathFor(`${normalizeDomain(domain)}/${intent}`);
    try {
      const bp = withoutPlainPassword(this.read(fp));
      if (normalizeDomain(bp.domain) !== normalizeDomain(domain) || bp.intent !== intent || !this.matchesScope(bp)) return undefined;
      this.keep(bp);
      return bp;
    } catch {
      return undefined;
    }
  }

  /** Keeps what the shared list has. Whatever is saved here under the name already stays, and is what runs. */
  keepPulled(bp: Blueprint): Blueprint {
    return this.saveIfAbsent(bp) ?? this.get(bp.domain, bp.intent) ?? this.savedMeanwhile(bp.domain, bp.intent) ?? bp;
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
    let existed = this.cache.delete(id);
    for (const fp of new Set([this.filePathFor(id), this.readAs.get(id)?.fp])) {
      if (fp === undefined || !fs.existsSync(fp)) continue;
      fs.unlinkSync(fp);
      existed = true;
    }
    this.readAs.delete(id);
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
      // A run is only counted. What the action does is what stands in its file, whoever has written that and when.
      let isOnDisk = false;
      const there = [this.filePathFor(latest.id, latest), this.readAs.get(key)?.fp].find((fp) => fp !== undefined && fs.existsSync(fp));
      if (there === undefined) {
        // Another program has taken it away while this one ran it.
        this.cache.delete(key);
        this.readAs.delete(key);
        return bp;
      }
      try {
        latest = withoutPlainPassword(this.read(there));
        isOnDisk = true;
      } catch {
        // fall back to in-memory latest
      }

      const latestWins =
        isOnDisk ||
        latest.version > bp.version ||
        (latest.version === bp.version &&
          ((latest.visibility === "private" && bp.visibility !== "private") ||
            latest.updatedAt >= bp.updatedAt ||
            latest.telemetry.runs >= bp.telemetry.runs));
      const base = latestWins ? latest : bp;
      const isStaleVersion = latest.version !== bp.version;
      const mergedVisibility = isStaleVersion ? latest.visibility : resolveMonotonicVisibility(latest.visibility, bp.visibility);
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
      // Made private for a team meanwhile, it has another place.
      const fp = this.cacheKeyFor(clean) === key ? there : this.filePathFor(clean.id, clean);
      this.write(fp, clean);
      this.keep(clean, undefined, fp);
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

/** Sites that are called nearly like this one, for somebody who has mistyped it. */
export function sitesLike(site: string, all: Iterable<string>): string[] {
  const nameOf = (domain: string): string => domain.toLowerCase().replace(/^www\./, "").split(".")[0] ?? "";
  const wanted = nameOf(site);
  const differs = (a: string, b: string): number => {
    if (Math.abs(a.length - b.length) > 2) return 99;
    const row = Array.from({ length: a.length + 1 }, (_, i) => i);
    for (let j = 1; j <= b.length; j++) {
      let before = row[0]!;
      row[0] = j;
      for (let i = 1; i <= a.length; i++) {
        const was = row[i]!;
        row[i] = Math.min(row[i]! + 1, row[i - 1]! + 1, before + (a[i - 1] === b[j - 1] ? 0 : 1));
        before = was;
      }
    }
    return row[a.length]!;
  };
  if (!wanted) return [];
  return [...new Set(all)]
    .map((domain) => ({ domain, by: domain.toLowerCase().includes(wanted) ? 0 : wanted.length >= 3 ? differs(wanted, nameOf(domain)) : 99 }))
    .filter(({ by }) => by <= 2)
    .sort((a, b) => a.by - b.by || a.domain.localeCompare(b.domain))
    .slice(0, 10)
    .map(({ domain }) => domain);
}
