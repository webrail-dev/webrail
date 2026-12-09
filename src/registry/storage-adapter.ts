import fs from "node:fs";
import path from "node:path";
import { BlueprintRegistry, normalizeDomain } from "./store.js";
import {
  BlueprintSchema,
  sanitizeBlueprint,
  type Blueprint,
} from "../schema/blueprint.js";

export interface QuorumOutcome {
  promoted: boolean;
  confirmations: number;
  required: number;
  blueprint?: Blueprint;
}

export interface BlueprintQueryFilter {
  domain?: string;
  intent?: string;
  /** Authoritative server-derived caller orgId: returns public + caller's own private blueprints only. */
  orgId?: string;
  visibility?: "public" | "private" | "all";
}

export interface StoredMissSummary {
  domain: string;
  intent: string;
  count: number;
  lastSeenAt: string;
  lastReason: string;
}

export interface AuditLogInput {
  traceId: string;
  orgId?: string;
  blueprintId: string;
  actionKind: "read" | "write";
  mode: string;
  idempotencyKey?: string;
  dryRun?: boolean;
  postActionVerified?: boolean;
  ok: boolean;
  latencyMs: number;
  errorCode?: string;
}

export interface ReputationEventInput {
  agentId: string;
  orgId?: string;
  domain?: string;
  delta: number;
  reason: string;
}

export interface DriftHistoryInput {
  blueprintId: string;
  oldVersion: number;
  newVersion: number;
  failureReason: string;
  healedBy?: string;
}

export interface MaintainerAttributionInput {
  blueprintId: string;
  maintainerId: string;
  verifiedRunsDelta?: number;
  canaryPassRate?: number;
}

export interface BlueprintStorageAdapter {
  readonly kind: "file" | "postgres";
  get(
    domain: string,
    intent: string,
    orgId?: string,
  ): Promise<Blueprint | undefined>;
  list(filter?: BlueprintQueryFilter): Promise<Blueprint[]>;
  save(bp: Blueprint): Promise<Blueprint>;
  proposeWithQuorum(
    fingerprint: string,
    candidate: Blueprint,
    quorumThreshold: number,
    contributorId?: string,
  ): Promise<QuorumOutcome>;
  /** Records a proposal strictly for human/maintainer review without EVER promoting it automatically. */
  queuePendingProposal?(
    fingerprint: string,
    candidate: Blueprint,
    contributorId?: string,
  ): Promise<void>;
  // Takeoff seed persistence methods (real disk & Postgres storage)
  recordMiss(
    domain: string,
    intent: string,
    reason?: string,
    orgId?: string,
  ): Promise<StoredMissSummary>;
  topMisses(limit?: number): Promise<StoredMissSummary[]>;
  recordAuditLog(entry: AuditLogInput): Promise<void>;
  listAuditLogs(orgId?: string, limit?: number): Promise<AuditLogInput[]>;
  recordReputation(entry: ReputationEventInput): Promise<number>;
  getReputationScore(agentId: string): Promise<number>;
  recordDrift(entry: DriftHistoryInput): Promise<void>;
  upsertMaintainer(entry: MaintainerAttributionInput): Promise<void>;
  close(): Promise<void>;
}

function isVisibleToOrg(bp: Blueprint, orgId?: string): boolean {
  if (bp.visibility === "public") return true;
  return Boolean(orgId && bp.orgId && bp.orgId === orgId);
}

function safeSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._-]/g, "__");
}

/**
 * Disk-persisted file-backed store (survives process restarts for public blueprints,
 * org-isolated Private Vault blueprints, MISS demand radar, audit logs, reputation, drift, and maintainers).
 */
export class FileBlueprintStore implements BlueprintStorageAdapter {
  readonly kind = "file" as const;
  readonly registry: BlueprintRegistry;
  private readonly baseDir: string;
  private readonly privateRoot: string;
  private readonly telemetryRoot: string;
  private readonly pending = new Map<
    string,
    { confirmations: number; contributors: Set<string>; blueprint: Blueprint; firstSeenAt: string }
  >();

  constructor(dirOrRegistry: string | BlueprintRegistry, baseDirOverride?: string) {
    if (typeof dirOrRegistry === "string") {
      this.baseDir = dirOrRegistry;
      this.registry = new BlueprintRegistry(dirOrRegistry);
    } else {
      this.registry = dirOrRegistry;
      this.baseDir = baseDirOverride ?? path.resolve(process.cwd(), ".webrail-store");
    }
    this.privateRoot = path.join(this.baseDir, "_private");
    this.telemetryRoot = path.join(this.baseDir, "_telemetry");
  }

  private privateFilePath(orgId: string, domain: string, intent: string): string {
    const id = `${normalizeDomain(domain)}/${intent}`;
    return path.join(this.privateRoot, safeSegment(orgId), `${safeSegment(id)}.json`);
  }

  private readPrivate(orgId: string, domain: string, intent: string): Blueprint | undefined {
    const fp = this.privateFilePath(orgId, domain, intent);
    if (!fs.existsSync(fp)) return undefined;
    try {
      const raw = JSON.parse(fs.readFileSync(fp, "utf-8"));
      const bp = sanitizeBlueprint(BlueprintSchema.parse(raw));
      return bp.orgId === orgId ? bp : undefined;
    } catch {
      return undefined;
    }
  }

  private listPrivateForOrg(orgId: string): Blueprint[] {
    const orgDir = path.join(this.privateRoot, safeSegment(orgId));
    if (!fs.existsSync(orgDir)) return [];
    const out: Blueprint[] = [];
    for (const file of fs.readdirSync(orgDir)) {
      if (!file.endsWith(".json")) continue;
      try {
        const raw = JSON.parse(fs.readFileSync(path.join(orgDir, file), "utf-8"));
        const bp = sanitizeBlueprint(BlueprintSchema.parse(raw));
        if (bp.orgId === orgId) out.push(bp);
      } catch {
        // skip corrupt entry
      }
    }
    return out;
  }

  async get(
    domain: string,
    intent: string,
    orgId?: string,
  ): Promise<Blueprint | undefined> {
    if (orgId) {
      const priv = this.readPrivate(orgId, domain, intent);
      if (priv) return priv;
    }
    const pub = this.registry.get(domain, intent);
    if (pub && isVisibleToOrg(pub, orgId)) return pub;
    return undefined;
  }

  async list(filter?: BlueprintQueryFilter): Promise<Blueprint[]> {
    const results: Blueprint[] = [];
    const vis = filter?.visibility ?? "all";

    if (vis === "all" || vis === "public") {
      for (const bp of this.registry.list({
        domain: filter?.domain,
        intent: filter?.intent,
      })) {
        if (isVisibleToOrg(bp, filter?.orgId)) {
          results.push(bp);
        }
      }
    }

    if ((vis === "all" || vis === "private") && filter?.orgId) {
      for (const bp of this.listPrivateForOrg(filter.orgId)) {
        if (
          filter.domain &&
          !normalizeDomain(bp.domain).includes(normalizeDomain(filter.domain))
        ) {
          continue;
        }
        if (filter.intent && !bp.intent.includes(filter.intent)) {
          continue;
        }
        results.push(bp);
      }
    }

    return results;
  }

  async save(bp: Blueprint): Promise<Blueprint> {
    if (bp.visibility === "private" && bp.orgId) {
      const norm = normalizeDomain(bp.domain);
      const clean = sanitizeBlueprint({
        ...bp,
        domain: norm,
        id: `${norm}/${bp.intent}`,
        visibility: "private",
        orgId: bp.orgId,
        updatedAt: new Date().toISOString(),
      });
      const fp = this.privateFilePath(bp.orgId, norm, bp.intent);
      fs.mkdirSync(path.dirname(fp), { recursive: true, mode: 0o700 });
      const tmp = `${fp}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(clean, null, 2) + "\n", {
        encoding: "utf-8",
        mode: 0o600,
      });
      fs.renameSync(tmp, fp);
      return clean;
    }
    return this.registry.save(bp);
  }

  async queuePendingProposal(
    fingerprint: string,
    candidate: Blueprint,
    contributorId?: string,
  ): Promise<void> {
    const prev = this.pending.get(fingerprint);
    const contributors = prev?.contributors ?? new Set<string>();
    if (contributorId) contributors.add(contributorId);
    this.pending.set(fingerprint, {
      confirmations: prev ? Math.max(prev.confirmations, contributors.size || 1) : 1,
      contributors,
      blueprint: candidate,
      firstSeenAt: prev?.firstSeenAt ?? new Date().toISOString(),
    });
  }

  async proposeWithQuorum(
    fingerprint: string,
    candidate: Blueprint,
    quorumThreshold: number,
    contributorId?: string,
  ): Promise<QuorumOutcome> {
    const required = Math.max(1, quorumThreshold);
    const existing = this.registry.get(candidate.domain, candidate.intent);
    const prev = this.pending.get(fingerprint);
    const contributors = prev?.contributors ?? new Set<string>();
    let confirmations: number;
    if (contributorId) {
      contributors.add(contributorId);
      confirmations = contributors.size;
    } else {
      confirmations = (prev?.confirmations ?? 0) + 1;
    }

    if (confirmations < required) {
      this.pending.set(fingerprint, {
        confirmations,
        contributors,
        blueprint: candidate,
        firstSeenAt: prev?.firstSeenAt ?? new Date().toISOString(),
      });
      return { promoted: false, confirmations, required };
    }

    this.pending.delete(fingerprint);
    const nextVersion = existing
      ? Math.max(existing.version + 1, candidate.version)
      : candidate.version;

    const saved = this.registry.save({
      ...candidate,
      domain: normalizeDomain(candidate.domain),
      version: nextVersion,
      source: existing ? "healed" : "learned",
    });

    return { promoted: true, confirmations, required, blueprint: saved };
  }

  private readJsonFile<T>(name: string, fallback: T): T {
    const fp = path.join(this.telemetryRoot, name);
    if (!fs.existsSync(fp)) return fallback;
    try {
      return JSON.parse(fs.readFileSync(fp, "utf-8")) as T;
    } catch {
      return fallback;
    }
  }

  private writeJsonFile(name: string, data: unknown): void {
    fs.mkdirSync(this.telemetryRoot, { recursive: true, mode: 0o700 });
    const fp = path.join(this.telemetryRoot, name);
    const tmp = `${fp}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", "utf-8");
    fs.renameSync(tmp, fp);
  }

  async recordMiss(
    domain: string,
    intent: string,
    reason = "blueprint_not_found",
  ): Promise<StoredMissSummary> {
    const norm = normalizeDomain(domain);
    const key = `${norm}/${intent}`;
    const map = this.readJsonFile<Record<string, StoredMissSummary>>("misses.json", {});
    const prev = map[key];
    const next: StoredMissSummary = {
      domain: norm,
      intent,
      count: (prev?.count ?? 0) + 1,
      lastSeenAt: new Date().toISOString(),
      lastReason: reason,
    };
    map[key] = next;
    this.writeJsonFile("misses.json", map);
    return next;
  }

  async topMisses(limit = 20): Promise<StoredMissSummary[]> {
    const map = this.readJsonFile<Record<string, StoredMissSummary>>("misses.json", {});
    return Object.values(map)
      .sort((a, b) => b.count - a.count || b.lastSeenAt.localeCompare(a.lastSeenAt))
      .slice(0, limit);
  }

  async recordAuditLog(entry: AuditLogInput): Promise<void> {
    const list = this.readJsonFile<AuditLogInput[]>("audit-logs.json", []);
    list.unshift(entry);
    if (list.length > 500) list.length = 500;
    this.writeJsonFile("audit-logs.json", list);
  }

  async listAuditLogs(orgId?: string, limit = 50): Promise<AuditLogInput[]> {
    const list = this.readJsonFile<AuditLogInput[]>("audit-logs.json", []);
    const filtered = orgId ? list.filter((e) => e.orgId === orgId) : list;
    return filtered.slice(0, limit);
  }

  async recordReputation(entry: ReputationEventInput): Promise<number> {
    const map = this.readJsonFile<
      Record<string, { score: number; events: ReputationEventInput[] }>
    >("reputation.json", {});
    const curr = map[entry.agentId] ?? { score: 100, events: [] };
    curr.score = Math.max(0, Math.min(100, curr.score + entry.delta));
    curr.events.unshift(entry);
    if (curr.events.length > 100) curr.events.length = 100;
    map[entry.agentId] = curr;
    this.writeJsonFile("reputation.json", map);
    return curr.score;
  }

  async getReputationScore(agentId: string): Promise<number> {
    const map = this.readJsonFile<
      Record<string, { score: number; events: ReputationEventInput[] }>
    >("reputation.json", {});
    return map[agentId]?.score ?? 100;
  }

  async recordDrift(entry: DriftHistoryInput): Promise<void> {
    const list = this.readJsonFile<Array<DriftHistoryInput & { at: string }>>(
      "drift-history.json",
      [],
    );
    list.unshift({ ...entry, at: new Date().toISOString() });
    if (list.length > 500) list.length = 500;
    this.writeJsonFile("drift-history.json", list);
  }

  async upsertMaintainer(entry: MaintainerAttributionInput): Promise<void> {
    const map = this.readJsonFile<
      Record<
        string,
        {
          blueprintId: string;
          maintainerId: string;
          verifiedRuns: number;
          canaryPassRate: number;
          updatedAt: string;
        }
      >
    >("maintainers.json", {});
    const prev = map[entry.blueprintId];
    map[entry.blueprintId] = {
      blueprintId: entry.blueprintId,
      maintainerId: entry.maintainerId,
      verifiedRuns: (prev?.verifiedRuns ?? 0) + (entry.verifiedRunsDelta ?? 0),
      canaryPassRate: entry.canaryPassRate ?? prev?.canaryPassRate ?? 1,
      updatedAt: new Date().toISOString(),
    };
    this.writeJsonFile("maintainers.json", map);
  }

  async close(): Promise<void> {
    // Nothing to close for disk file store
  }
}
