import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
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
  createdAt?: string;
}

export interface OrgPolicy {
  orgId: string;
  dailyWriteLimit: number;
  approvalThresholdUsd: number;
  approvalWebhookUrl?: string;
  updatedAt: string;
}

export interface WriteApprovalRecord {
  id: string;
  orgId: string;
  blueprintId: string;
  estimatedUsd: number;
  summary: string;
  params: Record<string, unknown>;
  status: "awaiting_approval" | "approved" | "rejected";
  requestedBy?: string;
  decidedBy?: string;
  createdAt: string;
  decidedAt?: string;
}

export interface CreateApprovalInput {
  orgId: string;
  blueprintId: string;
  estimatedUsd: number;
  summary: string;
  params?: Record<string, unknown>;
  requestedBy?: string;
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
  listAuditLogs(orgId?: string, limit?: number, sinceIso?: string): Promise<AuditLogInput[]>;
  countOrgWritesToday?(orgId: string): Promise<number>;
  recordReputation(entry: ReputationEventInput): Promise<number>;
  getReputationScore(agentId: string): Promise<number>;
  recordDrift(entry: DriftHistoryInput): Promise<void>;
  upsertMaintainer(entry: MaintainerAttributionInput): Promise<void>;
  deletePrivate?(orgId: string, domain: string, intent: string): Promise<boolean>;
  getOrgPolicy?(orgId: string): Promise<OrgPolicy>;
  saveOrgPolicy?(
    orgId: string,
    patch: Partial<Pick<OrgPolicy, "dailyWriteLimit" | "approvalThresholdUsd" | "approvalWebhookUrl">>,
  ): Promise<OrgPolicy>;
  createApproval?(input: CreateApprovalInput): Promise<WriteApprovalRecord>;
  listApprovals?(orgId: string, limit?: number): Promise<WriteApprovalRecord[]>;
  decideApproval?(
    orgId: string,
    approvalId: string,
    decision: "approved" | "rejected",
    decidedBy: string,
  ): Promise<WriteApprovalRecord | null>;
  claimHostedIdempotency?(
    orgId: string,
    blueprintId: string,
    idempotencyKey: string,
  ): Promise<
    | { claimed: true }
    | { claimed: false; status: "in_progress" | "completed"; response?: Record<string, unknown> }
  >;
  completeHostedIdempotency?(
    orgId: string,
    blueprintId: string,
    idempotencyKey: string,
    response: Record<string, unknown>,
  ): Promise<void>;
  releaseHostedIdempotency?(
    orgId: string,
    blueprintId: string,
    idempotencyKey: string,
  ): Promise<void>;
  reserveHostedWriteSlot?(
    orgId: string,
    blueprintId: string,
    dailyLimit: number,
  ): Promise<
    | { allowed: true; slotId: string }
    | { allowed: false; used: number; limit: number }
  >;
  finalizeHostedWriteSlot?(
    slotId: string,
    outcome: "completed" | "uncertain" | "failed_transmitted" | "aborted_before_send",
  ): Promise<void>;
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
      const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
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
    const tmp = `${fp}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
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
    list.unshift({ ...entry, createdAt: entry.createdAt ?? new Date().toISOString() });
    if (list.length > 500) list.length = 500;
    this.writeJsonFile("audit-logs.json", list);
  }

  async listAuditLogs(orgId?: string, limit = 50, sinceIso?: string): Promise<AuditLogInput[]> {
    const list = this.readJsonFile<AuditLogInput[]>("audit-logs.json", []);
    let filtered = orgId ? list.filter((e) => e.orgId === orgId) : list;
    if (sinceIso) {
      const cutoff = Date.parse(sinceIso);
      if (Number.isFinite(cutoff)) {
        filtered = filtered.filter((e) => {
          const ts = e.createdAt ? Date.parse(e.createdAt) : Date.now();
          return Number.isFinite(ts) && ts >= cutoff;
        });
      }
    }
    return filtered.slice(0, limit);
  }

  async countOrgWritesToday(orgId: string): Promise<number> {
    const dayStart = new Date();
    dayStart.setUTCHours(0, 0, 0, 0);
    const logs = await this.listAuditLogs(orgId, 1000, dayStart.toISOString());
    return logs.filter(
      (l) =>
        l.actionKind === "write" &&
        l.ok &&
        (l.mode === "direct" || l.mode === "browser" || l.mode === "healed"),
    ).length;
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

  async deletePrivate(orgId: string, domain: string, intent: string): Promise<boolean> {
    const fp = this.privateFilePath(orgId, domain, intent);
    if (!fs.existsSync(fp)) return false;
    try {
      const bp = this.readPrivate(orgId, domain, intent);
      if (!bp || bp.orgId !== orgId) return false;
      fs.unlinkSync(fp);
      return true;
    } catch {
      return false;
    }
  }

  async getOrgPolicy(orgId: string): Promise<OrgPolicy> {
    const map = this.readJsonFile<Record<string, OrgPolicy>>("org-policies.json", {});
    return (
      map[orgId] ?? {
        orgId,
        dailyWriteLimit: 50,
        approvalThresholdUsd: 0,
        updatedAt: new Date().toISOString(),
      }
    );
  }

  async saveOrgPolicy(
    orgId: string,
    patch: Partial<Pick<OrgPolicy, "dailyWriteLimit" | "approvalThresholdUsd" | "approvalWebhookUrl">>,
  ): Promise<OrgPolicy> {
    const map = this.readJsonFile<Record<string, OrgPolicy>>("org-policies.json", {});
    const prev = await this.getOrgPolicy(orgId);
    const next: OrgPolicy = {
      orgId,
      dailyWriteLimit:
        typeof patch.dailyWriteLimit === "number" && Number.isFinite(patch.dailyWriteLimit)
          ? Math.max(1, Math.min(10_000, Math.round(patch.dailyWriteLimit)))
          : prev.dailyWriteLimit,
      approvalThresholdUsd:
        typeof patch.approvalThresholdUsd === "number" && Number.isFinite(patch.approvalThresholdUsd)
          ? Math.max(0, Math.min(1_000_000, Number(patch.approvalThresholdUsd.toFixed(2))))
          : prev.approvalThresholdUsd,
      approvalWebhookUrl:
        patch.approvalWebhookUrl !== undefined
          ? patch.approvalWebhookUrl.trim() || undefined
          : prev.approvalWebhookUrl,
      updatedAt: new Date().toISOString(),
    };
    map[orgId] = next;
    this.writeJsonFile("org-policies.json", map);
    return next;
  }

  async createApproval(input: CreateApprovalInput): Promise<WriteApprovalRecord> {
    const list = this.readJsonFile<WriteApprovalRecord[]>("write-approvals.json", []);
    const rec: WriteApprovalRecord = {
      id: `apr_${crypto.randomBytes(8).toString("hex")}`,
      orgId: input.orgId,
      blueprintId: input.blueprintId,
      estimatedUsd: Number(input.estimatedUsd || 0),
      summary: input.summary.slice(0, 400),
      params: input.params ?? {},
      status: "awaiting_approval",
      requestedBy: input.requestedBy,
      createdAt: new Date().toISOString(),
    };
    list.unshift(rec);
    if (list.length > 500) list.length = 500;
    this.writeJsonFile("write-approvals.json", list);
    return rec;
  }

  async listApprovals(orgId: string, limit = 50): Promise<WriteApprovalRecord[]> {
    const list = this.readJsonFile<WriteApprovalRecord[]>("write-approvals.json", []);
    return list.filter((a) => a.orgId === orgId).slice(0, limit);
  }

  async decideApproval(
    orgId: string,
    approvalId: string,
    decision: "approved" | "rejected",
    decidedBy: string,
  ): Promise<WriteApprovalRecord | null> {
    const list = this.readJsonFile<WriteApprovalRecord[]>("write-approvals.json", []);
    const idx = list.findIndex(
      (a) => a.id === approvalId && a.orgId === orgId && a.status === "awaiting_approval",
    );
    if (idx < 0) return null;
    const item = list[idx]!;
    item.status = decision;
    item.decidedBy = decidedBy;
    item.decidedAt = new Date().toISOString();
    this.writeJsonFile("write-approvals.json", list);
    return item;
  }

  private readonly hostedIdempotency = new Map<
    string,
    { status: "in_progress" | "completed"; response?: Record<string, unknown> }
  >();

  async claimHostedIdempotency(
    orgId: string,
    blueprintId: string,
    idempotencyKey: string,
  ): Promise<
    | { claimed: true }
    | { claimed: false; status: "in_progress" | "completed"; response?: Record<string, unknown> }
  > {
    const key = `${orgId}::${blueprintId}::${idempotencyKey}`;
    const existing = this.hostedIdempotency.get(key);
    if (existing) {
      return { claimed: false, status: existing.status, response: existing.response };
    }
    this.hostedIdempotency.set(key, { status: "in_progress" });
    return { claimed: true };
  }

  async completeHostedIdempotency(
    orgId: string,
    blueprintId: string,
    idempotencyKey: string,
    response: Record<string, unknown>,
  ): Promise<void> {
    const key = `${orgId}::${blueprintId}::${idempotencyKey}`;
    this.hostedIdempotency.set(key, { status: "completed", response });
  }

  async releaseHostedIdempotency(
    orgId: string,
    blueprintId: string,
    idempotencyKey: string,
  ): Promise<void> {
    const key = `${orgId}::${blueprintId}::${idempotencyKey}`;
    this.hostedIdempotency.delete(key);
  }

  private readonly hostedWriteReservations = new Map<
    string,
    { orgId: string; blueprintId: string; status: string; createdAt: number }
  >();

  async reserveHostedWriteSlot(
    orgId: string,
    blueprintId: string,
    dailyLimit: number,
  ): Promise<{ allowed: true; slotId: string } | { allowed: false; used: number; limit: number }> {
    const dayStart = new Date();
    dayStart.setUTCHours(0, 0, 0, 0);
    const dayStartMs = dayStart.getTime();
    const now = Date.now();
    const staleInProgressCutoff = now - 5 * 60 * 1000;

    let reservedCount = 0;
    for (const r of this.hostedWriteReservations.values()) {
      if (r.orgId !== orgId || r.createdAt < dayStartMs) continue;
      if (
        r.status === "completed" ||
        r.status === "uncertain" ||
        r.status === "failed_transmitted" ||
        (r.status === "in_progress" && r.createdAt >= staleInProgressCutoff)
      ) {
        reservedCount++;
      }
    }
    const legacyAuditLogs = await this.listAuditLogs(orgId, 1000, dayStart.toISOString());
    const legacyCount = legacyAuditLogs.filter(
      (l) =>
        !l.traceId.startsWith("rsv_") &&
        l.actionKind === "write" &&
        l.ok &&
        (l.mode === "direct" || l.mode === "browser" || l.mode === "healed"),
    ).length;

    const used = reservedCount + legacyCount;
    if (used >= dailyLimit) {
      return { allowed: false, used, limit: dailyLimit };
    }
    const slotId = `rsv_${crypto.randomBytes(8).toString("hex")}`;
    this.hostedWriteReservations.set(slotId, {
      orgId,
      blueprintId,
      status: "in_progress",
      createdAt: now,
    });
    return { allowed: true, slotId };
  }

  async finalizeHostedWriteSlot(
    slotId: string,
    outcome: "completed" | "uncertain" | "failed_transmitted" | "aborted_before_send",
  ): Promise<void> {
    if (outcome === "aborted_before_send") {
      this.hostedWriteReservations.delete(slotId);
      return;
    }
    const cur = this.hostedWriteReservations.get(slotId);
    if (cur) {
      cur.status = outcome;
    }
  }

  async close(): Promise<void> {
    // Nothing to close for disk file store
  }
}
