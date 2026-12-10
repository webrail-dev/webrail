import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import type { ExtractedItem, ParamsMap } from "./extractor.js";

export interface WriteApprovalContext {
  blueprintId: string;
  domain: string;
  intent: string;
  params: ParamsMap;
  estimatedSpendUsd?: number;
  idempotencyKey?: string;
}

export interface WritePolicyConfig {
  maxWritesPerDay?: number;
  maxAmountUsdPerDay?: number;
  approvalThresholdUsd?: number;
  onApprovalRequired?: (ctx: WriteApprovalContext) => Promise<boolean>;
}

export interface AuditLedgerEntry {
  traceId: string;
  timestamp: string;
  blueprintId: string;
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  mode: "direct" | "browser" | "healed" | "replay" | "cache" | "dry_run";
  ok: boolean;
  healed: boolean;
  dryRun?: boolean;
  idempotencyKey?: string;
  postActionVerified?: boolean;
  latencyMs: number;
  estimatedSavedMs: number;
  estimatedSavedUsd: number;
  itemCount: number;
  errorCode?: string;
  error?: string;
  diagnostics?: string[];
}

export interface SavingsSummary {
  totalRuns: number;
  directOrCachedRuns: number;
  writeRuns: number;
  totalLatencyMs: number;
  estimatedSavedMs: number;
  estimatedSavedUsd: number;
}

interface StoredIdempotentResult {
  key: string;
  recordedAt: string;
  blueprintId: string;
  items: ExtractedItem[];
  postActionVerified?: boolean;
  checkoutHandoffUrl?: string;
}

interface PersistedLedgerFile {
  version: 1;
  traces: AuditLedgerEntry[];
  idempotency: Record<string, StoredIdempotentResult>;
  dailyWrites: Record<string, { count: number; spendUsd: number }>;
}

const BASELINE_BROWSER_LLM_MS = 4500;
const BASELINE_BROWSER_LLM_USD = 0.085;
const DEFAULT_LEDGER_PATH = path.join(os.homedir(), ".webrail", "ledger.json");

/**
 * Disk-Persisted Write Policy Guardrails, Idempotency Registry, Savings Receipt tracker,
 * and Time-Travel Replay Debugger trace ledger.
 * Persists atomically across CLI/process restarts so idempotency keys and daily limits hold cross-process.
 */
export class ExecutionLedger {
  private readonly maxTraces: number;
  private readonly persistPath: string | null;
  private traces: AuditLedgerEntry[] = [];
  private idempotencyStore = new Map<string, StoredIdempotentResult>();
  private dailyWrites = new Map<string, { count: number; spendUsd: number }>();
  private pendingWrites = new Map<string, { count: number; spendUsd: number }>();

  constructor(opts?: number | { maxTraces?: number; persistPath?: string | null }) {
    if (typeof opts === "number") {
      this.maxTraces = opts;
      this.persistPath = process.env.WEBRAIL_LEDGER_PATH ?? DEFAULT_LEDGER_PATH;
    } else {
      this.maxTraces = opts?.maxTraces ?? 250;
      this.persistPath =
        opts?.persistPath === undefined
          ? (process.env.WEBRAIL_LEDGER_PATH ?? DEFAULT_LEDGER_PATH)
          : opts.persistPath;
    }
    this.reloadFromDisk();
  }

  private reloadFromDisk(): void {
    if (!this.persistPath || !fs.existsSync(this.persistPath)) return;
    try {
      const raw = JSON.parse(
        fs.readFileSync(this.persistPath, "utf-8"),
      ) as Partial<PersistedLedgerFile>;
      this.traces = Array.isArray(raw.traces) ? raw.traces.slice(0, this.maxTraces) : [];
      this.idempotencyStore = new Map(Object.entries(raw.idempotency ?? {}));
      this.dailyWrites = new Map(Object.entries(raw.dailyWrites ?? {}));
    } catch {
      // Ignore corrupt file rather than crashing execution
    }
  }

  private saveToDisk(): void {
    if (!this.persistPath) return;
    try {
      fs.mkdirSync(path.dirname(this.persistPath), { recursive: true, mode: 0o700 });
      const payload: PersistedLedgerFile = {
        version: 1,
        traces: this.traces.slice(0, this.maxTraces),
        idempotency: Object.fromEntries(this.idempotencyStore.entries()),
        dailyWrites: Object.fromEntries(this.dailyWrites.entries()),
      };
      const tmp = `${this.persistPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", {
        encoding: "utf-8",
        mode: 0o600,
      });
      fs.renameSync(tmp, this.persistPath);
    } catch {
      // Non-fatal in read-only environments
    }
  }

  private todayKey(): string {
    return new Date().toISOString().slice(0, 10);
  }

  checkIdempotency(key?: string): StoredIdempotentResult | undefined {
    if (!key) return undefined;
    this.reloadFromDisk();
    return this.idempotencyStore.get(key);
  }

  recordIdempotency(
    key: string,
    blueprintId: string,
    items: ExtractedItem[],
    postActionVerified?: boolean,
    checkoutHandoffUrl?: string,
  ): void {
    this.reloadFromDisk();
    this.idempotencyStore.set(key, {
      key,
      recordedAt: new Date().toISOString(),
      blueprintId,
      items,
      postActionVerified,
      checkoutHandoffUrl,
    });
    this.saveToDisk();
  }

  async evaluateWritePolicy(
    ctx: WriteApprovalContext,
    policy?: WritePolicyConfig,
  ): Promise<{
    allowed: boolean;
    reason?: string;
    code?: string;
    releaseReservation?: () => void;
  }> {
    if (!policy) return { allowed: true };
    this.reloadFromDisk();
    const day = this.todayKey();
    const current = this.dailyWrites.get(day) ?? { count: 0, spendUsd: 0 };
    const pending = this.pendingWrites.get(day) ?? { count: 0, spendUsd: 0 };
    const spend = ctx.estimatedSpendUsd ?? 0;
    const effectiveCount = current.count + pending.count;
    const effectiveSpend = current.spendUsd + pending.spendUsd;

    if (
      policy.maxWritesPerDay !== undefined &&
      effectiveCount >= policy.maxWritesPerDay
    ) {
      return {
        allowed: false,
        code: "POLICY_DAILY_WRITE_LIMIT",
        reason: `Daily write limit reached (${effectiveCount}/${policy.maxWritesPerDay}).`,
      };
    }

    if (
      policy.maxAmountUsdPerDay !== undefined &&
      effectiveSpend + spend > policy.maxAmountUsdPerDay
    ) {
      return {
        allowed: false,
        code: "POLICY_DAILY_SPEND_LIMIT",
        reason: `Daily spend limit exceeded ($${(effectiveSpend + spend).toFixed(2)} > $${policy.maxAmountUsdPerDay.toFixed(2)}).`,
      };
    }

    pending.count += 1;
    pending.spendUsd = Number((pending.spendUsd + spend).toFixed(4));
    this.pendingWrites.set(day, pending);
    let released = false;
    const releaseReservation = () => {
      if (released) return;
      released = true;
      const cur = this.pendingWrites.get(day);
      if (!cur) return;
      cur.count = Math.max(0, cur.count - 1);
      cur.spendUsd = Number(Math.max(0, cur.spendUsd - spend).toFixed(4));
      if (cur.count === 0 && cur.spendUsd === 0) this.pendingWrites.delete(day);
    };

    if (
      policy.approvalThresholdUsd !== undefined &&
      spend >= policy.approvalThresholdUsd
    ) {
      if (!policy.onApprovalRequired) {
        releaseReservation();
        return {
          allowed: false,
          code: "POLICY_APPROVAL_REQUIRED",
          reason: `Write amount $${spend.toFixed(2)} requires human approval callback (threshold $${policy.approvalThresholdUsd.toFixed(2)}).`,
        };
      }
      let approved = false;
      try {
        approved = await policy.onApprovalRequired(ctx);
      } catch (err) {
        releaseReservation();
        throw err;
      }
      if (!approved) {
        releaseReservation();
        return {
          allowed: false,
          code: "POLICY_APPROVAL_DENIED",
          reason: "Write action was rejected by approval policy callback.",
        };
      }
    }

    return { allowed: true, releaseReservation };
  }

  recordWriteCommit(estimatedSpendUsd = 0): void {
    this.reloadFromDisk();
    const day = this.todayKey();
    const current = this.dailyWrites.get(day) ?? { count: 0, spendUsd: 0 };
    current.count += 1;
    current.spendUsd = Number((current.spendUsd + estimatedSpendUsd).toFixed(4));
    this.dailyWrites.set(day, current);
    this.saveToDisk();
  }

  recordTrace(
    entry: Omit<
      AuditLedgerEntry,
      "traceId" | "timestamp" | "estimatedSavedMs" | "estimatedSavedUsd"
    >,
  ): AuditLedgerEntry {
    this.reloadFromDisk();
    const isFast =
      entry.ok &&
      (entry.mode === "direct" ||
        entry.mode === "cache" ||
        entry.mode === "replay");
    const estimatedSavedMs = isFast
      ? Math.max(0, BASELINE_BROWSER_LLM_MS - entry.latencyMs)
      : 0;
    const estimatedSavedUsd = isFast
      ? Number((BASELINE_BROWSER_LLM_USD - 0.0002).toFixed(4))
      : 0;

    const full: AuditLedgerEntry = {
      ...entry,
      traceId: crypto.randomBytes(6).toString("hex"),
      timestamp: new Date().toISOString(),
      estimatedSavedMs,
      estimatedSavedUsd,
    };

    this.traces.unshift(full);
    if (this.traces.length > this.maxTraces) {
      this.traces.length = this.maxTraces;
    }
    this.saveToDisk();
    return full;
  }

  listTraces(limit = 50): AuditLedgerEntry[] {
    this.reloadFromDisk();
    return this.traces.slice(0, limit);
  }

  getSavingsSummary(): SavingsSummary {
    this.reloadFromDisk();
    let directOrCachedRuns = 0;
    let writeRuns = 0;
    let totalLatencyMs = 0;
    let estimatedSavedMs = 0;
    let estimatedSavedUsd = 0;

    for (const t of this.traces) {
      totalLatencyMs += t.latencyMs;
      estimatedSavedMs += t.estimatedSavedMs;
      estimatedSavedUsd += t.estimatedSavedUsd;
      if (t.mode === "direct" || t.mode === "cache" || t.mode === "replay") {
        directOrCachedRuns++;
      }
      if (t.actionKind === "write" && !t.dryRun) {
        writeRuns++;
      }
    }

    return {
      totalRuns: this.traces.length,
      directOrCachedRuns,
      writeRuns,
      totalLatencyMs,
      estimatedSavedMs,
      estimatedSavedUsd: Number(estimatedSavedUsd.toFixed(4)),
    };
  }
}

export const globalExecutionLedger = new ExecutionLedger();
