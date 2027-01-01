import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import type { ExtractedItem, ParamsMap } from "./extractor.js";
import { estimateRunSavings } from "../config/local-stats.js";
import {
  parseStrictIsoTimestampMs,
  releaseOwnedLockFile,
  tryReclaimDeadLockFile,
} from "./safety-policy.js";

export interface WriteApprovalContext {
  blueprintId: string;
  domain: string;
  intent: string;
  params: ParamsMap;
  estimatedSpendUsd?: number;
  /** The action moves money but its amount could not be determined. */
  amountUnknown?: boolean;
  idempotencyKey?: string;
}

export interface WriteReservation {
  /** Counts the write. Call right before the request is sent; throws if it cannot be persisted. */
  commit: () => void;
  /** Undoes `commit` when the request was rejected before any packet left. */
  revert: () => void;
  /** Frees the pending slot of a write that was never sent. No-op after `commit`. */
  release: () => void;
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

export type IdempotencyStatus =
  | "RESERVED"
  | "SENT"
  | "CONFIRMED"
  | "REJECTED"
  | "UNCERTAIN";

export interface StoredIdempotentResult {
  key: string;
  recordedAt: string;
  updatedAt?: string;
  expiresAt?: string;
  status?: IdempotencyStatus;
  requestFingerprint?: string;
  blueprintId: string;
  items: ExtractedItem[];
  postActionVerified?: boolean;
  checkoutHandoffUrl?: string;
  error?: string;
}

const CONFIRMED_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000; // 24h
const UNCERTAIN_IDEMPOTENCY_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7d

export function computeWriteRequestFingerprint(input: {
  tenantScope?: string;
  actorScope?: string;
  sessionScope?: string | null;
  projectOverlayScope?: string;
  blueprintId: string;
  blueprintVersion?: number;
  params: Record<string, unknown>;
  method?: string;
  urlTemplate?: string;
  queryParams?: Record<string, string>;
  headers?: Record<string, string>;
  vaultBindings?: Array<{
    vaultRef: string;
    header?: string;
    prefix?: string;
    queryParam?: string;
  }>;
  bodyTemplate?: string;
  preFlight?: unknown;
  tier1Extraction?: {
    responseType?: string;
    itemSelector?: string;
    itemsPath?: string;
    fields?: unknown;
    postActionVerify?: unknown;
  };
  tier2Dom?: {
    steps?: unknown;
    itemSelector?: string;
    fields?: unknown;
  };
}): string {
  const canonicalize = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(canonicalize);
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(v as Record<string, unknown>).sort()) {
        const val = (v as Record<string, unknown>)[k];
        if (val !== undefined) out[k] = canonicalize(val);
      }
      return out;
    }
    return v;
  };
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify({
        tenant: input.tenantScope ?? "local",
        actor: input.actorScope ?? "default",
        ...(input.sessionScope ? { sessionScope: input.sessionScope } : {}),
        projectOverlayScope: input.projectOverlayScope ?? "registry",
        blueprintId: input.blueprintId,
        blueprintVersion: input.blueprintVersion ?? 0,
        method: (input.method ?? "POST").toUpperCase(),
        urlTemplate: input.urlTemplate ?? "",
        queryParams: canonicalize(input.queryParams ?? {}),
        headers: canonicalize(input.headers ?? {}),
        vaultBindings: canonicalize(input.vaultBindings ?? []),
        bodyTemplate: input.bodyTemplate ?? "",
        preFlight: canonicalize(input.preFlight ?? []),
        tier1Extraction: canonicalize(input.tier1Extraction ?? null),
        tier2Dom: canonicalize(input.tier2Dom ?? null),
        params: canonicalize(input.params),
      }),
    )
    .digest("hex");
}

interface PersistedPendingDailyReservation {
  day: string;
  spendUsd: number;
  expiresAt: string;
}

interface PersistedLedgerFile {
  version: 1;
  traces: AuditLedgerEntry[];
  idempotency: Record<string, StoredIdempotentResult>;
  dailyWrites: Record<string, { count: number; spendUsd: number }>;
  pendingDailyReservations?: Record<string, PersistedPendingDailyReservation>;
}

const PENDING_DAILY_RESERVATION_TTL_MS = 15 * 60 * 1000; // 15m crash recovery window

const defaultLedgerPath = (): string => path.join(os.homedir(), ".webrail", "ledger.json");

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
  private pendingDailyReservations = new Map<string, PersistedPendingDailyReservation>();

  constructor(opts?: number | { maxTraces?: number; persistPath?: string | null }) {
    if (typeof opts === "number") {
      this.maxTraces = opts;
      this.persistPath = process.env.WEBRAIL_LEDGER_PATH ?? defaultLedgerPath();
    } else {
      this.maxTraces = opts?.maxTraces ?? 250;
      this.persistPath =
        opts?.persistPath === undefined
          ? (process.env.WEBRAIL_LEDGER_PATH ?? defaultLedgerPath())
          : opts.persistPath;
    }
    this.reloadFromDisk();
  }

  private reloadFromDisk(strict = false): void {
    if (!this.persistPath || !fs.existsSync(this.persistPath)) return;
    const VALID_IDEM_STATUSES = new Set<string>([
      "RESERVED",
      "SENT",
      "CONFIRMED",
      "REJECTED",
      "UNCERTAIN",
    ]);
    try {
      const raw = JSON.parse(
        fs.readFileSync(this.persistPath, "utf-8"),
      ) as Partial<PersistedLedgerFile>;
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new Error("Invalid ledger JSON structure");
      }
      if (raw.version !== 1) {
        throw new Error(`Invalid or missing ledger version "${String(raw.version)}"`);
      }
      // Require ALL core v1 fields to be present with valid structures so partial/stripped ledgers NEVER reset idempotency
      if (!Array.isArray(raw.traces)) {
        throw new Error("Invalid or missing ledger traces array");
      }
      for (let i = 0; i < raw.traces.length; i++) {
        const tr = raw.traces[i];
        if (!tr || typeof tr !== "object" || Array.isArray(tr)) {
          throw new Error(`Invalid ledger trace entry at index ${i}`);
        }
      }
      if (!raw.dailyWrites || typeof raw.dailyWrites !== "object" || Array.isArray(raw.dailyWrites)) {
        throw new Error("Invalid or missing ledger dailyWrites map");
      }
      if (!raw.idempotency || typeof raw.idempotency !== "object" || Array.isArray(raw.idempotency)) {
        throw new Error("Invalid or missing ledger idempotency map");
      }
      const validatedIdem = new Map<string, StoredIdempotentResult>();
      for (const [k, rec] of Object.entries(raw.idempotency)) {
        if (!rec || typeof rec !== "object" || Array.isArray(rec)) {
          throw new Error(`Invalid ledger idempotency record for "${k}"`);
        }
        const typedRec = rec as StoredIdempotentResult;
        if (typeof typedRec.blueprintId !== "string" || typedRec.blueprintId.trim().length === 0) {
          throw new Error(`Invalid ledger idempotency blueprintId for "${k}"`);
        }
        if (!Array.isArray(typedRec.items)) {
          throw new Error(`Invalid ledger idempotency items for "${k}"`);
        }
        const recAtMs = parseStrictIsoTimestampMs(typedRec.recordedAt);
        if (recAtMs === null) {
          throw new Error(`Invalid or missing ledger idempotency recordedAt for "${k}"`);
        }
        let updAtMs: number | null = null;
        if (typedRec.updatedAt !== undefined) {
          updAtMs = parseStrictIsoTimestampMs(typedRec.updatedAt);
          if (updAtMs === null || updAtMs < recAtMs) {
            throw new Error(`Invalid ledger idempotency updatedAt for "${k}"`);
          }
        }
        if (typedRec.expiresAt !== undefined) {
          const expAtMs = parseStrictIsoTimestampMs(typedRec.expiresAt);
          if (
            expAtMs === null ||
            expAtMs < recAtMs ||
            (updAtMs !== null && expAtMs < updAtMs)
          ) {
            throw new Error(`Invalid ledger idempotency expiresAt for "${k}"`);
          }
        }
        if (typedRec.requestFingerprint !== undefined && typeof typedRec.requestFingerprint !== "string") {
          throw new Error(`Invalid ledger idempotency requestFingerprint for "${k}"`);
        }
        // Distinguish explicit pre-v1.1.4 legacy records (no status/fingerprint/updatedAt/expiresAt)
        // from corrupted v1.1.4 records (stripped status or invalid status type like ["SENT"]).
        const isLegacyPreV114Record =
          typedRec.status === undefined &&
          typedRec.requestFingerprint === undefined &&
          typedRec.updatedAt === undefined &&
          typedRec.expiresAt === undefined &&
          typeof typedRec.recordedAt === "string";
        if (isLegacyPreV114Record) {
          // Migrate explicitly to UNCERTAIN (NEVER CONFIRMED!) so upgrading users are not bricked
          // while any reuse of the legacy key still fails closed on missing fingerprint / non-CONFIRMED status.
          validatedIdem.set(k, { ...typedRec, status: "UNCERTAIN" });
          continue;
        }
        if (typeof typedRec.status !== "string" || !VALID_IDEM_STATUSES.has(typedRec.status)) {
          throw new Error(`Invalid or missing ledger idempotency status for "${k}"`);
        }
        validatedIdem.set(k, typedRec);
      }
      const validatedDaily = new Map<string, { count: number; spendUsd: number }>();
      for (const [day, entry] of Object.entries(raw.dailyWrites)) {
        if (
          !entry ||
          typeof entry !== "object" ||
          Array.isArray(entry) ||
          typeof entry.count !== "number" ||
          !Number.isInteger(entry.count) ||
          entry.count < 0 ||
          typeof entry.spendUsd !== "number" ||
          !Number.isFinite(entry.spendUsd) ||
          entry.spendUsd < 0
        ) {
          throw new Error(`Invalid ledger dailyWrites entry for "${day}"`);
        }
        validatedDaily.set(day, { count: entry.count, spendUsd: entry.spendUsd });
      }
      const validatedPending = new Map<string, PersistedPendingDailyReservation>();
      if (raw.pendingDailyReservations !== undefined) {
        if (
          !raw.pendingDailyReservations ||
          typeof raw.pendingDailyReservations !== "object" ||
          Array.isArray(raw.pendingDailyReservations)
        ) {
          throw new Error("Invalid ledger pendingDailyReservations map");
        }
        for (const [rid, entry] of Object.entries(raw.pendingDailyReservations)) {
          if (
            !entry ||
            typeof entry !== "object" ||
            Array.isArray(entry) ||
            typeof entry.day !== "string" ||
            !/^\d{4}-\d{2}-\d{2}$/.test(entry.day) ||
            typeof entry.spendUsd !== "number" ||
            !Number.isFinite(entry.spendUsd) ||
            entry.spendUsd < 0 ||
            parseStrictIsoTimestampMs(entry.expiresAt) === null
          ) {
            throw new Error(`Invalid ledger pendingDailyReservations entry for "${rid}"`);
          }
          validatedPending.set(rid, {
            day: entry.day,
            spendUsd: entry.spendUsd,
            expiresAt: entry.expiresAt,
          });
        }
      }
      // Atomic swap ONLY after full structural validation succeeds
      this.traces = raw.traces.slice(0, this.maxTraces);
      this.idempotencyStore = validatedIdem;
      this.dailyWrites = validatedDaily;
      this.pendingDailyReservations = validatedPending;
    } catch (err) {
      if (strict) {
        throw new Error(
          `LEDGER_PERSIST_FAILED: Corrupted or unreadable idempotency ledger (${err instanceof Error ? err.message : String(err)})`,
        );
      }
      // Non-fatal in read-only trace/summary inspection
    }
  }

  private withFileLock<T>(fn: () => T, failClosed = false, onLockUnavailable?: () => T): T {
    if (!this.persistPath) return fn();
    const lockPath = `${this.persistPath}.lock`;
    const lockToken = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString("hex")}`;
    let acquired = false;
    const deadline = Date.now() + 2000;
    try {
      fs.mkdirSync(path.dirname(this.persistPath), { recursive: true, mode: 0o700 });
    } catch (err) {
      if (failClosed) {
        throw new Error(
          `LEDGER_PERSIST_FAILED: Cannot prepare ledger directory (${err instanceof Error ? err.message : String(err)})`,
        );
      }
      if (onLockUnavailable) return onLockUnavailable();
      throw new Error(
        `LEDGER_LOCK_UNAVAILABLE: Cannot prepare ledger directory (${err instanceof Error ? err.message : String(err)})`,
      );
    }
    while (!acquired) {
      try {
        const fd = fs.openSync(
          lockPath,
          fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
          0o600,
        );
        try {
          fs.writeFileSync(fd, `${lockToken}\n`);
        } finally {
          fs.closeSync(fd);
        }
        acquired = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code !== "EEXIST") {
          if (failClosed) {
            throw new Error(
              `LEDGER_PERSIST_FAILED: Cannot acquire ledger lock (${err instanceof Error ? err.message : String(err)})`,
            );
          }
          if (onLockUnavailable) return onLockUnavailable();
          return undefined as unknown as T;
        }
        if (tryReclaimDeadLockFile(lockPath, 10_000)) {
          continue;
        }
        if (Date.now() >= deadline) {
          if (failClosed) {
            throw new Error("LEDGER_PERSIST_FAILED: Timed out waiting for ledger lock.");
          }
          // NEVER run unlocked disk writes on lock timeout! Skip disk mutation cleanly via fallback.
          if (onLockUnavailable) return onLockUnavailable();
          return undefined as unknown as T;
        }
        try {
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
        } catch {
          // ignore
        }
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

  private saveToDisk(strict = false): void {
    if (!this.persistPath) return;
    try {
      fs.mkdirSync(path.dirname(this.persistPath), { recursive: true, mode: 0o700 });
      const payload: PersistedLedgerFile = {
        version: 1,
        traces: this.traces.slice(0, this.maxTraces),
        idempotency: Object.fromEntries(this.idempotencyStore.entries()),
        dailyWrites: Object.fromEntries(this.dailyWrites.entries()),
        ...(this.pendingDailyReservations.size > 0
          ? {
              pendingDailyReservations: Object.fromEntries(
                this.pendingDailyReservations.entries(),
              ),
            }
          : {}),
      };
      const tmp = `${this.persistPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", {
        encoding: "utf-8",
        mode: 0o600,
      });
      fs.renameSync(tmp, this.persistPath);
    } catch (err) {
      if (strict) {
        throw new Error(
          `LEDGER_PERSIST_FAILED: Failed to persist idempotency ledger (${err instanceof Error ? err.message : String(err)})`,
        );
      }
      // Non-fatal in read-only environments for non-critical trace writes
    }
  }

  private todayKey(): string {
    return new Date().toISOString().slice(0, 10);
  }

  private pruneExpiredIdempotency(): void {
    const now = Date.now();
    for (const [k, rec] of Array.from(this.idempotencyStore.entries())) {
      const expMs = parseStrictIsoTimestampMs(rec.expiresAt);
      if (expMs !== null && expMs <= now) {
        this.idempotencyStore.delete(k);
      }
    }
  }

  private pruneExpiredPendingReservations(): void {
    const now = Date.now();
    for (const [rid, rec] of Array.from(this.pendingDailyReservations.entries())) {
      const expMs = parseStrictIsoTimestampMs(rec.expiresAt);
      if (expMs !== null && expMs <= now) {
        this.pendingDailyReservations.delete(rid);
      }
    }
  }

  checkIdempotency(key?: string, blueprintId?: string): StoredIdempotentResult | undefined {
    if (!key) return undefined;
    this.reloadFromDisk();
    this.pruneExpiredIdempotency();
    if (blueprintId) {
      const scoped = this.idempotencyStore.get(`${blueprintId}::${key}`);
      if (scoped) return scoped;
    }
    const legacy = this.idempotencyStore.get(key);
    if (legacy && (!blueprintId || legacy.blueprintId === blueprintId)) {
      return legacy;
    }
    return undefined;
  }

  /**
   * Atomically inspects/reserves a composite idempotency key before remote transmission:
   * - Same key + DIFFERENT request fingerprint -> `conflict` (IDEMPOTENCY_CONFLICT)
   * - Same key + CONFIRMED -> `replay` (returns cached write confirmation)
   * - Same key + RESERVED/SENT/UNCERTAIN -> `blocked_uncertain` (NEVER re-sends over the wire!)
   * - New key (or previously REJECTED before transmission) -> `proceed` and persists `RESERVED`
   */
  reserveIdempotency(opts: {
    key: string;
    blueprintId: string;
    requestFingerprint: string;
  }):
    | { action: "proceed"; storageKey: string }
    | { action: "replay"; record: StoredIdempotentResult }
    | { action: "conflict"; record: StoredIdempotentResult }
    | { action: "blocked_uncertain"; record: StoredIdempotentResult } {
    return this.withFileLock(() => {
      this.reloadFromDisk(true);
      this.pruneExpiredIdempotency();
      const storageKey = `${opts.blueprintId}::${opts.key}`;
      const existing =
        this.idempotencyStore.get(storageKey) ??
        (() => {
          const legacy = this.idempotencyStore.get(opts.key);
          return legacy && legacy.blueprintId === opts.blueprintId ? legacy : undefined;
        })();

      if (existing) {
        // Fail closed when existing record has no fingerprint (legacy) or mismatches caller's fingerprint
        if (
          !existing.requestFingerprint ||
          existing.requestFingerprint !== opts.requestFingerprint
        ) {
          return { action: "conflict", record: existing };
        }
        // NEVER default missing status to CONFIRMED: treat anything other than explicit CONFIRMED/REJECTED as UNCERTAIN
        const status = typeof existing.status === "string" ? existing.status : "UNCERTAIN";
        if (status === "CONFIRMED") {
          return { action: "replay", record: existing };
        }
        if (status !== "REJECTED") {
          // Fail closed for SENT, UNCERTAIN, RESERVED, missing, and ANY unrecognized status
          return { action: "blocked_uncertain", record: existing };
        }
      }

      const now = Date.now();
      this.idempotencyStore.set(storageKey, {
        key: opts.key,
        recordedAt: new Date(now).toISOString(),
        updatedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + UNCERTAIN_IDEMPOTENCY_TTL_MS).toISOString(),
        status: "RESERVED",
        requestFingerprint: opts.requestFingerprint,
        blueprintId: opts.blueprintId,
        items: [],
      });
      try {
        this.saveToDisk(true);
      } catch (err) {
        this.idempotencyStore.delete(storageKey);
        throw err;
      }
      return { action: "proceed", storageKey };
    }, true);
  }

  markIdempotencySent(storageKey: string): void {
    this.withFileLock(() => {
      this.reloadFromDisk(true);
      const existing = this.idempotencyStore.get(storageKey);
      if (!existing) return;
      const now = Date.now();
      this.idempotencyStore.set(storageKey, {
        ...existing,
        status: "SENT",
        updatedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + UNCERTAIN_IDEMPOTENCY_TTL_MS).toISOString(),
      });
      try {
        this.saveToDisk(true);
      } catch (err) {
        this.idempotencyStore.set(storageKey, existing);
        throw err;
      }
    }, true);
  }

  markIdempotencyUncertain(storageKey: string, error?: string): void {
    this.withFileLock(() => {
      try {
        this.reloadFromDisk(true);
      } catch {
        return;
      }
      const existing = this.idempotencyStore.get(storageKey);
      if (!existing) return;
      const now = Date.now();
      this.idempotencyStore.set(storageKey, {
        ...existing,
        status: "UNCERTAIN",
        updatedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + UNCERTAIN_IDEMPOTENCY_TTL_MS).toISOString(),
        ...(error ? { error: error.slice(0, 300) } : {}),
      });
      this.saveToDisk(false);
    }, false);
  }

  /** What was not certain has shown itself on the site. */
  confirmIdempotency(storageKey: string, items: ExtractedItem[]): void {
    this.withFileLock(() => {
      try {
        this.reloadFromDisk(true);
      } catch {
        return;
      }
      const existing = this.idempotencyStore.get(storageKey);
      if (!existing) return;
      const now = Date.now();
      const { error: _error, ...rest } = existing;
      this.idempotencyStore.set(storageKey, { ...rest, status: "CONFIRMED", updatedAt: new Date(now).toISOString(), expiresAt: new Date(now + CONFIRMED_IDEMPOTENCY_TTL_MS).toISOString(), items: items.slice(0, 20), postActionVerified: true });
      this.saveToDisk(false);
    }, false);
  }

  abortIdempotencyBeforeSend(storageKey: string, strict = false): void {
    this.withFileLock(() => {
      if (strict) {
        this.reloadFromDisk(true);
      } else {
        try {
          this.reloadFromDisk(true);
        } catch {
          return;
        }
      }
      const existing = this.idempotencyStore.get(storageKey);
      if (!existing) return;
      if (existing.status === "RESERVED") {
        this.idempotencyStore.delete(storageKey);
        if (strict) {
          try {
            this.saveToDisk(true);
          } catch (err) {
            this.idempotencyStore.set(storageKey, existing);
            throw err;
          }
        } else {
          this.saveToDisk(false);
        }
      }
    }, strict);
  }

  /**
   * Reverts a pre-dispatch `SENT` marker strictly when an async SSRF/DNS check rejected
   * step 0 BEFORE any network packet or browser navigation was actually dispatched.
   * Uses strict persistence (`saveToDisk(true)`) so any rollback disk failure is observable as
   * `LEDGER_PERSIST_FAILED` and never silently leaves a stale `SENT` record on disk.
   */
  revertPreDispatchIdempotency(storageKey: string): void {
    this.withFileLock(() => {
      this.reloadFromDisk(true);
      const existing = this.idempotencyStore.get(storageKey);
      if (!existing) return;
      if (existing.status === "RESERVED" || existing.status === "SENT") {
        this.idempotencyStore.delete(storageKey);
        try {
          this.saveToDisk(true);
        } catch (err) {
          // Restore in-memory entry to match on-disk state and surface failure loudly
          this.idempotencyStore.set(storageKey, existing);
          throw err;
        }
      }
    }, true);
  }

  recordIdempotency(
    key: string,
    blueprintId: string,
    items: ExtractedItem[],
    postActionVerified?: boolean,
    checkoutHandoffUrl?: string,
    requestFingerprint?: string,
  ): void {
    this.withFileLock(() => {
      try {
        this.reloadFromDisk(true);
      } catch {
        return;
      }
      this.pruneExpiredIdempotency();
      const now = Date.now();
      const storageKey = `${blueprintId}::${key}`;
      const minimalItems = items.slice(0, 20);
      this.idempotencyStore.set(storageKey, {
        key,
        recordedAt: new Date(now).toISOString(),
        updatedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + CONFIRMED_IDEMPOTENCY_TTL_MS).toISOString(),
        status: "CONFIRMED",
        requestFingerprint,
        blueprintId,
        items: minimalItems,
        postActionVerified,
        checkoutHandoffUrl,
      });
      this.saveToDisk(false);
    }, false);
  }

  async evaluateWritePolicy(
    ctx: WriteApprovalContext,
    policy?: WritePolicyConfig,
  ): Promise<{
    allowed: boolean;
    reason?: string;
    code?: string;
    releaseReservation?: () => void;
    /** Present whenever the write is allowed. */
    reservation?: WriteReservation;
    explicitlyApproved?: boolean;
  }> {
    // Strictly validate persisted ledger BEFORE evaluating policy: EVEN when policy & idempotencyKey are both omitted
    if (!policy) {
      try {
        this.reloadFromDisk(true);
      } catch (err) {
        return {
          allowed: false,
          code: "LEDGER_PERSIST_FAILED",
          reason: err instanceof Error ? err.message : String(err),
        };
      }
      return { allowed: true, reservation: this.createReservation(null, ctx.estimatedSpendUsd) };
    }

    const hasSpendRule =
      policy.maxAmountUsdPerDay !== undefined || policy.approvalThresholdUsd !== undefined;
    if (
      hasSpendRule &&
      ctx.estimatedSpendUsd !== undefined &&
      !Number.isFinite(ctx.estimatedSpendUsd)
    ) {
      return {
        allowed: false,
        code: "POLICY_INVALID_AMOUNT",
        reason:
          "The write amount could not be read as a number, so the spend limit cannot be checked.",
      };
    }
    const amountUnknown = hasSpendRule && ctx.amountUnknown === true;
    if (amountUnknown && !policy.onApprovalRequired) {
      return {
        allowed: false,
        code: "POLICY_AMOUNT_UNKNOWN",
        reason:
          "This write moves money but no amount was found, so the spend limit cannot be checked. Pass estimatedSpendUsd.",
      };
    }

    const day = this.todayKey();
    const spend = ctx.estimatedSpendUsd ?? 0;
    let reservationId: string | null = null;
    try {
      const gate = this.withFileLock<{
        allowed: boolean;
        code?: string;
        reason?: string;
        reservationId?: string;
      }>(
        () => {
          this.reloadFromDisk(true);
          this.pruneExpiredPendingReservations();
          const current = this.dailyWrites.get(day) ?? { count: 0, spendUsd: 0 };
          let pendingCount = 0;
          let pendingSpend = 0;
          for (const rec of this.pendingDailyReservations.values()) {
            if (rec.day === day) {
              pendingCount += 1;
              pendingSpend += rec.spendUsd;
            }
          }
          const effectiveCount = current.count + pendingCount;
          const effectiveSpend = current.spendUsd + pendingSpend;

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

          const rid = `prsv_${crypto.randomBytes(8).toString("hex")}`;
          this.pendingDailyReservations.set(rid, {
            day,
            spendUsd: Number(spend.toFixed(4)),
            expiresAt: new Date(Date.now() + PENDING_DAILY_RESERVATION_TTL_MS).toISOString(),
          });
          this.saveToDisk(true);
          return { allowed: true, reservationId: rid };
        },
        true,
      );
      if (!gate.allowed) {
        return { allowed: false, code: gate.code, reason: gate.reason };
      }
      reservationId = gate.reservationId ?? null;
    } catch (err) {
      return {
        allowed: false,
        code: "LEDGER_PERSIST_FAILED",
        reason: err instanceof Error ? err.message : String(err),
      };
    }

    const reservation = this.createReservation(reservationId, spend);
    const releaseReservation = reservation.release;

    let explicitlyApproved = false;
    if (
      amountUnknown ||
      (policy.approvalThresholdUsd !== undefined && spend >= policy.approvalThresholdUsd)
    ) {
      if (!policy.onApprovalRequired) {
        releaseReservation();
        return {
          allowed: false,
          code: "POLICY_APPROVAL_REQUIRED",
          reason: `Write amount $${spend.toFixed(2)} requires human approval callback (threshold $${(policy.approvalThresholdUsd ?? 0).toFixed(2)}).`,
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
      // Revalidate pending reservation AFTER async approval returns so a long approval wait (>= 15m TTL
      // or UTC midnight rollover) can NEVER bypass daily write/spend limits after expiry!
      if (reservationId) {
        const activeRid = reservationId;
        try {
          const recheck = this.withFileLock<{ allowed: boolean; code?: string; reason?: string }>(
            () => {
              this.reloadFromDisk(true);
              this.pruneExpiredPendingReservations();
              const postDay = this.todayKey();
              const existingPending = this.pendingDailyReservations.get(activeRid);
              if (existingPending && existingPending.day === postDay) {
                existingPending.expiresAt = new Date(
                  Date.now() + PENDING_DAILY_RESERVATION_TTL_MS,
                ).toISOString();
                this.pendingDailyReservations.set(activeRid, existingPending);
                this.saveToDisk(true);
                return { allowed: true };
              }
              if (existingPending) {
                this.pendingDailyReservations.delete(activeRid);
              }
              const cur = this.dailyWrites.get(postDay) ?? { count: 0, spendUsd: 0 };
              let pCount = 0;
              let pSpend = 0;
              for (const rec of this.pendingDailyReservations.values()) {
                if (rec.day === postDay) {
                  pCount += 1;
                  pSpend += rec.spendUsd;
                }
              }
              const effCount = cur.count + pCount;
              const effSpend = cur.spendUsd + pSpend;
              if (policy.maxWritesPerDay !== undefined && effCount >= policy.maxWritesPerDay) {
                return {
                  allowed: false,
                  code: "POLICY_DAILY_WRITE_LIMIT",
                  reason: `Daily write limit reached while awaiting approval (${effCount}/${policy.maxWritesPerDay}).`,
                };
              }
              if (
                policy.maxAmountUsdPerDay !== undefined &&
                effSpend + spend > policy.maxAmountUsdPerDay
              ) {
                return {
                  allowed: false,
                  code: "POLICY_DAILY_SPEND_LIMIT",
                  reason: `Daily spend limit exceeded while awaiting approval ($${(effSpend + spend).toFixed(2)} > $${policy.maxAmountUsdPerDay.toFixed(2)}).`,
                };
              }
              this.pendingDailyReservations.set(activeRid, {
                day: postDay,
                spendUsd: Number(spend.toFixed(4)),
                expiresAt: new Date(Date.now() + PENDING_DAILY_RESERVATION_TTL_MS).toISOString(),
              });
              this.saveToDisk(true);
              return { allowed: true };
            },
            true,
          );
          if (!recheck.allowed) {
            releaseReservation();
            return { allowed: false, code: recheck.code, reason: recheck.reason };
          }
        } catch (err) {
          releaseReservation();
          return {
            allowed: false,
            code: "LEDGER_PERSIST_FAILED",
            reason: err instanceof Error ? err.message : String(err),
          };
        }
      }
      explicitlyApproved = true;
    }

    return { allowed: true, releaseReservation, reservation, explicitlyApproved };
  }

  /**
   * Turns a pending slot into a counted write. The count is taken when the request leaves, not when
   * it succeeds: a write that times out may still have happened, so it must use up the daily cap.
   */
  private createReservation(
    reservationId: string | null,
    estimatedSpendUsd: number | undefined,
  ): WriteReservation {
    const spendUsd =
      estimatedSpendUsd !== undefined && Number.isFinite(estimatedSpendUsd) ? estimatedSpendUsd : 0;
    let committedDay: string | null = null;
    let released = false;

    const applyToDay = (day: string, direction: 1 | -1): void => {
      const before = this.dailyWrites.get(day) ?? { count: 0, spendUsd: 0 };
      const pending = reservationId ? this.pendingDailyReservations.get(reservationId) : undefined;
      if (reservationId) this.pendingDailyReservations.delete(reservationId);
      this.dailyWrites.set(day, {
        count: Math.max(0, before.count + direction),
        spendUsd: Math.max(0, Number((before.spendUsd + direction * spendUsd).toFixed(4))),
      });
      try {
        this.saveToDisk(true);
      } catch (err) {
        this.dailyWrites.set(day, before);
        if (reservationId && pending) this.pendingDailyReservations.set(reservationId, pending);
        throw err;
      }
    };

    return {
      commit: () => {
        if (committedDay) return;
        this.withFileLock(() => {
          this.reloadFromDisk(true);
          const day = this.todayKey();
          applyToDay(day, 1);
          committedDay = day;
        }, true);
      },
      revert: () => {
        const day = committedDay;
        if (!day) return;
        this.withFileLock(() => {
          this.reloadFromDisk(true);
          applyToDay(day, -1);
          committedDay = null;
        }, true);
      },
      release: () => {
        if (released || committedDay || !reservationId) return;
        released = true;
        this.withFileLock(
          () => {
            try {
              this.reloadFromDisk(true);
            } catch {
              this.pendingDailyReservations.delete(reservationId);
              return;
            }
            if (this.pendingDailyReservations.delete(reservationId)) this.saveToDisk();
          },
          false,
          () => {
            this.pendingDailyReservations.delete(reservationId);
          },
        );
      },
    };
  }

  recordWriteCommit(estimatedSpendUsd = 0): void {
    // Hold exclusive lock AND strictly reload disk so corrupt ledger files are NEVER overwritten/wiped
    this.withFileLock(
      () => {
        try {
          this.reloadFromDisk(true);
        } catch {
          return;
        }
        const day = this.todayKey();
        const current = this.dailyWrites.get(day) ?? { count: 0, spendUsd: 0 };
        current.count += 1;
        current.spendUsd = Number((current.spendUsd + estimatedSpendUsd).toFixed(4));
        this.dailyWrites.set(day, current);
        this.saveToDisk();
      },
      false,
      () => {
        // Lock busy: skip unlocked disk write so active reservation is never clobbered
      },
    );
  }

  recordTrace(
    entry: Omit<
      AuditLedgerEntry,
      "traceId" | "timestamp" | "estimatedSavedMs" | "estimatedSavedUsd"
    >,
  ): AuditLedgerEntry {
    const est = estimateRunSavings({
      mode: entry.mode === "replay" ? "direct" : entry.mode,
      latencyMs: entry.latencyMs,
      ok: entry.ok,
      vcrReplay: entry.mode === "replay",
    });
    const estimatedSavedMs = est.savedMs;
    const estimatedSavedUsd = est.savedUsd;
    const full: AuditLedgerEntry = {
      ...entry,
      traceId: crypto.randomBytes(6).toString("hex"),
      timestamp: new Date().toISOString(),
      estimatedSavedMs,
      estimatedSavedUsd,
    };
    // Hold exclusive lock AND strictly reload disk so a single read trace NEVER wipes a corrupted ledger file!
    return this.withFileLock(
      () => {
        try {
          this.reloadFromDisk(true);
        } catch {
          return full;
        }
        this.traces.unshift(full);
        if (this.traces.length > this.maxTraces) {
          this.traces.length = this.maxTraces;
        }
        this.saveToDisk();
        return full;
      },
      false,
      () => full,
    );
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
