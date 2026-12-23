import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  getUserConfigPath,
  normalizeRegistryOrigin,
  resolveRuntimeConnection,
  withExclusiveFileLock,
} from "../config/user-config.js";
import { isOfflineMode } from "../engine/safety-policy.js";

/**
 * Reports writes made on this machine to the connected account's audit log, only after the person
 * turned it on with `webrail account report-writes on` (config key `reportWrites`). A report holds the
 * action name, time, result, amount and policy decision. It has no field for parameters, page
 * content, cookies or addresses, and an internal site is reported without its name.
 */
export interface LocalWrite {
  domain: string;
  intent: string;
  mode: "direct" | "browser" | "healed" | "blocked";
  ok: boolean;
  latencyMs: number;
  amountUsd?: number;
  errorCode?: string;
  policyDecision?: string;
}

/** A line of the local queue. `domain` leaves this machine only if the site is public. */
interface QueuedWrite extends LocalWrite {
  id: string;
  at: string;
  registry: string;
  orgId: string;
}

const MAX_QUEUED = 1000;
const BATCH = 100;
const CODE_RE = /^[A-Za-z0-9_]{1,64}$/;

function queuePath(): string {
  return path.join(path.dirname(getUserConfigPath()), "write-reports.jsonl");
}

function readQueue(file: string): QueuedWrite[] {
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, "utf-8")
    .split("\n")
    .flatMap((line) => {
      try {
        return line ? [JSON.parse(line) as QueuedWrite] : [];
      } catch {
        return [];
      }
    });
}

function writeQueue(file: string, entries: QueuedWrite[]): void {
  if (entries.length === 0) {
    fs.rmSync(file, { force: true });
    return;
  }
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, entries.map((e) => JSON.stringify(e)).join("\n") + "\n", { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** The account that agreed to receive reports, or undefined while reporting is off or another server is in use. */
export function writeReportTarget():
  | { registry: string; orgId: string; apiKey: string }
  | undefined {
  const { config, registryUrl, apiKey, autoProvisioned } = resolveRuntimeConnection();
  const agreed = config.reportWrites;
  if (!agreed || !registryUrl || !apiKey || autoProvisioned) return undefined;
  return normalizeRegistryOrigin(registryUrl) === agreed.registry
    ? { registry: agreed.registry, orgId: agreed.orgId, apiKey }
    : undefined;
}

let sending: Promise<void> = Promise.resolve();

/** Queues a report and starts sending it. Never throws and never waits: the write is already done. */
export function reportLocalWrite(write: LocalWrite): void {
  try {
    const target = writeReportTarget();
    if (!target) return;
    const entry: QueuedWrite = {
      id: crypto.randomUUID(),
      at: new Date().toISOString(),
      registry: target.registry,
      orgId: target.orgId,
      domain: write.domain,
      intent: write.intent,
      mode: write.mode,
      ok: write.ok,
      latencyMs: Math.max(0, Math.round(write.latencyMs)),
      ...(write.amountUsd !== undefined && Number.isFinite(write.amountUsd) ? { amountUsd: write.amountUsd } : {}),
      ...(write.errorCode && CODE_RE.test(write.errorCode) ? { errorCode: write.errorCode } : {}),
      ...(write.policyDecision && CODE_RE.test(write.policyDecision)
        ? { policyDecision: write.policyDecision }
        : {}),
    };
    const file = queuePath();
    withExclusiveFileLock(file, () => writeQueue(file, [...readQueue(file), entry].slice(-MAX_QUEUED)));
    sending = sending.then(sendQueued).catch(() => {});
  } catch {
    // The report is lost, not the write.
  }
}

async function toWire(entry: QueuedWrite): Promise<Record<string, unknown>> {
  const { isNameableInTeamLog } = await import("./address-scope.js");
  const site = (await isNameableInTeamLog(entry.domain)) ? entry.domain : "internal-site";
  const { id, at, mode, ok, latencyMs, amountUsd, errorCode, policyDecision } = entry;
  return { id, at, action: `${site}/${entry.intent}`, mode, ok, latencyMs, amountUsd, errorCode, policyDecision };
}

async function sendQueued(): Promise<void> {
  const target = writeReportTarget();
  if (!target || isOfflineMode()) return;
  const file = queuePath();
  const mine = readQueue(file)
    .filter((e) => e.registry === target.registry && e.orgId === target.orgId)
    .slice(0, BATCH);
  if (mine.length === 0) return;
  const res = await fetch(`${target.registry}/v1/account/audit/writes`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-webrail-key": target.apiKey },
    redirect: "error",
    signal: AbortSignal.timeout(4_000),
    body: JSON.stringify({ orgId: target.orgId, writes: await Promise.all(mine.map(toWire)) }),
  });
  await res.arrayBuffer();
  // Kept for the next write when the server is down or too old to know them; dropped when it refuses them.
  if (!res.ok && (res.status === 429 || res.status >= 500 || res.status === 401 || res.status === 404)) return;
  const done = new Set(mine.map((e) => e.id));
  withExclusiveFileLock(file, () => writeQueue(file, readQueue(file).filter((e) => !done.has(e.id))));
}

/** Gives reports that are on their way a moment before a short-lived process ends. */
export async function flushWriteReports(maxWaitMs = 4_500): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([
    sending,
    new Promise<void>((resolve) => {
      timer = setTimeout(resolve, maxWaitMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

/** Reports that could not be sent yet. */
export function countQueuedWriteReports(): number {
  return readQueue(queuePath()).length;
}

/** Turning reporting off also throws away what was not sent. */
export function discardQueuedWriteReports(): void {
  const file = queuePath();
  if (fs.existsSync(file)) withExclusiveFileLock(file, () => writeQueue(file, []));
}
