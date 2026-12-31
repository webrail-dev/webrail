import crypto from "node:crypto";
import { recordLocalExecutionStat } from "../config/local-stats.js";
import type { FrontDoorKind } from "../engine/flight-recorder.js";
import { RuntimeHook } from "../engine/runtime-hook.js";
import { globalExecutionLedger, type ExecutionLedger } from "../engine/write-guard.js";
import { assertZeroPciParams } from "../engine/safety-policy.js";
import { createPolicyUrlChecker, extractSafeSpendUsd, loadActivePolicy } from "../policy/policy-engine.js";
import { reportLocalWrite } from "../registry/write-reports.js";
import { noteSiteUse } from "../sites/site-log.js";
import type { CodeParams, CodeRun, RunCodeOptions, SavedCode } from "./saved-code.js";

/** What a person or their company has laid down for actions counts for a function as well, whoever starts it. */
export interface Rules {
  frontDoor?: FrontDoorKind;
  /** The same change with the same key is not sent twice. */
  idempotencyKey?: string;
  onlyReads?: boolean;
  offline?: boolean;
  cwd?: string;
  policyPath?: string;
  /** Whoever calls has asked the rules already. */
  skipPolicy?: boolean;
  skipStats?: boolean;
  ledger?: ExecutionLedger;
}
type Named = Pick<SavedCode, "domain" | "intent" | "changes">;
const idOf = (c: Named): string => `${c.domain}/${c.intent}`;
const printOf = (c: Named, params: CodeParams): string => crypto.createHash("sha256").update(JSON.stringify([idOf(c), Object.entries(params).map(([k, v]) => [k, String(v)]).sort()])).digest("hex");
const nothing = { logs: [], files: [], steps: [], ms: 0, usedBrowser: false };

/** The rules of the project for each address that is asked, also behind a redirect. What needs a key has been looked at before. */
export function addressRules(r: Pick<Rules, "cwd" | "policyPath" | "skipPolicy">): RunCodeOptions["policyCheck"] {
  if (r.skipPolicy) return undefined;
  const loaded = loadActivePolicy({ ...(r.cwd ? { cwd: r.cwd } : {}), ...(r.policyPath ? { policyPath: r.policyPath } : {}) });
  return loaded ? createPolicyUrlChecker(loaded, { idempotencyKey: "asked before" }) : undefined;
}

/** Null when it may run. Otherwise what is answered instead, before anything has left. */
export function stoppedByRules(c: Named, params: CodeParams, r: Rules = {}): (CodeRun & { isRepeat?: true }) | null {
  const no = (errorCode: string, error: string): CodeRun => ({ ok: false, items: [], errorCode, error, ...nothing });
  if (c.changes && r.onlyReads) return no("ONLY_READS", "This action changes something on the site, and the run was to read only. Nothing was done.");
  if (r.offline) return no("OFFLINE_BLOCKED", "OFFLINE_BLOCKED: this runs on the site, and webrail is set to make no network calls.");
  try {
    assertZeroPciParams(params);
  } catch (err) {
    return no("ZERO_PCI_BLOCKED", (err as Error).message);
  }
  const amount = c.changes ? extractSafeSpendUsd(params) : undefined;
  const asked = RuntimeHook.beforeAction({
    frontDoor: r.frontDoor ?? "sdk", domain: c.domain, intent: c.intent, actionKind: c.changes ? "write" : "read", params,
    ...(amount !== undefined ? { estimatedSpendUsd: amount } : {}), ...(r.idempotencyKey ? { idempotencyKey: r.idempotencyKey } : {}),
    humanApproved: false, watchInBrowser: false, autoSubmit: false, ...(r.cwd ? { cwd: r.cwd } : {}), ...(r.policyPath ? { policyPath: r.policyPath } : {}), ...(r.skipPolicy ? { skipPolicy: true } : {}),
  });
  if (!asked.allowed) return no(asked.errorCode ?? "POLICY_DENIED", asked.error ?? "Blocked by webrail.policy.json.");
  if (!c.changes || !r.idempotencyKey) return null;
  const kept = (r.ledger ?? globalExecutionLedger).reserveIdempotency({ key: r.idempotencyKey, blueprintId: idOf(c), requestFingerprint: printOf(c, params) });
  if (kept.action === "proceed") return null;
  if (kept.action === "replay") return { ok: true, items: kept.record.items as Record<string, unknown>[], isRepeat: true, ...nothing };
  if (kept.action === "conflict") return no("IDEMPOTENCY_CONFLICT", `The key "${r.idempotencyKey}" was used for other values. Nothing was sent.`);
  return no("WRITE_OUTCOME_UNCERTAIN", `With the key "${r.idempotencyKey}" this was begun already, and it is not known whether it was done. Look on the site. Nothing was sent now.`);
}

/** After a run: the key is settled, and it is noted where the person or their company wants it noted. */
export function noteRun(c: Named, run: CodeRun, r: Rules = {}): void {
  const sent = (run.sent ?? 0) > 0;
  if (c.changes && r.idempotencyKey) {
    const ledger = r.ledger ?? globalExecutionLedger;
    const key = `${idOf(c)}::${r.idempotencyKey}`;
    if (run.ok) ledger.confirmIdempotency(key, run.items as never);
    else if (sent) ledger.markIdempotencyUncertain(key, run.error);
    else ledger.revertPreDispatchIdempotency(key);
  }
  if (c.changes && (sent || /^POLICY_/.test(run.errorCode ?? ""))) reportLocalWrite({ domain: c.domain, intent: c.intent, mode: run.usedBrowser ? "browser" : "direct", ok: run.ok, latencyMs: run.ms, ...(run.errorCode ? { errorCode: run.errorCode } : {}), policyDecision: "allow" });
  if (!run.ok || r.skipStats) return;
  noteSiteUse({ blueprintId: idOf(c), cwd: r.cwd ?? process.cwd() });
  recordLocalExecutionStat({ domain: c.domain, mode: run.usedBrowser ? "browser" : "direct", latencyMs: run.ms });
}
