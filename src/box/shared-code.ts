import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveRuntimeConnection } from "../config/user-config.js";
import { hashOf, openFunction, trustedKeys, type PublicKeys, type SharedFunction, type SignedFunction } from "../registry/signed-function.js";
import { normalizeDomain } from "../registry/store.js";
import { siteOf } from "../registry/site-shelf.js";
import type { Blueprint } from "../schema/blueprint.js";
import { runShared } from "./run-shared.js";
import type { CodeParams, CodeRun, RunCodeOptions, SavedCode } from "./saved-code.js";

/**
 * Functions that webrail has written, tried and signed (`signed-function.ts`). They are kept apart from the person's own,
 * which always go first, and with their signature, which is looked at again each time.
 */
const dir = (): string => path.join(os.homedir(), ".webrail", "shared");
const fileOf = (domain: string, name: string): string | null => {
  const d = normalizeDomain(domain).replace(/:\d+$/, "");
  return /^[a-z0-9.-]{1,253}$/.test(d) && /^[a-z][a-z0-9_]{0,39}$/.test(name) ? path.join(dir(), `${d}__${name}.json`) : null;
};
const read = <T>(file: string): T | null => {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as T;
  } catch {
    return null;
  }
};
function write(file: string, what: unknown): void {
  fs.mkdirSync(dir(), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(what), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

interface TakenBack {
  at: number;
  hashes: string[];
}
const backFile = (): string => path.join(dir(), "taken-back.json");
const takenBack = (): TakenBack => {
  const known = read<TakenBack>(backFile());
  return typeof known?.at === "number" && Array.isArray(known.hashes) ? known : { at: 0, hashes: [] };
};
const LIST_IS_FRESH_MS = 3_600_000;
/**
 * What webrail has taken back. The list is the same for everybody, so asking for it tells nobody what is used here. One
 * that does not come is no reason to stop: what is kept was right when it was signed.
 */
export async function askWhatWasTakenBack(waitMs = 1_000): Promise<void> {
  if (Date.now() - takenBack().at < LIST_IS_FRESH_MS) return;
  const { registryUrl, apiKey } = resolveRuntimeConnection();
  if (!registryUrl) return;
  try {
    const res = await fetch(`${registryUrl.replace(/\/$/, "")}/v1/functions/taken-back`, { headers: { accept: "application/json", ...(apiKey ? { "x-webrail-key": apiKey } : {}) }, redirect: "manual", signal: AbortSignal.timeout(waitMs) });
    const said = res.ok ? ((await res.json()) as { hashes?: unknown }) : {};
    if (Array.isArray(said.hashes)) write(backFile(), { at: Date.now(), hashes: said.hashes.filter((h) => typeof h === "string") });
  } catch {
    // The next run asks again.
  }
}

/** Keeps what a server has handed out for this site, or gives null when it is not what it says. An older one never comes back. */
export function keepShared(sent: unknown, site: string, keys: PublicKeys = trustedKeys()): SharedFunction | null {
  const f = openFunction(sent, keys);
  const file = f && siteOf(f.domain) === site ? fileOf(f.domain, f.name) : null;
  if (!f || !file) return null;
  const before = openFunction(read(file), keys);
  if (!before || before.version < f.version) {
    const { signed, signature, key } = sent as SignedFunction;
    write(file, { signed, signature, key });
  }
  return findShared(f.domain, f.name, keys);
}

export function findShared(domain: string, name: string, keys: PublicKeys = trustedKeys()): SharedFunction | null {
  const file = fileOf(domain, name);
  const kept = file && read<SignedFunction>(file);
  const f = kept && openFunction(kept, keys);
  // The file is no proof that what stands in it is for this name.
  return f && fileOf(f.domain, f.name) === file && !takenBack().hashes.includes(hashOf(kept)) ? f : null;
}

export function listShared(domain?: string, keys: PublicKeys = trustedKeys()): SharedFunction[] {
  let names: string[] = [];
  try {
    names = fs.readdirSync(dir());
  } catch {
    return [];
  }
  return names.flatMap((name) => {
    const [, on, what] = /^([a-z0-9.-]+)__([a-z][a-z0-9_]*)\.json$/.exec(name) ?? [];
    const f = on && what && (!domain || normalizeDomain(domain).replace(/:\d+$/, "") === on) ? findShared(on, what, keys) : null;
    return f ? [f] : [];
  });
}

/** The same in the form in which the person's own functions are listed, run and repaired. */
export const asSaved = (f: SharedFunction): SavedCode => ({
  schemaVersion: 1, domain: f.domain, intent: f.name, version: f.version, changes: false,
  inputs: Object.fromEntries(Object.entries(f.inputs).map(([name, { about, optional }]) => [name, { ...(about ? { about } : {}), ...(optional ? { optional } : {}) }])),
  returns: f.returns, code: f.code, needsBrowser: false, signedIn: false, tries: [{ params: f.example, answer: null }], by: "webrail", savedAt: f.checkedAt, history: [],
});

/** An action that the person's own agent has learnt goes before one of webrail with the same name. */
export const isOwn = (bp: Blueprint | null | undefined): boolean => bp?.source === "learned" && bp.catalogTrust === undefined;

/** Under the same limits as when it was tried (`run-shared.ts`), and under the rules of the person. */
export async function runKept(f: SharedFunction, params: CodeParams, { policyCheck, ...opts }: Pick<RunCodeOptions, "policyCheck" | "timeoutMs" | "signal"> = {}): Promise<CodeRun> {
  const mayAsk = (url: string): string | null => {
    try {
      policyCheck?.(url, "read");
      return null;
    } catch (err) {
      return (err as Error).message;
    }
  };
  const { asked: _asked, ...run } = await runShared({ ...asSaved(f), asks: f.asks }, params, { ...opts, mayAsk });
  return { ...run, logs: [], files: [], steps: [], usedBrowser: false };
}
