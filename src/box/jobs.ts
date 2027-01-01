import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Done, Job } from "./first-job.js";
import type { Helped } from "./help.js";
import type { Why } from "./repair-code.js";
import { siteOf, type CodeParams, type CodeRun, type RunCodeOptions } from "./saved-code.js";
import { spentSoFar } from "./spending.js";

/**
 * A job is done in a process of its own. The agent that asked for it may lose its patience or be gone by the time it is
 * done, and what a person wanted is done all the same. Whoever asks for the same job again gets the answer.
 */
const dir = (): string => path.join(os.homedir(), ".webrail", "jobs");
/** `profile`: which of the person's sign-ins. The same task with another one is another job, and its answer is somebody else's. */
type Name = { domain: string; intent: string; given: CodeParams; profile?: string };
const fileOf = (j: Name): string => path.join(dir(), `${crypto.createHash("sha256").update(JSON.stringify([siteOf(j.domain), j.intent, Object.entries(j.given).sort(), ...(j.profile && j.profile !== "default" ? [j.profile] : [])])).digest("hex").slice(0, 16)}.json`);
/** A job for which there is code, and the code is stuck. */
export interface StuckJob extends Name { stuck: CodeRun; why: Why; cwd?: string; policyPath?: string; timeoutMs?: number }
const pidOf = (file: string): string => file.replace(/\.json$/, ".pid.json");
const resultOf = (file: string): string => file.replace(/\.json$/, ".result.json");
/** Longer than any job lasts. What is older was cut off, by the computer going to sleep for example. */
const CUT_OFF_MS = 45 * 60_000;
const read = <T>(file: string): T | null => { try { return JSON.parse(fs.readFileSync(file, "utf8")) as T; } catch { return null; } };
const age = (file: string): number => { try { return Date.now() - fs.statSync(file).mtimeMs; } catch { return Infinity; } };
const write = (file: string, o: unknown): void => { fs.writeFileSync(`${file}.tmp`, JSON.stringify(o), { mode: 0o600 }); fs.renameSync(`${file}.tmp`, file); };

export type Asked = { file: string; isOther: boolean };
/** The job that is being done for this kind of task: the same one, or one with other values. */
const isThere = (file: string): boolean => {
  const pid = read<{ pid?: number }>(pidOf(file))?.pid;
  // From before the computer was started. The number belongs to another program by now.
  if (age(file) > os.uptime() * 1000) return false;
  try { return pid === undefined || process.kill(pid, 0); } catch (err) { return (err as NodeJS.ErrnoException).code === "EPERM"; }
};
/** Either it is done, or somebody is at it. */
const isGood = (file: string): boolean => age(file) < CUT_OFF_MS && (fs.existsSync(resultOf(file)) || isThere(file));
export function jobFor(j: Name): Asked | null {
  const own = fileOf(j);
  if (isGood(own)) return { file: own, isOther: false };
  const files = fs.existsSync(dir()) ? fs.readdirSync(dir()).filter((f) => /^[0-9a-f]{16}\.json$/.test(f)).map((f) => path.join(dir(), f)) : [];
  const other = files.find((f) => isGood(f) && !fs.existsSync(resultOf(f)) && ((o) => o !== null && siteOf(o.domain) === siteOf(j.domain) && o.intent === j.intent)(read<Name>(f)));
  return other ? { file: other, isOther: true } : null;
}

/** The very same job was begun, and its process is gone without an answer. That is told once, and then it may be asked for again. */
export function takeCutOff(j: Name): boolean {
  const own = fileOf(j);
  if (age(own) >= CUT_OFF_MS || isGood(own)) return false;
  for (const f of [own, pidOf(own)]) fs.rmSync(f, { force: true });
  return true;
}

/** The very same job, while its process is still at it. Its answer stays for whoever has asked first. A process that is gone, after the computer was started anew for example, keeps nobody waiting. */
export function atWork(j: Name): Asked | null {
  const own = fileOf(j);
  return isGood(own) && !fs.existsSync(resultOf(own)) ? { file: own, isOther: true } : null;
}

export function startJob(j: Job | StuckJob): Asked {
  const file = fileOf(j);
  fs.mkdirSync(dir(), { recursive: true, mode: 0o700 });
  for (const f of [resultOf(file), pidOf(file)]) fs.rmSync(f, { force: true });
  write(file, j);
  const child = spawn(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "first-job-main.js"), file], { detached: true, stdio: "ignore", env: process.env, windowsHide: true });
  child.unref();
  write(pidOf(file), { pid: child.pid });
  return { file, isOther: false };
}

/** The answer when it is there within this time. It is handed out once. */
export async function answerOf(a: Asked, maxMs: number): Promise<Done | Helped | null> {
  for (const until = Date.now() + maxMs; ; ) {
    const done = read<Done | Helped>(resultOf(a.file));
    if (done) {
      if (!a.isOther) for (const f of [a.file, resultOf(a.file), pidOf(a.file)]) fs.rmSync(f, { force: true });
      return done;
    }
    if (Date.now() > until) return null;
    await new Promise((ok) => setTimeout(ok, 300));
  }
}

/** The rules that the person has set for this computer count here as well. */
async function rules(j: Partial<StuckJob>): Promise<RunCodeOptions> {
  const { addressRules } = await import("./by-rules.js");
  const policyCheck = addressRules({ cwd: j.cwd ?? process.cwd(), ...(j.policyPath ? { policyPath: j.policyPath } : {}) });
  return { ...(policyCheck ? { policyCheck } : {}), ...(j.profile ? { profile: j.profile } : {}), ...(j.timeoutMs ? { timeoutMs: j.timeoutMs } : {}) };
}

/** What each job took, on this computer only. */
export function noteCost(line: Record<string, unknown>): void {
  fs.appendFileSync(path.join(os.homedir(), ".webrail", "jobs.jsonl"), JSON.stringify({ at: new Date().toISOString(), ...line }) + "\n", { mode: 0o600 });
}

/**
 * In the process of the job: does it, writes the answer, and leaves a note for the person when nobody came for it. What is
 * good for the next jobs only is done when the answer is there already.
 */
export async function doJob(file: string, patienceMs = 90_000): Promise<void> {
  const { closeWarmBrowser, findCode } = await import("./saved-code.js");
  const t0 = Date.now();
  const j = read<Job | StuckJob>(file)!;
  const about = { domain: j.domain, intent: j.intent };
  const opts = await rules(j);
  let end: { ok: boolean; items: Record<string, unknown>[]; why?: string };
  let afterwards: (() => Promise<void>) | undefined;
  if ("stuck" in j) {
    const { helpWith } = await import("./help.js");
    const saved = findCode(j.domain, j.intent);
    const r = saved
      ? await helpWith(saved, j.given, j.stuck, j.why, opts).catch((err: Error) => ({ run: j.stuck, repair: { repaired: false, why: err.message }, afterwards: undefined }))
      : { run: j.stuck, repair: { repaired: false, why: "it is no longer saved" }, afterwards: undefined };
    write(resultOf(file), { run: r.run, repair: r.repair } satisfies Helped);
    const waited = Date.now() - t0;
    end = { ok: r.run.ok, items: r.run.items, ...(r.run.ok ? {} : { why: r.run.error ?? "" }) };
    afterwards = async () => {
      await r.afterwards?.();
      noteCost({ kind: "stuck", ...about, ok: r.run.ok, ms: waited, allMs: Date.now() - t0, sent: r.run.sent ?? 0, tokens: spentSoFar(), repair: r.repair, stuck: { why: j.why, error: j.stuck.error?.slice(0, 600) } });
    };
  } else {
    const { doFirstJob } = await import("./first-job.js");
    const r = await doFirstJob(j, opts).catch((err: Error): Done => ({ ok: false, items: [], why: err.message, sent: 0, rounds: 0, ms: 0, tokens: { input: 0, cached: 0, output: 0 } }));
    write(resultOf(file), r);
    end = r;
    noteCost({ kind: "first", ...about, ok: r.ok, ms: r.ms, rounds: r.rounds, sent: r.sent, tokens: r.tokens, ...(r.why ? { why: r.why.slice(0, 600) } : {}) });
  }
  const isFetched = async (): Promise<boolean> => {
    for (const until = Date.now() + patienceMs; Date.now() < until && fs.existsSync(file); ) await new Promise((ok) => setTimeout(ok, 500));
    return !fs.existsSync(file);
  };
  const [wasFetched] = await Promise.all([isFetched(), afterwards?.()]);
  await closeWarmBrowser();
  if (wasFetched) return;
  const { updateSiteLog } = await import("../sites/site-log.js");
  const what = `${j.domain}/${j.intent} with ${JSON.stringify(j.given)}`;
  updateSiteLog((log) => void (log.news ??= []).push(end.ok ? `${what} was done after its agent had left: ${JSON.stringify(end.items.slice(0, 3))}. Tell the user.` : `${what} could not be done: ${end.why}. Tell the user.`));
}
