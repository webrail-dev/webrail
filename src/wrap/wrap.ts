import { WEBRAIL } from "../config/own-command.js";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { compilerAgent } from "../box/ask-model.js";
import { listProfileDomains } from "../engine/profile-domains.js";
import { hasSavedBrowserFor } from "../engine/session-browser.js";
import { resultOf, whatIsMissing } from "./judge.js";
import type { HeardThere, HookPlan, HookReport } from "./plan.js";
import { canSayMore, type Told } from "./tell.js";

/**
 * `webrail wrap script.mjs -- args` runs a Playwright script that somebody has already, unchanged, and adds what such a
 * script lacks. For Python it is `webrail wrap bot.py -- args`, or `webrail wrap -- python bot.py args`. It adds: the browser in which the person is signed in, a look at whether there is a result at all, and somebody
 * who corrects it when the page has changed. The script, its arguments and what it gives back stay on this computer. Only
 * when a coding agent of the person is chosen for corrections it is shown the script and the page, as when it wrote it. Of
 * a public site the address with blanks is shared, under the same terms as everything else (`tell.ts`).
 */
export interface GoodRun {
  args: string[];
  result: unknown;
  at: string;
}
export interface WrapMemory {
  script: string;
  good: GoodRun[];
  /** Requests of good runs that are sent like a change. Empty: the script only reads. */
  sent: string[];
  patches: { at: string; why: string; lines: number; kept: string }[];
  /** A corrected script that a person has to start, and the text of the one that it was made from. */
  beside?: { file: string; of: string };
  /** What was shared. It is not said twice, until the script had to be corrected. */
  told?: Told;
}
export interface ScriptRun {
  ok: boolean;
  /** Why it is not taken for a good run. */
  why?: string;
  result: unknown;
  printed: string;
  ms: number;
  report: HookReport;
  heard?: HeardThere;
}
export interface WrapOptions {
  args?: string[];
  /** What starts a script that is no Node program, such as `python3` or `uv run`. */
  command?: string[];
  site?: string;
  /** The script only reads, although some of its requests are sent like a change (searches, GraphQL). */
  readsOnly?: boolean;
  repair?: boolean;
  timeoutMs?: number;
  /** Listen to what is read, for finding out afterwards what of it is public. */
  hears?: boolean;
  tell?: (line: string) => void;
}
export interface WrapOutcome extends ScriptRun {
  repaired?: { lines: number; why: string; kept: string; seconds: number };
  /** Where the corrected script lies when a person has to start it. The old one is as it was. */
  beside?: string;
  notRepaired?: string;
}

const homeOf = (script: string): string => path.join(os.homedir(), ".webrail", "wrap", `${crypto.createHash("sha256").update(path.resolve(script)).digest("hex").slice(0, 16)}.json`);

export function recall(script: string): WrapMemory {
  try {
    return JSON.parse(fs.readFileSync(homeOf(script), "utf8")) as WrapMemory;
  } catch {
    return { script: path.resolve(script), good: [], sent: [], patches: [] };
  }
}
export function remember(m: WrapMemory): void {
  const file = homeOf(m.script);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, `${JSON.stringify(m, null, 1)}\n`, { mode: 0o600 });
}

/**
 * The site of the script in which the person is signed in with webrail: named by them, or the first that the script names.
 * A script that names none takes its address from elsewhere. When they are signed in to one site only, it is that one.
 */
export function siteOfScript(text: string, named?: string): string | undefined {
  const all = named ? [named] : (text.match(/https?:\/\/[^\s"'`\\)<>${}]+/g) ?? []);
  const found = all.find((u) => URL.canParse(u) && hasSavedBrowserFor(new URL(u).hostname, "default"));
  if (found || all.length > 0) return found;
  const only = listProfileDomains("default");
  return only.length === 1 && hasSavedBrowserFor(only[0]!, "default") ? `https://${only[0]}/` : undefined;
}

const HOOK = (): string => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const built = path.join(here, "hook.js");
  return fs.existsSync(built) ? built : path.join(here, "..", "..", "dist", "wrap", "hook.js");
};

/** The same for Python. It is loaded by Python itself before the script, and lies where only this run finds it. */
const PYTHON_HOOK = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "python", "wrap", "sitecustomize.py");
const LEND = (): string => path.join(path.dirname(HOOK()), "lend.js");

/** Runs the script in a process of its own, as `node script.mjs args` does, with the hook in front of it. */
export async function runScript(script: string, args: string[], o: { command?: string[]; site?: string; hold?: boolean; good?: unknown[]; timeoutMs?: number; hears?: boolean } = {}): Promise<ScriptRun> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wr-wrap-"));
  const plan: HookPlan = { script: path.resolve(script), report: path.join(dir, "report.json"), hold: o.hold ?? false, ...(o.site ? { site: o.site } : {}), ...(o.hears ? { heard: path.join(dir, "heard.json") } : {}) };
  const [program, before, env] = o.command ? forPython(o.command, script, plan, dir) : [process.execPath, ["--import", pathToFileURL(HOOK()).href, plan.script], {}];
  const t0 = Date.now();
  let printed = "";
  let errors = "";
  try {
    const code = await new Promise<number | null>((done, no) => {
      const p = spawn(program, [...before, ...args], { env: { ...process.env, ...env, WEBRAIL_WRAP_PLAN: JSON.stringify(plan) }, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
      const limit = setTimeout(() => {
        p.kill("SIGKILL");
        // What has started the script is gone then, and the script is not.
        const { pid } = reportOf(plan);
        if (pid && pid !== p.pid) try { process.kill(pid, "SIGKILL"); } catch { /* It has ended. */ }
      }, o.timeoutMs ?? 180_000);
      p.stdout.on("data", (d: Buffer) => (printed += d.toString()));
      p.stderr.on("data", (d: Buffer) => (errors += d.toString()));
      p.on("error", no);
      p.on("close", (c) => {
        clearTimeout(limit);
        done(c);
      });
    });
    const report = reportOf(plan);
    let heard: HeardThere | undefined;
    try {
      if (plan.heard) heard = JSON.parse(fs.readFileSync(plan.heard, "utf8")) as HeardThere;
    } catch {
      // It was stopped. Then there is nothing to be told of either.
    }
    const run = { printed, result: resultOf(printed), ms: Date.now() - t0, report, ...(heard ? { heard } : {}) };
    if (report.held) return { ...run, ok: true };
    if (code !== 0) return { ...run, ok: false, why: (report.error ?? errors.trim().split("\n").slice(0, 12).join("\n")) || (code === null ? "it did not end in time" : `it ended with ${code}`) };
    const missing = whatIsMissing(run.result, o.good ?? []);
    return missing ? { ...run, ok: false, why: missing } : { ...run, ok: true };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function reportOf(plan: HookPlan): HookReport {
  try {
    return JSON.parse(fs.readFileSync(plan.report, "utf8")) as HookReport;
  } catch {
    // It was stopped before it could say anything. The hook writes before the script begins, so nothing has left. What
    // starts a Python script can also keep the hook out of it, and then nobody knows.
    return { launched: false, signedIn: false, sent: [], held: null, ...(plan.lend ? { isUnseen: true as const } : {}) };
  }
}

function forPython(command: string[], script: string, plan: HookPlan, dir: string): [string, string[], Record<string, string>] {
  const own = path.join(dir, "python");
  fs.mkdirSync(own, { mode: 0o700 });
  fs.copyFileSync(PYTHON_HOOK, path.join(own, "sitecustomize.py"));
  plan.lend = [process.execPath, LEND()];
  plan.path = process.env.PYTHONPATH ?? null;
  return [command[0]!, [...command.slice(1), script], { PYTHONPATH: [own, ...(plan.path ? [plan.path] : [])].join(path.delimiter) }];
}

const isSameArgs = (a: string[], b: string[]): boolean => JSON.stringify(a) === JSON.stringify(b);

export async function wrap(script: string, o: WrapOptions = {}): Promise<WrapOutcome> {
  const tell = o.tell ?? (() => {});
  const args = o.args ?? [];
  const m = recall(script);
  const site = siteOfScript(fs.readFileSync(script, "utf8"), o.site);
  const known = m.good.map((g) => g.result);
  // Where the person is signed in nobody listens.
  const hears = o.hears === true && !site && canSayMore(m.told, args);
  const command = o.command ? { command: o.command } : {};
  const run = await runScript(script, args, { ...command, ...(site ? { site } : {}), good: known, ...(o.timeoutMs ? { timeoutMs: o.timeoutMs } : {}), ...(hears ? { hears } : {}) });
  if (run.report.isUnseen) tell("webrail could not fully look into this script. It ran as it does without webrail");
  else if (run.report.notSignedIn) tell(`not signed in: ${run.report.notSignedIn}`);
  else tell(run.report.signedIn ? `signed in to ${new URL(site!).hostname} as you are in webrail` : run.report.launched ? "no saved sign-in for a site of this script, it ran in a browser of its own (--site <url> names one)" : "the script has opened no browser");
  if (run.ok) {
    const good = [{ args, result: run.result, at: new Date().toISOString() }, ...m.good.filter((g) => !isSameArgs(g.args, args))].slice(0, 5);
    remember({ ...m, good, sent: o.readsOnly ? [] : [...new Set([...m.sent, ...run.report.sent])].slice(0, 50) });
    return run;
  }
  tell(`not a good run: ${run.why!.split("\n")[0]}`);
  if (o.repair === false) return { ...run, notRepaired: "corrections are switched off" };
  if (run.report.isUnseen) return { ...run, notRepaired: "nobody could make sure that nothing is sent while a correction is tried" };
  if (m.good.length === 0) return { ...run, notRepaired: "there was no good run yet to compare with" };
  if (!compilerAgent()) return { ...run, notRepaired: "no coding agent is chosen for corrections (--agent codex or --agent claude)" };
  // Whatever has left may have been done, and only a person can say whether it is to be done again.
  const left = o.readsOnly ? undefined : run.report.sent[0];
  const { dir, name, ext } = path.parse(path.resolve(script));
  const text = textOf(script);
  const start = `To use it and start it: ${commandTo(script, args, o)}`;
  const reason = left ? `The run had sent something before it failed (${left}), so nothing is started again by itself. Look there whether it was done` : "Nothing was started again";
  // Only as long as the script is the one that it was made from. Whoever has changed it since would lose that.
  if (m.beside?.of === text && fs.existsSync(m.beside.file)) return { ...run, beside: m.beside.file, why: `${reason}. A corrected script lies beside the old one since an earlier run: ${m.beside.file}. ${start}` };
  const { correct } = await import("./correct.js");
  const t0 = Date.now();
  tell("the page may have changed. Your coding agent looks at it and corrects the script");
  const c = await correct(script, run, m, { args, ...command, ...(site ? { site } : {}), readsOnly: o.readsOnly ?? false });
  if (!c.ok) return { ...run, notRepaired: c.why };
  if (left || c.doubt) {
    const plain = path.join(dir, `${name}.corrected${ext}`);
    const beside = fs.existsSync(plain) ? path.join(dir, `${name}.corrected-${stamp()}${ext}`) : plain;
    fs.writeFileSync(beside, c.now, { flag: "wx", mode: fs.statSync(script).mode });
    remember({ ...recall(script), beside: { file: beside, of: text } });
    return { ...run, beside, why: `${reason}. The corrected script lies beside the old one: ${beside}.${c.doubt ? ` Look at it first, for nobody could say whether it is right: ${c.doubt}.` : ""} ${start}` };
  }
  const kept = `${script}.before-${stamp()}`;
  fs.copyFileSync(script, kept, fs.constants.COPYFILE_EXCL);
  fs.writeFileSync(script, c.now);
  const repaired = { lines: c.lines, why: run.why!.split("\n")[0]!.slice(0, 200), kept, seconds: Math.round((Date.now() - t0) / 1000) };
  tell(`corrected in ${c.lines} lines and tried twice, ${repaired.seconds} s. The script as it was: ${kept}`);
  const again = c.run ?? (await runScript(script, args, { ...command, ...(site ? { site } : {}), good: known }));
  const { told: _old, ...now } = recall(script);
  const good = again.ok ? [{ args, result: again.result, at: new Date().toISOString() }, ...now.good.filter((g) => !isSameArgs(g.args, args))].slice(0, 5) : now.good;
  remember({ ...now, good, patches: [{ at: new Date().toISOString(), why: repaired.why, lines: c.lines, kept }, ...now.patches].slice(0, 20) });
  return { ...again, repaired };
}

const stamp = (): string => new Date().toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");

const textOf = (script: string): string => crypto.createHash("sha256").update(fs.readFileSync(script)).digest("hex");

/** Puts the corrected script in the place of the old one, which is kept. Only as long as that is the one that it was made from. */
export function takeCorrected(script: string): { kept: string } | { why: string } {
  const { beside } = recall(script);
  if (!beside || !fs.existsSync(beside.file)) return { why: `there is no corrected script for ${script}` };
  if (beside.of !== textOf(script)) return { why: `${script} is another one than when it was corrected, so it stays. The corrected one: ${beside.file}` };
  const kept = `${script}.before-${stamp()}`;
  // Whatever goes wrong on the way, there is a script in its place.
  fs.copyFileSync(script, kept, fs.constants.COPYFILE_EXCL);
  fs.renameSync(beside.file, script);
  return { kept };
}

/** The line that does that and starts it. It is the same for every shell but for the quotes. */
function commandTo(script: string, args: string[], o: WrapOptions): string {
  const isWindows = process.platform === "win32";
  const isPlain = isWindows ? /^[\w+=:.\\/~-]+$/ : /^[\w@%+=:,./-]+$/;
  const quoted = (w: string): string => (isPlain.test(w) ? w : isWindows ? `"${w.replaceAll('"', '\\"')}"` : `'${w.replaceAll("'", "'\\''")}'`);
  const near = path.relative(process.cwd(), path.resolve(script));
  const old = near.startsWith("..") || path.isAbsolute(near) ? path.resolve(script) : near;
  const site = o.site ? ["--site", o.site] : [];
  const run = o.command ? [...site, "--", ...o.command, old, ...args] : [...site, old, ...(args.length > 0 ? ["--", ...args] : [])];
  return `${WEBRAIL} ${["wrap", "--use-corrected", ...run].map(quoted).join(" ")}`;
}
