import { WEBRAIL } from "../config/own-command.js";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { compilerAgent } from "../box/ask-model.js";
import { isWriterThere } from "../box/who-writes.js";
import { inOneJob, known as ourPlan, lentForRepair, type Became } from "../box/ask-ours.js";
import { signInNow, type SignInNow } from "../box/sign-in-again.js";
import { isInUse, isOpenFor } from "../engine/cdp-fallback.js";
import { listProfileDomains } from "../engine/profile-domains.js";
import { isSameSiteHost } from "../engine/public-suffix.js";
import { hasSavedBrowserFor } from "../engine/session-browser.js";
import { resultOf, whatIsMissing } from "./judge.js";
import type { HeardThere, HookPlan, HookReport } from "./plan.js";
import { inUseAt, signedOutOf, signInBefore } from "./signed-in.js";
import { canSayMore, type Told } from "./tell.js";

/**
 * `webrail wrap script.mjs -- args` runs a Playwright script that somebody has already, unchanged, and adds what such a
 * script lacks. For Python it is `webrail wrap bot.py -- args`, or `webrail wrap -- python bot.py args`. It adds: the browser in which the person is signed in, a look at whether there is a result at all, and somebody
 * who corrects it when the page has changed: a coding agent of the person, or webrail's own AI (see box/ask-ours.ts). That
 * one is shown the script and the page, as when it wrote it. The arguments and what the script gives back stay here. Of
 * a public site the address with blanks is shared, under the same terms as everything else (`tell.ts`).
 */
export interface GoodRun {
  args: string[];
  result: unknown;
  at: string;
  ms?: number;
}
export interface WrapMemory {
  script: string;
  good: GoodRun[];
  /** Requests of good runs that are sent like a change. Empty: the script only reads. */
  sent: string[];
  patches: { at: string; why: string; lines: number; kept: string }[];
  /** A corrected script that a person has to start, and the text of the one that it was made from. */
  beside?: { file: string; of: string };
  /** The words with which good runs have found their way on the pages. Nothing else of the script is a matter of the page. */
  places?: string[];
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
  /** How long to wait for a sign-in that another window or script has open. */
  waitsMs?: number;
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

const namedIn = (text: string): string[] => text.match(/https?:\/\/[^\s"'`\\)<>${}]+/g) ?? [];
const isSignedInAt = (at: string): boolean => URL.canParse(at) && hasSavedBrowserFor(new URL(at).hostname, "default");
/** A script can work at two sites, and its browser is signed in at both. So both are looked after. */
const othersOfScript = (text: string, site: string): string[] => [...new Map(namedIn(text).filter(isSignedInAt).map((at) => [new URL(at).hostname, at])).values()].filter((at) => !isSameSiteHost(new URL(at).hostname, new URL(site).hostname));

/**
 * The site of the script in which the person is signed in with webrail: named by them, or the first that the script names.
 * A script that names none takes its address from elsewhere. When they are signed in to one site only, it is that one.
 */
export function siteOfScript(text: string, named?: string): string | undefined {
  const all = named ? [named] : namedIn(text);
  const found = all.find(isSignedInAt);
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
export async function runScript(script: string, args: string[], o: { command?: string[]; site?: string; also?: string[]; hold?: boolean; good?: unknown[]; timeoutMs?: number; waitsMs?: number; hears?: boolean } = {}): Promise<ScriptRun> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wr-wrap-"));
  const inUse = o.site ? inUseAt(o.site) : undefined;
  const plan: HookPlan = { script: path.resolve(script), report: path.join(dir, "report.json"), hold: o.hold ?? false, waitsMs: o.waitsMs ?? WAITS_MS, ...(o.site ? { site: o.site } : {}), ...(inUse ? { inUse } : {}), ...(o.also?.length ? { also: o.also } : {}), ...(o.hears ? { heard: path.join(dir, "heard.json") } : {}) };
  const [program, before, env] = o.command ? forPython(o.command, script, plan, dir) : [process.execPath, ["--import", pathToFileURL(HOOK()).href, plan.script], {}];
  const t0 = Date.now();
  let printed = "";
  let errors = "";
  try {
    const code = await new Promise<number | null>((done, no) => {
      const p = spawn(program, [...before, ...args], { env: { ...process.env, ...env, WEBRAIL_WRAP_PLAN: JSON.stringify(plan) }, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
      // Some scripts work for an hour. Without webrail nobody would end them either.
      const limit = o.timeoutMs === undefined ? undefined : setTimeout(() => {
        p.kill("SIGKILL");
        // What has started the script is gone then, and the script is not.
        const { pid } = reportOf(plan);
        if (pid && pid !== p.pid) try { process.kill(pid, "SIGKILL"); } catch { /* It has ended. */ }
      }, o.timeoutMs);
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
    // Whatever it gave came from a stranger's page, also where the script has put up with having no browser.
    if (inUse && !report.signedIn && report.notSignedIn?.startsWith("PROFILE_IN_USE")) return { ...run, ok: false, why: inUse };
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

/** When a script has ended all at once its sign-ins are still written down for a moment, and nobody can ask the site with them before. */
async function untilItIsHome(hosts: string[]): Promise<void> {
  for (const until = Date.now() + 15_000; hosts.some((at) => isOpenFor(at)) && Date.now() < until; ) await new Promise((r) => setTimeout(r, 200));
}

const WAITS_MS = 5 * 60_000;
/** Somebody may be signing in at this moment, or another script has the browser. On a timetable nobody starts it again, so it waits. */
async function untilItIsFree(waitsMs: number, tell: () => void): Promise<boolean> {
  let isTold = false;
  for (const since = Date.now(); isInUse(); await new Promise((r) => setTimeout(r, 300))) {
    if (Date.now() - since > waitsMs) return false;
    // A check in the background has it for a moment only, and that is nobody's business.
    if (!isTold && Date.now() - since > 3000) tell(), (isTold = true);
  }
  return true;
}

const isSameArgs = (a: string[], b: string[]): boolean => JSON.stringify(a) === JSON.stringify(b);

export async function wrap(script: string, o: WrapOptions = {}): Promise<WrapOutcome> {
  const tell = o.tell ?? (() => {});
  const args = o.args ?? [];
  const m = recall(script);
  const site = siteOfScript(fs.readFileSync(script, "utf8"), o.site);
  const also = site ? othersOfScript(fs.readFileSync(script, "utf8"), site) : [];
  const where = site ? { site, also } : {};
  const known = m.good.map((g) => g.result);
  // Where the person is signed in nobody listens.
  const hears = o.hears === true && !site && canSayMore(m.told, args);
  const command = o.command ? { command: o.command } : {};
  const start = (): Promise<ScriptRun> => runScript(script, args, { ...command, ...where, good: known, ...(o.timeoutMs ? { timeoutMs: o.timeoutMs } : {}), ...(o.waitsMs ? { waitsMs: o.waitsMs } : {}), ...(hears ? { hears } : {}) });
  // Whatever has left may have been done, and only a person can say whether it is to be done again.
  const leftIn = (r: ScriptRun): string | undefined => (o.readsOnly ? undefined : r.report.sent[0]);
  const hosts = site ? [...new Set([site, ...also].map((one) => new URL(one).hostname))] : [];
  const inUse = site ? inUseAt(site) : undefined;
  if (inUse && !(await untilItIsFree(o.waitsMs ?? WAITS_MS, () => tell("another webrail window or script has your sign-in open. Waiting up to 5 minutes until it is free"))))
    return { ok: false, why: inUse, result: null, printed: "", ms: 0, report: { launched: false, signedIn: false, sent: [], held: null } };
  const signIns = new Map<string, SignInNow>();
  for (const at of hosts) {
    signIns.set(at, await signInBefore(at));
    if (signIns.get(at)!.is === "back") tell(`${at} had signed you out. webrail has signed in again`);
  }
  const since = Date.now();
  let run = await start();
  // It can end at any moment, also while the script runs. That is no change of the page, and nobody has to correct anything.
  // Where webrail could not sign in before, the script may have done that by itself.
  if (run.report.signedIn) {
    if (!run.ok || hosts.some((at) => signIns.get(at)!.is === "ended")) await untilItIsHome(hosts);
    for (const [at, was] of signIns) if (!run.ok || was.is === "ended") signIns.set(at, await signInNow({ domain: at }, { since, onlyLooks: was.is === "ended" }));
    const back = hosts.filter((at) => signIns.get(at)!.is === "back");
    if (back.length > 0 && !run.ok && !hosts.some((at) => signIns.get(at)!.is === "ended")) {
      const again = `${back.join(" and ")} had signed you out. webrail has signed in again`;
      const left = run.report.isUnseen ? "The script may have sent something before" : leftIn(run) && `The script had sent something before (${leftIn(run)})`;
      if (left) return { ...run, why: `${again}. ${left}, so it is not started again by itself. Look there whether it was done. To start it: ${commandTo(script, args, o)}` };
      tell(`${again} and starts the script once more`);
      run = await start();
    }
  }
  if (inUse && run.why === inUse) return run;
  const ended = [...signIns].flatMap(([at, now]) => (now.is === "ended" ? [signedOutOf(at, now)] : []));
  if (ended.length > 0) {
    const why = ended.join(" ");
    if (!run.ok) return { ...run, why };
    // It gave something to somebody who is a stranger there, so nothing is compared with that later.
    tell(why);
    return run;
  }
  if (run.report.isUnseen) tell("webrail could not fully look into this script. It ran as it does without webrail");
  else if (run.report.notSignedIn) tell(`not signed in: ${run.report.notSignedIn}`);
  else tell(run.report.signedIn ? `signed in to ${hosts.join(" and ")} as you are in webrail` : run.report.launched ? "no saved sign-in for a site of this script, it ran in a browser of its own (--site <url> names one)" : "the script has opened no browser");
  if (run.ok) {
    const good = [{ args, result: run.result, at: new Date().toISOString(), ms: run.ms }, ...m.good.filter((g) => !isSameArgs(g.args, args))].slice(0, 5);
    const places = [...new Set([...(run.report.places ?? []), ...(m.places ?? [])])].slice(0, 400);
    remember({ ...m, good, sent: o.readsOnly ? [] : [...new Set([...m.sent, ...run.report.sent])].slice(0, 50), ...(run.report.places ? { places } : {}) });
    return run;
  }
  tell(`not a good run: ${run.why!.split("\n")[0]}`);
  if (o.repair === false) return { ...run, notRepaired: "corrections are switched off" };
  // An AI would make it run by switching that check off.
  if (/\bERR_CERT_|\bCERTIFICATE_VERIFY_FAILED\b/.test(run.why ?? "")) return { ...run, notRepaired: "this computer does not trust the certificate of the site. If you know the site, set ignoreHTTPSErrors in the script (ignore_https_errors in Python)" };
  // After an update of Playwright, for example. Nothing is wrong with the script or the page.
  if (/Executable doesn't exist at/.test(run.why ?? "")) return { ...run, notRepaired: `the browser that this script opens is not installed on this computer. Install it with: ${o.command ? "playwright install chromium" : "npx playwright install chromium"}` };
  if (run.report.isUnseen) return { ...run, notRepaired: "nobody could make sure that nothing is sent while a correction is tried" };
  if (m.good.length === 0) return { ...run, notRepaired: "there was no good run yet to compare with" };
  const left = leftIn(run);
  const { dir, name, ext } = path.parse(path.resolve(script));
  const text = textOf(script);
  const toUseIt = `To use it and start it: ${commandTo(script, args, o, "--use-corrected")}`;
  const reason = left ? `The run had sent something before it failed (${left}), so nothing is started again by itself. Look there whether it was done` : "Nothing was started again";
  // Only as long as the script is the one that it was made from. Whoever has changed it since would lose that.
  if (m.beside?.of === text && fs.existsSync(m.beside.file)) return { ...run, beside: m.beside.file, why: `${reason}. A corrected script lies beside the old one since an earlier run: ${m.beside.file}. ${toUseIt}` };
  const { correct } = await import("./correct.js");
  type Corrected = Awaited<ReturnType<typeof correct>>;
  const t0 = Date.now();
  // The sites at which it works, and the page that whoever corrects it is shown.
  const at = [...new Set([site, ...also, run.report.page?.url].filter((one): one is string => one !== undefined && /^https?:/.test(one)))];
  const work = async (): Promise<Corrected> => {
    tell(`the page may have changed. ${compilerAgent(at) === "webrail" ? "webrail's own AI" : "Your coding agent"} looks at it and corrects the script`);
    return correct(script, run, m, { args, ...command, ...where, readsOnly: o.readsOnly ?? false });
  };
  const became = (c: Corrected): Became => (c.ok && !c.doubt ? "kept" : !c.ok && c.isNotThePage ? "right" : "in vain");
  const lent = isWriterThere(at) ? { ok: true as const, by: undefined, result: await inOneJob("repair", work, became) } : await lentForRepair({ name: `wrap ${path.resolve(script)}`, text, this: [args, run.why], at }, work, became);
  if (!lent.ok) return { ...run, notRepaired: lent.why ?? "no coding agent is chosen for corrections (--agent codex or --agent claude)" };
  const c = lent.result;
  const { stands, because } = c.stood ?? { stands: null, because: "" };
  if (!c.ok) return { ...run, notRepaired: stands ? `${c.why}\nThe job was already done, so don't run it again. On the site: ${because}` : c.why };
  if ((left && stands === null) || c.doubt) {
    const plain = path.join(dir, `${name}.corrected${ext}`);
    const beside = fs.existsSync(plain) ? path.join(dir, `${name}.corrected-${stamp()}${ext}`) : plain;
    fs.writeFileSync(beside, c.now, { flag: "wx", mode: fs.statSync(script).mode });
    remember({ ...recall(script), beside: { file: beside, of: text } });
    return { ...run, beside, why: `${reason}${left && because ? ` (${because.replace(/\.$/, "")})` : ""}. The corrected script lies beside the old one: ${beside}.${c.doubt ? ` Look at it first, for nobody could say whether it is right: ${c.doubt}.` : ""} ${toUseIt}` };
  }
  const kept = `${script}.before-${stamp()}`;
  fs.copyFileSync(script, kept, fs.constants.COPYFILE_EXCL);
  fs.writeFileSync(script, c.now);
  const repaired = { lines: c.lines, why: run.why!.split("\n")[0]!.slice(0, 200), kept, seconds: Math.round((Date.now() - t0) / 1000) };
  tell(`corrected in ${c.lines} ${c.lines === 1 ? "line" : "lines"} and tried, ${repaired.seconds} s. The script as it was: ${kept}`);
  const patches = [{ at: new Date().toISOString(), why: repaired.why, lines: c.lines, kept }];
  const free = ourPlan()?.repairsLeft;
  if (lent.by === "webrail" && free !== undefined) tell(`webrail's own AI has done that. ${free === 0 ? "It was the last free repair of this month" : `${free} more ${free === 1 ? "is" : "are"} free this month`}`);
  if (stands) {
    const { told: _old, ...now } = recall(script);
    remember({ ...now, patches: [...patches, ...now.patches].slice(0, 20) });
    return { ...run, repaired, why: `The script stopped, but the job was already done, so webrail isn't running it again. The script is corrected for next time. On the site: ${because}` };
  }
  if (left) tell(`none of the job was done yet, so the corrected script is doing it now. On the site: ${because}`);
  const again = c.run ?? (await runScript(script, args, { ...command, ...where, good: known }));
  const { told: _old, ...now } = recall(script);
  const good = again.ok ? [{ args, result: again.result, at: new Date().toISOString() }, ...now.good.filter((g) => !isSameArgs(g.args, args))].slice(0, 5) : now.good;
  remember({ ...now, good, patches: [...patches, ...now.patches].slice(0, 20) });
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

/** The line that starts it, with what else is to be done. It is the same for every shell but for the quotes. */
function commandTo(script: string, args: string[], o: WrapOptions, ...first: string[]): string {
  const isWindows = process.platform === "win32";
  const isPlain = isWindows ? /^[\w+=:.\\/~-]+$/ : /^[\w@%+=:,./-]+$/;
  const quoted = (w: string): string => (isPlain.test(w) ? w : isWindows ? `"${w.replaceAll('"', '\\"')}"` : `'${w.replaceAll("'", "'\\''")}'`);
  const near = path.relative(process.cwd(), path.resolve(script));
  const old = near.startsWith("..") || path.isAbsolute(near) ? path.resolve(script) : near;
  const site = o.site ? ["--site", o.site] : [];
  const run = o.command ? [...site, "--", ...o.command, old, ...args] : [...site, old, ...(args.length > 0 ? ["--", ...args] : [])];
  return `${WEBRAIL} ${["wrap", ...first, ...run].map(quoted).join(" ")}`;
}
