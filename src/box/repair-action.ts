import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WEBRAIL } from "../config/own-command.js";
import { chromeProfileDirFor, hasSavedChromeProfile } from "../engine/cdp-fallback.js";
import { otherHostsOf } from "../engine/host-binding.js";
import { isProfileDomain } from "../engine/profile-domains.js";
import type { RunResult } from "../engine/runner.js";
import type { Blueprint } from "../schema/blueprint.js";
import { withAddressInputs } from "../sites/address-parts.js";
import { recallRun } from "../sites/site-memory.js";
import { isOpaqueTokenValue } from "../vault/local-vault.js";
import { inOneJob, known, lentForRepair, wouldBeLent, type Became } from "./ask-ours.js";
import { isUnderWay, oneAtATime } from "./one-at-a-time.js";
import { AGENTS, isOwnAgent } from "./own-agent.js";
import { repairCode, type RepairResult } from "./repair-code.js";
import { closeWarmBrowser, keptAt, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";
import { givenTo, placeOf, standInOf } from "./stand-in.js";
import { isWriterThere } from "./who-writes.js";

/** A key that somebody has saved in an address is no part of how the page is read. */
const withoutKeys = (key: string, value: unknown): unknown => (/url|params/i.test(key) && typeof value === "string" ? value.replace(/([?&][^=&#]*=)([^&#{}]+)/g, (all, name: string, v: string) => (isOpaqueTokenValue(v) ? `${name}(kept here)` : all)) : typeof value === "string" && isOpaqueTokenValue(value) && !/[\s.#>[\]:{}/]/.test(value) ? "(kept here)" : value);
/** What the action asks for and where it reads, without what only webrail itself needs to know. */
const recipeOf = (bp: Blueprint): string => JSON.stringify({ ...(bp.tier1_http ? { request: { ...bp.tier1_http, vaultBindings: undefined } } : {}), ...(bp.tier2_dom ? { page: bp.tier2_dom } : {}) }, withoutKeys, 1);

type RepairOptions = RunCodeOptions & {
  signedIn: boolean;
  begins?: () => void;
  /** How the one ended that stood in for it until now. */
  failed?: CodeRun;
  /** Nobody waits for what becomes of it. It is only looked whether somebody would do it, and then a process of its own does it. */
  isLater?: boolean;
};
interface ForLater { bp: Blueprint; params: Record<string, string | number | boolean | undefined>; was: RunResult; signedIn: boolean; failed?: CodeRun; profile?: string; cwd?: string; policyPath?: string }
/** After that somebody else would be at work already, if the process had begun. */
const STARTS_WITHIN_MS = 60_000;
const nameOfRepair = (bp: Blueprint, signedIn: boolean): string => JSON.stringify(["repair", placeOf(bp, signedIn)]);
/** One has it repaired at a time. Undefined for the others, who use it when it is there. */
export async function repairOnce(...[bp, params, was, opts]: Parameters<typeof repairAction>): Promise<Repaired | undefined> {
  let mine: Repaired | undefined;
  await oneAtATime(nameOfRepair(bp, opts.signedIn), async () => {
    mine = await repairAction(bp, params, was, opts);
    return { ok: mine.ok, body: {} };
  });
  return mine;
}
/** Starts a process of its own for it, which goes on when the program that wanted it has ended. Returns what the person hears. */
export async function repairLater({ cwd, policyPath, ...it }: ForLater): Promise<string | undefined> {
  const now = "An AI is looking at the page now to repair this. Run it again in a few minutes.";
  if (isUnderWay(nameOfRepair(it.bp, it.signedIn))) return now;
  const no = await repairAction(it.bp, it.params, it.was, { signedIn: it.signedIn, isLater: true, ...(it.profile ? { profile: it.profile } : {}) });
  if (no.ok || !no.isOpen) return no.ok ? undefined : no.why;
  const dir = path.join(os.homedir(), ".webrail", "under-way");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  // Many runs of a program can find it at the same moment, and one process is enough for all of them.
  const file = path.join(dir, `later-${crypto.createHash("sha256").update(nameOfRepair(it.bp, it.signedIn)).digest("hex").slice(0, 24)}.json`);
  const task = JSON.stringify({ ...it, cwd: cwd ?? process.cwd(), ...(policyPath ? { policyPath } : {}) } satisfies ForLater);
  try {
    fs.writeFileSync(file, task, { mode: 0o600, flag: "wx" });
  } catch {
    const at = fs.statSync(file, { throwIfNoEntry: false })?.mtimeMs ?? 0;
    if (Date.now() - at < STARTS_WITHIN_MS) return now;
    // Left over from one that was ended.
    fs.writeFileSync(file, task, { mode: 0o600 });
  }
  const program = spawn(process.execPath, [path.join(path.dirname(fileURLToPath(import.meta.url)), "repair-later-main.js"), file], { detached: true, stdio: "ignore", env: process.env, windowsHide: true });
  // Where no other program can be started, the one that asked goes on all the same.
  program.on("error", () => fs.rmSync(file, { force: true }));
  program.unref();
  return now;
}
export async function repairFromFile(file: string): Promise<void> {
  try {
    const { bp, params, was, signedIn, failed, profile, cwd, policyPath } = JSON.parse(fs.readFileSync(file, "utf8")) as ForLater;
    const { addressRules } = await import("./by-rules.js");
    const policyCheck = addressRules({ ...(cwd ? { cwd } : {}), ...(policyPath ? { policyPath } : {}) });
    await repairOnce(bp, params, was, { signedIn, ...(failed ? { failed } : {}), ...(profile ? { profile } : {}), ...(policyCheck ? { policyCheck } : {}) });
  } finally {
    fs.rmSync(file, { force: true });
  }
}

/** What an AI has read from the page with a new function, and what the person hears about it. */
export type Repaired = { ok: true; run: CodeRun; notice: string } | { ok: false; why?: string; /** Somebody would do it. */ isOpen?: true };

/**
 * An action that was saved as a recipe finds its list again by itself when the page has moved it. Sometimes it cannot, and
 * somebody has to look at the page. With an agent at hand that is the agent. When a script runs by itself it is webrail's own
 * AI, or the agent that the person has connected: it writes a function that reads the same, and that one stands in for the
 * recipe (`stand-in.ts`). Only for what reads.
 */
export async function repairAction(bp: Blueprint, params: Record<string, string | number | boolean | undefined>, was: RunResult, { signedIn, begins, failed, isLater, ...opts }: RepairOptions): Promise<Repaired> {
  const fields = Object.entries(bp.tier1_http?.fields ?? bp.tier2_dom?.fields ?? {});
  const given = givenTo(bp, params);
  if (was.ok || !was.needsRepair || bp.actionKind !== "read" || fields.length === 0 || !given) return { ok: false };
  // A function works in the browser in which the person has signed in. A sign-in that was only imported is in none.
  if (signedIn && !(hasSavedChromeProfile(chromeProfileDirFor(opts.profile)) && isProfileDomain(bp.domain, opts.profile))) return { ok: false, why: `It was not repaired: for that webrail needs a sign-in of its own at ${bp.domain}. Sign in once with \`${WEBRAIL} login https://${bp.domain}\`.` };
  const needed = bp.outputContract?.requiredFields ?? [];
  const isNeeded = (name: string): boolean => (needed.length > 0 ? needed.includes(name) : name === fields[0]![0]);
  const before = standInOf(bp, signedIn);
  // The recipe took an empty list for an answer where the site gives data and no page.
  const mayBeEmpty = bp.tier1_http?.responseType === "json";
  // Whoever reads the answers goes on reading them. What they were is not kept, and what they looked like is.
  const shapes = Object.entries(recallRun(bp.id)?.shapes ?? {}).filter(([name]) => fields.some(([field]) => field === name));
  const looks = shapes.length === 0 ? "" : `// What the values looked like until now, with every letter as x and every digit as 0. They have to go on looking like that, without a sign or a word that was not there: ${shapes.map(([name, shape]) => `${name} ${JSON.stringify(shape)}`).join(", ")}\n`;
  const saved: SavedCode = before ?? {
    schemaVersion: 1,
    domain: bp.domain,
    intent: bp.intent,
    version: 0,
    changes: false,
    // What is remembered for it is given each time, so the function can count on it.
    inputs: Object.fromEntries(Object.entries(withAddressInputs(bp).inputs).filter(([name]) => name !== "limit").map(([name, def]) => [name, { ...(def.description ? { about: def.description.slice(0, 300) } : {}), ...(def.required || def.default !== undefined ? {} : { optional: true }) }])),
    returns: fields.map(([name]) => (isNeeded(name) ? name : `${name}?`)),
    code: `// It was saved as a recipe and not as code: ${bp.description}\n// It read a list, and the function has to return a list of entries with these fields.\n${mayBeEmpty ? "// When the site says that there are none, such as with an empty list in its data, return []. When the place where they stand is not there, throw an Error.\n" : ""}${looks}${recipeOf(bp)}`,
    ...(mayBeEmpty ? { mayBeEmpty: true as const } : {}),
    needsBrowser: bp.tier2_dom !== undefined,
    signedIn,
    tries: [],
    savedAt: new Date().toISOString(),
    history: [],
  };
  const run: CodeRun = (before && failed) || { ok: false, items: [], error: was.error ?? "The list is not where it was.", logs: [], files: [], steps: [], ms: was.latencyMs, usedBrowser: saved.needsBrowser };
  const work = (): Promise<RepairResult> => keptAt(placeOf(bp, signedIn), () => repairCode(saved, given, run, opts));
  const isRepaired = (r: RepairResult): boolean => r.repaired && r.run?.ok === true;
  const became = (r: RepairResult): Became => (isRepaired(r) ? "kept" : r.isRightToStop || r.isSignedOut ? "right" : "in vain");
  try {
    const at = [...new Set([bp.domain, ...otherHostsOf(bp)])];
    const stuck = { name: bp.id, text: before?.code ?? recipeOf(bp), this: [given, was.error], at, ...(begins ? { begins } : {}) };
    const isThere = isWriterThere(at);
    if (isLater) {
      const would = isThere ? { ok: true as const } : await wouldBeLent(stuck);
      return { ok: false, ...(would.ok ? { isOpen: true as const } : would.why ? { why: would.why } : {}) };
    }
    if (isThere) begins?.();
    const lent = isThere ? { ok: true as const, by: undefined, result: await inOneJob("repair", work, became, stuck) } : await lentForRepair(stuck, work, became);
    if (!lent.ok) return { ok: false, ...(lent.why ? { why: lent.why } : {}) };
    if (!isRepaired(lent.result)) return { ok: false, why: `It was not repaired: ${lent.result.why.replace(/[.\s]+$/, "")}.` };
    const left = lent.by === "webrail" ? known()?.repairsLeft : undefined;
    const who = lent.by === "webrail" ? "webrail's own AI" : isOwnAgent(lent.by) ? `your ${AGENTS[lent.by]}` : "an AI";
    return { ok: true, run: lent.result.run!, notice: `The page had changed, and ${who} has repaired this.${left === undefined ? "" : left === 0 ? " That was the last free repair of this month." : ` ${left} more this month ${left === 1 ? "is" : "are"} free.`}` };
  } finally {
    await closeWarmBrowser();
  }
}
