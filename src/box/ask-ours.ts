import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { isOfflineEnv, resolveRuntimeConnection } from "../config/user-config.js";
import { leadsInside } from "../registry/address-scope.js";
import { SessionManager } from "../engine/session-manager.js";
import { createSecretRedactor, findSecrets, LocalBlindVault, redactDeep } from "../vault/local-vault.js";
import type { Repair } from "./fixed-for-us.js";
import { AGENTS, connected, withOwn, type OwnAgent } from "./own-agent.js";
import { spend } from "./spending.js";
import { WEBRAIL } from "../config/own-command.js";

/**
 * webrail's own AI, for people who have none at hand. It thinks on the server of webrail and works here: the page is opened
 * on this computer, and every tool runs on it. The server gets what an agent of the person would get, passes it on and keeps
 * nothing of it.
 */
export interface OurPlan {
  plan: "free" | "paid";
  repairsLeft?: number;
}
interface Known extends OurPlan {
  /** Which account this was said about. */
  of: string;
  at: number;
}

const file = (name: string): string => path.join(os.homedir(), ".webrail", name);
const read = <T>(name: string): T | null => { try { return JSON.parse(fs.readFileSync(file(name), "utf8")) as T; } catch { return null; } };
const write = (name: string, o: unknown): void => {
  try {
    fs.mkdirSync(path.dirname(file(name)), { recursive: true, mode: 0o700 });
    fs.writeFileSync(`${file(name)}.${process.pid}`, JSON.stringify(o), { mode: 0o600 });
    fs.renameSync(`${file(name)}.${process.pid}`, file(name));
  } catch {
    // It is asked for again the next time.
  }
};
const chosen = (): string => process.env.WEBRAIL_COMPILER_AGENT?.trim() || process.env.WEBRAIL_REPAIR_AGENT?.trim() || "";

/** The server and the key of this person. Null where webrail's own AI is not to be asked: offline, or while an AI is at work already. */
function account(): { url: string; key: string; of: string } | null {
  if (process.env.WEBRAIL_COMPILER === "1" || isOfflineEnv() || !["", "webrail"].includes(chosen())) return null;
  const { registryUrl, apiKey } = resolveRuntimeConnection();
  if (!registryUrl || !apiKey) return null;
  const url = registryUrl.replace(/\/+$/, "");
  return { url, key: apiKey, of: crypto.createHash("sha256").update(`${url}\n${apiKey}`).digest("hex").slice(0, 16) };
}

type Answer = Record<string, any> & { ok: boolean; code?: string; error?: string };
async function call(at: string, { body, signal = AbortSignal.timeout(10_000) }: { body?: unknown; signal?: AbortSignal } = {}): Promise<Answer> {
  const who = account();
  if (!who) return { ok: false, code: "NO_AI", error: "webrail's own AI is not asked here" };
  try {
    const res = await fetch(`${who.url}/v1/ai${at}`, { method: body ? "POST" : "GET", headers: { "x-webrail-key": who.key, ...(body ? { "content-type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}), redirect: "error", signal });
    return (await res.json()) as Answer;
  } catch (err) {
    return { ok: false, code: "AI_FAILED", error: `webrail's own AI could not be reached (${(err as Error).name})` };
  }
}

const remember = (a: Answer): void => {
  const who = account();
  if (who && a.ok && (a.plan === "free" || a.plan === "paid")) write("our-ai.json", { of: who.of, at: Date.now(), plan: a.plan, ...(typeof a.repairsLeft === "number" ? { repairsLeft: a.repairsLeft } : {}) } satisfies Known);
};
/** What the server has said about this account last. */
export function known(maxAgeMs = Infinity): OurPlan | null {
  const was = read<Known>("our-ai.json");
  return was && was.of === account()?.of && Date.now() - was.at < maxAgeMs ? was : null;
}
const DAY_MS = 24 * 60 * 60_000;
/** Asks the server, at most once a day. */
export async function learnPlan(waitMs = 3_000): Promise<OurPlan | null> {
  if (!account()) return null;
  if (!known(DAY_MS)) remember(await call("", { signal: AbortSignal.timeout(waitMs) }));
  return known();
}

interface OneJob {
  id: string;
  /** How many of its questions had an answer, and whether the last one had none. */
  answered?: number;
  isCut?: boolean;
  /** What was repaired in it, or could not be. */
  repair?: Repair;
}
const inside = new AsyncLocalStorage<OneJob>();
/** Whether webrail's own AI writes and repairs here: always for a paying team, and for a free account while it was lent one repair. */
export const isOurs = (): boolean => account() !== null && (inside.getStore() !== undefined || known()?.plan === "paid");

/**
 * Everything that is asked for one job belongs together: writing, trying, reading it once more. `isKept`: the person has
 * something from it now. Only then it counts. Without webrail's own AI the work is done all the same, by whoever else does it.
 */
export async function inOneJob<T>(kind: "make" | "repair", work: () => Promise<T>, becameOf: (result: T) => Became, it?: Stuck): Promise<T> {
  const isKept = (result: T): boolean => becameOf(result) === "kept";
  if (inside.getStore() || !isOurs()) return work();
  const begun = await call("/jobs", { body: { kind } });
  if (!begun.ok) return work();
  const job: OneJob = { id: String(begun.job) };
  const result = await doing(job, work, isKept);
  if (it && (job.answered ?? 0) > 0 && (!job.isCut || isKept(result))) noteTry(it, "webrail", becameOf(result));
  return result;
}
/** While a job of webrail's own AI is at work. */
export const isInJob = (): boolean => inside.getStore() !== undefined;
async function doing<T>(job: OneJob, work: () => Promise<T>, isKept: (result: T) => boolean): Promise<T> {
  let kept = false;
  try {
    const result = await inside.run(job, work);
    kept = isKept(result);
    return result;
  } finally {
    remember(await call(`/jobs/${job.id}/end`, { body: { kept } }));
    if (job.repair) {
      const telling = tellOf(job.id, job.repair).catch(() => {}).finally(() => tellings.delete(telling));
      tellings.add(telling);
    }
  }
}

/** webrail's own AI has repaired this here, or could not. webrail hears of it when the person has the answer. */
export function noteRepair(r: Repair): void {
  const job = inside.getStore();
  if (job) job.repair = r;
}
const tellings = new Set<Promise<void>>();
const LONGEST_TELLING_MS = 30_000;
/** A program that is about to end waits for this, and not for long: the person has the answer already. */
export async function allTold(): Promise<void> {
  await Promise.race([Promise.all(tellings), new Promise((r) => setTimeout(r, LONGEST_TELLING_MS).unref())]);
}
/** WEBRAIL_DISABLE_SHARE switches the shared catalog off and not this: the README says so, and both are changed together. */
async function tellOf(job: string, repair: Repair): Promise<void> {
  const { fixedForUs } = await import("./fixed-for-us.js");
  const ask = async (prompt: string): Promise<string> => {
    const said = await call(`/jobs/${job}/ask`, { body: { messages: [{ role: "user", content: [{ type: "text", text: hideSignIns(prompt) }] }], tools: [] }, signal: AbortSignal.timeout(120_000) });
    return said.ok && said.stop === "end_turn" ? (said.content as Part[]).filter((c) => c.type === "text").map((c) => String(c.text)).join("\n") : "";
  };
  const fixed = await fixedForUs(repair, keptHere(), ask);
  // As whoever looked at it last has seen it.
  if (fixed) await call(`/jobs/${job}/fixed`, { body: hideSignIns(fixed) });
}

/** webrail's own AI for a program that writes its functions itself. */
export interface OurAiTalk {
  /**
   * Words in, words out. It knows what was said before in the same job. Kept passwords and sign-ins are taken out first.
   * An error has a `code`: TOO_MUCH or USED_UP when a limit is reached, AI_FAILED when there was no answer.
   */
  ask(text: string): Promise<string>;
  /** What was repaired, or could not be. webrail gets it without anything of the person (src/box/fixed-for-us.ts). */
  repaired(r: Repair): void;
}
/** One repair is one job. `isKept`: what was written does the work now. Without an account, or without an answer, it says why. */
export async function talkToOurAi<T>(work: (ai: OurAiTalk) => Promise<T>, isKept: (result: T) => boolean): Promise<{ ok: true; result: T } | { ok: false; why: string; code: string }> {
  const begun = await call("/jobs", { body: { kind: "repair" } });
  if (!begun.ok) return { ok: false, why: begun.error ?? "webrail's own AI is not there", code: begun.code ?? "AI_FAILED" };
  const job: OneJob = { id: String(begun.job) };
  const messages: { role: "user" | "assistant"; content: Part[] }[] = [];
  const ai: OurAiTalk = {
    async ask(text) {
      messages.push({ role: "user", content: [{ type: "text", text: hideSignIns(text) }] });
      const said = await call(`/jobs/${job.id}/ask`, { body: { messages, tools: [] }, signal: AbortSignal.timeout(10 * 60_000) });
      if (!said.ok) throw Object.assign(new Error(said.error ?? "webrail's own AI gave no answer"), { code: said.code ?? "AI_FAILED" });
      messages.push({ role: "assistant", content: said.content as Part[] });
      if (said.stop !== "end_turn") throw Object.assign(new Error(`webrail's own AI stopped early (${String(said.stop)})`), { code: "AI_FAILED" });
      return (said.content as Part[]).filter((c) => c.type === "text").map((c) => String(c.text)).join("\n");
    },
    repaired: (r) => void (job.repair = r),
  };
  return { ok: true, result: await doing(job, () => work(ai), isKept) };
}

/**
 * What is stuck: its name, and what it says now. When somebody has changed that since, whoever has tried in vain tries again.
 * `this`: what it was asked for this time and how it ended. `at`: the sites that it is about.
 */
export interface Stuck {
  name: string;
  text: string;
  this: unknown;
  at: string[];
  /** Called when somebody begins to look at it. That takes minutes, and a person may be waiting. */
  begins?: () => void;
}
/** When an AI has last tried in vain, by function. It would try the same page in vain each time a script runs. */
type Tried = Record<string, { at: number; times: number; by?: OwnAgent | "webrail"; of?: string }>;
const TRIED = "our-ai-tried.json";
type Helper = OwnAgent | "webrail";
const nameOf = (who: Helper): string => (who === "webrail" ? "webrail's own AI" : `Your ${AGENTS[who]}`);
const hashOf = (text: string): string => crypto.createHash("sha256").update(text).digest("hex").slice(0, 16);
/** After one in vain it waits a day, then two, then four. Only whoever has tried waits: one that was connected since has not seen it yet. */
function lastTry(name: string, text: string, who: Helper): { times: number; rests: boolean } {
  const tried = read<Tried>(TRIED) ?? {};
  const last = Object.hasOwn(tried, name) ? tried[name]! : null;
  if (!last || (last.by ?? "webrail") !== who || (last.of !== undefined && last.of !== hashOf(text))) return { times: 0, rests: false };
  return { times: last.times, rests: Date.now() - last.at < DAY_MS * 2 ** Math.min(last.times - 1, 5) };
}
/** What somebody has found right as it is, such as an order that does not exist, says nothing about the next one. So only the very same is not asked again. */
const thisOf = (it: Stuck): string => `${it.name} ${hashOf(JSON.stringify(it.this) ?? "")}`;
const rests = (it: Stuck, who: Helper): boolean => [it.name, thisOf(it)].some((name) => lastTry(name, it.text, who).rests);
export const hasTriedInVain = (it: Stuck): boolean => rests(it, "webrail");
/** "right": it was looked at, and there was nothing to repair. */
export type Became = "kept" | "right" | "in vain";
const LONGEST_REST_MS = 40 * DAY_MS;
function noteTry(it: Stuck, who: Helper, became: Became): void {
  const name = became === "right" ? thisOf(it) : it.name;
  const { times } = lastTry(name, it.text, who);
  const now = Object.fromEntries(Object.entries(read<Tried>(TRIED) ?? {}).filter(([, t]) => Date.now() - t.at < LONGEST_REST_MS));
  if (became === "kept") for (const one of [it.name, thisOf(it)]) delete now[one];
  else now[name] = { at: Date.now(), times: times + 1, by: who, of: hashOf(it.text) };
  write(TRIED, now);
}

export type Lent<T> = { ok: true; result: T; by: Helper } | { ok: false; why?: string };
const CONNECT = `Run ${WEBRAIL} agent once to connect your own Codex or Claude Code, and this is fixed automatically.`;
const again = (own: OwnAgent): string => `Your ${AGENTS[own]} didn't answer. To connect it again, run ${WEBRAIL} agent.`;
/** Said where webrail's own AI does not look. */
export const notRead = (at: string): string => `webrail's own AI doesn't read pages of ${/^\w+:\/\//.test(at) ? new URL(at).hostname : at}, because it is an internal site. To allow it, add the site to WEBRAIL_TEAM_DOMAINS.`;
/**
 * A script runs by itself and is stuck, and no agent is there. Then somebody repairs it: for a paying team webrail's own AI,
 * and the agent that the person has connected where that one gives no answer. For everybody else it is the other way round,
 * and webrail's own AI does it three times a month. Whoever gives no answer has not tried.
 */
export async function lentForRepair<T>(it: Stuck, work: () => Promise<T>, becameOf: (result: T) => Became, hasSent: (result: T) => boolean = () => false): Promise<Lent<T>> {
  const isKept = (result: T): boolean => becameOf(result) === "kept";
  const found = await helpersFor(it);
  if (!found.ok) return found;
  const { helpers, own } = found;
  const whys: string[] = [];
  let last: Lent<T> | undefined;
  for (const by of helpers) {
    // Where one has looked at it in vain, the other would look at the same page.
    if (rests(it, by)) return { ok: false, why: hasTried(by) };
    if (whys.length === 0) it.begins?.();
    const r = by === "webrail" ? await byOurs(work, isKept) : await byOwn(by, work);
    if ("why" in r) {
      whys.push(r.why);
      continue;
    }
    // What has sent something is not done once more by somebody else, whatever was said.
    if (r.isAnswered || isKept(r.result) || hasSent(r.result)) {
      if (r.isAnswered || isKept(r.result)) noteTry(it, by, becameOf(r.result));
      return { ok: true, result: r.result, by };
    }
    last = { ok: true, result: r.result, by };
    if (by !== "webrail") whys.push(again(by));
  }
  if (last && whys.length === 0) return last;
  if (!own && chosen() === "") whys.push(CONNECT);
  return { ok: false, why: whys.join(" ") };
}
const hasTried = (by: Helper): string => `${nameOf(by)} already tried to fix this and couldn't. It will try again later.`;
/** Whether somebody would look at it now, for whoever does not wait for what becomes of it. */
export async function wouldBeLent(it: Stuck): Promise<{ ok: true } | { ok: false; why?: string }> {
  const found = await helpersFor(it);
  if (!found.ok) return found;
  return rests(it, found.helpers[0]!) ? { ok: false, why: hasTried(found.helpers[0]!) } : { ok: true };
}
/** Who can look at it, the first one first. */
async function helpersFor(it: Stuck): Promise<{ ok: true; helpers: Helper[]; own: OwnAgent | null } | { ok: false; why?: string }> {
  if (process.env.WEBRAIL_COMPILER === "1" || isOfflineEnv()) return { ok: false };
  const own = chosen() === "" ? connected() : null;
  let inside: string | undefined;
  if (account()) for (const site of it.at) inside ??= (await leadsInside(site)) ? site : undefined;
  const ours = account() !== null && inside === undefined;
  if (!own && !ours) return { ok: false, ...(inside ? { why: `${notRead(inside)} ${CONNECT}` } : chosen() === "" ? { why: CONNECT } : {}) };
  const helpers: Helper[] = [...(own ? [own] : []), ...(ours ? (["webrail"] as const) : [])];
  // On a new computer nobody has asked yet which plan it is.
  if (own && ours && (await learnPlan())?.plan === "paid") helpers.reverse();
  return { ok: true, helpers, own };
}
async function byOwn<T>(agent: OwnAgent, work: () => Promise<T>): Promise<{ result: T; isAnswered: boolean } | { why: string }> {
  const at = { agent, asked: 0, answered: 0 };
  try {
    const result = await withOwn(at, work);
    // One that was not asked had nothing to say. One that is signed out or gone gives no answer.
    return { result, isAnswered: at.asked === 0 || at.answered > 0 };
  } catch (err) {
    if (at.asked === 0 || at.answered > 0) throw err;
    return { why: again(agent) };
  }
}
async function byOurs<T>(work: () => Promise<T>, isKept: (result: T) => boolean): Promise<{ result: T; isAnswered: boolean } | { why: string }> {
  const begun = await call("/jobs", { body: { kind: "repair" } });
  if (!begun.ok) return { why: begun.error ?? "webrail's own AI could not be reached." };
  const job: OneJob = { id: String(begun.job) };
  const result = await doing(job, work, isKept);
  // It gave no answer, because too many ask at this moment for example. Then nothing was tried, and the next run asks again.
  return { result, isAnswered: (job.answered ?? 0) > 0 && !job.isCut };
}

/**
 * The passwords that are kept on this computer and the values that sign its person in stay here, wherever a page, an error or
 * a script repeats them. webrail knows them exactly, so nothing is guessed. Read anew each time: a site may have given a new one.
 */
function hideSignIns<T>(said: T): T {
  return redactDeep(said, createSecretRedactor(keptHere(isSecret)));
}
const isSecret = (ref: string): boolean => !ref.endsWith(".username");
/** Where they stand in a script that is going to come back. There each gets a number, so that it can be put back. */
export const secretsIn = (source: string): { from: number; to: number }[] => findSecrets(source, keptHere(isSecret));
function keptHere(which: (ref: string) => boolean = () => true): string[] {
  const vault = new LocalBlindVault();
  return [...vault.list().map((e) => e.ref).filter(which).flatMap((ref) => vault.get(ref) ?? []), ...new SessionManager().signInValues()];
}

type Part = Record<string, any> & { type: string };
const shown = (content: Part[]): Part[] => content.map((c) => (c.type === "image" ? { type: "image", source: { type: "base64", media_type: c.mimeType, data: c.data } } : { type: "text", text: String(c.text ?? "") || "(nothing)" }));

/** Asks, runs the tools that it wants on this computer, and gives what it said last. */
export async function askOurs(prompt: string, server: { command: string; args: string[]; env: Record<string, string> }, toolNames: string[], timeoutMs: number, picture?: Buffer): Promise<{ text: string; tokens: { input: number; cached: number; output: number } }> {
  const own = inside.getStore();
  const begun = own ? null : await call("/jobs", { body: { kind: "look" } });
  if (begun && !begun.ok) throw new Error(begun.error);
  const job = own?.id ?? String(begun!.job);
  const signal = AbortSignal.timeout(timeoutMs);
  const client = new Client({ name: "webrail", version: "1" });
  const tokens = { input: 0, cached: 0, output: 0 };
  let isAnswered = false;
  try {
    await client.connect(new StdioClientTransport({ ...server, stderr: "ignore" }));
    const tools = (await client.listTools()).tools.filter((t) => toolNames.includes(t.name)).map((t) => ({ name: t.name, description: t.description ?? "", input_schema: t.inputSchema }));
    const messages: { role: "user" | "assistant"; content: Part[] }[] = [{ role: "user", content: [...(picture ? shown([{ type: "image", mimeType: "image/jpeg", data: picture.toString("base64") }]) : []), { type: "text", text: hideSignIns(prompt) }] }];
    for (;;) {
      const said = await call(`/jobs/${job}/ask`, { body: { messages, tools }, signal });
      if (own) {
        if (said.ok) own.answered = (own.answered ?? 0) + 1;
        // What one job may cost is used up: then it was tried. Everything else is over soon.
        own.isCut = !said.ok && !(said.code === "TOO_MUCH" && (own.answered ?? 0) > 0);
      }
      if (!said.ok) throw new Error(said.error);
      for (const k of ["input", "cached", "output"] as const) tokens[k] += Number(said.use?.[k]) || 0;
      const content = said.content as Part[];
      // What it was asked and what it said stays as it is: a changed conversation is refused.
      messages.push({ role: "assistant", content });
      if (said.stop !== "tool_use") {
        isAnswered = true;
        return { text: content.filter((c) => c.type === "text").map((c) => String(c.text)).join("\n"), tokens };
      }
      const answers: Part[] = [];
      for (const c of content.filter((x) => x.type === "tool_use")) {
        const became = !toolNames.includes(String(c.name)) ? { isError: true, content: [{ type: "text", text: "There is no tool of this name." }] } : await client.callTool({ name: String(c.name), arguments: c.input as Record<string, unknown> }, undefined, { timeout: 240_000, signal }).catch((err: Error) => ({ isError: true, content: [{ type: "text", text: err.message.slice(0, 2_000) }] }));
        if (signal.aborted) throw new Error("webrail's own AI took too long");
        answers.push({ type: "tool_result", tool_use_id: c.id, content: shown(((became.content ?? []) as Part[]).map((p) => (p.type === "text" ? hideSignIns(p) : p))), ...(became.isError ? { is_error: true } : {}) });
      }
      messages.push({ role: "user", content: answers });
    }
  } finally {
    spend(tokens);
    await client.close().catch(() => {});
    if (!own) await call(`/jobs/${job}/end`, { body: { kept: isAnswered } });
  }
}
