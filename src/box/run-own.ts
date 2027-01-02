import { WEBRAIL } from "../config/own-command.js";
import { getDefaultSessionsDir } from "../engine/session-manager.js";
import { addressRules, noteRun, stoppedByRules, type Rules } from "./by-rules.js";
import { oneAtATime } from "./one-at-a-time.js";
import { compilerAgent } from "./ask-model.js";
import { isWriterThere, stuckOf } from "./who-writes.js";
import { hasTriedInVain, inOneJob, known, lentForRepair, type Became } from "./ask-ours.js";
import { AGENTS } from "./own-agent.js";
import type { Done } from "./first-job.js";
import type { Helped } from "./help.js";
import { CHANGE_FORM, WHY_NOT, type Why } from "./repair-code.js";
import { asSaved, askWhatWasTakenBack, findShared, runKept } from "./shared-code.js";
import { findCode, putBack, runAgain, signedInAgainSays, siteOf, type CodeParams, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";

/** What a run says: `body` for an agent, the rest for programs. */
export interface OwnAnswer {
  ok: boolean;
  body: Record<string, unknown>;
  run?: CodeRun;
  saved?: SavedCode;
  isRepaired?: true;
}
export interface RunOwnOptions extends Rules, Pick<RunCodeOptions, "policyCheck" | "profile" | "timeoutMs"> {
  dryRun?: boolean;
  /** The person has an action of this name that is no function. It goes before one of webrail. */
  hasOwnAction?: boolean;
  /** The person wants no AI to be asked. */
  noAi?: boolean;
  /** Called when somebody begins to repair it. */
  onRepair?: () => void;
  /** What needs an AI is done in a process of its own, and goes on when the agent leaves. */
  ownProcess?: boolean;
}
const answer = (body: Record<string, unknown>, isError = false): OwnAnswer => ({ ok: !isError, body });

/** Many agents wait for a tool no longer than a minute. */
const WAIT_MS = 50_000;
export const stillWorking = (): OwnAnswer => answer({ status: "working", next: "webrail is doing it. This takes one to three minutes in all. The user has no answer before that: call the same tool again now, with exactly the same arguments, until you get it. Do not do it in another way meanwhile, or it is done twice." });

/** The answer of a job that an AI has done, whether there was code for it or not. */
export function answerText(r: Done | Helped, asked: { domain: string; intent: string; given: CodeParams; profile?: string }): OwnAnswer {
  if ("run" in r) return report(findCode(asked.domain, asked.intent), `${siteOf(asked.domain)}/${asked.intent}`, r.run, r.repair, asked.profile);
  if (!r.ok) return answer({ ok: false, done: false, why: r.why, ...(r.sent > 0 ? { careful: "Something was sent. Look on the site before it is done again." } : { next: "Nothing was changed. You can try it yourself with webrail_act, or tell the user why it cannot be done." }) }, true);
  return answer({ ok: true, done: true, items: r.items, seconds: Math.round(r.ms / 1000), saved: { tool: "webrail_run", domain: r.saved!.domain, intent: r.saved!.intent, params: asked.given }, note: "The task is done. Tell the user the answer. The next time call webrail_run with other params." });
}

/** The computer was switched off in the middle, or somebody has ended the program. */
export const cutOff = (id: string): OwnAnswer => answer({ ok: false, id, errorCode: "WRITE_OUTCOME_UNCERTAIN", error: "webrail had begun this very task a moment ago, and its program was ended before it had an answer. It is not known whether it was done. Look on the site, and call this again only when it is not there. Nothing was sent now." }, true);

/** What is on its way. The same call once more, while the first is still at work, gets the same answer and sends nothing. */
const underWay = new Map<string, Promise<OwnAnswer | null>>();
/** Runs what was saved. Null when nothing of this name is saved as code. */
export function runOwn(domain: string, intent: string, params: CodeParams, opts: RunOwnOptions = {}): Promise<OwnAnswer | null> {
  const name = JSON.stringify([siteOf(domain), intent, Object.entries(params).sort(([a], [b]) => (a < b ? -1 : 1)), opts.profile, opts.cwd, opts.idempotencyKey, opts.dryRun, opts.onlyReads]);
  const first = underWay.get(name);
  if (first) return first;
  const now = () => runNow(domain, intent, params, opts);
  // What is changed is the same whoever asks for it and from which folder, and 12 is the same as "12". With other sign-ins it is the change of somebody else.
  const change = JSON.stringify([siteOf(domain), intent, Object.entries(params).map(([k, v]) => [k, String(v)]).sort(([a], [b]) => (a! < b! ? -1 : 1)), opts.profile, getDefaultSessionsDir()]);
  // With a key the ledger sees to it.
  const of = (findCode(domain, intent)?.changes && !opts.dryRun && !opts.onlyReads && !opts.idempotencyKey ? oneAtATime(change, now) : now()).finally(() => underWay.delete(name));
  underWay.set(name, of);
  return of;
}

/** One that webrail has written and signed. It is not repaired here: when it fails, the agent writes one, and that is the person's own. */
export async function runOfWebrail(domain: string, intent: string, params: CodeParams, opts: RunOwnOptions): Promise<OwnAnswer | null> {
  if (opts.hasOwnAction || !findShared(domain, intent)) return null;
  if (!opts.offline) await askWhatWasTakenBack();
  const shared = findShared(domain, intent);
  if (!shared) return null;
  const saved = asSaved(shared);
  const run = stoppedByRules(saved, params, opts) ?? (await runKept(shared, params, { ...only("policyCheck", opts.policyCheck ?? addressRules(opts)), ...only("timeoutMs", opts.timeoutMs) }));
  noteRun(saved, run, opts);
  return report(saved, `${saved.domain}/${saved.intent}`, run);
}
const only = <K extends string, V>(name: K, value: V | undefined): { [k in K]?: V } => (value === undefined ? {} : { [name]: value }) as { [k in K]?: V };

async function runNow(domain: string, intent: string, params: CodeParams, opts: RunOwnOptions): Promise<OwnAnswer | null> {
  const until = Date.now() + WAIT_MS;
  const job = { domain, intent, given: params, ...only("profile", opts.profile), ...only("signedIn", findCode(domain, intent)?.signedIn) };
  if (opts.ownProcess && !opts.dryRun) {
    const { answerOf, jobFor } = await import("./jobs.js");
    const asked = jobFor(job);
    const r = asked ? await answerOf(asked, WAIT_MS) : null;
    if (asked && !r) return stillWorking();
    if (asked && r && !asked.isOther) {
      const known = findCode(domain, intent);
      if (known && "run" in r) noteRun(known, r.run, opts);
      return answerText(r, job);
    }
  }
  let saved = findCode(domain, intent);
  if (!saved) {
    const { waitForCompiler } = await import("../mcp/remember-tool.js");
    const c = await waitForCompiler(domain, intent, 170_000);
    saved = findCode(domain, intent);
    if (!saved && c.isBusy) return answer({ ok: false, id: `${domain}/${intent}`, errorCode: "STILL_BEING_MADE", error: "webrail is still writing and testing this. Run it again in a minute." }, true);
    if (!saved && c.ended) return answer({ ok: false, id: `${domain}/${intent}`, errorCode: "NOT_KEPT", error: `No version passed the test, so none was kept: ${c.ended.why}` }, true);
  }
  if (!saved) return runOfWebrail(domain, intent, params, opts);
  // Where the site shows whether it was done, the function looks there first, and nothing is done twice.
  const wasCutOff = saved.changes && !opts.dryRun && (await import("./jobs.js")).takeCutOff(job);
  if (wasCutOff && !saved.check) return cutOff(`${saved.domain}/${saved.intent}`);
  // An agent has asked for this very change, and its process is still at it.
  if (saved.changes && !opts.ownProcess && !opts.dryRun) {
    const { answerOf, atWork } = await import("./jobs.js");
    const asked = atWork(job);
    if (asked) {
      const r = await answerOf(asked, WAIT_MS);
      return r ? answerText(r, job) : stillWorking();
    }
  }
  const id = `${saved.domain}/${saved.intent}`;
  if (saved.changes && opts.dryRun && !opts.onlyReads) return answer({ ok: true, id, dryRun: true, items: [], would: saved.code, note: "Nothing was done. This is the code that would run." });
  if (opts.profile && !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(opts.profile)) return answer({ ok: false, id, errorCode: "INVALID_PARAMS", error: "That is no name of a saved sign-in." }, true);
  const stopped = stoppedByRules(saved, params, opts);
  if (stopped) return { ...answer({ ok: stopped.ok, id, version: saved.version, actionKind: saved.changes ? "write" : "read", mode: "blocked", items: stopped.items, ...(stopped.isRepeat ? { idempotentReplay: true, note: "This was done already with the same key, so nothing was sent." } : { errorCode: stopped.errorCode, error: stopped.error }) }, !stopped.ok), run: stopped, saved };
  const policyCheck = opts.policyCheck ?? addressRules(opts);
  const how = { ...(policyCheck ? { policyCheck } : {}), ...(opts.profile ? { profile: opts.profile } : {}), ...(opts.timeoutMs ? { timeoutMs: opts.timeoutMs } : {}) };
  const { learnFrom, runSaved } = await import("./run-saved.js");
  const kept = saved;
  // Where the sign-in may have ended, that is asked before the same is done once more (`helpWith`).
  const run = await runAgain(() => runSaved(kept, params, { ...how, ...(wasCutOff ? { wasCutOff } : {}) }), saved.signedIn ? 0 : until);
  if (run.errorCode === "WRITE_OUTCOME_UNCERTAIN") return report(saved, id, run, undefined, opts.profile);
  saved = learnFrom(saved, run, params, opts.profile);
  let repair: Record<string, unknown> | undefined;
  if (!run.ok) {
    const { whyItFailed } = await import("./repair-code.js");
    const { mayBeSignedOut } = await import("./sign-in-again.js");
    const stuck = stuckOf(saved, params, run);
    const why = mayBeSignedOut(saved, run) ? "ask-the-site" : await whyItFailed(saved, params, run, how);
    if (why === "input" || why === "site" || why === "sign-in") repair = { repaired: false, why: WHY_NOT[why] };
    // Without a writer of its own webrail hands it to the agent that has asked: what it needs for that stands in the answer.
    else if (opts.noAi && why !== "ask-the-site") repair = undefined;
    else if (opts.ownProcess && why !== "ask-the-site" && (!compilerAgent(saved.domain) || (!isWriterThere(saved.domain) && hasTriedInVain(stuck)))) repair = undefined;
    else if (opts.ownProcess) {
      const { answerOf, startJob } = await import("./jobs.js");
      const r = await answerOf(startJob({ ...job, signedIn: saved.signedIn, stuck: run, why, ...only("cwd", opts.cwd), ...only("policyPath", opts.policyPath), ...only("timeoutMs", opts.timeoutMs) }), Math.max(5_000, until - Date.now()));
      if (r && "run" in r) noteRun(saved, r.run, opts);
      return r ? answerText(r, job) : stillWorking();
    } else {
      const { helpWith } = await import("./help.js");
      const kept = saved;
      const help = async (failed: CodeRun, why: Why): Promise<Helped> => {
        const r = await helpWith(findCode(kept.domain, kept.intent) ?? kept, params, failed, why, how);
        await r.afterwards?.();
        return r;
      };
      const isRepaired = (r: Helped): boolean => r.repair.repaired === true;
      const became = (r: Helped): Became => (isRepaired(r) ? "kept" : r.isRight ? "right" : "in vain");
      const isThere = !opts.noAi && isWriterThere(saved.domain);
      if (isThere) opts.onRepair?.();
      let r: Helped = isThere ? await inOneJob("repair", () => help(run, why), became) : why === "ask-the-site" ? await help(run, why) : { run, repair: {}, still: why };
      // Nobody is there: a script runs by itself.
      const lent = r.still && !opts.noAi ? await lentForRepair({ ...stuck, ...(opts.onRepair ? { begins: opts.onRepair } : {}) }, () => help(r.run, r.still!), became, (now) => !r.run.sent && Boolean(now.run.sent)) : null;
      if (lent?.ok) r = lent.result;
      noteRun(kept, r.run, opts);
      const said = report(findCode(kept.domain, kept.intent) ?? kept, id, r.run, r.repair, opts.profile);
      if (lent && !lent.ok && lent.why) said.body.repairedByItself = lent.why;
      if (lent?.ok && lent.by !== "webrail" && isRepaired(r)) said.body.note = `The page had changed, and your ${AGENTS[lent.by]} fixed this.`;
      const left = lent?.ok && lent.by === "webrail" && isRepaired(r) ? known()?.repairsLeft : undefined;
      if (left !== undefined) said.body.note = `The page had changed, and webrail's own AI has repaired this. ${left === 0 ? "That was the last free repair of this month." : `${left} more this month ${left === 1 ? "is" : "are"} free.`}`;
      return said;
    }
  }
  noteRun(saved, run, opts);
  return report(saved, id, run, repair, opts.profile);
}

/** What a read wanted to send, and did not when it was saved. The code may have gone on as if it were done. */
const NOT_SENT = "This is saved as a function that only reads, so these requests were kept back and nothing was changed. When one of them was meant to change something, it has not been done: save that as a change of its own with webrail_code. When one of them only reads, save the function again and name it in reads.";
function report(saved: SavedCode | null, id: string, run: CodeRun, repair?: Record<string, unknown>, profile?: string): OwnAnswer {
  if (run.ok && saved?.signedOutAt) {
    const { signedOutAt: _was, ...now } = findCode(saved.domain, saved.intent) ?? saved;
    putBack(now);
  }
  const strange = saved?.changes === false ? (run.heldBack ?? []).filter((w) => !saved.heldBack?.includes(w)) : [];
  // One from before this was noted: it is told once, and then it is known, such as the statistics of a page.
  const own = saved && saved.heldBack === undefined && strange.length > 0 ? findCode(saved.domain, saved.intent) : null;
  if (own && own.version === saved!.version) putBack({ ...own, heldBack: strange });
  const said = answer(
    {
      ok: run.ok,
      id,
      ...(saved ? { version: saved.version, actionKind: saved.changes ? "write" : "read" } : {}),
      mode: run.usedBrowser ? "browser" : "direct",
      latencyMs: run.ms,
      llmTokensUsed: 0,
      items: run.items,
      ...(strange.length > 0 ? { heldBack: strange, careful: NOT_SENT } : {}),
      ...(run.files.length > 0 ? { files: run.files.map((f) => ({ file: f.savedPath, name: f.filename, bytes: f.bytes })) } : {}),
      ...(repair && Object.keys(repair).length > 0 ? { repair } : {}),
      ...(run.alreadySo ? { already: true, note: "It stood there already as asked, so nothing was sent." } : {}),
      ...signedInAgainSays(run),
      ...(run.first ? { begunAgain: `The first try sent nothing and ended with: ${run.first.split("\n")[0]}` } : {}),
      ...(run.fellBack ? { fellBack: `Without a browser it failed (${run.fellBack}), so it ran in the browser.` } : {}),
      ...(run.ok ? {} : failure(run, saved ?? undefined, profile)),
    },
    !run.ok,
  );
  return { ...said, run, ...(saved ? { saved } : {}), ...(repair?.repaired === true ? { isRepaired: true as const } : {}) };
}

export function failure(run: CodeRun, saved?: SavedCode, profile?: string): Record<string, unknown> {
  // What left is counted. Where nobody counts, a press may have changed something.
  const mayHaveChanged = run.sent !== undefined ? run.sent > 0 : saved?.changes === true && run.steps.length > 0;
  return {
    errorCode: run.errorCode,
    error: run.error,
    // Who calls it may write a name otherwise than it was taught, such as "Invoice 1042" for "1042".
    ...(saved?.tries[0] && !run.sent ? { worksWith: saved.tries[0].params } : {}),
    ...(run.line ? { line: run.line } : {}),
    ...(run.refused ? { refused: run.refused } : {}),
    ...(run.refused && !run.usedBrowser ? { next: "That is about these addresses and a plain request, not about the site. The page that people open is another matter: read it with fetch, or with page when it needs a browser. Only when that page itself refuses, or shows a check for people, the site has said no." } : {}),
    ...(run.page ? { page: run.page } : {}),
    ...(mayHaveChanged ? { stepsDone: run.steps, careful: "Something may have been changed already. Look at the record before anything is repeated." } : {}),
    ...(saved && !/^(?:WRONG_INPUTS|AUTH_REQUIRED|WRITE_OUTCOME_UNCERTAIN)$/.test(run.errorCode ?? "") ? { toRepair: { how: toRepair(saved), saved: { ...asWritten(saved), ...(profile && profile !== "default" ? { sessionProfile: profile } : {}) }, ...(saved.changes ? { form: CHANGE_FORM } : {}) } } : {}),
  };
}

/** What whoever writes it anew has to know of it: the same names that webrail_code takes. */
const asWritten = (c: SavedCode): Record<string, unknown> => ({ inputs: c.inputs, returns: c.returns, changes: c.changes, useSession: c.signedIn, ...(c.record ? { record: c.record } : {}), ...(c.reads ? { reads: c.reads } : {}), code: c.code, ...(c.whose ? { whose: c.whose } : {}), ...(c.check ? { check: c.check } : {}), ...(c.unseen ? { unseen: c.unseen } : {}) });
const toRepair = (c: SavedCode): string =>
  `Look at the site first, with webrail_code without save. When it refuses, or what the user asked for is not there, or more than one fits, the function is right as it is: tell the user. When the site has changed, write it anew: webrail_code with the same domain, intent and names, save: true, ${c.changes ? "and the user's values in tries. That does the job of the user as well, once. When what it was about to send is right after all, do the same with the code as it is." : `and in tries the user's values and ${JSON.stringify(c.tries[0]?.params ?? {})}.`} Then webrail_run does it again without AI.`;
