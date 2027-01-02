import { WEBRAIL } from "../config/own-command.js";
import { isWriterThere } from "./who-writes.js";
import { noteRepair } from "./ask-ours.js";
import { hasDone } from "./first-job.js";
import { isNew, keepWithNewCheck, placeOf, repairCode, whetherItStands, whole, whyItFailed, WHY_NOT, type Why } from "./repair-code.js";
import { learnFrom, runSaved } from "./run-saved.js";
import { findCode, putBack, runCode, wasLedToSignIn, type CodeParams, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";
import { signInNow, type SignInNow } from "./sign-in-again.js";

export interface Helped {
  run: CodeRun;
  repair: Record<string, unknown>;
  /** It is stuck for this reason, and nobody is there who writes it anew. */
  still?: Why;
  /** Somebody has looked, and it was right to stop: what was asked for is not there, or the sign-in has ended. */
  isRight?: true;
}

export const signedOut = (saved: Pick<SavedCode, "domain">, run: CodeRun, now: Extract<SignInNow, { is: "ended" }>, profile?: string): Helped => ({
  run: { ...run, errorCode: "AUTH_REQUIRED", error: `${saved.domain} has signed the user out, and webrail could not sign in again by itself.${now.say ? ` ${now.say}` : ""}` },
  repair: { repaired: false, why: `the sign-in has ended. The user signs in again with: ${WEBRAIL} login https://${saved.domain}${profile && profile !== "default" ? ` --profile ${profile}` : ""}` },
});

/** The site has led to its sign-in page, and the sign-in holds, or nobody can find out. No AI can answer there for the person. */
export const wantsSomething = (saved: Pick<SavedCode, "domain">, run: CodeRun, holds: boolean, profile?: string): Helped => ({
  run: { ...run, errorCode: "AUTH_REQUIRED", error: `${saved.domain} has led to its sign-in page and not back${holds ? ", although the user is still signed in. It may want something else of them there, such as a second confirmation." : ", and webrail could not find out whether the user is signed out."}` },
  repair: { repaired: false, why: `${holds ? "the site asks the user for something. They" : "the user has to look. They"} open it once themselves with: ${WEBRAIL} login https://${saved.domain}${profile && profile !== "default" ? ` --profile ${profile}` : ""}` },
});

/**
 * The function needs the sign-in of the person, and nothing has been sent. Whether that has ended is asked of the site before
 * anybody looks for a fault in the function, and before the same is waited for once more.
 */
async function afterTheSignIn(saved: SavedCode, params: CodeParams, stuck: CodeRun, opts: RunCodeOptions, isSeen: boolean): Promise<Helped | { run: CodeRun; isOther: true }> {
  const now = await signInNow(saved, { ...opts, since: Date.now() - stuck.ms }, isSeen);
  if (now.is === "ended") return signedOut(saved, stuck, now, opts.profile);
  if (now.is === "other" && wasLedToSignIn(stuck)) return wantsSomething(saved, stuck, now.holds === true, opts.profile);
  if (stuck.began || (now.is === "other" && !stuck.ranOut)) return { run: stuck, isOther: true };
  const again = await runSaved(saved, params, opts);
  const run: CodeRun = { ...again, ms: stuck.ms + again.ms, ...(now.is === "back" ? { signedInAgain: true as const } : { first: stuck.error ?? "no answer" }) };
  learnFrom(saved, run, params, opts.profile);
  return run.ok ? { run, repair: {} } : { run, isOther: true };
}

/**
 * The code is stuck, and somebody is waiting for the job. An AI finishes the job first. What is done for the next jobs
 * comes afterwards, when the person has the answer.
 */
export async function helpWith(saved: SavedCode, params: CodeParams, stuck: CodeRun, why: Why, opts: RunCodeOptions = {}): Promise<Helped & { afterwards?: () => Promise<void> }> {
  let run = stuck;
  let repair: Record<string, unknown> = { repaired: false };
  let sentBy = saved;
  if (why === "ask-the-site") {
    // That this page asks for a sign-in somebody has seen before.
    const isSeen = run.page !== undefined && saved.signedOutAt === placeOf(run.page.url);
    const r = await afterTheSignIn(saved, params, run, opts, isSeen);
    if (!("isOther" in r)) return r;
    run = r.run;
    saved = findCode(saved.domain, saved.intent) ?? saved;
    sentBy = saved;
    why = await whyItFailed(saved, params, run, opts);
    if (why === "input" || why === "site" || why === "sign-in") return { run, repair: { repaired: false, why: WHY_NOT[why] } };
    if (!isWriterThere(saved.domain)) return { run, repair: {}, still: why };
  }
  const later: (() => Promise<unknown>)[] = [];
  const t0 = Date.now();
  const was = saved;
  /** Somebody has tried to write it anew, and nobody has found that it was right to stop. */
  let isForUs = false;
  let isRight = false;
  if (why === "changed" || why === "not-sure") {
    const r = await repairCode(saved, params, run, opts);
    isForUs = !r.isRightToStop;
    isRight = r.isRightToStop === true || r.isSignedOut === true;
    repair = { repaired: r.repaired, why: r.why, ...(r.proof ? { proof: r.proof } : {}), seconds: Math.round(r.ms / 1000) };
    if (r.run) run = r.run;
    if (r.sentBy) sentBy = r.sentBy;
    if (r.isSignedOut) {
      const back = await afterTheSignIn(findCode(saved.domain, saved.intent) ?? saved, params, run, opts, true);
      if (!("isOther" in back)) return back;
      run = back.run;
    }
    if (r.afterwards) later.push(r.afterwards);
  }
  // Something was sent, and nobody saw whether it was done. Before a person is called an AI goes and looks.
  if (!run.ok && run.sent) {
    const look = await whetherItStands(saved, params, run, opts.profile);
    repair = { ...repair, looked: look.because, ...(look.stands === false ? { sentAgain: true } : {}) };
    if (look.stands === true) {
      // Otherwise an AI would have to look each time.
      const sent = run;
      if (sent.errorCode === "SENT_NOT_SEEN") later.push(async () => {
        if ((await keepWithNewCheck(sentBy, params, look, sent, opts.profile)) !== null) return;
        const now = findCode(saved.domain, saved.intent);
        if (now) hasDone(now, sent, params, true);
      });
      repair = { ...repair, why: "it was done, and only the part that looks afterwards did not see it" };
      run = { ...run, ok: true, items: [look.answer!], errorCode: undefined, error: undefined };
    }
    // Somebody has seen that nothing of it is there. The same again would send the same again, so whoever writes is
    // told what was sent and that it has not arrived. Then it is done once more, and not a third time.
    else if (look.stands === false) {
      if (sentBy !== saved) putBack(sentBy);
      isForUs = true;
      const r = await repairCode(sentBy, params, { ...run, error: `${run.error} Somebody has looked since: ${look.because}${run.carried?.length ? ` This was sent:\n${run.carried.join("\n\n")}` : ""}` }, opts);
      run = r.run ?? (await runCode(sentBy, params, opts));
      if (r.repaired) repair = { ...repair, repaired: true, why: r.why };
      else if (!run.ok && sentBy !== saved) putBack(saved);
      if (r.afterwards) later.push(r.afterwards);
    }
    else run = { ...run, error: `${look.stands === "partly" ? "It is done in part" : "It may have been done"}: ${look.because} (${run.error})` };
  }
  // What was written anew is new again.
  const anew = run.ok && repair.repaired === true ? findCode(saved.domain, saved.intent) : null;
  if (anew) hasDone(anew, run, params, true);
  if (isForUs && (anew || !run.ok)) noteRepair({ at: was.domain, name: was.intent, why: isNew(was) ? "new" : why === "not-sure" ? "record-not-sure" : "page-changed", seconds: Math.round((Date.now() - t0) / 1000), language: "js", before: whole(was), after: anew ? whole(anew) : null, theirs: [params, was.tries, was.stands, was.record?.filter((w) => w.startsWith("=")).map((w) => w.slice(1)), anew?.tries, anew?.stands, run.items] });
  return { run, repair, ...(isRight && !run.ok ? { isRight: true as const } : {}), ...(later.length > 0 ? { afterwards: async () => { for (const go of later) await go().catch(() => {}); } } : {}) };
}
