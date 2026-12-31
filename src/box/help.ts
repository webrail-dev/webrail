import { hasDone } from "./first-job.js";
import { keepWithNewCheck, repairCode, whetherItStands, type Why } from "./repair-code.js";
import { findCode, putBack, runCode, type CodeParams, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";

export interface Helped {
  run: CodeRun;
  repair: Record<string, unknown>;
}

/**
 * The code is stuck, and somebody is waiting for the job. An AI finishes the job first. What is done for the next jobs
 * comes afterwards, when the person has the answer.
 */
export async function helpWith(saved: SavedCode, params: CodeParams, stuck: CodeRun, why: Why, opts: RunCodeOptions = {}): Promise<Helped & { afterwards?: () => Promise<void> }> {
  let run = stuck;
  let repair: Record<string, unknown> = { repaired: false };
  let sentBy = saved;
  const later: (() => Promise<unknown>)[] = [];
  if (why === "changed" || why === "not-sure") {
    const r = await repairCode(saved, params, run, opts);
    repair = { repaired: r.repaired, why: r.why, ...(r.proof ? { proof: r.proof } : {}), seconds: Math.round(r.ms / 1000) };
    if (r.run) run = r.run;
    if (r.sentBy) sentBy = r.sentBy;
    if (r.isSignedOut) run = { ...run, errorCode: "AUTH_REQUIRED" };
    if (r.afterwards) later.push(r.afterwards);
  }
  // Something was sent, and nobody saw whether it was done. Before a person is called an AI goes and looks.
  if (!run.ok && run.sent) {
    const look = await whetherItStands(saved, params, run);
    repair = { ...repair, looked: look.because, ...(look.stands === false ? { sentAgain: true } : {}) };
    if (look.stands === true) {
      // Otherwise an AI would have to look each time.
      const sent = run;
      if (sent.errorCode === "SENT_NOT_SEEN") later.push(async () => {
        if ((await keepWithNewCheck(sentBy, params, look, sent)) !== null) return;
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
  return { run, repair, ...(later.length > 0 ? { afterwards: async () => { for (const go of later) await go().catch(() => {}); } } : {}) };
}
