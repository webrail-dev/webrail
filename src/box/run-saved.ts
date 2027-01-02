import { compilerAgent } from "./ask-model.js";
import { hasDone, lookLater, newcomer } from "./first-job.js";
import { isNew } from "./repair-code.js";
import { goesPlainly, learnt, withForm } from "./right-record.js";
import { putBack, runCode, type CodeParams, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";

/** Runs what is saved with everything that is known about it. */
export const runSaved = (saved: SavedCode, params: CodeParams, how: RunCodeOptions): Promise<CodeRun> =>
  runCode(saved, params, { ...how, ...newcomer(saved, params), isPlain: saved.goesPlainly === true || (saved.accepted?.some(goesPlainly) ?? false), ...(saved.sends ? { sends: saved.sends } : {}), ...(saved.accepted ? { accepted: saved.accepted } : {}) });

/** What a run has shown is kept for the next one. */
export function learnFrom(saved: SavedCode, run: CodeRun, params: CodeParams, profile?: string): SavedCode {
  if (run.ok && run.sent && run.left?.length) {
    const sends = learnt(saved.sends, run.left);
    if (JSON.stringify(sends) !== JSON.stringify(saved.sends)) putBack((saved = { ...saved, sends }));
  }
  // Somebody has looked at another form before it was sent. Nobody has to do so again.
  const accepted = run.ok && saved.accepted ? withForm(saved.accepted, run.form, params) : saved.accepted;
  if (accepted !== saved.accepted) putBack((saved = { ...saved, accepted }));
  if (run.neededAMoment) putBack((saved = { ...saved, isPatient: true }));
  // The person has the answer. While the function is new, somebody looks at the site once more on their own.
  if (run.ok && isNew(saved)) {
    if (run.sent && saved.check && compilerAgent(saved.domain)) lookLater({ domain: saved.domain, intent: saved.intent, params, answer: run.items, ...(profile ? { profile } : {}), ...(run.carried ? { carried: run.carried } : {}) });
    saved = hasDone(saved, run, params);
  }
  return saved;
}
