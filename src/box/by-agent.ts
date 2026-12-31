import { sameAnswer } from "./repair-code.js";
import { goesPlainly, withForm } from "./right-record.js";
import { findCode, isWhole, putBack, runCode, saveCode, siteOf, type CodeDraft, type CodeParams, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";

/**
 * The agent of the person writes the function itself. It is the AI that they work with anyway, so nothing has to be chosen,
 * paid or trusted beside it. A change that it has written does the job that the person wants now, once, and is kept when
 * the site shows that it was done.
 */
export type Outcome =
  /** Nothing was sent. The agent looks at what would leave, and says it once more. */
  | { is: "to look at"; run: CodeRun }
  | { is: "done"; run: CodeRun; saved: SavedCode }
  | { is: "there already"; run: CodeRun }
  | { is: "failed"; run: CodeRun; /** How often something has left for the site, in all tries of this job. */ sent: number };

const MOST_SENT = 3;
const inOrder = (p: CodeParams): unknown => Object.entries(p).sort(([a], [b]) => (a < b ? -1 : 1));
const whole = (d: CodeDraft): unknown[] => [siteOf(d.domain), d.code, d.whose, d.check, d.record, d.reads, d.unseen, d.signedIn];
/** Functions that were shown, with what they would send. */
const seen = new Map<string, string[]>();
const nameOf = (d: CodeDraft, given: CodeParams): string => JSON.stringify([whole(d), inOrder(given)]);
/** The agent has seen what this function would send for these values. */
export const wasShown = (d: CodeDraft, given: CodeParams, run: CodeRun): void => {
  seen.set(nameOf(d, given), run.form ? [run.form] : []);
  if (goesPlainly(run.carried?.[0])) plain.add(nameOf(d, given));
};

/** What has left for the site while this agent was still writing, by job. */
const left = new Map<string, { sent: number; stood: number | null; /** The functions that have sent something. The same one does not do so again. */ by: Set<string>; /** What stood in sure by then. It is no answer to what was asked afterwards. */ sure?: string }>();
/** Functions whose rehearsal showed that they change by a plain request or on an open line. */
const plain = new Set<string>();

/**
 * An agent waits for a tool only so long, and then calls again with the same words. It gets what became of its first call:
 * while that is still at work, and for a while afterwards. Who wants the same once more has webrail_run for it.
 */
const calls = new Map<string, { of: Promise<Outcome>; until: number; /** What it has left behind has to be there still. */ savedAt?: string }>();
const REMEMBERED_MS = 15 * 60_000;
export async function doWritten(d: CodeDraft & { intent: string }, given: CodeParams, opts: RunCodeOptions & { sure?: string } = {}): Promise<Outcome> {
  const name = JSON.stringify([d.intent, nameOf(d, given)]);
  const last = calls.get(name);
  if (last && Date.now() < last.until && (!last.savedAt || findCode(d.domain, d.intent)?.savedAt === last.savedAt)) return last.of;
  const of = write(d, given, opts);
  calls.set(name, { of, until: Infinity });
  const became = await of.catch(() => null);
  if (became?.is === "done") calls.set(name, { of, until: Date.now() + REMEMBERED_MS, savedAt: became.saved.savedAt });
  else calls.delete(name);
  return of;
}

async function write(d: CodeDraft & { intent: string }, given: CodeParams, opts: RunCodeOptions & { sure?: string }): Promise<Outcome> {
  const { sure, ...how } = opts;
  const job = JSON.stringify([siteOf(d.domain), d.intent, inOrder(given)]);
  const so = left.get(job) ?? { sent: 0, stood: null, by: new Set<string>() };
  const name = nameOf(d, given);
  const before = findCode(d.domain, d.intent);
  const keep = (run: CodeRun): Outcome => {
    left.delete(job);
    seen.delete(name);
    const isSame = before !== null && JSON.stringify(whole(before)) === JSON.stringify(whole(d));
    const accepted = withForm(isSame ? before.accepted : [], run.form, given);
    const saved: SavedCode = { ...saveCode({ ...d, needsBrowser: run.usedBrowser, tries: [{ params: given, answer: run.items.slice(0, 3) }], ...(sure ? { sure } : {}) }), proven: 0, ...(accepted.length > 0 ? { accepted } : {}), ...(run.sent && run.left?.length ? { sends: run.left } : {}) };
    putBack(saved);
    return { is: "done", run, saved };
  };
  // An earlier version may have done it, and only its check did not see it. Then it is not done once more.
  if (d.check) {
    const looked = await runCode(d, given, { ...how, checkOnly: true });
    const count = looked.ok ? looked.items.length : 0;
    if (so.sent > 0 && looked.ok && count > (so.stood ?? 0)) return keep({ ...looked, items: looked.items.slice(-1), sent: 0 });
    so.stood ??= count;
  }
  const no = (error: string): Outcome => ({ is: "failed", sent: so.sent, run: { ok: false, items: [], errorCode: "SENT_NOT_SEEN", error, logs: [], files: [], steps: [], ms: 0, usedBrowser: true } });
  if (so.sent >= MOST_SENT) return no(`It was sent ${so.sent} times and check does not see it. It is not sent again.`);
  const isAnswered = sure !== undefined && sure !== so.sure;
  if (so.by.has(name) && !isAnswered) return no("This very function has sent something for these values already, and it is not known whether it was done. It is not sent again as it is. Look on the site and ask the user. When it is not there and they want it sent once more, call this again with their answer in sure.");
  if (so.sent > 0 && !d.check && !isAnswered) return no("Something was sent for these values already, and the site does not show whether it arrived. Ask the user whether it is to be sent once more. When they say so, call this again with their answer in sure.");
  if (!seen.has(name)) {
    const run = await runCode(d, given, { ...how, rehearse: true });
    if (!run.ok) return { is: "failed", run, sent: so.sent };
    if (run.alreadySo && !sure) return { is: "there already", run };
    if (!run.alreadySo) {
      wasShown(d, given, run);
      return { is: "to look at", run };
    }
  }
  const run = await runCode(d, given, { ...how, isPlain: plain.has(name), accepted: seen.get(name) ?? [] });
  so.sent += run.sent ?? 0;
  if (run.sent) {
    so.by.add(name);
    if (sure) so.sure = sure;
  }
  left.set(job, so);
  if (run.ok && run.alreadySo && so.sent === 0 && !sure) return { is: "there already", run };
  return run.ok ? keep(run) : { is: "failed", run, sent: so.sent };
}

/**
 * Somebody writes anew what is saved already, because the page has changed. Then the new one has to give the names that the
 * old one gave, and for what was read before the same answers, unless the site itself has new ones.
 */
export async function whyNotInstead(d: CodeDraft & { intent: string }, runs: { params: CodeParams; run: CodeRun }[], opts: RunCodeOptions & { sure?: string } = {}): Promise<string | null> {
  const { sure, ...how } = opts;
  const was = findCode(d.domain, d.intent);
  if (!was) return null;
  const bare = (names: string[]): string[] => names.map((r) => r.replace(/\?$/, ""));
  const lost = [...bare(was.returns).filter((r) => !bare(d.returns).includes(r)), ...Object.keys(was.inputs).filter((k) => !Object.hasOwn(d.inputs, k))];
  if (lost.length > 0) return `Under this name something is saved already that also has ${lost.join(", ")}. Keep its names, or save yours under another intent.`;
  if (was.changes !== d.changes) return `Under this name something is saved already that ${was.changes ? "changes something" : "only reads"}. Save yours under another intent.`;
  if (d.changes || sure || was.tries.length === 0) return null;
  let differs = "";
  for (const t of was.tries.filter((x) => isWhole(x, was.inputs)).slice(0, 3)) {
    const run = runs.find((r) => JSON.stringify(inOrder(r.params)) === JSON.stringify(inOrder(t.params)))?.run ?? (await runCode(d, t.params, how));
    if (run.ok && sameAnswer(t.answer, run.items) >= 0.5) return null;
    differs ||= `For ${JSON.stringify(t.params)} the saved version gave ${JSON.stringify(t.answer).slice(0, 600)}, and this one ${run.ok ? `gives ${JSON.stringify(run.items.slice(0, 3)).slice(0, 600)}` : `fails: ${run.error}`}`;
  }
  return `${differs}. When it reads the wrong place, correct it. When the site itself has new values, say in sure how you have seen it.`;
}
