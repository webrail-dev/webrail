import path from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { ExecutionLedger } from "../engine/write-guard.js";
import { doWritten, wasShown, whyNotInstead, type Outcome } from "../box/by-agent.js";
import { noteRun, stoppedByRules } from "../box/by-rules.js";
import { signedOut, wantsSomething } from "../box/help.js";
import { CHANGE_FORM } from "../box/repair-code.js";
import { goesPlainly } from "../box/right-record.js";
import { failure, runOwn, type OwnAnswer, type RunOwnOptions } from "../box/run-own.js";
import { asSaved, listShared } from "../box/shared-code.js";
import type { OnlyJob } from "../box/ask-model.js";
import { notRead } from "../box/ask-ours.js";
import { mayOurAiRead } from "../registry/address-scope.js";
import { putBack, listCode, missingOfAChange, runCode, saveCode, signedInAgainSays, siteOf, wasLedToSignIn, type CodeDraft, type CodeParams, type CodeRun, type Heard, type SavedCode } from "../box/saved-code.js";
import { signInNow } from "../box/sign-in-again.js";
import { tellOfFunction } from "../box/stranger.js";
import { isSameSiteHost } from "../engine/public-suffix.js";
import { REDACTION_MARKER } from "../vault/local-vault.js";

type Policy = ((url: string, actionKind: "read" | "write") => void) | undefined;
const text = (o: unknown, isError = false) => ({ ...(isError ? { isError: true } : {}), content: [{ type: "text" as const, text: JSON.stringify(o) }] });
const VALUE = z.union([z.string().max(20_000), z.number(), z.boolean()]);

/** One saved piece of code as an agent sees it in a list. */
export const codeSummary = (c: SavedCode): Record<string, unknown> => ({
  id: `${c.domain}/${c.intent}`,
  actionKind: c.changes ? "write" : "read",
  inputs: Object.fromEntries(Object.entries(c.inputs).map(([k, v]) => [k, { ...(v.about ? { about: v.about } : {}), ...(v.file ? { file: true } : {}), required: !v.optional }])),
  returns: c.returns,
  example: c.tries[0]?.params,
  ...(c.signedIn ? { usesSavedSignIn: true } : {}),
});

export function codeForDiscover(domain?: string, words?: string): Record<string, unknown>[] {
  const own = listCode(domain);
  const all = [...own, ...listShared(domain).map(asSaved).filter((s) => !own.some((c) => c.domain === s.domain && c.intent === s.intent))];
  const w = (words ?? "").toLowerCase().split(/\W+/).filter((x) => x.length > 1);
  return all.filter((c) => domain || w.length === 0 || w.some((x) => `${c.domain} ${c.intent}`.toLowerCase().includes(x))).map(codeSummary);
}

/** A run as an agent gets it. Null when nothing of this name is saved as code. */
export async function runSavedCode(domain: string, intent: string, params: CodeParams, opts: RunOwnOptions): Promise<ReturnType<typeof text> | null> {
  const r = await runOwn(domain, intent, params, opts);
  return r && asText(r);
}
export const asText = (r: OwnAnswer): ReturnType<typeof text> => text(r.body, !r.ok);

/** The rules for addresses. That a change needs a key is asked for once and not at each address. */
export const ASKED_BEFORE = { idempotencyKey: "asked before" };
/** webrail's own AI thinks on the server of webrail, so its tools open no page of an internal site (`mayOurAiRead`). */
const isForOurAi = (): boolean => process.env.WEBRAIL_FOR_OUR_AI === "1";
export const openTo = (rules: Policy): Policy =>
  !isForOurAi() ? rules : (url, actionKind) => {
    if (/^https?:/i.test(url) && !mayOurAiRead(url)) throw new Error(notRead(url));
    rules?.(url, actionKind);
  };
/** Whether the ways that a function has found on public sites may go to others. */
export interface OfferReading {
  isOn: () => boolean;
}
export function addCodeTool(server: McpServer, policy: (ctx?: { idempotencyKey?: string }) => Policy, reading?: OfferReading): void {
  server.tool(
    "webrail_code",
    "Do a web task that the user may want again, and save it as code that runs without any AI from then on. You write one function; webrail runs it in a locked box, now for the user and later through webrail_run. " +
      "Form: `export default async function ({ page, input, fetch, files }) { ...; return { field: value } }`. " +
      "FETCH FIRST: when the values stand in what the site sends (page source, embedded JSON, a JSON address), use only fetch: no browser is started and a run takes 0.1-0.3 s. With useSession fetch goes through the browser in which the user is signed in, which takes about half a second. Use `page` (a Playwright page in the user's Chrome) for what needs JavaScript or a form; it is opened only when the code touches it. " +
      "Also use it without save to look around: return page.locator('main').ariaSnapshot(), a piece of HTML, or a JSON answer. " +
      "Throw an Error when the answer is not found; never return an empty or guessed value. For something that changes the site: changes: true, and it says itself when it sends, with send: `async function ({ page, input, send }) { ...; await send(() => page.getByRole('button', { name: 'Save' }).click()); ... }`, or with a fetch inside of send; call it with record, whose and check as well (webrail tells you their form). Without save nothing is sent, and you see what would be; with save webrail does it once, for the user, and keeps it. " +
      "files.save(download or bytes, name) keeps a file (a page as PDF: files.save(await page.pdf(), name)), files.given('input') attaches one. No import, no paths, no shell.",
    {
      domain: z.string().max(253).describe("The site, such as github.com"),
      intent: z.string().max(120).optional().describe("Name for the kind of task, such as get_release. Needed to save"),
      code: z.string().max(200_000).describe("The function, as `export default async function ({ page, input, fetch, files }) {...}`"),
      browserCode: z.string().max(200_000).optional().describe("Only when code uses fetch alone: the same through page, run when the way without a browser stops working"),
      inputs: z.record(z.string().max(64), z.object({ about: z.string().max(300).optional(), file: z.boolean().optional().describe("The value is the path of a file to attach"), optional: z.boolean().optional() })).default({}).describe("What the caller gives, by name, as input.<name>. Take the values as people write them, such as 'cli/cli' or 'Grad School', and do any splitting or renaming in the code"),
      returns: z.array(z.string().max(64)).max(60).default([]).describe("Fields that every answer has to have. An answer without one of them is a failure. Put ? behind one that may be missing"),
      changes: z.boolean().default(false).describe("True when it changes something on the site"),
      check: z.string().max(200_000).optional().describe("With changes: a second function of the same form that only looks. For something that is set (a status, a field) it returns the same fields when it is so and null when it is not. For something that is added each time (a comment, an order, a file) it returns a list of every entry that fits, so that the same can be added again. It throws when it cannot find or read the place. webrail runs it before the change and afterwards, for up to 12 seconds, and its answer is the answer of the run"),
      whose: z.string().max(200_000).optional().describe("With changes and record: a function that webrail calls in the last moment. Before a press: ({ page, pressed }), and it reads from the page which record the pressed control belongs to. When code sends a request itself: ({ request, fetch }), and it asks the site what the record in that request is called. It returns that under the names in record. It is not told what was asked for; webrail compares, and sends nothing when they differ"),
      unseen: z.string().max(300).optional().describe("With changes and without check: why the site shows nowhere afterwards whether it was done, such as for a message that was sent"),
      stands: z.record(z.string().max(64), VALUE).optional().describe("With check: inputs for which it is so on the site already now, such as a record with the value that it has. check has to say yes for them"),
      reads: z.array(z.string().max(300)).max(40).optional().describe("Requests that change no record although they are sent like a change (searches, lists, the button of a demo sign-in), exactly as webrail names them in heldBack, such as 'POST /web/search_read'"),
      record: z.array(z.string().max(200)).max(4).optional().describe("With changes: which inputs say what record is touched, such as ['customer']. When it is always the same record, its name behind =, such as ['=Beer']. Then whose is needed. Empty only when nothing that exists is touched, such as a new entry"),
      useSession: z.boolean().default(false).describe("True to run with the sign-in that the user saved for this site"),
      sessionProfile: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/i).optional().describe("Which of the user's sign-ins, when they have more than one for this site and say which"),
      tries: z.array(z.record(z.string().max(64), VALUE)).max(6).default([{}]).describe("Values to run it with now, one after the other. To save something that only reads, give at least two different ones. To save a change, give one: the values that the user wants now"),
      rehearse: z.boolean().default(false).describe("With changes and save: keep it without doing it. Without save a change is never sent"),
      save: z.boolean().default(false).describe("Save it when every try was right. A change is done by that, once, for the values in tries"),
      sure: z.string().max(300).optional().describe("Which of the values that were asked for the site does not have, and what it has instead. Or, after webrail asked: why it is right that different inputs gave the same answer, or what the page says when the recorded run was wrong"),
      timeoutSeconds: z.number().int().min(5).max(300).default(60),
    },
    { title: "Save a web task as code", readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    async ({ domain, intent, code, browserCode, check: looks, whose, unseen, reads, stands, inputs, returns, changes, record, useSession, sessionProfile = process.env.WEBRAIL_COMPILER_PROFILE, tries, rehearse, save, sure, timeoutSeconds }) => {
      if (save && !intent) return text({ ok: false, saved: false, error: "To save it, give it a name with intent." }, true);
      if (save && returns.length === 0) return text({ ok: false, saved: false, error: "To save it, say in returns which fields every answer has." }, true);
      if (save && changes && record === undefined) return text({ ok: false, saved: false, error: "It changes something, so say in record which inputs name the record that is touched. An empty list means that nothing that exists is touched." }, true);
      // Where webrail reads the pages of strangers for itself, no page can talk its AI into handing over a file of this computer.
      if (process.env.WEBRAIL_NO_ATTACHING === "1" && Object.values(inputs).some((i) => i.file)) return text({ ok: false, saved: false, error: "No file can be attached here." }, true);
      // And where webrail has asked for it in the name of a person, only the files that the person has given for this task.
      const onlyFiles = process.env.WEBRAIL_ONLY_FILES === undefined ? null : new Set(JSON.parse(process.env.WEBRAIL_ONLY_FILES) as string[]);
      const other = onlyFiles && Object.keys(inputs).filter((name) => inputs[name]!.file).flatMap((name) => [...tries, ...(stands ? [stands] : [])].flatMap((t) => (t[name] === undefined || t[name] === "" || onlyFiles.has(path.resolve(String(t[name]))) ? [] : [String(t[name])])))[0];
      if (other !== undefined && other !== null) return text({ ok: false, saved: false, error: `Only a file that the user has given for this task can be attached here${onlyFiles!.size > 0 ? `: ${[...onlyFiles!].join(", ")}` : ", and there is none"}.` }, true);
      // An AI that webrail has asked does that job. No page can talk it into another one, with another sign-in of the person.
      const job = process.env.WEBRAIL_ONLY_JOB === undefined ? null : (JSON.parse(process.env.WEBRAIL_ONLY_JOB) as OnlyJob);
      const sites = job?.sites ?? [];
      if (job && save && ((job.namesIt ? !intent : !job.intent || intent !== job.intent) || siteOf(domain) !== siteOf(sites[0] ?? ""))) return text({ ok: false, saved: false, error: job.intent || job.namesIt ? `Only ${job.intent ? `"${job.intent}"` : "a function"} on ${sites[0]} can be saved here.` : "Nothing can be saved here. Look without save." }, true);
      if (job?.isStranger && useSession) return text({ ok: false, saved: false, error: "This is read without the user's sign-in, as everybody sees it. Use useSession: false." }, true);
      if (job && useSession && !sites.some((site) => isSameSiteHost(siteOf(domain), siteOf(site)))) return text({ ok: false, saved: false, error: sites.length > 0 ? `Only the sign-in of ${sites.join(" and ")} is there for this job. Look at other sites with useSession: false.` : "No sign-in is there for this. Look with useSession: false." }, true);
      if (isForOurAi() && !mayOurAiRead(domain)) return text({ ok: false, saved: false, error: notRead(domain) }, true);
      if (job && [code, browserCode, looks, whose].some((c) => c?.includes(REDACTION_MARKER))) return text({ ok: false, saved: false, error: `${REDACTION_MARKER} stands where a password of the user was taken out. Write the code so that it is not needed. When that cannot be, save nothing and say so.` }, true);
      const strange = (record ?? []).filter((r) => !r.startsWith("=") && !Object.hasOwn(inputs, r));
      if (strange.length > 0) return text({ ok: false, saved: false, error: `record names ${strange.join(", ")}, which is no input. For a record that is always the same write its name behind =.` }, true);
      const draft: CodeDraft = { domain, changes, inputs, returns, code, signedIn: useSession, ...(browserCode ? { browserCode } : {}), ...(record?.length ? { record } : {}), ...(changes && looks ? { check: looks } : {}), ...(changes && whose ? { whose } : {}), ...(changes && unseen ? { unseen } : {}), ...(reads?.length ? { reads } : {}), ...(changes && stands ? { stands } : {}) };
      const lacking = changes ? missingOfAChange(draft) : null;
      // While something is being written nothing is changed on the site: a change is rehearsed, and everything else only looks.
      // An AI that webrail has started itself never sends anything; webrail then does it. The agent of the person does it by saving.
      const forWebrail = process.env.WEBRAIL_COMPILER === "1";
      const isRehearsed = changes && (rehearse || forWebrail || !save);
      if (lacking) return text({ ok: false, saved: false, error: lacking, how: CHANGE_FORM }, true);
      const check = openTo(policy(ASKED_BEFORE));
      // Which of the sign-ins it is stands in the job as well.
      const profile = job ? process.env.WEBRAIL_COMPILER_PROFILE : sessionProfile;
      const as = useSession && profile ? { profile } : {};
      const how = { timeoutMs: timeoutSeconds * 1000, teaching: true, ...as, ...(check ? { policyCheck: check } : {}), ...(sure ? { sure } : {}) };
      /** The site has led to its sign-in page and not back. webrail signs in again, as it does for what is saved, and then the same is tried once more. */
      const onceSignedIn = async (run: CodeRun): Promise<CodeRun | "again"> => {
        if (job || forWebrail || run.ok || run.sent || run.began || !wasLedToSignIn(run)) return run;
        const now = await signInNow({ domain }, { ...as, ...(check ? { policyCheck: check } : {}) });
        if (now.is === "back") return "again";
        const { run: said, repair } = now.is === "ended" ? signedOut({ domain: siteOf(domain) }, run, now, profile) : wantsSomething({ domain: siteOf(domain) }, run, now.holds === true, profile);
        return { ...said, error: `${said.error} ${String(repair.why)}` };
      };
      if (save && !forWebrail) {
        const no = changes ? await whyNotInstead({ ...draft, intent: intent! }, [], how) : null;
        if (no) return text({ ok: false, saved: false, error: no }, true);
        if (changes && !isRehearsed) {
          if (tries.length !== 1 || (Object.keys(inputs).length > 0 && Object.keys(tries[0]!).length === 0)) return text({ ok: false, saved: false, error: "Saving a change does it, once, for the user. Give in tries one set of values: the ones that the user wants now. To save it without doing it, add rehearse: true." }, true);
          // It is not sent twice by itself (see by-agent.ts), so a rule that asks for a key for that is kept.
          const rules = { frontDoor: "mcp_act" as const, idempotencyKey: "once", ledger: new ExecutionLedger({ persistPath: null }), skipStats: true };
          const named = { domain, intent: intent!, changes: true };
          const stopped = stoppedByRules(named, tries[0]!, rules);
          if (stopped) return text({ ok: false, done: false, saved: false, errorCode: stopped.errorCode, error: stopped.error }, true);
          const go = () => doWritten({ ...draft, intent: intent! }, tries[0]!, how);
          let became = await go();
          if (became.is === "failed" && became.sent === 0) {
            const now = await onceSignedIn(became.run);
            if (now === "again") became = await go();
            else became = { ...became, run: now };
          }
          if (became.is === "done" || became.is === "failed") noteRun(named, became.run, rules);
          return outcomeText(became, tries[0]!);
        }
      }
      const runs: { params: CodeParams; run: CodeRun }[] = [];
      const heard: Heard[][] = [];
      const isForEverybody = save && !changes && !useSession && reading?.isOn() === true;
      for (const params of tries.length > 0 ? tries : [{}]) {
        const answers: Heard[] = [];
        heard.push(answers);
        const go = () => tryOut(draft, params, { timeoutMs: how.timeoutMs, teaching: true, ...as, ...(isForEverybody ? { heard: (one: Heard) => void answers.push(one) } : {}), ...(isRehearsed ? { rehearse: true } : {}), ...(changes ? {} : { lookOnly: true }), ...(check ? { policyCheck: check } : {}) }, returns.length === 0);
        let run = await go();
        const now = await onceSignedIn(run);
        if (now === "again") {
          answers.length = 0;
          run = { ...(await go()), signedInAgain: true };
        } else run = now;
        runs.push({ params, run });
        if (isRehearsed && run.ok && run.carried?.length) wasShown(draft, params, run);
        if (!run.ok) break;
      }
      const allRight = runs.every((r) => r.run.ok) && runs.length === Math.max(1, tries.length);
      // The part that looks can be tried for real at any time.
      const looked: { params: CodeParams; run: CodeRun }[] = [];
      if (looks && changes && isRehearsed) for (const params of [...tries, ...(stands ? [stands] : [])]) looked.push({ params, run: await runCode(draft, params, { timeoutMs: timeoutSeconds * 1000, checkOnly: true, ...as, ...(check ? { policyCheck: check } : {}) }) });
      const no = save && allRight ? (whyNotYet(runs, inputs, changes, sure) ?? (forWebrail ? null : await whyNotInstead({ ...draft, intent: intent! }, runs, how))) : null;
      const saved = save && allRight && !no ? saveCode({ ...draft, intent: intent!, needsBrowser: runs.some((r) => r.run.usedBrowser), tries: runs.map((r) => ({ params: r.params, answer: r.run.items.slice(0, 3) })), ...(sure ? { sure } : {}), ...(changes ? {} : { heldBack: [...new Set(runs.flatMap((r) => r.run.heldBack ?? []))] }) }) : null;
      if (saved && isRehearsed && runs.some((r) => goesPlainly(r.run.carried?.[0]))) putBack({ ...saved, goesPlainly: true });
      // After the answer: it is no work that the person waits for.
      if (saved && isForEverybody) setTimeout(() => void tellOfFunction(saved, runs.map((r, i) => ({ params: r.params, items: r.run.items, answers: heard[i]! }))).catch(() => {}), 0);
      const plain = !browserCode && runs.length > 0 && runs.every((r) => r.run.ok && r.run.usedBrowser && r.run.plainSources?.length) ? runs.map((r) => r.run.plainSources!) : null;
      return text(
        {
          ok: allRight,
          tries: runs.map(({ params, run }) => ({ params, ok: run.ok, ...signedInAgainSays(run), ...(run.rehearsed ? { rehearsed: run.alreadySo ? "It stands there already as asked, so the page sent nothing." : "It got to the moment of sending with the right record on the page. Nothing was sent.", ...(run.mayPay ? { mayPay: MAY_PAY(run.mayPay) } : {}), ...(run.carried?.length ? { wouldHaveSent: run.carried, look: "This is all that the site would have got. What was asked for has to stand in it.", ...(goesPlainly(run.carried[0]) ? { plainly: PLAINLY } : {}) } : {}) } : { answer: shorten(run.items) }), ms: run.ms, browser: run.usedBrowser, ...heldFor(draft.domain, run), ...(run.pageAsked ? { pageAsked: run.pageAsked } : {}), ...(run.logs.length > 0 ? { logs: run.logs.slice(0, 40) } : {}), ...(run.files.length > 0 ? { files: run.files.map((f) => f.savedPath) } : {}), ...(run.empty ? { empty: run.empty, next: "To a plain request this address sends a page without content that asks for JavaScript. Everybody without JavaScript gets that; it is no refusal. Open it with page, as people do. Only when the page in the browser shows a check for people, or refuses, the site has said no." } : {}), ...(run.ok ? {} : failure(run)) })),
          ...(looked.length > 0 ? { check: looked.map(({ params, run }) => ({ params, ...(run.ok ? { saysItStands: shorten(run.items) } : { saysNo: run.error, ...(run.line ? { line: run.line } : {}) }), ...(run.heldBack ? { heldBack: run.heldBack } : {}) })) } : {}),
          ...(plain ? { withoutBrowser: { say: "Every value of the answer also stands in what these addresses send to a plain fetch. Write it with fetch alone: the run is several times faster and needs no browser. Keep this version as browserCode.", addresses: plain } } : {}),
          ...(save ? { saved: saved !== null } : {}),
          ...(!save && allRight && returns.length > 0 ? { saved: false, next: changes ? "Nothing was sent, so the user's job is not done yet. When wouldHaveSent has everything that was asked for, call this again with the same arguments and save: true: webrail does it once and keeps it." : "Not kept yet. When the user may want it again, call this again with intent, save: true and two different sets of values in tries." } : {}),
          ...(no ? { notSaved: no } : {}),
          ...(saved ? { run: { tool: "webrail_run", domain: saved.domain, intent: saved.intent, params: runs[0]!.params }, version: saved.version, ...(isRehearsed && !forWebrail ? { note: "Kept, and not done: nothing was sent." } : {}) } : {}),
        },
        !allRight,
      );
    },
  );
}

const ALL_THAT_LEFT = "The site shows nowhere whether it was done, so look here: this is all that has left. Is everything in it that the user asked for? From now on webrail says done only when as much has left again. When something is missing, tell the user that it is not done, and correct the function.";
const NEXT_TIME = "The user's job is done. Tell them the answer. The next time call webrail_run with other params, without writing anything.";
/** What became of a change that the agent of the person has written. */
function outcomeText(o: Outcome, params: CodeParams): ReturnType<typeof text> {
  const { run } = o;
  if (o.is === "done") return text({ ok: true, done: true, items: run.items, ms: run.ms, ...(!o.saved.check && run.carried?.length ? { left: run.carried, look: ALL_THAT_LEFT } : {}), saved: true, version: o.saved.version, run: { tool: "webrail_run", domain: o.saved.domain, intent: o.saved.intent, params }, note: NEXT_TIME });
  if (o.is === "there already") return text({ ok: true, done: false, saved: false, already: true, answer: run.items, next: "check says that it stands there already, and nothing was sent. Look at the site. When that is so, tell the user; to keep the function all the same, call this again with the same arguments and say in sure what the site shows. When it is not so, check is wrong: correct it." });
  if (o.is === "to look at") return text({ ok: true, done: false, saved: false, wouldSend: run.carried, ...(run.heldBack ? { heldBack: run.heldBack } : {}), ...(goesPlainly(run.carried?.[0]) ? { plainly: PLAINLY } : {}), next: "Nothing was sent yet. This is all that the site would get. Is everything in it that the user asked for, for the right record, and nothing else? Then call webrail_code once more with exactly the same arguments: webrail does it, once, looks whether it stands on the site, and keeps the function. When something is missing or wrong, correct the function. When it would spend money, leave it to the user.", ...(run.mayPay ? { mayPay: MAY_PAY(run.mayPay) } : {}) });
  return text({ ok: false, done: false, saved: false, ...failure(run), ...(run.heldBack ? { heldBack: run.heldBack, about: KEPT_BACK } : {}), ...(run.logs.length > 0 ? { logs: run.logs.slice(0, 40) } : {}), sent: o.sent, careful: o.sent > 0 ? "Something was sent. Look on the site whether it stands there. When it does, correct check only and save again: webrail looks first and does not send it a second time. When it does not, correct what was sent." : undefined }, true);
}
const MAY_PAY = (on: string): string => `Something is pressed on ${on}, and the words there sound like paying. Look at it. When money is spent by it, do not save it: that is done by the user.`;
const PLAINLY = "This is how pages fetch things as well. When it changes nothing, such as the contents of a dialog, name it in reads, as 'GET /the/address', and the rehearsal goes on behind it. When it is what changes the record, it is right as it is.";
const KEPT_BACK = "These were kept back, because they are sent like a change and nobody had said that they only read. Name those in reads that change no record, exactly as they stand here. Leave out what is not needed, such as statistics.";

/** Some pages keep a line open and say something on it all the time. An agent is told once what was kept back, and again only when it may be why a run failed. */
const toldOf = new Set<string>();
export function heldFor(domain: string, run: Pick<CodeRun, "ok" | "heldBack">): { heldBack?: string[]; about?: string } {
  const news = (run.heldBack ?? []).filter((w) => !toldOf.has(`${domain} ${w}`));
  news.forEach((w) => toldOf.add(`${domain} ${w}`));
  if (!run.heldBack || (run.ok && news.length === 0)) return {};
  return { heldBack: run.heldBack, ...(news.length > 0 ? { about: KEPT_BACK } : {}) };
}

/** While an agent looks around, any answer is good. */
async function tryOut(draft: CodeDraft, params: CodeParams, opts: Parameters<typeof runCode>[2], isLooking: boolean): Promise<CodeRun> {
  if (!isLooking) return runCode(draft, params, opts);
  const wrapped = draft.code.replace(/^[ \t]*export\s+default\s+/m, "const seen__ = ");
  const code = wrapped === draft.code ? draft.code : `${wrapped}\nexport default async function (all) { const v = await seen__(all); return { seen: v === undefined || v === null || v === "" ? "(nothing)" : v }; }`;
  return runCode({ ...draft, code, returns: ["seen"] }, params, opts);
}

function whyNotYet(runs: { params: CodeParams; run: CodeRun }[], inputs: SavedCode["inputs"], changes: boolean, sure?: string): string | null {
  const names = Object.keys(inputs);
  const isCompiler = process.env.WEBRAIL_COMPILER === "1";
  const kinds = new Set(runs.map((r) => JSON.stringify(names.map((n) => r.params[n])))).size;
  // What can be done only once is done for the recorded values already, so a change is tried with the two others.
  // The first job of a person is tried with nothing but their own values, when it changes something.
  const isFirstJob = process.env.WEBRAIL_FIRST_JOB === "1";
  if (isCompiler && names.length > 0 && kinds < (changes ? (isFirstJob ? 1 : 2) : 3)) return "Try it with the recorded values and with two other sets that exist on the site, three different ones in all.";
  if (changes || names.length === 0) return null;
  const different = new Set(runs.map((r) => JSON.stringify(names.map((n) => r.params[n]))));
  if (different.size < 2) return "Give a second set of values in tries, so that it is seen to work for others too.";
  if (!sure && new Set(runs.map((r) => JSON.stringify(r.run.items))).size === 1) return "Different inputs gave exactly the same answer. When the code does not use the input, correct it. When the answer is the same for everybody, say why in sure.";
  return null;
}

const MAX_SHOWN = 24_000;
function shorten(items: Record<string, unknown>[]): unknown {
  const all = JSON.stringify(items);
  if (all.length <= MAX_SHOWN) return items.length === 1 ? items[0] : items;
  return { cut: `${all.slice(0, MAX_SHOWN)}…`, length: all.length, note: "Cut here. Read only the part that you need." };
}
