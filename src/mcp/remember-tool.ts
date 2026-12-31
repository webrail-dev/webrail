import fs from "node:fs";
import path from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { readFirstRun } from "../box/compile.js";
import { FirstRun, recordingsDir, startCompiling, type Goal, type Recording } from "../box/recording.js";

const text = (o: unknown, isError = false) => ({ ...(isError ? { isError: true } : {}), content: [{ type: "text" as const, text: JSON.stringify(o) }] });
const VALUE = z.union([z.string().max(4000), z.number(), z.boolean()]);

/** Every tool call of an agent is written down as it happens, so the agent has nothing to think of. */
export function recordFirstRuns(server: McpServer, requestsOf: (sessionId: string) => Recording["requests"]): FirstRun {
  const run = new FirstRun();
  const tool = server.tool.bind(server) as (...a: unknown[]) => unknown;
  (server as unknown as { tool: (...a: unknown[]) => unknown }).tool = (...a: unknown[]) => {
    const name = String(a[0]);
    const go = a.pop() as (args: unknown, extra: unknown) => Promise<{ content?: { type: string; text?: string }[] }>;
    a.push(async (args: unknown, extra: unknown) => {
      const before = (args as { sessionId?: string } | undefined)?.sessionId;
      const held = before ? requestsOf(before) : [];
      const r = await go(args, extra);
      try {
        const said = (r.content ?? []).map((c) => c.text ?? "").join("\n");
        run.note(name, args, said, (id) => { const now = requestsOf(id); return now.length > 0 ? now : held; });
      } catch {
        // A recording is a help for later. It never disturbs the run itself.
      }
      return r;
    });
    return tool(...a);
  };
  return run;
}

/** Whether a recording for this name is still being turned into code, and how it ended when it is over. */
export function compiling(domain: string, intent: string): { isBusy: boolean; ended?: { ok: boolean; why: string } } {
  let files: string[] = [];
  try {
    files = fs.readdirSync(recordingsDir()).filter((f) => /^[0-9a-f]+\.json$/.test(f));
  } catch {
    return { isBusy: false };
  }
  const mine = files
    .map((f) => path.join(recordingsDir(), f))
    .map((f) => ({ f, at: fs.statSync(f).mtimeMs }))
    .sort((a, b) => b.at - a.at)
    .find(({ f }) => { try { const g = (JSON.parse(fs.readFileSync(f, "utf8")) as Recording).goal; return g.domain === domain && g.intent === intent; } catch { return false; } });
  if (!mine) return { isBusy: false };
  const done = mine.f.replace(/\.json$/, ".result.json");
  if (fs.existsSync(done)) return { isBusy: false, ended: JSON.parse(fs.readFileSync(done, "utf8")) as { ok: boolean; why: string } };
  return { isBusy: Date.now() - mine.at < 20 * 60_000 };
}

export async function waitForCompiler(domain: string, intent: string, maxMs: number): Promise<ReturnType<typeof compiling>> {
  const until = Date.now() + maxMs;
  let c = compiling(domain, intent);
  while (c.isBusy && Date.now() < until) {
    await new Promise((r) => setTimeout(r, 1000));
    c = compiling(domain, intent);
  }
  return c;
}

export function addRememberTool(server: McpServer, run: FirstRun): void {
  server.tool(
    "webrail_remember",
    "Call this once when you have finished a web task with webrail that may be needed again, with other values too. Say what was asked, what came from the user and what you found. webrail has recorded how you did it, writes a short program from that, and tries it with other values by itself. You write no code and need not try it. From then on webrail_run does it without AI.",
    {
      domain: z.string().max(253).describe("The site, such as github.com"),
      intent: z.string().max(120).describe("Name for this kind of task, such as get_latest_release"),
      task: z.string().max(1500).describe("What the task is, in one or two sentences, for any values and without those of this time: where to look, what exactly is meant, what has to be left out"),
      given: z.record(z.string().max(64), VALUE).default({}).describe("What came from the user, by name, word for word as the user wrote it this time, such as {repo: 'cli/cli'}. Leave no word out"),
      others: z.array(z.record(z.string().max(64), VALUE)).max(3).default([]).describe("Other values that you know somebody will ask for. Leave it out when you know of none"),
      answer: z.record(z.string().max(64), z.union([VALUE, z.array(VALUE).max(50)])).describe("What you found, by name, such as {tag: 'v2.1.0'}. After a change: what the page shows now"),
      changes: z.boolean().default(false).describe("True when it changed something on the site"),
      record: z.array(z.string().max(200)).max(4).default([]).describe("With changes: which of the given names say what record was touched, such as ['customer']. Empty when nothing that exists was touched, such as a new entry or a form that is sent"),
      files: z.array(z.string().max(64)).max(4).default([]).describe("Which of the given names are files"),
      useSession: z.boolean().default(false).describe("True when it needs the sign-in that the user saved"),
    },
    { title: "Remember this task", readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    async (a) => {
      if (!run.hasSteps()) return text({ ok: false, error: "Nothing was recorded. Do the task once with the tools of webrail, then call this." }, true);
      if (Object.keys(a.answer).length === 0) return text({ ok: false, error: "Say in answer what was found." }, true);
      const strange = [...a.record, ...a.files].filter((k) => !k.startsWith("=") && !Object.hasOwn(a.given, k));
      if (strange.length > 0) return text({ ok: false, error: `${strange.join(", ")} is not among the names in given.` }, true);
      const others = a.others.filter((o) => Object.keys(a.given).every((k) => Object.hasOwn(o, k)) && Object.keys(a.given).some((k) => o[k] !== a.given[k]));
      const goal: Goal = { domain: a.domain, intent: a.intent, task: a.task, given: a.given, answer: a.answer, changes: a.changes, record: a.record, files: a.files, signedIn: a.useSession, others };
      // Somebody reads what was done while the page is still open: what is missing can be done now, and not found out next time.
      const read = await readFirstRun({ id: "", at: "", goal, steps: run.soFar(), requests: [] });
      if (read.notDone) return text({ ok: false, remembered: false, notDone: read.notDone, next: "It is not done yet. Go on from there: open the page again, use action='help' with your goal when you do not see how, and call webrail_remember once more when the page shows that it is done. When it cannot be done, tell the user so." }, true);
      if (read.isMislabelled) return text({ ok: false, remembered: false, next: "This task changes something on the site. Call webrail_remember once more with the same values and changes: true, and say in record which of the given names say what record was touched (empty when something new was made)." }, true);
      startCompiling(run.finish(read.goal));
      return text({ ok: true, remembered: true, note: "webrail is writing and testing it now, which takes a minute or two. You are done. When it is right it can be run with webrail_run.", run: { tool: "webrail_run", domain: a.domain, intent: a.intent, params: a.given } });
    },
  );
}
