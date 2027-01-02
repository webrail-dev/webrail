import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { Job } from "../box/first-job.js";
import { answerOf, isSignedInJob, jobFor, startJob, takeCutOff } from "../box/jobs.js";
import { findCode } from "../box/saved-code.js";
import { answerText, cutOff, stillWorking } from "../box/run-own.js";
import { ASKED_BEFORE, asText, runSavedCode } from "./code-tool.js";

const text = (o: unknown, isError = false) => ({ ...(isError ? { isError: true } : {}), content: [{ type: "text" as const, text: JSON.stringify(o) }] });
/** Many agents wait for a tool no longer than a minute. */
const WAIT_MS = 50_000;
const VALUE = z.union([z.string().max(4000), z.number(), z.boolean()]);

/** An agent hands over what the person wants. It is done now by a strong model, which leaves behind what does it from then on. */
export function addDoTool(server: McpServer, policy: (ctx?: { idempotencyKey?: string }) => ((url: string, actionKind: "read" | "write") => void) | undefined = () => undefined): void {
  server.tool(
    "webrail_do",
    "Hand over a task on a website that is not saved yet, also one behind a sign-in or one that changes something: webrail does it now for the user and remembers how. Takes about a minute or two the first time; from then on webrail_run does it in a second. Look first whether it is saved already (see the list of saved sites). You need not open the site yourself.",
    {
      url: z.string().max(2000).describe("Where the task begins, such as https://portal.example/invoices"),
      intent: z.string().max(120).describe("Name for this kind of task, such as approve_invoice"),
      task: z.string().max(1500).describe("What the user wants, in one or two sentences, for any values: where, what exactly, what has to be left out. The values of this time go into given"),
      given: z.record(z.string().max(64), VALUE).default({}).describe("The values of this time, by name, word for word as the user wrote them, such as {invoice: 'Invoice 1042'}. Leave no word out, and none of them empty"),
      answer: z.array(z.string().max(64)).min(1).max(20).describe("Names of what the user wants back, such as ['status']. After a change: what shows that it is done"),
      files: z.array(z.string().max(64)).max(4).default([]).describe("Which of the given names are paths of files"),
      useSession: z.boolean().default(false).describe("True when the user is signed in there"),
    },
    { title: "Do this task", readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    async (a) => {
      if (!URL.canParse(a.url)) return text({ ok: false, error: "url is no address" }, true);
      const strange = a.files.filter((k) => !Object.hasOwn(a.given, k));
      if (strange.length > 0) return text({ ok: false, error: `${strange.join(", ")} is not among the names in given.` }, true);
      // Whoever writes the function would take a missing word for one that does not matter.
      const empty = Object.keys(a.given).filter((k) => String(a.given[k]).trim() === "");
      if (empty.length > 0) return text({ ok: false, error: `${empty.join(", ")} is empty in given, and nothing was done yet. The request of the user has the values of this time: read it again and call webrail_do again now, with those values word for word. When the user really said nothing about one of them, leave its name out. When something is to be emptied, say so in task and leave its name out.` }, true);
      const domain = new URL(a.url).host;
      const job: Job = { domain, url: a.url, intent: a.intent, task: a.task, given: a.given, fields: a.answer, files: a.files, signedIn: a.useSession };
      const check = policy(ASKED_BEFORE);
      let asked = jobFor(job);
      if (!asked && isSignedInJob(job)) return text({ ok: false, error: "This task was begun with the user's sign-in, and its answer is not fetched yet. Call webrail_do again with the same arguments and useSession: true. Nothing was begun a second time." }, true);
      if (!asked && takeCutOff(job)) return asText(cutOff(`${domain}/${a.intent}`));
      if (asked?.isOther) {
        // Somebody is just finding out how this is done, for other values.
        if (!(await answerOf(asked, WAIT_MS))) return asText(stillWorking());
        asked = null;
      }
      if (!asked) {
        // It is known already: then it is simply done.
        const known = findCode(domain, a.intent);
        if (known && Object.keys(known.inputs).every((k) => Object.hasOwn(a.given, k) || known.inputs[k]!.optional)) return (await runSavedCode(domain, a.intent, a.given, { ownProcess: true, ...(check ? { policyCheck: check } : {}) }))!;
        asked = startJob(job);
      }
      const r = await answerOf(asked, WAIT_MS);
      if (!r) return asText(stillWorking());
      return asText(answerText(r, job));
    },
  );
}
