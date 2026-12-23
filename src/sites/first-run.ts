import type { CompiledRecordingResult } from "../compiler/recorder.js";
import { isSameList, printRecords } from "../compiler/find-records.js";
import type { ExtractedItem } from "../engine/extractor.js";
import { isReplaySafeHttpRequest, onlyLooks } from "../engine/safety-policy.js";
import type { Blueprint } from "../schema/blueprint.js";
import { rememberRun } from "./site-memory.js";

export interface FirstRun {
  /** The action was asked once more, without the page, and gave the same list. */
  ok: boolean;
  mode?: string;
  latencyMs?: number;
  /** Why it could not be asked, or what it gave instead. */
  reason?: string;
}

type Answer = { ok: boolean; items: ExtractedItem[]; mode?: string; latencyMs?: number; error?: string };

/**
 * Runs an action right after it was saved from a signed-in browser, so that "saved" means "works". The
 * list on the page is remembered first: when the site answers a plain request with something else, the
 * repair knows what to look for. Only for requests that can be repeated without changing anything, and
 * only for steps that look and search: a button would do once more what it did.
 */
export async function firstRun(
  saved: Blueprint,
  compiled: CompiledRecordingResult,
  run: (params: Record<string, string>, opts: { browserOnly?: boolean }) => Promise<Answer>,
): Promise<FirstRun> {
  const t1 = saved.tier1_http;
  if (saved.actionKind === "write" || (t1 && !isReplaySafeHttpRequest({ method: t1.method, actionKind: "read", urlTemplate: t1.urlTemplate, queryParams: t1.queryParams, bodyTemplate: t1.bodyTemplate }))) {
    return { ok: false, reason: "It is not repeated without being asked for." };
  }
  const params = compiled.sampleParams ?? {};
  const open = Object.entries(saved.inputs).filter(([name, def]) => def.required && def.default === undefined && params[name] === undefined);
  if (open.length > 0) return { ok: false, reason: `It needs a value for ${open.map(([n]) => n).join(", ")}.` };
  rememberRun(saved.id, params, compiled.sampleItems, { afterRepair: true });
  const records = printRecords(compiled.sampleItems);
  let last: Answer | undefined;
  const looks = onlyLooks(saved.tier2_dom?.steps ?? []);
  for (const browserOnly of [...(t1 ? [false] : []), ...(saved.tier2_dom && looks ? [true] : [])]) {
    last = await run(params, { browserOnly });
    if (last.ok && isSameList(records, last.items)) return { ok: true, mode: last.mode, latencyMs: last.latencyMs };
  }
  // A list that is not the one on the page must not be what a repair looks for later.
  rememberRun(saved.id, params, compiled.sampleItems, { afterRepair: true });
  if (!looks && !last?.ok) return { ok: false, reason: "Its steps press or fill in something that is no search, and that is not done again without being asked for." };
  return { ok: false, reason: last?.ok ? "It returned another list than the page shows." : last?.error };
}
