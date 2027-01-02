import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { resolveParams } from "../engine/extractor.js";
import { normalizeBlueprintProvidedParams } from "../engine/safety-policy.js";
import type { Blueprint } from "../schema/blueprint.js";
import { withAddressInputs } from "../sites/address-parts.js";
import { addressRules, stoppedByRules, type Rules } from "./by-rules.js";
import { findCode, keptAt, runAgain, type CodeParams, type CodeRun, type RunCodeOptions, type SavedCode } from "./saved-code.js";

/**
 * A function that an AI has written because the page of a saved recipe had changed. It stands in for exactly that recipe: it
 * is kept by the recipe's mark, apart from what the person's own agent has saved, and it counts only as long as that recipe is
 * the one that would run. Whoever learns the page again, or gets another version from the shared list or from a colleague,
 * has another recipe, and this is out of the way by itself.
 */
const inOrder = (v: unknown): unknown =>
  Array.isArray(v) ? v.map(inOrder) : v !== null && typeof v === "object" ? Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, x]) => [k, inOrder(x)])) : v;
/** What it asks for, where, what it reads there and what it says of itself, for whoever writes the function reads that. Not how often it ran, and not the values that are remembered for it. */
const markOf = (bp: Blueprint): string =>
  crypto.createHash("sha256").update(JSON.stringify(inOrder([bp.domain, bp.intent, bp.description, Object.entries(bp.inputs).map(([name, def]) => [name, def.required, def.description]).sort(([a], [b]) => (a! < b! ? -1 : 1)), bp.tier1_http, bp.tier2_dom, bp.outputContract?.requiredFields]))).digest("hex").slice(0, 32);
/** With a sign-in and without one a site shows different pages. */
export const placeOf = (bp: Blueprint, signedIn: boolean): string => path.join(os.homedir(), ".webrail", "repaired", `${markOf(bp)}${signedIn ? "-signed-in" : ""}`);
export const standInOf = (bp: Blueprint, signedIn: boolean): SavedCode | null => (bp.actionKind === "read" ? findCode(bp.domain, bp.intent, placeOf(bp, signedIn)) : null);
/** Somebody has looked at the page of this one already, so the recipe alone is not what works. */
export const hasStandIn = (bp: Blueprint): boolean => standInOf(bp, false) !== null || standInOf(bp, true) !== null;

/** What it is given: the values of this time, and those that are remembered for it. Null when one is missing. How many are shown is no question to the page. */
export function givenTo(bp: Blueprint, params: Record<string, string | number | boolean | undefined>): CodeParams | null {
  const { inputs } = withAddressInputs(bp);
  try {
    const all = resolveParams(inputs, normalizeBlueprintProvidedParams(bp, params));
    return Object.fromEntries(Object.entries(all).filter(([name]) => name !== "limit" && Object.hasOwn(inputs, name)));
  } catch {
    return null;
  }
}

export type StandInOptions = Rules & Pick<RunCodeOptions, "policyCheck" | "profile" | "timeoutMs"> & { signedIn: boolean };
/** `isRight`: with the inputs that were right before it still works, so there is nothing for these. */
export type StoodIn = CodeRun & { isRight?: true };
/** Null when there is none. When it does not do it the recipe is tried: a site can show its old page again. */
export async function runStandIn(bp: Blueprint, params: Record<string, string | number | boolean | undefined>, opts: StandInOptions): Promise<StoodIn | null> {
  const saved = standInOf(bp, opts.signedIn);
  const given = saved && givenTo(bp, params);
  if (!saved || !given || stoppedByRules(saved, given, opts)) return null;
  const policyCheck = opts.policyCheck ?? addressRules(opts);
  const how = { ...(policyCheck ? { policyCheck } : {}), ...(opts.profile ? { profile: opts.profile } : {}), ...(opts.timeoutMs ? { timeoutMs: opts.timeoutMs } : {}) };
  // Every run of an action comes by here, and hardly one needs what follows.
  const [{ learnFrom, runSaved }, { whyItFailed }] = await Promise.all([import("./run-saved.js"), import("./repair-code.js")]);
  return keptAt(placeOf(bp, opts.signedIn), async () => {
    const run = await runAgain(() => runSaved(saved, given, how), 0);
    learnFrom(saved, run, given, opts.profile);
    return !run.ok && (await whyItFailed(saved, given, run, how)) === "input" ? { ...run, isRight: true as const } : run;
  });
}
