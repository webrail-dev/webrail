import { askConfiguredModel, hasModelKey, scrubTextForLlm } from "./llm-synthesizer.js";
import type { RepairOptions } from "./repair.js";

/**
 * The model that may finish a repair on this machine, if there is one. A key given to webrail itself
 * (`WEBRAIL_LLM_API_KEY`) is meant for this. A general key in the environment is used only when the person
 * switched that on, and so are pages behind a sign-in.
 */
/** Whether the text of a page behind a sign-in may be shown to a model that nobody asked in this moment. */
export function mayShowPrivatePages(allow?: boolean): boolean {
  return allow !== false && (allow === true || process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true");
}

export function modelForRepair(opts: { allow?: boolean; signedIn: boolean }): RepairOptions["askModel"] {
  if (opts.allow === false || !hasModelKey()) return undefined;
  const switchedOn = mayShowPrivatePages(opts.allow);
  const givenToUs = Boolean(process.env.WEBRAIL_LLM_API_KEY?.trim());
  if (!switchedOn && !(givenToUs && !opts.signedIn)) return undefined;
  return ({ system, prompt }) => askConfiguredModel({ systemPrompt: system, userPrompt: scrubTextForLlm(prompt), attempt: 1 });
}
