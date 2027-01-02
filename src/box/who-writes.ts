import { compilerAgent } from "./ask-model.js";
import { isInJob, type Stuck } from "./ask-ours.js";
import type { CodeParams, CodeRun, SavedCode } from "./saved-code.js";

/** Whether whoever repairs is at work already, or was chosen by hand. Otherwise it is looked first who does it, and whether they have tried in vain (`lentForRepair`). */
export const isWriterThere = (at?: string | readonly string[]): boolean => {
  const agent = compilerAgent(at);
  return Boolean(agent) && (agent !== "webrail" || isInJob());
};

export const stuckOf = (saved: SavedCode, params: CodeParams, run: CodeRun): Stuck => ({ name: `${saved.domain}/${saved.intent}`, text: saved.code, this: [params, run.error], at: [saved.domain] });
