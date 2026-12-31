export interface Tokens { input: number; cached: number; output: number }
const all: Tokens = { input: 0, cached: 0, output: 0 };
/** What the strong model was asked in this process, for the line that each job leaves in jobs.jsonl. */
export const spend = (t: Tokens): void => void ((all.input += t.input), (all.cached += t.cached), (all.output += t.output));
export const spentSoFar = (): Tokens => ({ ...all });
