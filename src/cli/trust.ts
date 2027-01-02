import path from "node:path";
import { createInterface } from "node:readline/promises";
import { plainText } from "../engine/plain-text.js";
import { agreeTo, isNewFile, losesToOwn, needsWord } from "../lockfile/agreed-files.js";
import { loadProjectTools, type ProjectToolDefinition } from "../lockfile/promoter.js";
import { resolveDefaultBlueprintsDir } from "../config/user-config.js";
import { BlueprintRegistry } from "../registry/store.js";
import { TRUST_HELP } from "./help.js";

/** One action of the folder for the person: what it does, and the address that it asks. */
function describe(tool: ProjectToolDefinition, withSignIn: boolean, isOther = false): string {
  const bp = tool.blueprint;
  const would = needsWord(bp, withSignIn);
  const asks = bp.tier1_http ? `${bp.tier1_http.method ?? "GET"} ${bp.tier1_http.urlTemplate}` : (bp.tier2_dom?.steps.find((s) => s.action === "goto")?.urlTemplate ?? "");
  return [`  ${plainText(bp.id)}  (.webrail/tools/${tool.slug}.json)`, `    It would ${would.length > 0 ? would.join(", and ") : "read a public page"}.`, ...(asks ? [`    ${plainText(asks).slice(0, 300)}`] : []), ...(isOther ? ["    You have your own version of this saved. Agree, and this one is used here instead."] : [])].join("\n");
}

const isPrivate = (tool: ProjectToolDefinition): boolean => tool.blueprint.visibility === "private";
const isPerson = (): boolean => process.stdin.isTTY === true && process.stdout.isTTY === true;

async function hearsYes(question: string): Promise<boolean> {
  const prompt = createInterface({ input: process.stdin, output: process.stderr });
  return /^y(?:es)?$/i.test((await prompt.question(question).finally(() => prompt.close())).trim());
}

/** Somebody types a command that needs their word about a file of this folder. True when they have given it. */
export async function askAboutTool(tool: ProjectToolDefinition, withSignIn: boolean): Promise<boolean> {
  if (!isPerson()) return false;
  console.error(`This action comes from a file in this folder:\n${describe(tool, withSignIn)}\n`);
  if (!(await hearsYes("Use it? [y/N] "))) return false;
  agreeTo(tool.blueprint);
  return true;
}

export async function runTrustCommand(args: string[], cwd = process.cwd()): Promise<void> {
  if (args.includes("help") || args.includes("--help") || args.includes("-h")) return void console.log(TRUST_HELP);
  if (args.length > 0) throw new Error(`INVALID_PARAM: Unknown: ${args.join(" ")}. \`webrail trust\` shows what the actions of this folder do, and asks.`);
  // Whoever keeps an action private can run it with a sign-in, also when the file does not ask for one.
  const registry = new BlueprintRegistry(resolveDefaultBlueprintsDir());
  const isOther = (t: ProjectToolDefinition): boolean => losesToOwn(registry, t);
  const fresh = loadProjectTools(cwd).filter((t) => isNewFile(t.blueprint) && (isPrivate(t) || needsWord(t.blueprint).length > 0 || isOther(t)));
  if (fresh.length === 0) return void console.log("Nothing to agree to: no action in this folder needs your word.");
  console.log(`These actions come from files in ${path.resolve(cwd)}:\n\n${fresh.map((t) => describe(t, isPrivate(t), isOther(t))).join("\n\n")}\n`);
  if (!isPerson()) throw new Error("CONFIRMATION_REQUIRED: Only a person can agree to them. Run `webrail trust` in a terminal yourself.");
  if (!(await hearsYes(`Use ${fresh.length === 1 ? "it" : "them"} on this computer? [y/N] `))) return void console.log("Nothing was changed.");
  agreeTo(...fresh.map((t) => t.blueprint));
  console.log(`Agreed. ${fresh.length === 1 ? "It runs" : "They run"} from now on like your own actions. When a file changes, webrail asks again.`);
}
