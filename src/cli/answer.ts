import { WebRailRunner } from "../engine/runner.js";
import { resolveDefaultBlueprintsDir } from "../config/user-config.js";
import { BlueprintRegistry } from "../registry/store.js";
import { SIGN_IN_QUESTION } from "../engine/on-the-way-in.js";
import { SessionManager } from "../engine/session-manager.js";
import { ANSWER_HELP } from "./help.js";

/** `webrail answer …`: tells webrail once what it could not know, such as whether the words on a page mean yes. */
export async function runAnswerCommand(args: string[]): Promise<void> {
  if (args.length === 0 || args.includes("--help") || args.includes("-h") || args[0] === "help") return void console.log(ANSWER_HELP);
  const words: string[] = [];
  const flags: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const [name, ...rest] = args[i]!.split("=");
    if (name === "--json" || name === "--any-number" || name === "--beside") flags[name] = "true";
    else if (name === "--words" || name === "--press") {
      const value = rest.length > 0 ? rest.join("=") : args[++i];
      if (!value) throw new Error(`INVALID_PARAM: ${name} needs a value.`);
      flags[name] = value;
    } else if (args[i]!.startsWith("--")) throw new Error(`INVALID_PARAM: Unknown option ${args[i]}.`);
    else words.push(args[i]!);
  }
  const [site, action, id, said] = words;
  if (!site || !action || !id || words.length > 4 || (said && !/^(?:yes|no)$/i.test(said)) || (!said && !flags["--press"])) throw new Error('INVALID_PARAM: Use webrail answer <site> <action> <id> yes|no [--words "…"], or --press "…".');
  if (id === SIGN_IN_QUESTION) {
    const done = await new SessionManager().answerSignIn(site, flags["--press"] ?? "");
    if (!done.ok) process.exitCode = 1;
    if (flags["--json"]) return console.log(JSON.stringify(done.ok ? { ok: true, remembered: true } : done));
    return done.ok ? console.log("Signed in. From now on webrail presses it by itself. Run the action again.") : console.error(done.error);
  }
  const told = new WebRailRunner(new BlueprintRegistry(resolveDefaultBlueprintsDir())).takeAnswer(site, action, {
    id,
    ...(said ? { yes: said.toLowerCase() === "yes" } : {}),
    ...(flags["--words"] ? { words: flags["--words"] } : {}),
    ...(flags["--press"] ? { press: flags["--press"] } : {}),
    ...(flags["--any-number"] ? { anyNumber: true } : {}),
    ...(flags["--beside"] ? { beside: true } : {}),
  });
  if (told && !told.ok && told.errorCode !== "SITE_SAID_NO") {
    process.exitCode = 1;
    return flags["--json"] ? console.log(JSON.stringify(told)) : console.error(told.error);
  }
  if (flags["--json"]) return console.log(JSON.stringify({ ok: true, remembered: true }));
  console.log(told ? "Remembered. Nothing was sent." : "Remembered. Run the action again with the same values.");
}
