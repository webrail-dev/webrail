import fs from "node:fs";
import path from "node:path";
import { mayTell, tellOf } from "../wrap/tell.js";
import { recall, remember, takeCorrected, wrap } from "../wrap/wrap.js";
import { WRAP_HELP } from "./help.js";

/** The Python that a person gets who writes its name. One of the script's own is written in front of it. */
function python(): string {
  const names = process.platform === "win32" ? ["python.exe", "py.exe"] : ["python3", "python"];
  return names.find((name) => (process.env.PATH ?? "").split(path.delimiter).some((dir) => dir && fs.existsSync(path.join(dir, name)))) ?? names[0]!;
}

/** The exit code: 0 a good run, 1 the script failed, 2 a wrong call, 3 it ended well and gave nothing. */
export async function runWrapCommand(argv: string[]): Promise<number> {
  const cut = argv.indexOf("--");
  const own = cut < 0 ? argv : argv.slice(0, cut);
  let args = cut < 0 ? [] : argv.slice(cut + 1);
  let command: string[] | undefined;
  const say = (s: string): void => void process.stderr.write(`webrail wrap: ${s}\n`);
  let script = "";
  let site: string | undefined;
  let readsOnly = false;
  let repair = true;
  let isStatus = false;
  let isCorrectedWanted = false;
  for (let i = 0; i < own.length; i++) {
    const a = own[i]!;
    if (a === "--help" || a === "-h") return console.log(WRAP_HELP), 0;
    if (a === "--site") site = own[++i];
    else if (a === "--agent") {
      const agent = own[++i];
      if (agent !== "codex" && agent !== "claude") return say("--agent is codex or claude"), 2;
      process.env.WEBRAIL_COMPILER_AGENT = agent;
    } else if (a === "--reads-only") readsOnly = true;
    else if (a === "--no-repair") repair = false;
    else if (a === "--no-share") process.env.WEBRAIL_DISABLE_SHARE = "1";
    else if (a === "--status") isStatus = true;
    else if (a === "--use-corrected") isCorrectedWanted = true;
    else if (a.startsWith("-") || script) return say(`unknown: ${a}. Arguments of the script stand behind --`), 2;
    else script = a;
  }
  // `webrail wrap -- uv run bot.py args`: the command as it is, with its script in it.
  const at = script ? -1 : args.findIndex((a) => a.endsWith(".py"));
  if (at > 0) [command, script, args] = [args.slice(0, at), args[at]!, args.slice(at + 1)];
  if (!script && args.length > 0) return say(`no Python script is named in: ${args.join(" ")}. A script for Node stands in front of --`), 2;
  if (!script) return console.log(WRAP_HELP), 2;
  if (!fs.existsSync(script)) return say(`there is no ${script}`), 2;
  if (script.endsWith(".py")) command ??= [python()];
  if (isStatus) {
    const m = recall(script);
    console.log(JSON.stringify({ script: m.script, goodRuns: m.good.map((g) => ({ args: g.args, at: g.at })), sends: m.sent, corrections: m.patches }, null, 2));
    return 0;
  }
  if (isCorrectedWanted) {
    const taken = takeCorrected(script);
    if ("why" in taken) return say(taken.why), 2;
    say(`the corrected script is used from now on. The script as it was: ${taken.kept}`);
  }
  const r = await wrap(script, { args, readsOnly, repair, hears: mayTell(), tell: say, ...(command ? { command } : {}), ...(site ? { site } : {}) }).catch((err: NodeJS.ErrnoException) => {
    if (err.code === "ENOENT" && err.syscall?.startsWith("spawn")) return null;
    throw err;
  });
  if (!r) return say(`there is no program ${command?.[0]}`), 2;
  process.stdout.write(r.printed);
  if (r.ok) {
    // The answer is out, so nobody waits for this. What was not fully seen can hold a word that somebody has typed.
    if (r.heard && !r.report.isUnseen) {
      const m = recall(script);
      const told = await tellOf({ script, args, result: r.result, heard: r.heard }, m.told, (line) => console.error(line)).catch(() => null);
      if (told) remember({ ...m, told });
    }
    return 0;
  }
  say(r.notRepaired ? `not corrected: ${r.notRepaired}` : r.why!.split("\n")[0]!);
  return r.report.error || !/^(?:the script ended without an error|the result )/.test(r.why ?? "") ? 1 : 3;
}
