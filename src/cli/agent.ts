import { askCompiler } from "../box/ask-model.js";
import { AGENTS, connect, connected, disconnect, isOwnAgent, keyForClaude, startOf, withOwn, type OwnAgent } from "../box/own-agent.js";
import { AGENT_HELP } from "./help.js";

const WAIT_MS = 120_000;
/** How each one is signed in when it gives no answer. */
const SIGN_IN: Record<OwnAgent, string> = { codex: "Sign in with `codex login`", claude: "Check your API key" };

/** A question with an easy answer, through all that a repair goes through. Whoever answers it can repair. */
async function answers(agent: OwnAgent): Promise<boolean> {
  const at = { agent, asked: 0, answered: 0 };
  // By its name, or webrail's own AI would answer for a paying team.
  process.env.WEBRAIL_COMPILER_AGENT = agent;
  await withOwn(at, () => askCompiler("Answer with the one word ready. Use no tool.", {}, WAIT_MS)).catch(() => null);
  delete process.env.WEBRAIL_COMPILER_AGENT;
  return at.answered > 0;
}

export async function runAgentCommand(args: string[], askHidden: (label: string) => Promise<string>): Promise<number> {
  const wantJson = args.includes("--json");
  const [sub, ...more] = args.filter((arg) => arg !== "--json");
  if (sub === "help" || args.includes("--help") || args.includes("-h")) return console.log(AGENT_HELP), 0;
  if (more.length > 0 || (sub !== undefined && sub !== "off" && sub !== "status" && !isOwnAgent(sub))) throw new Error(`INVALID_PARAM: Unknown: ${[sub, ...more].join(" ")}. Use codex, claude, status or off.`);
  const tell = (said: string, o: Record<string, unknown>): void => console.log(wantJson ? JSON.stringify(o, null, 2) : said);

  if (sub === "off") {
    const was = disconnect();
    tell(was ? `Disconnected. webrail won't ask your ${AGENTS[was]} on its own anymore.` : "No agent was connected.", { ok: true, agent: null });
    return 0;
  }
  if (sub === "status") {
    const is = connected();
    tell(is ? `Your ${AGENTS[is]} is connected. It fixes what breaks when no agent is running. To disconnect it: webrail agent off` : "No agent is connected. To connect your Codex or Claude Code: webrail agent", { ok: true, agent: is });
    return 0;
  }

  const wanted = (isOwnAgent(sub) ? [sub] : (Object.keys(AGENTS) as OwnAgent[])).filter((agent) => startOf(agent));
  const why: string[] = [];
  // An earlier choice in the surroundings would answer in the place of the one that is tried here.
  delete process.env.WEBRAIL_COMPILER_AGENT;
  delete process.env.WEBRAIL_REPAIR_AGENT;
  for (const agent of wanted) {
    let key: string | undefined;
    if (agent === "claude") {
      key = keyForClaude();
      if (!key && process.stdin.isTTY && !wantJson) key = (await askHidden("Your Anthropic API key (hidden): ")).trim() || undefined;
      if (!key) {
        why.push("Claude Code needs an API key for this. Set ANTHROPIC_API_KEY and run `webrail agent claude` again.");
        continue;
      }
      process.env.ANTHROPIC_API_KEY = key;
    }
    if (!wantJson) console.log(`Asking your ${AGENTS[agent]} a short question to see if it answers...`);
    if (await answers(agent)) {
      connect(agent, key);
      tell(`Connected. When something breaks and no agent is running, your ${AGENTS[agent]} fixes it.${agent === "claude" ? " Your API key is kept in the vault on this computer." : ""} To disconnect it: webrail agent off`, { ok: true, agent });
      return 0;
    }
    why.push(`${AGENTS[agent]} is on this computer but didn't answer. ${SIGN_IN[agent]}, then run \`webrail agent ${agent}\` again.`);
  }
  if (wanted.length === 0) why.push(isOwnAgent(sub) ? `${AGENTS[sub]} isn't installed on this computer. Install it, then run \`webrail agent ${sub}\` again.` : "Neither Codex nor Claude Code is installed on this computer. Install one, then run `webrail agent` again.");
  if (wantJson) console.log(JSON.stringify({ ok: false, agent: connected(), error: why.join(" ") }, null, 2));
  else for (const line of why) console.error(line);
  return 1;
}
