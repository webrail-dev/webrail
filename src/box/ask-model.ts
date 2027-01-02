import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { leadsInside, mayOurAiRead } from "../registry/address-scope.js";
import { askOurs, isOurs, notRead } from "./ask-ours.js";
import { keyForClaude, ownAtWork, startOf } from "./own-agent.js";
import type { CodeParams } from "./saved-code.js";
import { spend } from "./spending.js";

export interface Said {
  text: string;
  ms: number;
  model: string;
  tokens?: { input: number; cached: number; output: number };
}

/**
 * A strong model that writes and corrects the functions instead of the agent that the person works with. Most people need
 * none: their own agent writes them (see by-agent.ts). It is webrail's own AI for a paying team (see ask-ours.ts), or a coding
 * agent on this computer, chosen with WEBRAIL_COMPILER_AGENT and WEBRAIL_COMPILER_MODEL; "none" chooses nobody. The one that
 * `webrail agent` has connected is asked only while nobody else is there (see own-agent.ts). It gets nothing but the box of
 * webrail to try things in. `at`: the sites that it is about, for webrail's own AI does not read the pages of every one.
 */
export const compilerAgent = (at: string | readonly string[] = []): string | undefined => {
  const named = process.env.WEBRAIL_COMPILER_AGENT?.trim() || process.env.WEBRAIL_REPAIR_AGENT?.trim();
  return named === "none" ? undefined : named && named !== "webrail" ? named : isOurs() && [at].flat().every(mayOurAiRead) ? "webrail" : ownAtWork()?.agent;
};

/** A program cannot be started with a zero in its arguments, and a page may send and answer anything. */
export const asText = (s: string): string => s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]+/g, "\ufffd");

/** What the person has given as files. No page can talk the AI into attaching another one (see code-tool.ts). */
export const filesGiven = (inputs: Record<string, { file?: boolean }>, ...given: CodeParams[]): { WEBRAIL_ONLY_FILES: string } => ({
  WEBRAIL_ONLY_FILES: JSON.stringify(Object.keys(inputs).flatMap((name) => (inputs[name]!.file ? given.flatMap((g) => (typeof g[name] === "string" ? [path.resolve(g[name])] : [])) : []))),
});

/** What its tools may do (see code-tool.ts). `sites`: where they may use the sign-in. `about`: what else it is told of. */
export interface OnlyJob {
  sites?: string[];
  intent?: string;
  about?: string[];
  /** What is written reads as a stranger does, so nobody looks with the sign-in of the person. */
  isStranger?: boolean;
  /** Nobody has asked for it by name: whoever writes it says what it is called. */
  namesIt?: boolean;
}
const only = (job: OnlyJob): { WEBRAIL_ONLY_JOB: string } => ({ WEBRAIL_ONLY_JOB: JSON.stringify(job) });
/** The job that it is asked for. Without `intent` it only looks: nothing is saved. */
export const onlyFor = (sites: string | string[], intent?: string, more: string[] = [], isStranger = false): { WEBRAIL_ONLY_JOB: string } => only({ sites: [sites].flat(), ...(intent ? { intent } : {}), about: more, ...(isStranger ? { isStranger } : {}) });
/** A function for everybody, which has no name yet. */
export const forEverybody = (site: string): { WEBRAIL_ONLY_JOB: string } => only({ sites: [site], isStranger: true, namesIt: true });
/** It is only told of these sites: it gets no sign-in there and saves nothing. */
export const about = (sites: string | readonly string[]): { WEBRAIL_ONLY_JOB: string } => only({ about: [sites].flat() });

export async function askCompiler(asked: string, more: Record<string, string>, timeoutMs: number, picture?: Buffer): Promise<Said> {
  const prompt = asText(asked);
  const job = JSON.parse(more.WEBRAIL_ONLY_JOB ?? "{}") as OnlyJob;
  const sites = [...(job.sites ?? []), ...(job.about ?? [])];
  const agent = compilerAgent(sites);
  if (agent === "webrail" || (!agent && compilerAgent())) for (const site of sites) if (await leadsInside(site)) throw new Error(notRead(site));
  if (!agent) throw new Error("no compiler was chosen (WEBRAIL_COMPILER_AGENT)");
  // Whoever builds a tool uses an API key for Claude Code and not the subscription of the person. --bare asks for exactly that,
  // and leaves the person's own hooks, plugins and instructions out.
  const at = ownAtWork();
  if (at) at.asked++;
  const key = agent === "claude" ? keyForClaude() : undefined;
  if (agent === "claude" && !key) throw new Error("claude as the writer needs ANTHROPIC_API_KEY. Without it the agent that you work with writes the function itself: leave WEBRAIL_COMPILER_AGENT out");
  const model = process.env.WEBRAIL_COMPILER_MODEL ?? process.env.WEBRAIL_REPAIR_MODEL ?? "";
  const t0 = Date.now();
  const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "cli.js");
  const kept = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => v !== undefined && (k === "PATH" || k.startsWith("WEBRAIL_") || k.startsWith("PLAYWRIGHT_")))) as Record<string, string>;
  // Inside, nothing is compiled or repaired once more: that would never end.
  const server = { command: process.execPath, args: [cli, "mcp"], env: { ...kept, HOME: os.homedir(), WEBRAIL_REPAIR_AGENT: "none", WEBRAIL_COMPILER_AGENT: "none", WEBRAIL_NO_AUTO_INIT: "1", WEBRAIL_ONLY_FILES: "[]", WEBRAIL_ONLY_JOB: "{}", ...(agent === "webrail" ? { WEBRAIL_FOR_OUR_AI: "1" } : {}), ...more } };
  const tools = ["webrail_code", "webrail_page_state"];
  if (agent === "webrail") return { ...(await askOurs(prompt, server, tools, timeoutMs, picture)), ms: Date.now() - t0, model: "webrail" };
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "wr-compile-"));
  const shown = picture ? path.join(cwd, "screen.jpg") : null;
  if (shown) fs.writeFileSync(shown, picture!, { mode: 0o600 });
  const settings = path.join(cwd, "tools.json");
  fs.writeFileSync(settings, JSON.stringify(server.env), { mode: 0o600 });
  const quiet = { command: server.command, args: [path.join(path.dirname(cli), "box", "start-mcp.js"), settings] };
  const toml = (v: unknown): string => (Array.isArray(v) ? `[${v.map(toml).join(",")}]` : v !== null && typeof v === "object" ? `{${Object.entries(v).map(([k, x]) => `${k}=${toml(x)}`).join(",")}}` : JSON.stringify(v));
  // What is asked goes in through the standard input: a command on Windows is 32,767 letters long at most, a script of somebody
  // and the page it ended on can be longer, and everybody on a computer can read the commands that run on it.
  const args =
    agent === "claude"
      ? ["-p", "--bare", "--no-session-persistence", "--tools", "", "--output-format", "json", ...(model ? ["--model", model] : []), "--strict-mcp-config", "--mcp-config", JSON.stringify({ mcpServers: { web: quiet } }), "--allowedTools", tools.map((t) => `mcp__web__${t}`).join(","), "--disallowedTools", "Bash,Edit,Write,Read,WebFetch,WebSearch,Task"]
      : ["exec", "--json", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--sandbox", "read-only", "-C", cwd, ...(model ? ["-m", model] : []), "-c", `model_reasoning_effort="${process.env.WEBRAIL_COMPILER_EFFORT ?? "medium"}"`, "-c", 'approval_policy="never"', "-c", 'web_search="disabled"', ...["shell_tool", "unified_exec", "apps", "browser_use", "browser_use_external", "in_app_browser", "computer_use", "image_generation", "plugins", "remote_plugin", "multi_agent", "goals", "hooks", "tool_suggest", "skill_mcp_dependency_install"].flatMap((f) => ["--disable", f]), "-c", `mcp_servers.web=${toml({ ...quiet, cwd, default_tools_approval_mode: "approve", enabled_tools: tools, startup_timeout_sec: 60, tool_timeout_sec: 240 })}`, ...(shown ? ["-i", shown, "--"] : []), "-"];
  try {
    const out = await new Promise<string>((ok, no) => {
      const { command, before } = startOf(agent) ?? { command: agent, before: [] };
      const p = spawn(command, [...before, ...args], { cwd, env: { ...process.env, PATH: [process.env.PATH, path.dirname(process.execPath)].filter(Boolean).join(path.delimiter), ...(key ? { ANTHROPIC_API_KEY: key } : {}), HOME: process.env.WEBRAIL_AGENT_HOME ?? os.homedir() }, stdio: ["pipe", "pipe", "ignore"] });
      // Whoever ends before it has read everything is heard below.
      p.stdin.on("error", () => {});
      p.stdin.end(prompt);
      let text = "";
      const limit = setTimeout(() => p.kill("SIGKILL"), timeoutMs);
      p.stdout.on("data", (d: Buffer) => (text += d.toString()));
      p.on("error", no);
      p.on("close", () => { clearTimeout(limit); ok(text); });
    });
    const lines = out.split("\n").flatMap((l) => { try { return [JSON.parse(l) as Record<string, never>]; } catch { return []; } }) as Record<string, any>[];
    const answer = (text: string): string => {
      if (at && text.trim()) at.answered++;
      return text;
    };
    if (agent === "claude") return { text: lines.at(-1)?.is_error === true ? "" : answer(String(lines.at(-1)?.result ?? "")), ms: Date.now() - t0, model };
    const use = lines.filter((l) => l.type === "turn.completed").at(-1)?.usage;
    if (use) spend({ input: use.input_tokens, cached: use.cached_input_tokens, output: use.output_tokens });
    return { text: answer(String(lines.filter((l) => l.type === "item.completed" && l.item?.type === "agent_message").at(-1)?.item?.text ?? "")), ms: Date.now() - t0, model, ...(use ? { tokens: { input: use.input_tokens, cached: use.cached_input_tokens, output: use.output_tokens } } : {}) };
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
}
