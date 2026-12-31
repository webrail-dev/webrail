import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spend } from "./spending.js";

export interface Said {
  text: string;
  ms: number;
  model: string;
  tokens?: { input: number; cached: number; output: number };
}

/**
 * A strong model that writes and corrects the functions instead of the agent that the person works with. Nobody needs it:
 * without it their own agent writes them (see by-agent.ts). It is for people whose agent runs on a small model, and it is a
 * coding agent on this computer, chosen with WEBRAIL_COMPILER_AGENT and WEBRAIL_COMPILER_MODEL. It gets nothing but the box
 * of webrail to try things in.
 */
export const compilerAgent = (): string | undefined => process.env.WEBRAIL_COMPILER_AGENT?.trim() || process.env.WEBRAIL_REPAIR_AGENT?.trim() || undefined;

/** A program cannot be started with a zero in its arguments, and a page may send and answer anything. */
export const asText = (s: string): string => s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]+/g, "\ufffd");

export async function askCompiler(asked: string, more: Record<string, string>, timeoutMs: number, picture?: Buffer): Promise<Said> {
  const prompt = asText(asked);
  const agent = compilerAgent();
  if (!agent) throw new Error("no compiler was chosen (WEBRAIL_COMPILER_AGENT)");
  // Whoever builds a tool uses an API key for Claude Code and not the subscription of the person. --bare asks for exactly that,
  // and leaves the person's own hooks, plugins and instructions out.
  if (agent === "claude" && !process.env.ANTHROPIC_API_KEY?.trim()) throw new Error("claude as the writer needs ANTHROPIC_API_KEY. Without it the agent that you work with writes the function itself: leave WEBRAIL_COMPILER_AGENT out");
  const model = process.env.WEBRAIL_COMPILER_MODEL ?? process.env.WEBRAIL_REPAIR_MODEL ?? "";
  const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "cli.js");
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "wr-compile-"));
  const shown = picture ? path.join(cwd, "screen.jpg") : null;
  if (shown) fs.writeFileSync(shown, picture!, { mode: 0o600 });
  const kept = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => v !== undefined && (k === "PATH" || k.startsWith("WEBRAIL_") || k.startsWith("PLAYWRIGHT_")))) as Record<string, string>;
  // Inside, nothing is compiled or repaired once more: that would never end.
  const server = { command: process.execPath, args: [cli, "mcp"], env: { ...kept, HOME: os.homedir(), WEBRAIL_REPAIR_AGENT: "", WEBRAIL_COMPILER_AGENT: "", WEBRAIL_NO_AUTO_INIT: "1", ...more } };
  const toml = (v: unknown): string => (Array.isArray(v) ? `[${v.map(toml).join(",")}]` : v !== null && typeof v === "object" ? `{${Object.entries(v).map(([k, x]) => `${k}=${toml(x)}`).join(",")}}` : JSON.stringify(v));
  const tools = ["webrail_code", "webrail_page_state"];
  const args =
    agent === "claude"
      ? ["-p", prompt, "--bare", "--no-session-persistence", "--tools", "", "--output-format", "json", ...(model ? ["--model", model] : []), "--strict-mcp-config", "--mcp-config", JSON.stringify({ mcpServers: { web: server } }), "--allowedTools", tools.map((t) => `mcp__web__${t}`).join(","), "--disallowedTools", "Bash,Edit,Write,Read,WebFetch,WebSearch,Task"]
      : ["exec", "--json", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--sandbox", "read-only", "-C", cwd, ...(model ? ["-m", model] : []), "-c", `model_reasoning_effort="${process.env.WEBRAIL_COMPILER_EFFORT ?? "medium"}"`, "-c", 'approval_policy="never"', "-c", 'web_search="disabled"', ...["shell_tool", "unified_exec", "apps", "browser_use", "browser_use_external", "in_app_browser", "computer_use", "image_generation", "plugins", "remote_plugin", "multi_agent", "goals", "hooks", "tool_suggest", "skill_mcp_dependency_install"].flatMap((f) => ["--disable", f]), "-c", `mcp_servers.web=${toml({ ...server, cwd, default_tools_approval_mode: "approve", enabled_tools: tools, startup_timeout_sec: 60, tool_timeout_sec: 240 })}`, ...(shown ? ["-i", shown, "--"] : []), prompt];
  const t0 = Date.now();
  try {
    const out = await new Promise<string>((ok, no) => {
      const p = spawn(agent, args, { cwd, env: { ...process.env, HOME: process.env.WEBRAIL_AGENT_HOME ?? os.homedir() }, stdio: ["ignore", "pipe", "ignore"] });
      let text = "";
      const limit = setTimeout(() => p.kill("SIGKILL"), timeoutMs);
      p.stdout.on("data", (d: Buffer) => (text += d.toString()));
      p.on("error", no);
      p.on("close", () => { clearTimeout(limit); ok(text); });
    });
    const lines = out.split("\n").flatMap((l) => { try { return [JSON.parse(l) as Record<string, never>]; } catch { return []; } }) as Record<string, any>[];
    if (agent === "claude") return { text: String(lines.at(-1)?.result ?? ""), ms: Date.now() - t0, model };
    const use = lines.filter((l) => l.type === "turn.completed").at(-1)?.usage;
    if (use) spend({ input: use.input_tokens, cached: use.cached_input_tokens, output: use.output_tokens });
    return { text: String(lines.filter((l) => l.type === "item.completed" && l.item?.type === "agent_message").at(-1)?.item?.text ?? ""), ms: Date.now() - t0, model, ...(use ? { tokens: { input: use.input_tokens, cached: use.cached_input_tokens, output: use.output_tokens } } : {}) };
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
}
