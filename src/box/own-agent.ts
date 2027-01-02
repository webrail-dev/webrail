import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { LocalBlindVault } from "../vault/local-vault.js";

/**
 * The coding agent of this person for the hours in which none is running: a script runs at night and the page has changed.
 * `webrail agent` connects it once. Where somebody works with an agent, that one is asked as before.
 */
export type OwnAgent = "codex" | "claude";
export const AGENTS: Record<OwnAgent, string> = { codex: "Codex", claude: "Claude Code" };
export const isOwnAgent = (name: unknown): name is OwnAgent => typeof name === "string" && Object.hasOwn(AGENTS, name);

const file = (): string => path.join(os.homedir(), ".webrail", "agent.json");
const KEY_REF = "webrail.agent.anthropic-key";

const saved = (): { agent?: unknown; dir?: unknown } => { try { return JSON.parse(fs.readFileSync(file(), "utf8")) as { agent?: unknown; dir?: unknown }; } catch { return {}; } };
export function connected(): OwnAgent | null {
  const { agent } = saved();
  return isOwnAgent(agent) ? agent : null;
}

export function connect(agent: OwnAgent, key?: string): void {
  if (key) new LocalBlindVault().set(KEY_REF, key, { allowedHosts: ["api.anthropic.com"] });
  else if (agent !== "claude") forgetKey();
  fs.mkdirSync(path.dirname(file()), { recursive: true, mode: 0o700 });
  fs.writeFileSync(`${file()}.${process.pid}`, JSON.stringify({ agent, ...(dirOf(agent) ? { dir: dirOf(agent) } : {}) }), { mode: 0o600 });
  fs.renameSync(`${file()}.${process.pid}`, file());
}

export function disconnect(): OwnAgent | null {
  const was = connected();
  fs.rmSync(file(), { force: true });
  forgetKey();
  return was;
}
function forgetKey(): void {
  const vault = new LocalBlindVault();
  if (vault.list().some((e) => e.ref === KEY_REF)) vault.delete(KEY_REF);
}

/** Claude Code is asked with an API key, never with the subscription of the person. A script at night has no key around it. */
export const keyForClaude = (): string | undefined => process.env.ANTHROPIC_API_KEY?.trim() || new LocalBlindVault().get(KEY_REF);

/** One piece of work that the connected agent does, and whether it has said anything. */
export interface AtWork {
  agent: OwnAgent;
  asked: number;
  answered: number;
}
const working = new AsyncLocalStorage<AtWork>();
export const ownAtWork = (): AtWork | undefined => working.getStore();
export const withOwn = <T>(at: AtWork, work: () => Promise<T>): Promise<T> => working.run(at, work);

/**
 * What starts the agent. On Windows npm puts a .cmd in front of the program, and Node starts none of those: what it points to
 * is started itself.
 */
const namesOf = (agent: string): string[] => (process.platform === "win32" ? [`${agent}.exe`, `${agent}.cmd`] : [agent]);
/** Where it was found when it was connected. A scheduler gives a script a PATH of its own, without that place. */
const dirOf = (agent: string): string | undefined => (process.env.PATH ?? "").split(path.delimiter).find((dir) => dir && namesOf(agent).some((name) => fs.existsSync(path.join(dir, name))));
export function startOf(agent: string): { command: string; before: string[] } | null {
  const names = namesOf(agent);
  const was = saved();
  for (const dir of [...(process.env.PATH ?? "").split(path.delimiter), ...(was.agent === agent && typeof was.dir === "string" ? [was.dir] : [])]) {
    for (const name of dir ? names : []) {
      const at = path.join(dir, name);
      if (!fs.existsSync(at)) continue;
      if (!at.endsWith(".cmd")) return { command: at, before: [] };
      // What stands there first is the node.exe that may lie beside it.
      const to = [...fs.readFileSync(at, "utf8").matchAll(/"%(?:~dp0|dp0%)\\([^"%]+\.(?:c?js|mjs|exe))"/gi)].map((m) => m[1]!).find((one) => !/(?:^|\\)node\.exe$/i.test(one));
      const real = to && path.join(dir, ...to.split("\\"));
      if (real && fs.existsSync(real)) return real.endsWith(".exe") ? { command: real, before: [] } : { command: process.execPath, before: [real] };
    }
  }
  return null;
}
