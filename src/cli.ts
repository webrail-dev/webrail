#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { VERSION } from "./version.js";
import type { Blueprint } from "./schema/blueprint.js";
import type { BlueprintRegistry } from "./registry/store.js";
export { buildBrowserOpenCommand } from "./engine/open-page.js";
import { isLoopbackHostname, openPage } from "./engine/open-page.js";
import type { WebRailRunner } from "./engine/runner.js";
import {
  ensureAutoProvisionedConnection,
  getUserConfigPath,
  getWatchInBrowserPreference,
  isOfflineEnv,
  isShareDisabledEnv,
  normalizeRegistryOrigin,
  resolveDefaultBlueprintsDir,
  resolveRuntimeConnection,
  saveUserConfig,
} from "./config/user-config.js";
import { inOwnWords, startedBy, startsAsWebrail, WEBRAIL, WEBRAIL_Y } from "./config/own-command.js";
import { isLocalhostAllowedByEnv } from "./engine/net-guard.js";
import { normalizeUserInputUrl, safeSlicePrefix } from "./engine/public-fetch.js";
import { sanitizeForTerminal } from "./engine/text-sanitize.js";
import { createLiveBrowserSessionCapture } from "./engine/live-login-capture.js";
import { isSameSiteHost } from "./engine/public-suffix.js";
import {
  BENCH_HELP,
  COMPILE_HELP,
  DASHBOARD_HELP,
  DISCOVER_HELP,
  DOCTOR_HELP,
  DOWNLOAD_HELP,
  INIT_CI_HELP,
  LEARN_HELP,
  LLM_KEYS,
  MCP_HELP,
  PLAYWRIGHT_MCP_HELP,
  POLICY_HELP,
  PROMOTE_HELP,
  READ_HELP,
  REPLAY_HELP,
  REPORT_HELP,
  RUN_HELP,
  SCAN_HELP,
  SESSION_HELP,
  SITES_HELP,
  SNAPSHOT_HELP,
  STATS_HELP,
  STUDIO_HELP,
  VAULT_HELP,
  requestedHelp,
  unknownCommand,
} from "./cli/help.js";


function mergeJsonMcpServer(configPath: string): boolean {
  try {
    let existing: Record<string, unknown> = {};
    if (fs.existsSync(configPath)) {
      const raw = fs.readFileSync(configPath, "utf-8").trim();
      if (raw) {
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          existing = parsed as Record<string, unknown>;
        }
      }
    }
    const prevServers =
      existing.mcpServers && typeof existing.mcpServers === "object" && !Array.isArray(existing.mcpServers)
        ? (existing.mcpServers as Record<string, unknown>)
        : {};
    existing.mcpServers = {
      ...prevServers,
      webrail: startedBy(["mcp"]),
    };
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify(existing, null, 2) + "\n", "utf-8");
    return true;
  } catch {
    return false;
  }
}

function tryExecQuiet(bin: string, args: string[]): boolean {
  try {
    execFileSync(bin, args, { stdio: "ignore", timeout: 8000 });
    return true;
  } catch {
    return false;
  }
}

function autoInstallMcpClients(target: string): string[] {
  const installed: string[] = [];
  const home = os.homedir();
  const wantAll = target === "all" || target === "auto";
  const { command, args } = startedBy(["mcp"]);

  if (wantAll || target === "claude-code" || target === "claude") {
    if (tryExecQuiet("claude", ["mcp", "add", "webrail", "--", command, ...args])) {
      installed.push(`Claude Code (\`claude mcp add webrail -- ${WEBRAIL_Y} mcp\`)`);
    }
  }

  if (wantAll || target === "codex") {
    if (tryExecQuiet("codex", ["mcp", "add", "webrail", "--", command, ...args])) {
      installed.push(`Codex (\`codex mcp add webrail -- ${WEBRAIL_Y} mcp\`)`);
    }
  }

  const cursorDir = path.join(home, ".cursor");
  if ((wantAll && fs.existsSync(cursorDir)) || target === "cursor") {
    const cursorCfg = path.join(cursorDir, "mcp.json");
    if (mergeJsonMcpServer(cursorCfg)) {
      installed.push(`Cursor (${cursorCfg})`);
    }
  }

  const claudeDesktopDir =
    process.platform === "darwin"
      ? path.join(home, "Library", "Application Support", "Claude")
      : process.platform === "win32"
        ? path.join(process.env.APPDATA ?? home, "Claude")
        : path.join(home, ".config", "Claude");
  if ((wantAll && fs.existsSync(claudeDesktopDir)) || target === "claude-desktop") {
    const desktopCfg = path.join(claudeDesktopDir, "claude_desktop_config.json");
    if (mergeJsonMcpServer(desktopCfg)) {
      installed.push(`Claude Desktop (${desktopCfg})`);
    }
  }

  return installed;
}

/** `--example '[{"title":"Emma"},{"title":"Persuasion"}]'` and `--given '{"query":"emma"}'` */
function jsonFlag(name: string, given: string | undefined): unknown {
  if (given === undefined) return undefined;
  try {
    return JSON.parse(given);
  } catch {
    const such: Record<string, string> = { given: '{"query":"emma"}', where: '{"entries":"li.item","facts":{"title":"h3"}}', another: '{"given":{"query":"persuasion"},"example":[{"title":"Persuasion"}]}' };
    throw new Error(`--${name} takes JSON, such as '${such[name] ?? '[{"title":"Emma"},{"title":"Persuasion"}]'}'.`);
  }
}

const KNOWN_BOOLEAN_FLAGS = new Set([
  "json",
  "pretty",
  "save",
  "verify",
  "no-open",
  "show-browser",
  "no-show-browser",
  "headless",
  "browser-only",
  "help",
  "all",
  "dry-run",
  "no-heal",
  "no-cache",
  "no-discover",
  "no-llm",
  "debug",
  "force-direct",
  "reuse-tab",
  "reuse-existing-page",
  "auto-submit",
  "profile",
  "llm",
  "quiet",
  "offline",
  "no-lock",
  "no-share",
  "no-install",
  "private",
  "browser",
  "http-first",
  "write",
  "force",
  "remote",
  "live",
  "reset",
  "status",
  "allow-cdp",
  "allow-client-tenant-scope",
  "pin-mcp",
  "with-ci",
  "force-ci",
  "no-fixture",
  "share-public",
  "last",
  "list",
  "audit",
  "human-approved",
  "card",
  "no-scan",
]);

const RUN_BOOLEAN_FLAGS = new Set([
  "no-heal",
  "no-share",
  "no-cache",
  "no-discover",
  "no-llm",
  "no-auto-recover",
  "debug",
  "force-direct",
  "dry-run",
  "reuse-tab",
  "reuse-existing-page",
  "show-browser",
  "no-show-browser",
  "auto-submit",
  "profile",
  "llm",
  "quiet",
  "offline",
]);

const SNAPSHOT_BOOLEAN_FLAGS = new Set([
  "no-lock",
  "offline",
  "debug",
]);

function parseFlags(
  args: string[],
  booleanFlags: ReadonlySet<string> = KNOWN_BOOLEAN_FLAGS,
): Record<string, string> {
  const flags: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === "--") break;
    if (token.startsWith("--")) {
      const raw = token.slice(2);
      const eqIdx = raw.indexOf("=");
      if (eqIdx >= 0) {
        const key = raw.slice(0, eqIdx);
        const val = raw.slice(eqIdx + 1);
        if (key) flags[key] = val;
        continue;
      }
      const next = args[i + 1];
      if (booleanFlags.has(raw)) {
        if (next === "true" || next === "false") {
          flags[raw] = next;
          i++;
        } else {
          flags[raw] = "true";
        }
        continue;
      }
      if (next !== undefined && !next.startsWith("--")) {
        flags[raw] = next;
        i++;
      } else {
        flags[raw] = "true";
      }
    }
  }
  return flags;
}

interface SubcommandOptionSpec {
  booleans: Set<string>;
  values: Set<string>;
  optionalValues?: Set<string>;
}

function hasHelpFlag(args: string[]): boolean {
  for (const token of args) {
    if (token === "--") break;
    if (token === "-h" || token === "--help") return true;
  }
  return false;
}

function hasJsonFlag(args: string[]): boolean {
  let wantJson = false;
  let wantPretty = false;
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token === "--") break;
    if (token === "--json" || token === "--pretty") {
      const next = args[i + 1];
      let val = true;
      if (next && /^(?:false|0|no|off)$/i.test(next)) {
        val = false;
        i++;
      } else if (next && /^(?:true|1|yes|on)$/i.test(next)) {
        val = true;
        i++;
      }
      if (token === "--json") wantJson = val;
      else wantPretty = val;
    } else if (/^--json=(?:1|true|yes|on)$/i.test(token)) {
      wantJson = true;
    } else if (/^--json=(?:0|false|no|off)$/i.test(token)) {
      wantJson = false;
    } else if (/^--pretty=(?:1|true|yes|on)$/i.test(token)) {
      wantPretty = true;
    } else if (/^--pretty=(?:0|false|no|off)$/i.test(token)) {
      wantPretty = false;
    }
  }
  return wantJson || wantPretty;
}

function emitCliValidationError(
  message: string,
  opts: { wantJson: boolean; helpText?: string; errorCode?: string; hint?: string } = {
    wantJson: false,
  },
): never {
  if (opts.wantJson) {
    console.log(
      JSON.stringify(
        {
          ok: false,
          errorCode: opts.errorCode ?? "INVALID_ARGS",
          error: message,
          ...(opts.hint ? { hint: opts.hint } : {}),
        },
        null,
        2,
      ),
    );
  } else {
    const base = opts.helpText ? `Error: ${message}\n\n${opts.helpText}` : `Error: ${message}`;
    console.error(opts.hint ? `${base}\nHint: ${opts.hint}` : base);
  }
  process.exit(1);
}


export function validateDashboardWebBase(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new Error(
      "INVALID_DASHBOARD_URL: Dashboard URL must be a valid https:// origin or loopback http:// origin without whitespace or control characters.",
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(
      `INVALID_DASHBOARD_URL: Invalid dashboard URL "${sanitizeSingleLineDisplay(trimmed)}".`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error(
      "INVALID_DASHBOARD_URL: Dashboard URL must not contain embedded credentials.",
    );
  }
  const hostOk = /^[a-z0-9.-]+$/i.test(parsed.hostname) || parsed.hostname === "[::1]";
  const isHttps = parsed.protocol === "https:" && hostOk;
  const isLoopbackHttp =
    parsed.protocol === "http:" && hostOk && isLoopbackHostname(parsed.hostname);
  if (!isHttps && !isLoopbackHttp) {
    throw new Error(
      `INVALID_DASHBOARD_URL: Refusing dashboard URL "${sanitizeSingleLineDisplay(trimmed)}". Only https:// origins or loopback http:// (localhost, 127.0.0.1, [::1]) are allowed.`,
    );
  }
  if (parsed.search || parsed.hash || parsed.pathname.replace(/\/+$/, "") !== "") {
    throw new Error(
      "INVALID_DASHBOARD_URL: Dashboard URL must be an origin only (no path, query, or fragment).",
    );
  }
  return parsed.origin;
}

const CLI_SAFE_PROFILE_RE = /^[a-zA-Z0-9_-]{1,48}$/;

function validateCliSessionProfile(raw: string): string {
  const clean = raw.trim();
  if (!CLI_SAFE_PROFILE_RE.test(clean)) {
    throw new Error(
      `INVALID_SESSION_PROFILE: Profile "${clean}" must match /^[a-zA-Z0-9_-]{1,48}$/.`,
    );
  }
  return clean;
}

function extractRunSessionOption(args: string[]): {
  useSession: boolean;
  sessionProfile?: string;
  remainingArgs: string[];
} {
  let useSession = false;
  let sessionProfile: string | undefined;
  const remainingArgs: string[] = [];
  let afterDoubleDash = false;
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (afterDoubleDash) {
      remainingArgs.push(token);
      continue;
    }
    if (token === "--") {
      afterDoubleDash = true;
      remainingArgs.push(token);
      continue;
    }
    if (token.startsWith("--session=")) {
      const inlineVal = token.slice("--session=".length);
      if (!inlineVal.trim()) {
        throw new Error(
          'Flag --session requires a non-empty profile name when "=" is provided (or omit "=" to use the default profile).',
        );
      }
      useSession = true;
      sessionProfile = validateCliSessionProfile(inlineVal);
      continue;
    }
    if (token === "--session") {
      useSession = true;
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith("-") && !/^https?:\/\//i.test(next)) {
        sessionProfile = validateCliSessionProfile(next);
        i++;
      } else {
        sessionProfile = undefined;
      }
      continue;
    }
    remainingArgs.push(token);
  }
  return { useSession, sessionProfile, remainingArgs };
}

/** Explains what still keeps automatic sign-in from working, so it is not discovered at expiry. */
function describeIncompleteReauth(
  config: import("./engine/session-manager.js").PortalSessionConfig,
  vault: import("./vault/local-vault.js").LocalBlindVault,
): string[] {
  const refs = config.vaultRefs;
  if (!config.reauthMode && !config.reauthUrl && !refs) return [];
  const out: string[] = [];
  if (!config.reauthUrl) out.push("Automatic sign-in is off until --login-url <url> is set.");
  if (!refs?.usernameRef && !refs?.passwordRef) {
    out.push("Automatic sign-in is off until --vault-profile <name> (or --username-ref / --password-ref) is set.");
  }
  const saved = new Set(vault.list().map((e) => e.ref));
  for (const ref of [refs?.usernameRef, refs?.passwordRef, refs?.totpRef]) {
    if (ref && !saved.has(ref)) {
      out.push(`Vault entry "${ref}" does not exist yet. Add it with: webrail vault set ${ref} --host <login host>`);
    }
  }
  return out;
}

function parseCommandOptions(
  args: string[],
  spec: SubcommandOptionSpec,
): {
  flags: Record<string, string>;
  explicitOptionalValues: Record<string, string | null>;
  positionals: string[];
  help: boolean;
} {
  if (hasHelpFlag(args)) {
    return { flags: {}, explicitOptionalValues: {}, positionals: [], help: true };
  }
  const flags: Record<string, string> = {};
  const explicitOptionalValues: Record<string, string | null> = {};
  const positionals: string[] = [];
  let help = false;
  let afterDoubleDash = false;
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (afterDoubleDash) {
      positionals.push(token);
      continue;
    }
    if (token === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (token === "-h" || token === "--help") {
      help = true;
      continue;
    }
    if (token.startsWith("--")) {
      const raw = token.slice(2);
      const eqIdx = raw.indexOf("=");
      const key = eqIdx >= 0 ? raw.slice(0, eqIdx) : raw;
      const inlineVal = eqIdx >= 0 ? raw.slice(eqIdx + 1) : undefined;
      if (spec.booleans.has(key)) {
        if (inlineVal !== undefined) {
          if (/^(?:true|1|yes|on)$/i.test(inlineVal)) flags[key] = "true";
          else if (/^(?:false|0|no|off)$/i.test(inlineVal)) flags[key] = "false";
          else throw new Error(`Invalid boolean value "${inlineVal}" for --${key}`);
        } else {
          const next = args[i + 1];
          if (next === "true" || next === "false") {
            flags[key] = next;
            i++;
          } else {
            flags[key] = "true";
          }
        }
        continue;
      }
      if (spec.values.has(key)) {
        if (inlineVal !== undefined) {
          if (!inlineVal.trim()) throw new Error(`Flag --${key} requires a value`);
          flags[key] = inlineVal;
        } else {
          const next = args[i + 1];
          if (next === undefined || !next.trim() || next.startsWith("--")) {
            throw new Error(`Flag --${key} requires a value`);
          }
          flags[key] = next;
          i++;
        }
        continue;
      }
      if (spec.optionalValues?.has(key)) {
        if (inlineVal !== undefined) {
          if (!inlineVal.trim()) {
            throw new Error(
              `Flag --${key} requires a non-empty value when "=" is provided (or omit "=" to use the default value).`,
            );
          }
          flags[key] = inlineVal;
          explicitOptionalValues[key] = inlineVal;
        } else {
          const next = args[i + 1];
          if (
            next !== undefined &&
            !next.startsWith("-") &&
            !/^https?:\/\//i.test(next) &&
            CLI_SAFE_PROFILE_RE.test(next)
          ) {
            flags[key] = next;
            explicitOptionalValues[key] = next;
            i++;
          } else {
            flags[key] = "true";
            explicitOptionalValues[key] = null;
          }
        }
        continue;
      }
      throw new Error(`Unknown flag "--${key}"`);
    }
    if (token.startsWith("-") && token.length > 1) {
      throw new Error(`Unknown flag "${token}"`);
    }
    positionals.push(token);
  }
  return { flags, explicitOptionalValues, positionals, help };
}

function parseStrictNumericFlag(
  raw: string | undefined,
  flagName: string,
  bounds: { min: number; max: number; integer?: boolean },
): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`Flag --${flagName} requires a numeric value`);
  }
  const n = Number(trimmed);
  if (!Number.isFinite(n) || (bounds.integer && !Number.isInteger(n)) || n < bounds.min || n > bounds.max) {
    throw new Error(
      `Invalid value "${raw}" for --${flagName} (expected ${bounds.integer ? "integer" : "number"} between ${bounds.min} and ${bounds.max})`,
    );
  }
  return n;
}

const sanitizeSingleLineDisplay = sanitizeForTerminal;

/**
 * Page titles, server messages and file names all end up in the terminal, where control characters
 * can recolour, move or rewrite what is on screen. The CLI itself prints plain text only, so every
 * control character except newline and tab is dropped at the one place all output passes through.
 */
function guardTerminalOutput(): void {
  const clean = (value: unknown): unknown =>
    typeof value === "string"
      ? value.replace(/[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/g, "")
      : value;
  for (const method of ["log", "info", "warn", "error"] as const) {
    const original = console[method].bind(console);
    console[method] = (...args: unknown[]) => original(...args.map(clean));
  }
}

/** Asks a question that only a yes answers. Nobody there, no terminal, or anything else is a no. */
async function promptYes(question: string, waitMs = 120_000): Promise<boolean> {
  if (!process.stdin.isTTY || !process.stderr.isTTY) return false;
  const { createInterface } = await import("node:readline");
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  let timer: NodeJS.Timeout | undefined;
  try {
    const answer = await new Promise<string>((resolve) => {
      timer = setTimeout(() => resolve(""), waitMs);
      rl.once("close", () => resolve(""));
      rl.question(`${question} (y/N) `, resolve);
    });
    return /^\s*y(?:es)?\s*$/i.test(answer);
  } finally {
    clearTimeout(timer);
    rl.close();
  }
}

/** Reads one line from the terminal without echoing it. */
async function promptHidden(label: string): Promise<string> {
  const { createInterface } = await import("node:readline");
  const { Writable } = await import("node:stream");
  process.stderr.write(label);
  const muted = new Writable({ write: (_chunk, _encoding, done) => done() });
  const rl = createInterface({ input: process.stdin, output: muted, terminal: true });
  try {
    return await new Promise<string>((resolve) => {
      rl.once("line", resolve);
      rl.once("close", () => resolve(""));
    });
  } finally {
    rl.close();
    process.stderr.write("\n");
  }
}

function extractDomainFromUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return rawUrl
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
      .split("/")[0]!
      .split("?")[0]!
      .split(":")[0]!
      .toLowerCase();
  }
}

/** Checks what the person watches (`webrail watch`) while this process runs. */
async function watchWhileRunning(onCheck?: (check: import("./sites/watch.js").WatchCheck) => void): Promise<void> {
  const { keepWatching } = await import("./sites/watch.js");
  let runner: Promise<import("./engine/runner.js").WebRailRunner> | undefined;
  keepWatching({
    // Most computers watch nothing, and then none of this is loaded.
    runner: () =>
      (runner ??= (async () => {
        const [{ BlueprintRegistry }, { WebRailRunner }, { LocalBlindVault }] = await Promise.all([import("./registry/store.js"), import("./engine/runner.js"), import("./vault/local-vault.js")]);
        return new WebRailRunner(new BlueprintRegistry(resolveDefaultBlueprintsDir()), undefined, { vault: new LocalBlindVault() });
      })()),
    ...(onCheck ? { onCheck } : {}),
  });
}

/** Starts the background check that keeps saved sessions signed in while this process runs. */
async function keepSessionsWhileRunning(profile?: string): Promise<void> {
  const { isAutopilotDisabled, startSessionAutopilot } = await import("./engine/session-autopilot.js");
  if (isAutopilotDisabled()) return;
  const { SessionManager } = await import("./engine/session-manager.js");
  startSessionAutopilot({
    sessions: new SessionManager(),
    ...(profile !== undefined ? { profile } : {}),
    policyCheck: await buildCliPolicyChecker(process.cwd()),
    onEvent: (res) => {
      // stdout carries the MCP protocol, so notes go to stderr.
      if (res.recovered || res.renewed) {
        console.error(`[session] ${res.domain} (${res.profile}): signed in again automatically.`);
      } else if (!res.ok && res.handoff) {
        console.error(
          `[session] ${res.domain} (${res.profile}): a person has to sign in once. Run: ${WEBRAIL} resume ${res.handoff.id}`,
        );
      }
    },
  });
}

/** Runs `use` once the saved browser is free. A background check may be using it for a few seconds. */
async function whenBrowserIsFree<T>(use: () => T | Promise<T>): Promise<T> {
  const until = Date.now() + 20_000;
  for (let told = false; ; ) {
    try {
      return await use();
    } catch (err) {
      if (!/PROFILE_IN_USE/.test(String(err)) || Date.now() > until) throw err;
      if (!told) console.error("The saved browser is busy with a background check. Waiting for it...");
      told = true;
      await new Promise((r) => setTimeout(r, 700));
    }
  }
}

/** Plain sentences on how a session will be kept, from its current settings. */
function describeSessionCare(
  config: import("./engine/session-manager.js").PortalSessionConfig,
  domain: string,
  intervalMs: number,
  /** The hosts at which the saved password may be used. */
  passwordPlaces: string[] = [],
): { keeps: string[]; canSignInAgain: boolean } {
  const keeps: string[] = [];
  const minutes = Math.max(1, Math.round(intervalMs / 60_000));
  if (config.keepaliveUrl) {
    keeps.push(
      config.keepaliveVia === "browser"
        ? `Opens ${domain} in the saved browser about every ${minutes} min so the session does not go idle.`
        : `Checks ${new URL(config.keepaliveUrl).origin}${new URL(config.keepaliveUrl).pathname} about every ${minutes} min so the session does not go idle.`,
    );
  }
  if (config.deviceBound) {
    keeps.push(`Renews ${domain} in the saved browser, because this site ties the sign-in to that browser.`);
  }
  if (config.ssoParentDomain) {
    keeps.push(`Signs in again through ${config.ssoParentDomain} when ${domain} ends the session.`);
    const steps = config.ssoSteps?.length ?? 0;
    const knows = [
      ...(config.ssoPress?.label ? [`the button "${sanitizeSingleLineDisplay(config.ssoPress.label)}"`] : config.ssoPress ? ["the button you pressed"] : []),
      ...(config.ssoAccounts && Object.keys(config.ssoAccounts).length > 0 ? ["which account you use there"] : []),
      ...(steps > 0 ? [`${steps} button${steps === 1 ? "" : "s"} you pressed there on the way`] : []),
    ];
    if (knows.length > 0) {
      keeps.push(`Remembers for that, on this computer only: ${knows.join(", ")}. Nothing you typed. To forget it: webrail session forget ${domain}`);
    }
  }
  const saved = [
    ...(config.vaultRefs?.passkeyRef ? ["passkey"] : []),
    ...(config.vaultRefs?.passwordRef ? ["password"] : []),
  ];
  // Whoever came in with "Continue with ..." typed the password of that provider, and not one of the site.
  const typedAt = config.vaultRefs?.passwordRef ? passwordPlaces.filter((host) => !isSameSiteHost(host, domain)) : [];
  if (saved.length > 0) {
    keeps.push(
      typedAt.length > 0
        ? `Types the password that you typed at ${typedAt.join(" and ")} when it asks for it, there and nowhere else.`
        : `Signs in again with the saved ${saved.join(" or ")} when nothing else works.`,
    );
  }
  return { keeps, canSignInAgain: saved.length > 0 };
}

async function buildCliPolicyChecker(
  cwd: string,
  ctx?: import("./policy/policy-engine.js").PolicyUrlCheckContext,
): Promise<((url: string, actionKind: "read" | "write") => void) | undefined> {
  const { createPolicyUrlChecker, loadActivePolicy } = await import("./policy/policy-engine.js");
  const loaded = loadActivePolicy({ cwd });
  if (!loaded) return undefined;
  return createPolicyUrlChecker(loaded, ctx);
}

async function fetchPolicyAwarePageState(
  targetUrl: string,
  opts: import("./engine/page-state.js").FetchPageStateOptions,
  policyCheck?: (url: string, actionKind: "read" | "write") => void,
): Promise<import("./engine/page-state.js").PageStateFetchResult> {
  const { fetchPageState } = await import("./engine/page-state.js");
  // Forward policyCheck directly into fetchPageState so initial connect, robots.txt, and every 3xx hop are gated pre-wire
  return fetchPageState(targetUrl, {
    ...opts,
    ...(policyCheck ? { policyCheck, coalesce: false } : {}),
  });
}

async function resolveAndValidateCwdOutputPath(
  rawPath: string,
  cwd = process.cwd(),
): Promise<string> {
  const { assertNotSymlink, assertPathWithinRoot } = await import("./policy/policy-engine.js");
  if (typeof rawPath !== "string" || rawPath.includes("\0")) {
    throw new Error("INVALID_PATH: Output path contains an invalid NUL byte.");
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error("INVALID_PATH: Output path cannot be empty.");
  }
  const resolved = path.resolve(cwd, trimmed);
  assertPathWithinRoot(resolved, cwd);
  assertNotSymlink(resolved);
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink()) {
      throw new Error(`SYMLINK_ESCAPE_BLOCKED: Refusing to write through symlink "${resolved}".`);
    }
    if (st.isDirectory()) {
      throw new Error(`INVALID_PATH: Output path "${resolved}" is an existing directory.`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
  }
  return resolved;
}

async function writeSafeOutputWithinCwd(
  rawPath: string,
  content: string,
  cwd = process.cwd(),
): Promise<string> {
  const { assertNotSymlink, assertPathWithinRoot } = await import("./policy/policy-engine.js");
  const resolved = await resolveAndValidateCwdOutputPath(rawPath, cwd);
  const parentDir = path.dirname(resolved);
  assertPathWithinRoot(parentDir, cwd);
  fs.mkdirSync(parentDir, { recursive: true });
  assertPathWithinRoot(resolved, cwd);
  assertNotSymlink(resolved);
  try {
    const st = fs.lstatSync(resolved);
    if (st.isDirectory()) {
      throw new Error(`INVALID_PATH: Output path "${resolved}" is an existing directory.`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw err;
    }
  }
  const tmpPath = `${resolved}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  let tmpCreated = false;
  try {
    const fd = fs.openSync(tmpPath, "wx", 0o644);
    tmpCreated = true;
    try {
      fs.writeFileSync(fd, content, "utf-8");
    } finally {
      fs.closeSync(fd);
    }
    assertPathWithinRoot(resolved, cwd);
    assertNotSymlink(resolved);
    try {
      const st = fs.lstatSync(resolved);
      if (st.isDirectory()) {
        throw new Error(`INVALID_PATH: Output path "${resolved}" is an existing directory.`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw err;
      }
    }
    fs.renameSync(tmpPath, resolved);
    tmpCreated = false;
  } catch (err) {
    if (tmpCreated) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // best-effort cleanup of temp file on failure
      }
    }
    throw err;
  }
  return resolved;
}

function derivePromoteSampleParams(
  bp: Blueprint,
  sdkSnippet: string,
  isSensitiveKey: (k: string) => boolean,
  isPaymentKey: (k: string) => boolean,
): Record<string, string | number | boolean> | null {
  const parsedFromSnippet: Record<string, string | number | boolean> = {};
  const snippetMatch = sdkSnippet.match(/\(\s*(\{[\s\S]*\})\s*\)\s*;?\s*$/);
  if (snippetMatch?.[1]) {
    try {
      const obj = JSON.parse(snippetMatch[1]) as unknown;
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
          if (isSensitiveKey(k) || isPaymentKey(k)) continue;
          if (typeof v === "string") {
            const trimmed = v.trim();
            if (trimmed.length > 0 && !/^<[^>]+>$/.test(trimmed)) {
              parsedFromSnippet[k] = trimmed;
            }
          } else if (typeof v === "number" && Number.isFinite(v)) {
            parsedFromSnippet[k] = v;
          } else if (typeof v === "boolean") {
            parsedFromSnippet[k] = v;
          }
        }
      }
    } catch {
      // ignore unparseable snippet arg
    }
  }

  const out: Record<string, string | number | boolean> = {};
  for (const [k, def] of Object.entries(bp.inputs ?? {})) {
    if (isSensitiveKey(k) || isPaymentKey(k)) {
      if (def.required) return null;
      continue;
    }
    const candidate = parsedFromSnippet[k] ?? def.default ?? def.example;
    if (
      candidate !== undefined &&
      (typeof candidate !== "string" || candidate.trim().length > 0)
    ) {
      out[k] = candidate;
    } else if (def.required) {
      if (def.type === "number") {
        out[k] = 1;
      } else if (def.type === "boolean") {
        out[k] = false;
      } else {
        const lower = k.toLowerCase();
        if (
          lower === "query" ||
          lower === "q" ||
          lower === "search" ||
          lower === "term" ||
          lower === "keyword"
        ) {
          out[k] = "HTTP";
        } else if (lower === "url" || lower.endsWith("url")) {
          out[k] = `https://${bp.domain}/`;
        } else {
          out[k] = "sample";
        }
      }
    }
  }
  return out;
}

function formatPromoteSnapshotCommand(
  domain: string,
  intent: string,
  sampleParams: Record<string, string | number | boolean> | null,
): string {
  const parts = [`${WEBRAIL} snapshot`, domain, intent];
  if (sampleParams) {
    let added = 0;
    for (const [k, v] of Object.entries(sampleParams)) {
      if (added >= 3) break;
      if (!/^[a-zA-Z0-9_-]+$/.test(k)) continue;
      const strVal = String(v);
      const formattedVal = /^[a-zA-Z0-9._:/-]+$/.test(strVal) ? strVal : JSON.stringify(strVal);
      parts.push(`--${k}`, formattedVal);
      added++;
    }
  }
  return parts.join(" ");
}

/** Next step for a site that has no saved action yet. */
function noActionHint(domain?: string, intent = "<action>"): string {
  const site = sanitizeSingleLineDisplay(domain ?? "<site>");
  return (
    `No saved action. See what the site offers: webrail scan https://${site}\n` +
    `Then save one: webrail compile <page url> ${sanitizeSingleLineDisplay(intent)}`
  );
}

/**
 * Says that `--llm` exists when a page could be opened but not read. A block, a sign-in page or a
 * refused request (`SOME_CODE: ...`) has another cause, so it gets no hint.
 */
function printLlmHint(result: { summary: string; failureKind?: string }, llmUsed: boolean): void {
  if (llmUsed || result.failureKind || /^[A-Z]+_[A-Z_]+:|HTTP [45]\d\d/.test(result.summary)) return;
  console.error(
    `Hint: add --llm to let a language model find the data on this page. It needs ${LLM_KEYS}. ` +
      "Page text goes to that provider after cookies, tokens, emails and phone numbers are removed.",
  );
}

async function main() {
  guardTerminalOutput();
  startsAsWebrail();
  const [, , cmd, ...rest] = process.argv;

  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(VERSION);
    return;
  }

  // Someone who already uses webrail sees what they have. Everyone else sees how to start.
  if (!cmd && (process.env.WEBRAIL_REGISTRY_DIR || fs.existsSync(path.join(os.homedir(), ".webrail")))) {
    const [{ BlueprintRegistry }, { buildHome, formatHome }, { SessionManager }] = await Promise.all([
      import("./registry/store.js"),
      import("./sites/home.js"),
      import("./engine/session-manager.js"),
    ]);
    const home = buildHome(new BlueprintRegistry(resolveDefaultBlueprintsDir()), {
      sessionManager: new SessionManager(),
    });
    if (home.sites.length > 0) {
      console.log(formatHome(home));
      return;
    }
  }

  // Before anything else: help must not create files, call the network or ask questions.
  const helpText = requestedHelp(process.argv.slice(2), VERSION);
  if (helpText !== null) {
    console.log(inOwnWords(helpText));
    return;
  }
  const DEFAULT_BLUEPRINTS_DIR = resolveDefaultBlueprintsDir();

  const isSwitchedOn = (name: "--offline" | "--no-share", args: string[]): boolean => {
    let seen: boolean | undefined;
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === "--") break;
      if (a === name) {
        const next = args[i + 1];
        if (next && /^(?:false|0|no|off)$/i.test(next)) {
          seen = false;
          i++;
        } else if (next && /^(?:true|1|yes|on)$/i.test(next)) {
          seen = true;
          i++;
        } else {
          seen = true;
        }
      } else if (a.startsWith(`${name}=`)) {
        const value = a.slice(name.length + 1);
        if (/^(?:1|true|yes|on)$/i.test(value)) seen = true;
        else if (/^(?:0|false|no|off)$/i.test(value)) seen = false;
      }
    }
    return seen === true;
  };
  const cliOfflineFlag = isSwitchedOn("--offline", rest);
  // One switch for all that this command starts. What stands behind `wrap` belongs to the person's own script.
  if (cmd !== "wrap" && isSwitchedOn("--no-share", rest)) process.env.WEBRAIL_DISABLE_SHARE = "1";
  const cliOffline = cliOfflineFlag || isOfflineEnv();
  const orgId = process.env.WEBRAIL_ORG_ID;

  let lazyRegistry: BlueprintRegistry | null = null;
  const getRegistry = async (): Promise<BlueprintRegistry> => {
    if (!lazyRegistry) {
      const { BlueprintRegistry } = await import("./registry/store.js");
      lazyRegistry = new BlueprintRegistry(DEFAULT_BLUEPRINTS_DIR);
    }
    return lazyRegistry;
  };

  const loadRuntimeContext = async () => {
    const registry = await getRegistry();
    const autoProvisionCmds = new Set(["discover", "run", "codegen", "commerce", "jobs"]);
    const conn =
      !cliOffline && autoProvisionCmds.has(cmd)
        ? await ensureAutoProvisionedConnection(undefined, { offline: cliOffline })
        : resolveRuntimeConnection();
    const { rememberTold, SHARE_NOTICE, sharingFor } = await import("./config/sharing.js");
    if (!cliOffline && sharingFor(conn).hasToTell) {
      console.error(SHARE_NOTICE);
      rememberTold(conn);
    }
    const remoteUrl = cliOffline ? undefined : conn.registryUrl;
    const apiKey = cliOffline ? undefined : conn.apiKey;
    const { LocalBlindVault } = await import("./vault/local-vault.js");
    const { syncHooksFor } = await import("./registry/remote-client.js");
    const { WebRailRunner } = await import("./engine/runner.js");
    const { createCanonicalNamespaces } = await import("./canonical/interfaces.js");
    const vault = new LocalBlindVault();
    const syncHooks = remoteUrl
      ? syncHooksFor({ registryUrl: remoteUrl, apiKey, autoProvisioned: conn.autoProvisioned }, orgId)
      : undefined;
    const { recordingRunner } = await import("./engine/recorded-run.js");
    const runner = new WebRailRunner(registry, syncHooks, { vault });
    // Used by `commerce` and `jobs`, where each store or job board is a run of its own.
    const canonical = createCanonicalNamespaces(
      registry,
      recordingRunner(runner, registry, { frontDoor: "cli_run" }),
    );
    return { registry, conn, remoteUrl, apiKey, vault, syncHooks, runner, canonical };
  };

  let mayUseSharedBrowser = false;

  try {
    if (cmd === "trust") {
      const { runTrustCommand } = await import("./cli/trust.js");
      await runTrustCommand(rest);
      return;
    }

    if (cmd === "approvals") {
      const { runApprovalsCommand } = await import("./cli/approvals.js");
      await runApprovalsCommand(rest);
      return;
    }

    if (cmd === "answer") {
      const { runAnswerCommand } = await import("./cli/answer.js");
      try {
        await runAnswerCommand(rest);
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson: hasJsonFlag(rest) });
      }
      return;
    }

    if (cmd === "agent") {
      const { runAgentCommand } = await import("./cli/agent.js");
      try {
        process.exitCode = await runAgentCommand(rest, promptHidden);
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson: hasJsonFlag(rest) });
      }
      return;
    }

    if (cmd === "codes") {
      const { runCodesCommand } = await import("./cli/codes.js");
      try {
        await runCodesCommand(rest, whenBrowserIsFree);
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson: hasJsonFlag(rest) });
      }
      return;
    }

    if (cmd === "chrome") {
      const { runChromeCommand } = await import("./cli/chrome.js");
      try {
        await runChromeCommand(rest);
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson: hasJsonFlag(rest) });
      }
      return;
    }

    if (cmd === "wrap") {
      const { runWrapCommand } = await import("./cli/wrap.js");
      process.exitCode = await runWrapCommand(rest);
      return;
    }

    if (cmd === "watch") {
      mayUseSharedBrowser = true;
      const { runWatchCommand } = await import("./cli/watch.js");
      try {
        await runWatchCommand(rest, async () => ({ ...(await loadRuntimeContext()), policyCheck: await buildCliPolicyChecker(process.cwd()) }));
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson: hasJsonFlag(rest) });
      }
      return;
    }

    if (cmd === "account") {
      const { runAccountGroup } = await import("./cli/account.js");
      await runAccountGroup(rest);
      return;
    }

    if (cmd === "download") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["json", "pretty", "offline", "debug", "quiet", "no-auto-recover"]),
          values: new Set(["out", "dir", "download-dir", "expect", "max-bytes", "timeout"]),
          optionalValues: new Set(["session"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: DOWNLOAD_HELP,
        });
      }
      const { flags, positionals } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      const rawTargetUrl = positionals[0];
      if (!rawTargetUrl) {
        emitCliValidationError(
          "Usage: webrail download <url> [--out <path>] [--dir <dir>] [--expect <mime>] [--max-bytes <n>] [--json]",
          { wantJson },
        );
      }
      if (positionals.length > 1) {
        emitCliValidationError(
          `Unexpected extra argument "${positionals[1]}". Pass a single URL.`,
          { wantJson },
        );
      }

      let timeoutMs: number;
      let maxDownloadBytes: number | undefined;
      try {
        timeoutMs =
          parseStrictNumericFlag(flags.timeout, "timeout", { min: 500, max: 60_000 }) ?? 15_000;
        maxDownloadBytes = parseStrictNumericFlag(flags["max-bytes"], "max-bytes", {
          min: 1,
          max: 100 * 1024 * 1024,
          integer: true,
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
      }
      const allowLocalhost =
        isLocalhostAllowedByEnv();

      let targetUrl: string;
      try {
        targetUrl = normalizeUserInputUrl(rawTargetUrl, { allowLocalhost });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: /SSRF_BLOCKED/i.test(msg) ? "SSRF_BLOCKED" : "INVALID_URL",
                error: msg,
              },
              null,
              2,
            ),
          );
          process.exitCode = 1;
          return;
        }
        throw err;
      }

      if (cliOffline) {
        const offlineMsg = `OFFLINE_BLOCKED: Live binary download for ${targetUrl} is blocked in offline mode. Disable --offline / WEBRAIL_OFFLINE to permit network traffic.`;
        if (wantJson) {
          console.log(
            JSON.stringify({ ok: false, errorCode: "OFFLINE_BLOCKED", error: offlineMsg }, null, 2),
          );
        } else {
          console.error(`Error: ${offlineMsg}`);
        }
        process.exitCode = 1;
        return;
      }

      const dlDomain = extractDomainFromUrl(targetUrl);
      const { RuntimeHook } = await import("./engine/runtime-hook.js");
      const before = RuntimeHook.beforeAction({
        frontDoor: "cli_read",
        domain: dlDomain,
        intent: "download_file",
        actionKind: "read",
        url: targetUrl,
        method: "GET",
      });
      if (!before.allowed) {
        const errCode = before.errorCode ?? "POLICY_DENIED";
        const errMsg = before.error ?? "Blocked by webrail.policy.json.";
        if (wantJson) {
          console.log(JSON.stringify({ ok: false, errorCode: errCode, error: errMsg }, null, 2));
        } else {
          console.error(`Policy Blocked (${errCode}): ${errMsg}`);
        }
        process.exitCode = 1;
        return;
      }

      let expectedContentTypes: string[] | undefined;
      if (flags.expect !== undefined) {
        const parsedExpect = flags.expect
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        if (parsedExpect.length === 0) {
          emitCliValidationError(
            'Invalid --expect value: provide at least one MIME type (e.g. "application/pdf" or "application/pdf,image/png").',
            { wantJson },
          );
        }
        expectedContentTypes = parsedExpect;
      }
      const hasDlSessionFlag = Object.prototype.hasOwnProperty.call(
        parsedOpts.explicitOptionalValues,
        "session",
      );
      const dlUseSession = hasDlSessionFlag;
      let dlSessionProfile: string | undefined;
      if (hasDlSessionFlag && parsedOpts.explicitOptionalValues.session !== null) {
        try {
          dlSessionProfile = validateCliSessionProfile(parsedOpts.explicitOptionalValues.session!);
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson,
            helpText: DOWNLOAD_HELP,
          });
        }
      }
      const dlNoAutoRecover = flags["no-auto-recover"] === "true";
      const dlPolicyCheck = await buildCliPolicyChecker(process.cwd());
      const { WebRailClient } = await import("./adapter/playwright-dropin.js");
      // This command records its own trace below.
      const dlClient = new WebRailClient({ registryDir: DEFAULT_BLUEPRINTS_DIR, traces: false });
      const dlResult = await dlClient.download(targetUrl, {
        saveTo: flags.out,
        downloadDir: flags.dir ?? flags["download-dir"],
        maxDownloadBytes,
        expectedContentTypes,
        timeoutMs,
        respectRobots: false,
        allowLocalhost,
        offline: cliOffline,
        cwd: process.cwd(),
        policyCheck: dlPolicyCheck,
        ...(dlUseSession ? { useSession: true } : {}),
        ...(dlSessionProfile ? { sessionProfile: dlSessionProfile } : {}),
        ...(dlNoAutoRecover
          ? { autoRecoverSession: false }
          : dlUseSession
            ? { autoRecoverSession: true }
            : {}),
      });

      const finalDomain =
        extractDomainFromUrl(dlResult.download?.url || targetUrl) || dlDomain;
      const hook = RuntimeHook.afterAction({
        frontDoor: "cli_read",
        ok: dlResult.ok,
        actionKind: "read",
        mode: dlResult.ok ? "direct" : "failed",
        domain: finalDomain,
        intent: "download_file",
        method: "GET",
        url: dlResult.download?.url || targetUrl,
        httpStatus: dlResult.ok ? 200 : undefined,
        latencyMs: dlResult.latencyMs,
        itemCount: dlResult.ok ? 1 : 0,
        output: dlResult.download ? { download: dlResult.download } : undefined,
        errorCode: dlResult.errorCode,
        error: dlResult.error,
        policy: before.policy,
        statsAlreadyRecorded: false,
      });

      if (wantJson) {
        console.log(
          JSON.stringify(
            {
              ...dlResult,
              traceId: hook.traceId,
              policyDecision: hook.policy.decision,
              _webrail: {
                traceId: hook.traceId,
                policy: hook.policy,
              },
            },
            null,
            2,
          ),
        );
        process.exitCode = dlResult.ok ? 0 : 1;
        return;
      }

      if (!dlResult.ok || !dlResult.download) {
        const code = dlResult.errorCode ?? "DOWNLOAD_FAILED";
        const cleanMsg = (dlResult.error ?? "Unknown error")
          .replace(/^(?:[A-Z][A-Z0-9_]+:\s*)+/, "")
          .trim();
        console.error(`Download failed (${code}): ${cleanMsg}`);
        if (code === "AUTH_REQUIRED") {
          if (dlResult.resumeCommand) {
            console.error(`Resume:      ${dlResult.resumeCommand}`);
          } else {
            console.error(
              `Hint:        Sign in once locally with \`${WEBRAIL} login ${sanitizeSingleLineDisplay(targetUrl)}\`, pass \`--session\`, or call \`fast.download(url, { saveTo })\` inside your authenticated Playwright page.`,
            );
          }
        } else if (code === "PERMISSION_DENIED") {
          console.error("Hint:        The session works. Use an account that has access to this file.");
        } else if (code === "UNEXPECTED_CONTENT_TYPE") {
          console.error(
            "Hint:        The server did not return the expected binary file (for example, an HTML login/error page or a different file type). Check the URL or adjust --expect.",
          );
        } else if (code === "DOWNLOAD_TOO_LARGE") {
          console.error(
            "Hint:        Pass a higher --max-bytes limit (up to 104857600 bytes / 100 MiB) if this file is expected to be large.",
          );
        }
        process.exitCode = 1;
        return;
      }

      const d = dlResult.download;
      console.log(`URL:         ${sanitizeSingleLineDisplay(d.url)}`);
      console.log(`Saved To:    ${d.savedPath}`);
      console.log(`Filename:    ${d.filename}`);
      console.log(`Type:        ${d.contentType}`);
      console.log(`Size:        ${d.bytes.toLocaleString("en-US")} bytes`);
      console.log(`SHA-256:     ${d.sha256}`);
      console.log(
        `Performance: ${dlResult.latencyMs}ms | 0 MB Browser RAM${dlResult.sessionRecovered ? " | session auto-recovered" : ""}`,
      );
      if (flags.quiet !== "true") {
        console.log(`\n${hook.footerLine}`);
      }
      process.exitCode = 0;
      return;
    }

    if (cmd === "read" || cmd === "page-state") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["json", "pretty", "offline", "debug", "quiet"]),
          values: new Set(["max-items", "max-text", "timeout", "out", "download-dir", "max-bytes"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: READ_HELP,
        });
      }
      const { flags, positionals } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      const rawTargetUrl = positionals[0];
      if (!rawTargetUrl) {
        emitCliValidationError(
          "Usage: webrail read <url> [--max-items <n>] [--max-text <n>] [--timeout <ms>] [--json]",
          { wantJson },
        );
      }
      if (positionals.length > 1) {
        emitCliValidationError(
          `Unexpected extra argument "${positionals[1]}". Pass a single URL.`,
          { wantJson },
        );
      }

      let timeoutMs: number;
      let maxItems: number | undefined;
      let maxMainTextChars: number | undefined;
      let maxDownloadBytes: number | undefined;
      try {
        timeoutMs =
          parseStrictNumericFlag(flags.timeout, "timeout", { min: 500, max: 20_000 }) ?? 8000;
        maxItems = parseStrictNumericFlag(flags["max-items"], "max-items", {
          min: 1,
          max: 200,
          integer: true,
        });
        maxMainTextChars = parseStrictNumericFlag(flags["max-text"], "max-text", {
          min: 0,
          max: 20_000,
          integer: true,
        });
        maxDownloadBytes = parseStrictNumericFlag(flags["max-bytes"], "max-bytes", {
          min: 1,
          max: 100 * 1024 * 1024,
          integer: true,
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
      }
      const allowLocalhost =
        isLocalhostAllowedByEnv();

      let targetUrl: string;
      try {
        targetUrl = normalizeUserInputUrl(rawTargetUrl, { allowLocalhost });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: /SSRF_BLOCKED/i.test(msg) ? "SSRF_BLOCKED" : "INVALID_URL",
                error: msg,
              },
              null,
              2,
            ),
          );
          process.exitCode = 1;
          return;
        }
        throw err;
      }

      if (cliOffline) {
        const offlineMsg = `OFFLINE_BLOCKED: Live page read for ${targetUrl} is blocked in offline mode. Disable --offline / WEBRAIL_OFFLINE to permit network traffic.`;
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: "OFFLINE_BLOCKED",
                error: offlineMsg,
              },
              null,
              2,
            ),
          );
        } else {
          console.error(`Error: ${offlineMsg}`);
        }
        process.exitCode = 1;
        return;
      }

      const readDomain = extractDomainFromUrl(targetUrl);
      const { RuntimeHook } = await import("./engine/runtime-hook.js");
      const before = RuntimeHook.beforeAction({
        frontDoor: "cli_read",
        domain: readDomain,
        intent: "read_page",
        actionKind: "read",
        url: targetUrl,
        method: "GET",
      });
      if (!before.allowed) {
        const errCode = before.errorCode ?? "POLICY_DENIED";
        const errMsg = before.error ?? "Blocked by webrail.policy.json.";
        const traceId = before.blockedTrace?.traceId;
        const tracePersisted = Boolean(before.blockedTracePersisted && traceId);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: errCode,
                error: errMsg,
                ...(traceId ? { traceId } : {}),
                policyDecision: before.policy.decision,
                _webrail: {
                  ...(traceId ? { traceId } : {}),
                  ...(tracePersisted ? { replayCommand: `webrail replay ${traceId}` } : {}),
                  policy: before.policy,
                },
              },
              null,
              2,
            ),
          );
        } else {
          console.error(`Policy Blocked (${errCode}): ${errMsg}`);
          if (traceId && flags.quiet !== "true") {
            console.error(
              tracePersisted
                ? `Trace: ${traceId} | Next: webrail replay ${traceId}`
                : `Trace: ${traceId} (not persisted)`,
            );
          }
        }
        process.exitCode = 1;
        return;
      }

      const { inferFormInputParamType } = await import("./engine/page-state.js");
      const readPolicyCheck = await buildCliPolicyChecker(process.cwd());
      let result: Awaited<ReturnType<typeof fetchPolicyAwarePageState>>;
      try {
        result = await fetchPolicyAwarePageState(
          targetUrl,
          {
            respectRobots: false,
            timeoutMs,
            allowLocalhost,
            offline: cliOffline,
            coalesce: !(flags.out || flags["download-dir"]),
            ...(maxMainTextChars !== undefined ? { maxMainTextChars } : {}),
            ...(maxItems !== undefined ? { limits: { maxItems } } : {}),
            ...(flags.out ? { saveTo: flags.out } : {}),
            ...(flags["download-dir"] ? { downloadDir: flags["download-dir"] } : {}),
            ...(maxDownloadBytes !== undefined ? { maxDownloadBytes } : {}),
          },
          readPolicyCheck,
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const polCodeMatch = msg.match(/^(POLICY_[A-Z0-9_]+):/);
        const dlCodeMatch = msg.match(
          /^(INVALID_DOWNLOAD_PATH|INVALID_DOWNLOAD_LIMIT|DOWNLOAD_TOO_LARGE|DOWNLOAD_FAILED|UNEXPECTED_CONTENT_TYPE):/,
        );
        const isBodyTooLarge = /^BODY_TOO_LARGE:/i.test(msg);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: polCodeMatch
                  ? polCodeMatch[1]
                  : dlCodeMatch
                    ? dlCodeMatch[1]
                    : isBodyTooLarge
                      ? "DOWNLOAD_TOO_LARGE"
                      : /OFFLINE_BLOCKED/i.test(msg)
                        ? "OFFLINE_BLOCKED"
                        : /SSRF_BLOCKED/i.test(msg)
                          ? "SSRF_BLOCKED"
                          : /INVALID_URL/i.test(msg)
                            ? "INVALID_URL"
                            : /HTTP_TIMEOUT|timed?\s*out/i.test(msg)
                              ? "HTTP_TIMEOUT"
                              : "FETCH_FAILED",
                error: msg,
              },
              null,
              2,
            ),
          );
          process.exitCode = 1;
          return;
        }
        if (polCodeMatch) {
          console.error(`Policy Blocked (${polCodeMatch[1]}): ${msg}`);
          process.exitCode = 1;
          return;
        }
        throw err;
      }

      const ps = result.pageState;
      const isFailedBoundary =
        ps.accessBoundary === "http_error" ||
        ps.accessBoundary === "robots_disallowed" ||
        ps.accessBoundary === "bot_or_waf_block" ||
        ps.accessBoundary === "login_wall" ||
        ps.accessBoundary === "rate_limited";
      const isPublicOk = ps.accessBoundary === "public_ok";

      const readLatencyMs = result.httpLatencyMs;
      const finalReadDomain = extractDomainFromUrl(ps.finalUrl || targetUrl) || readDomain;
      const hook = RuntimeHook.afterAction({
        frontDoor: "cli_read",
        ok: isPublicOk,
        actionKind: "read",
        mode: isPublicOk ? "direct" : "failed",
        domain: finalReadDomain,
        intent: "read_page",
        // Plain HTTP without cookies or stored credentials.
        authenticated: false,
        method: "GET",
        url: ps.finalUrl || targetUrl,
        httpStatus: ps.status,
        latencyMs: readLatencyMs,
        itemCount: ps.items.length,
        title: ps.title || undefined,
        accessBoundary: ps.accessBoundary,
        rawHtmlMetrics: ps.metrics,
        outputTokens: ps.metrics.pageStateEstimatedTokens,
        compressionRatio: ps.metrics.compressionRatio,
        output: {
          title: ps.title,
          description: ps.description,
          pageType: ps.pageType,
          accessBoundary: ps.accessBoundary,
          items: ps.items.slice(0, 20),
          headings: ps.headings.slice(0, 12),
          formsCount: ps.forms.length,
          tablesCount: ps.tables.length,
        },
        ...(isFailedBoundary
          ? {
              errorCode: ps.accessBoundary.toUpperCase(),
              error: ps.blocked?.reason ?? `HTTP ${ps.status}`,
            }
          : {}),
        policy: before.policy,
        guardrails: {
          robotsTxt: "skipped",
        },
        statsAlreadyRecorded: false,
      });

      if (wantJson) {
        console.log(
          JSON.stringify(
            {
              ...result,
              traceId: hook.traceId,
              policyDecision: hook.policy.decision,
              savings: hook.savings,
              ...(hook.persisted && hook.replayCommand
                ? {
                    nextCommands: {
                      replay: hook.replayCommand,
                      ...(hook.promoteCommand ? { promote: hook.promoteCommand } : {}),
                    },
                  }
                : {}),
              _webrail: {
                traceId: hook.traceId,
                ...(hook.persisted && hook.replayCommand ? { replayCommand: hook.replayCommand } : {}),
                ...(hook.persisted && hook.promoteCommand ? { promoteCommand: hook.promoteCommand } : {}),
                savings: hook.savings,
                policy: hook.policy,
              },
            },
            null,
            2,
          ),
        );
        process.exitCode = isFailedBoundary ? 1 : 0;
        return;
      }

      const rawTok = ps.metrics.rawHtmlEstimatedTokens.toLocaleString("en-US");
      const outTok = ps.metrics.pageStateEstimatedTokens.toLocaleString("en-US");
      const ratio = ps.metrics.compressionRatio;

      console.log(`URL:         ${sanitizeSingleLineDisplay(ps.finalUrl)}`);
      if (ps.accessBoundary === "robots_disallowed") {
        console.log("Status:      Blocked (robots.txt)");
        console.log(`Performance: ${readLatencyMs}ms | 0 MB Browser RAM`);
      } else {
        const boundaryNote =
          ps.accessBoundary === "public_ok"
            ? ""
            : `, ${ps.accessBoundary.replace(/_/g, " ")}`;
        console.log(`Status:      HTTP ${ps.status} (${ps.pageType}${boundaryNote})`);
        console.log(`Performance: ${readLatencyMs}ms | 0 MB Browser RAM`);
        if (!isFailedBoundary && ps.pageType !== "binary" && ps.metrics.rawHtmlBytes > 0) {
          if (ratio >= 1.05) {
            console.log(
              `Compression: ${ratio}x smaller (${rawTok} -> ${outTok} tokens, ${ps.metrics.pageStateBytes.toLocaleString("en-US")} bytes)`,
            );
          } else {
            console.log(
              `Compression: compact summary (tiny ${ps.metrics.rawHtmlBytes.toLocaleString("en-US")} B source, ${rawTok} -> ${outTok} tokens)`,
            );
          }
        }
      }

      if (ps.title) {
        console.log(`Title:       ${sanitizeSingleLineDisplay(ps.title)}`);
      }
      if (ps.description) {
        console.log(`Description: ${sanitizeSingleLineDisplay(ps.description)}`);
      }

      if (ps.accessBoundary === "robots_disallowed") {
        console.log(`\nBlocked:     ${ps.blocked?.reason ?? "Disallowed by robots.txt"}`);
        if (flags.quiet !== "true") console.log(`\n${hook.footerLine}`);
        process.exitCode = 1;
        return;
      }
      if (ps.accessBoundary === "bot_or_waf_block") {
        console.log(`\nBlocked:     ${ps.blocked?.reason ?? "Anti-bot or WAF challenge detected"}`);
        console.log("Hint:        Webrail stops cleanly without bypassing anti-bot or CAPTCHA challenges.");
        if (flags.quiet !== "true") console.log(`\n${hook.footerLine}`);
        process.exitCode = 1;
        return;
      }
      if (ps.accessBoundary === "login_wall") {
        console.log(`\nLogin Wall:  ${ps.blocked?.reason ?? "Authentication required"}`);
        console.log(
          `Hint:        Sign in once locally with \`${WEBRAIL_Y} login ${sanitizeSingleLineDisplay(ps.finalUrl)}\` (or pass \`--cdp <url>\` with \`webrail run\` / \`webrail compile\`) for authenticated sites.`,
        );
        if (flags.quiet !== "true") console.log(`\n${hook.footerLine}`);
        process.exitCode = 1;
        return;
      }
      if (ps.accessBoundary === "rate_limited") {
        console.log("\nRate Limit:  Target returned HTTP 429.");
        console.log("Hint:        Wait briefly before retrying this host.");
        if (flags.quiet !== "true") console.log(`\n${hook.footerLine}`);
        process.exitCode = 1;
        return;
      }
      if (ps.accessBoundary === "http_error") {
        console.log(`\nHTTP Error:  Target returned HTTP ${ps.status}.`);
        console.log(
          ps.status === 404
            ? "Hint:        Check the URL path for typos or verify the page exists."
            : ps.status >= 500
              ? "Hint:        Target server returned a 5xx error. Retry shortly."
              : "Hint:        Target rejected this request with an HTTP error status.",
        );
        if (flags.quiet !== "true") console.log(`\n${hook.footerLine}`);
        process.exitCode = 1;
        return;
      }
      if (ps.accessBoundary === "spa_shell") {
        console.log(`\nSPA Shell:   ${ps.needsBrowserReason ?? "Page requires client-side JavaScript rendering"}`);
        console.log(
          `Hint:        Inspect JS-rendered pages with \`${WEBRAIL_Y} studio\`, compile an action with \`${WEBRAIL_Y} compile ${sanitizeSingleLineDisplay(ps.finalUrl)} <intent>\`, or connect \`webrail playwright-mcp\` to your MCP client.`,
        );
      }

      if (ps.pageType === "binary" && ps.binary) {
        console.log(
          `Binary File: ${sanitizeSingleLineDisplay(`${ps.binary.filename} (${ps.binary.contentType}`)}, ${ps.binary.bytes.toLocaleString("en-US")} bytes)`,
        );
        console.log(`SHA-256:     ${ps.binary.sha256}`);
        if (ps.binary.savedPath) {
          console.log(`Saved To:    ${ps.binary.savedPath}`);
        } else {
          console.log(`Hint:        ${ps.binary.hint}`);
        }
        if (flags.quiet !== "true") {
          console.log(`\n${hook.footerLine}`);
        }
        process.exitCode = 0;
        return;
      }

      if (ps.mainText && ps.mainText.trim().length > 0) {
        const cleanBody = ps.mainText.replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
        const maxExcerpt = ps.items.length > 0 ? 320 : 500;
        const preview = safeSlicePrefix(cleanBody, maxExcerpt).trim();
        const lines = preview.split("\n").slice(0, 5).join("\n");
        const truncated = cleanBody.length > lines.length;
        console.log(`\nSummary:\n  ${lines.replace(/\n/g, "\n  ")}${truncated ? "..." : ""}`);
      }

      if (ps.headings.length > 0) {
        const shownHeadings = ps.headings.slice(0, 10);
        console.log(`\nHeadings (${ps.headings.length}):`);
        for (const h of shownHeadings) {
          console.log(`  - ${sanitizeSingleLineDisplay(h)}`);
        }
        if (ps.headings.length > shownHeadings.length) {
          console.log(`  ... (+${ps.headings.length - shownHeadings.length} more)`);
        }
      }

      if (ps.items.length > 0) {
        const displayMax = maxItems ?? 10;
        const shownItems = ps.items.slice(0, displayMax);
        const totalItems = ps.completeness.counts.items?.total ?? ps.items.length;
        console.log(`\nItems (${shownItems.length}/${totalItems}):`);
        for (const item of shownItems) {
          const priceStr = item.price !== undefined ? ` [${item.price}${item.currency ? ` ${item.currency}` : ""}]` : "";
          const urlStr = item.url ? ` (${item.url})` : "";
          console.log(`  - ${sanitizeSingleLineDisplay(`${item.title}${priceStr}${urlStr}`)}`);
        }
        if (totalItems > shownItems.length) {
          console.log(`  ... (+${totalItems - shownItems.length} more)`);
        }
      }

      if (ps.forms.length > 0) {
        const shownForms = ps.forms.slice(0, 8);
        console.log(`\nForms (${ps.forms.length}):`);
        for (const f of shownForms) {
          const inpSummary = f.inputs
            .filter((i) => !i.hidden)
            .slice(0, 6)
            .map((i) => `${i.name}:${inferFormInputParamType(i)}`)
            .join(", ");
          console.log(
            `  - ${sanitizeSingleLineDisplay(`[${f.method}] ${f.purpose} -> ${f.action}${inpSummary ? ` (${inpSummary})` : ""}`)}`,
          );
        }
        if (ps.forms.length > shownForms.length) {
          console.log(`  ... (+${ps.forms.length - shownForms.length} more)`);
        }
      }

      if (ps.tables.length > 0) {
        const shownTables = ps.tables.slice(0, 5);
        console.log(`\nTables (${ps.tables.length}):`);
        for (const t of shownTables) {
          const hdrs = t.headers.filter(Boolean).join(" | ");
          console.log(
            `  - ${sanitizeSingleLineDisplay(`${t.id}: ${t.totalRows} row(s)${hdrs ? ` [${hdrs}]` : ""}`)}`,
          );
        }
        if (ps.tables.length > shownTables.length) {
          console.log(`  ... (+${ps.tables.length - shownTables.length} more)`);
        }
      }

      if (ps.images.length > 0) {
        const shownImages = ps.images.slice(0, 6);
        console.log(`\nImages (${ps.images.length}, 0 binary downloads):`);
        for (const img of shownImages) {
          console.log(
            `  - ${sanitizeSingleLineDisplay(`${img.imageUrl}${img.alt ? ` (alt: "${img.alt}")` : ""}`)}`,
          );
        }
        if (ps.images.length > shownImages.length) {
          console.log(`  ... (+${ps.images.length - shownImages.length} more)`);
        }
      }

      if (ps.rawApiData) {
        console.log(`\nEmbedded Data: ${ps.rawApiData.source} (${ps.rawApiData.summary})`);
      }

      if (flags.quiet !== "true") {
        console.log(`\n${hook.footerLine}`);
      }
      return;
    }

    if (cmd === "report") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["json", "pretty", "no-scan", "quiet", "offline", "debug"]),
          values: new Set(["svg", "timeout"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: REPORT_HELP,
        });
      }
      const { flags, positionals } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      const rawTargetUrl = positionals[0];
      if (!rawTargetUrl) {
        emitCliValidationError("Usage: webrail report <url> [--svg <path>] [--json]", {
          wantJson,
        });
      }
      if (positionals.length > 1) {
        emitCliValidationError(
          `Unexpected extra argument "${positionals[1]}". Pass a single URL.`,
          { wantJson },
        );
      }

      if (flags.svg) {
        try {
          await resolveAndValidateCwdOutputPath(flags.svg);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.startsWith("SYMLINK_ESCAPE_BLOCKED")
            ? "SYMLINK_ESCAPE_BLOCKED"
            : "INVALID_PATH";
          if (wantJson) {
            console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
      }

      let timeoutMs: number;
      try {
        timeoutMs =
          parseStrictNumericFlag(flags.timeout, "timeout", { min: 500, max: 20_000 }) ?? 8000;
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
      }
      const allowLocalhost =
        isLocalhostAllowedByEnv();

      let targetUrl: string;
      try {
        targetUrl = normalizeUserInputUrl(rawTargetUrl, { allowLocalhost });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: /SSRF_BLOCKED/i.test(msg) ? "SSRF_BLOCKED" : "INVALID_URL",
                error: msg,
              },
              null,
              2,
            ),
          );
          process.exitCode = 1;
          return;
        }
        throw err;
      }

      if (cliOffline) {
        const offlineMsg = `OFFLINE_BLOCKED: Live agent report for ${targetUrl} is blocked in offline mode. Disable --offline / WEBRAIL_OFFLINE to permit network traffic.`;
        if (wantJson) {
          console.log(JSON.stringify({ ok: false, errorCode: "OFFLINE_BLOCKED", error: offlineMsg }, null, 2));
        } else {
          console.error(`Error: ${offlineMsg}`);
        }
        process.exitCode = 1;
        return;
      }

      const reportDomain = extractDomainFromUrl(targetUrl);
      const { RuntimeHook } = await import("./engine/runtime-hook.js");
      const before = RuntimeHook.beforeAction({
        frontDoor: "cli_read",
        domain: reportDomain,
        intent: "agent_report",
        actionKind: "read",
        url: targetUrl,
        method: "GET",
      });
      if (!before.allowed) {
        const errCode = before.errorCode ?? "POLICY_DENIED";
        const errMsg = before.error ?? "Blocked by webrail.policy.json.";
        const traceId = before.blockedTrace?.traceId;
        const tracePersisted = Boolean(before.blockedTracePersisted && traceId);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: errCode,
                error: errMsg,
                ...(traceId ? { traceId } : {}),
                policyDecision: before.policy.decision,
                _webrail: {
                  ...(traceId ? { traceId } : {}),
                  ...(tracePersisted ? { replayCommand: `webrail replay ${traceId}` } : {}),
                  policy: before.policy,
                },
              },
              null,
              2,
            ),
          );
        } else {
          console.error(`Policy Blocked (${errCode}): ${errMsg}`);
          if (traceId && flags.quiet !== "true") {
            console.error(
              tracePersisted
                ? `Trace: ${traceId} | Next: webrail replay ${traceId}`
                : `Trace: ${traceId} (not persisted)`,
            );
          }
        }
        process.exitCode = 1;
        return;
      }

      const reportPolicyCheck = await buildCliPolicyChecker(process.cwd());
      let result: Awaited<ReturnType<typeof fetchPolicyAwarePageState>>;
      try {
        result = await fetchPolicyAwarePageState(
          targetUrl,
          {
            respectRobots: false,
            timeoutMs,
            allowLocalhost,
            offline: cliOffline,
            coalesce: true,
          },
          reportPolicyCheck,
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const polCodeMatch = msg.match(/^(POLICY_[A-Z0-9_]+):/);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: polCodeMatch
                  ? polCodeMatch[1]
                  : /OFFLINE_BLOCKED/i.test(msg)
                    ? "OFFLINE_BLOCKED"
                    : /SSRF_BLOCKED/i.test(msg)
                      ? "SSRF_BLOCKED"
                      : /INVALID_URL/i.test(msg)
                        ? "INVALID_URL"
                        : /HTTP_TIMEOUT|timed?\s*out/i.test(msg)
                          ? "HTTP_TIMEOUT"
                          : "FETCH_FAILED",
                error: msg,
              },
              null,
              2,
            ),
          );
          process.exitCode = 1;
          return;
        }
        if (polCodeMatch) {
          console.error(`Policy Blocked (${polCodeMatch[1]}): ${msg}`);
          process.exitCode = 1;
          return;
        }
        throw err;
      }

      const ps = result.pageState;
      const isPublicOk = ps.accessBoundary === "public_ok" && !ps.needsBrowser;
      let scanActionsCount = 0;
      let scanStructuredCount = 0;
      const { loadSiteOwnerFile } = await import("./compiler/site-owner-file.js");
      const siteOwnerFile = isPublicOk
        ? await loadSiteOwnerFile(ps.finalUrl || targetUrl, {
            allowLocalhost,
            ...(reportPolicyCheck ? { policyCheck: reportPolicyCheck } : {}),
          })
        : undefined;
      const hasWellKnownManifest = Boolean(siteOwnerFile && siteOwnerFile.actions.length > 0);

      if (flags["no-scan"] !== "true" && isPublicOk) {
        try {
          const { runStaticActionBot } = await import("./compiler/action-bot.js");
          const scanReport = await runStaticActionBot({
            respectRobots: false,
            url: ps.finalUrl || targetUrl,
            maxScripts: 2,
            verifyCandidates: false,
            totalTimeoutMs: Math.min(timeoutMs, 3500),
            allowLocalhost,
            offline: cliOffline,
            ...(reportPolicyCheck ? { policyCheck: reportPolicyCheck } : {}),
          });
          if (scanReport.ok) {
            scanActionsCount =
              scanReport.jsEndpoints.length + scanReport.candidateBlueprints.length;
            scanStructuredCount =
              scanReport.feedsAndSpecs.length + scanReport.jsonLdActions.length;
          }
        } catch {
          // Optional lightweight scan must not fail the report card
        }
      }

      const finalReportDomain = extractDomainFromUrl(ps.finalUrl || targetUrl) || reportDomain;
      const structuredSignalsCount =
        (ps.rawApiData ? 1 : 0) + (ps.tables.length > 0 ? 1 : 0) + scanStructuredCount;
      const discoveredActionsCount = ps.actions.length + ps.forms.length + scanActionsCount;

      const {
        computeAgentReadinessGrade,
        formatAgentReportCardText,
        renderAgentReportCardSvg,
      } = await import("./share/report-card.js");

      const reportCard = computeAgentReadinessGrade({
        domain: finalReportDomain,
        url: ps.finalUrl || targetUrl,
        title: ps.title || undefined,
        httpStatus: ps.status,
        accessBoundary: ps.accessBoundary,
        needsBrowser: ps.needsBrowser,
        rawHtmlTokens: ps.metrics.rawHtmlEstimatedTokens,
        outputTokens: ps.metrics.pageStateEstimatedTokens,
        compressionRatio: ps.metrics.compressionRatio,
        directLatencyMs: result.httpLatencyMs,
        structuredSignalsCount,
        discoveredActionsCount,
        extractedItemsCount: ps.items.length,
        hasStructuredData: structuredSignalsCount > 0,
        hasWellKnownManifest,
        wellKnownProblem: siteOwnerFile?.problem,
        blockedReason: ps.blocked?.reason,
      });

      const hook = RuntimeHook.afterAction({
        frontDoor: "cli_read",
        ok: isPublicOk,
        actionKind: "read",
        mode: isPublicOk ? "direct" : "failed",
        domain: finalReportDomain,
        intent: "agent_report",
        // Plain HTTP without cookies or stored credentials.
        authenticated: false,
        method: "GET",
        url: ps.finalUrl || targetUrl,
        httpStatus: ps.status,
        latencyMs: result.httpLatencyMs,
        itemCount: ps.items.length,
        title: ps.title || undefined,
        accessBoundary: ps.accessBoundary,
        rawHtmlMetrics: ps.metrics,
        outputTokens: ps.metrics.pageStateEstimatedTokens,
        compressionRatio: ps.metrics.compressionRatio,
        output: {
          grade: reportCard.grade,
          score: reportCard.score,
          headline: reportCard.headline,
          agentTaxLabel: reportCard.agentTaxLabel,
          siteOwnerCta: reportCard.siteOwnerCta,
          title: ps.title,
          description: ps.description,
          accessBoundary: ps.accessBoundary,
          items: ps.items.slice(0, 10),
          headings: ps.headings.slice(0, 8),
          formsCount: ps.forms.length,
          tablesCount: ps.tables.length,
          discoveredActionsCount,
          structuredSignalsCount,
          hasWellKnownManifest,
          needsBrowser: Boolean(ps.needsBrowser),
        },
        ...(!isPublicOk
          ? {
              errorCode: ps.accessBoundary.toUpperCase(),
              error: ps.blocked?.reason ?? `HTTP ${ps.status}`,
            }
          : {}),
        policy: before.policy,
        guardrails: {
          robotsTxt: "skipped",
        },
        statsAlreadyRecorded: false,
      });

      let savedSvgPath: string | undefined;
      if (flags.svg) {
        try {
          savedSvgPath = await writeSafeOutputWithinCwd(
            flags.svg,
            renderAgentReportCardSvg(reportCard),
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.startsWith("SYMLINK_ESCAPE_BLOCKED")
            ? "SYMLINK_ESCAPE_BLOCKED"
            : msg.startsWith("INVALID_PATH")
              ? "INVALID_PATH"
              : "SVG_WRITE_FAILED";
          if (wantJson) {
            console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
      }

      if (wantJson) {
        console.log(
          JSON.stringify(
            {
              ok: true,
              report: reportCard,
              ...(savedSvgPath ? { svgPath: savedSvgPath } : {}),
              traceId: hook.traceId,
              policyDecision: hook.policy.decision,
              savings: hook.savings,
              _webrail: {
                traceId: hook.traceId,
                ...(hook.persisted && hook.replayCommand ? { replayCommand: hook.replayCommand } : {}),
                savings: hook.savings,
                policy: hook.policy,
              },
            },
            null,
            2,
          ),
        );
        return;
      }

      console.log(formatAgentReportCardText(reportCard));
      if (savedSvgPath) {
        console.log(`\nSaved SVG Report Card: ${savedSvgPath}`);
      }
      if (flags.quiet !== "true") {
        console.log(`\n${hook.footerLine}`);
      }
      return;
    }

    if (cmd === "scan") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["json", "pretty", "save", "verify", "offline", "debug", "quiet"]),
          values: new Set(["max-scripts", "timeout"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: SCAN_HELP,
        });
      }
      const { flags, positionals } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      const wantSave = flags.save === "true";
      const verifyCandidates = flags.verify === "true";
      const rawTargetUrl = positionals[0];
      if (!rawTargetUrl) {
        emitCliValidationError(
          "Usage: webrail scan <url> [--max-scripts <n>] [--verify] [--save] [--timeout <ms>] [--json]",
          { wantJson },
        );
      }
      if (positionals.length > 1) {
        emitCliValidationError(
          `Unexpected extra argument "${positionals[1]}". Pass a single URL.`,
          { wantJson },
        );
      }

      let maxScripts: number | undefined;
      let totalTimeoutMs: number | undefined;
      try {
        maxScripts = parseStrictNumericFlag(flags["max-scripts"], "max-scripts", {
          min: 0,
          max: 8,
          integer: true,
        });
        totalTimeoutMs = parseStrictNumericFlag(flags.timeout, "timeout", {
          min: 1500,
          max: 15_000,
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
      }
      const allowLocalhost =
        isLocalhostAllowedByEnv();

      let targetUrl: string;
      try {
        targetUrl = normalizeUserInputUrl(rawTargetUrl, { allowLocalhost });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                url: sanitizeSingleLineDisplay(rawTargetUrl),
                error: msg,
                platforms: [],
                forms: [],
                jsonLdActions: [],
                feedsAndSpecs: [],
                jsEndpoints: [],
                candidateBlueprints: [],
                rejectedCandidates: [],
              },
              null,
              2,
            ),
          );
          process.exitCode = 1;
          return;
        }
        console.error(`Error: ${msg}`);
        process.exitCode = 1;
        return;
      }

      if (cliOffline) {
        const offlineMsg = `OFFLINE_BLOCKED: Live site scan for ${targetUrl} is blocked in offline mode. Disable --offline / WEBRAIL_OFFLINE to permit network traffic.`;
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: "OFFLINE_BLOCKED",
                url: targetUrl,
                error: offlineMsg,
                platforms: [],
                forms: [],
                jsonLdActions: [],
                feedsAndSpecs: [],
                jsEndpoints: [],
                candidateBlueprints: [],
                rejectedCandidates: [],
              },
              null,
              2,
            ),
          );
        } else {
          console.error(`Error: ${offlineMsg}`);
        }
        process.exitCode = 1;
        return;
      }

      const scanDomain = extractDomainFromUrl(targetUrl);
      const { RuntimeHook } = await import("./engine/runtime-hook.js");
      const beforeScan = RuntimeHook.beforeAction({
        frontDoor: "cli_scan",
        domain: scanDomain,
        intent: "scan_site",
        actionKind: "read",
        url: targetUrl,
        method: "GET",
      });
      if (!beforeScan.allowed) {
        const errCode = beforeScan.errorCode ?? "POLICY_DENIED";
        const errMsg = beforeScan.error ?? "Blocked by webrail.policy.json.";
        const traceId = beforeScan.blockedTrace?.traceId;
        const tracePersisted = Boolean(beforeScan.blockedTracePersisted && traceId);
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: errCode,
                url: targetUrl,
                error: errMsg,
                ...(traceId ? { traceId } : {}),
                policyDecision: beforeScan.policy.decision,
                _webrail: {
                  ...(traceId ? { traceId } : {}),
                  ...(tracePersisted ? { replayCommand: `webrail replay ${traceId}` } : {}),
                  policy: beforeScan.policy,
                },
                platforms: [],
                forms: [],
                jsonLdActions: [],
                feedsAndSpecs: [],
                jsEndpoints: [],
                candidateBlueprints: [],
                rejectedCandidates: [],
              },
              null,
              2,
            ),
          );
        } else {
          console.error(`Policy Blocked (${errCode}): ${errMsg}`);
          if (traceId && flags.quiet !== "true") {
            console.error(
              tracePersisted
                ? `Trace: ${traceId} | Next: webrail replay ${traceId}`
                : `Trace: ${traceId} (not persisted)`,
            );
          }
        }
        process.exitCode = 1;
        return;
      }

      const { runStaticActionBot, buildExecutableBlueprintFromCandidate } = await import("./compiler/action-bot.js");
      const scanPolicyCheck = await buildCliPolicyChecker(process.cwd());
      const report = await runStaticActionBot({
        respectRobots: false,
        url: targetUrl,
        maxScripts,
        verifyCandidates,
        totalTimeoutMs,
        allowLocalhost,
        offline: cliOffline,
        ...(scanPolicyCheck ? { policyCheck: scanPolicyCheck } : {}),
      });

      // Fail closed if runStaticActionBot blocked a redirect/script/probe hop via policyCheck
      if (!report.ok && report.errorCode?.startsWith("POLICY_")) {
        const polCode = report.errorCode;
        const msg = report.error ?? "Blocked by webrail.policy.json.";
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: polCode,
                url: report.finalUrl ?? report.url,
                error: msg,
                policyDecision: "deny",
                platforms: [],
                forms: [],
                jsonLdActions: [],
                feedsAndSpecs: [],
                jsEndpoints: [],
                candidateBlueprints: [],
                rejectedCandidates: [],
              },
              null,
              2,
            ),
          );
        } else {
          console.error(`Policy Blocked (${polCode}): ${msg}`);
        }
        process.exitCode = 1;
        return;
      }

      // Enforce policy on final redirect destination if scan redirected cross-domain
      const scanFinalUrl = report.finalUrl ?? report.url;
      if (scanPolicyCheck && scanFinalUrl) {
        try {
          scanPolicyCheck(scanFinalUrl, "read");
        } catch (polErr) {
          const msg = polErr instanceof Error ? polErr.message : String(polErr);
          const polCode = msg.match(/^(POLICY_[A-Z0-9_]+):/)?.[1] ?? "POLICY_DOMAIN_DENIED";
          if (wantJson) {
            console.log(
              JSON.stringify(
                {
                  ok: false,
                  errorCode: polCode,
                  url: scanFinalUrl,
                  error: msg,
                  platforms: [],
                  forms: [],
                  jsonLdActions: [],
                  feedsAndSpecs: [],
                  jsEndpoints: [],
                  candidateBlueprints: [],
                  rejectedCandidates: [],
                },
                null,
                2,
              ),
            );
          } else {
            console.error(`Policy Blocked (${polCode}): ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
      }

      const savedIds: string[] = [];
      const saveErrors: Array<{ blueprintId: string; error: string }> = [];
      let topCandidateBp: Blueprint | undefined;
      if (report.ok && report.candidateBlueprints.length > 0) {
        const { sanitizeBlueprint } = await import("./schema/blueprint.js");
        const topCand =
          report.candidateBlueprints.find((c) => c.lifecycle === "verified") ??
          report.candidateBlueprints.find((c) => c.lifecycle === "validated");
        if (topCand) {
          try {
            topCandidateBp = sanitizeBlueprint(
              topCand.executableBlueprint ?? buildExecutableBlueprintFromCandidate(topCand.blueprint),
            );
          } catch {
            topCandidateBp = undefined;
          }
        }
        if (wantSave) {
          const registry = await getRegistry();
          for (const cand of report.candidateBlueprints) {
            if (cand.lifecycle !== "validated" && cand.lifecycle !== "verified") continue;
            let validBp;
            try {
              validBp = sanitizeBlueprint(
                cand.executableBlueprint ?? buildExecutableBlueprintFromCandidate(cand.blueprint),
              );
            } catch {
              // Skip any candidate that fails full BlueprintSchema sanitization
              continue;
            }
            try {
              registry.save(validBp);
              savedIds.push(validBp.id);
            } catch (saveErr) {
              saveErrors.push({
                blueprintId: validBp.id,
                error: saveErr instanceof Error ? saveErr.message : String(saveErr),
              });
            }
          }
        }
      }

      const saveFailed = wantSave && saveErrors.length > 0;
      const finalScanDomain = extractDomainFromUrl(report.finalUrl ?? report.url) || scanDomain;
      const scanHook = RuntimeHook.afterAction({
        frontDoor: "cli_scan",
        ok: report.ok && !saveFailed,
        actionKind: "read",
        mode: report.ok && !saveFailed ? "direct" : "failed",
        domain: finalScanDomain,
        intent: "scan_site",
        // Plain HTTP without cookies or stored credentials.
        authenticated: false,
        candidateBlueprint: topCandidateBp,
        method: "GET",
        url: report.finalUrl ?? report.url,
        httpStatus: report.status,
        latencyMs: report.telemetry?.totalMs ?? 0,
        itemCount: report.candidateBlueprints.length,
        accessBoundary: report.ok
          ? "public_ok"
          : report.blockedByRobots
            ? "robots_disallowed"
            : report.blocked?.kind,
        output: {
          platforms: report.platforms,
          formsCount: report.forms.length,
          feedsCount: report.feedsAndSpecs.length,
          endpointsCount: report.jsEndpoints.length,
          candidateBlueprintIds: report.candidateBlueprints.map((c) => c.blueprint.id),
        },
        ...(saveFailed
          ? { errorCode: "SAVE_FAILED", error: saveErrors[0]?.error }
          : !report.ok
            ? { errorCode: report.errorCode, error: report.error ?? report.blocked?.reason ?? report.robotsReason }
            : {}),
        policy: beforeScan.policy,
        guardrails: {
          robotsTxt: "skipped",
        },
        statsAlreadyRecorded: false,
      });

      if (wantJson) {
        console.log(
          JSON.stringify(
            {
              ...report,
              ...(saveFailed ? { ok: false, errorCode: "SAVE_FAILED" } : {}),
              ...(wantSave
                ? {
                    savedBlueprintIds: savedIds,
                    ...(saveErrors.length > 0 ? { saveErrors } : {}),
                  }
                : {}),
              traceId: scanHook.traceId,
              policyDecision: scanHook.policy.decision,
              ...(scanHook.persisted && scanHook.replayCommand
                ? {
                    nextCommands: {
                      replay: scanHook.replayCommand,
                      ...(scanHook.promoteCommand ? { promote: scanHook.promoteCommand } : {}),
                    },
                  }
                : {}),
              _webrail: {
                traceId: scanHook.traceId,
                ...(scanHook.persisted && scanHook.replayCommand ? { replayCommand: scanHook.replayCommand } : {}),
                ...(scanHook.persisted && scanHook.promoteCommand ? { promoteCommand: scanHook.promoteCommand } : {}),
                savings: scanHook.savings,
                policy: scanHook.policy,
              },
            },
            null,
            2,
          ),
        );
        process.exitCode = report.ok && !saveFailed ? 0 : 1;
        return;
      }

      if (!report.ok && !report.blockedByRobots && !report.blocked && (!report.status || report.status === 0) && report.error) {
        console.error(`Error: ${report.error}`);
        process.exitCode = 1;
        return;
      }

      const t = report.telemetry;
      const safeTargetDisplay = sanitizeSingleLineDisplay(report.finalUrl ?? report.url);
      console.log(`Target:      ${safeTargetDisplay}`);
      console.log(
        `Status:      ${report.ok ? `HTTP ${report.status}` : report.blockedByRobots ? "BLOCKED BY ROBOTS.TXT" : report.blocked ? `HTTP ${report.status ?? 0} (${report.blocked.kind})` : `HTTP ${report.status ?? 0}`}`,
      );
      if (t) {
        console.log(
          `Performance: ${t.totalMs}ms (HTTP ${t.htmlFetchMs}ms, robots ${t.robotsFetchMs}ms) | 0 MB Browser RAM`,
        );
      }

      if (!report.ok) {
        if (report.blockedByRobots) {
          console.log(`Reason:      ${report.robotsReason ?? "Disallowed by robots.txt"}`);
        } else if (report.blocked) {
          console.log(`Reason:      ${sanitizeSingleLineDisplay(report.blocked.reason)}`);
        } else if (report.error) {
          console.log(`Reason:      ${sanitizeSingleLineDisplay(report.error)}`);
        } else if (report.status && report.status >= 400) {
          console.log(`Reason:      Target returned HTTP ${report.status}`);
        }
        process.exitCode = 1;
        return;
      }

      if (report.platforms.length > 0) {
        console.log(
          `\nPlatforms (${report.platforms.length}): ${report.platforms.map((p) => `${p.name} (${Math.round(p.confidence * 100)}%)`).join(", ")}`,
        );
      }
      if (report.forms.length > 0) {
        console.log(`\nForms (${report.forms.length}):`);
        for (const f of report.forms.slice(0, 8)) {
          console.log(
            `  - ${sanitizeSingleLineDisplay(`[${f.method}] ${f.purpose} -> ${f.action} (${f.inputs.length} input(s))`)}`,
          );
        }
      }
      if (report.feedsAndSpecs.length > 0) {
        console.log(`\nFeeds & Specs (${report.feedsAndSpecs.length}):`);
        for (const fd of report.feedsAndSpecs.slice(0, 8)) {
          console.log(
            `  - ${sanitizeSingleLineDisplay(`[${fd.kind}] ${fd.url}${fd.title ? ` (${fd.title})` : ""}`)}`,
          );
        }
      }
      if (report.jsEndpoints.length > 0) {
        const concrete = report.jsEndpoints.filter((e) => !e.informationalOnly && e.method !== "UNKNOWN");
        const leads = report.jsEndpoints.length - concrete.length;
        console.log(`\nDiscovered Endpoints (${concrete.length} endpoints, ${leads} leads):`);
        for (const ep of report.jsEndpoints.slice(0, 12)) {
          const tag = ep.informationalOnly ? "lead" : ep.detector;
          console.log(`  - ${sanitizeSingleLineDisplay(`[${ep.method}] ${ep.urlTemplate} (${tag})`)}`);
        }
      }
      if (report.siteOwnerFile) {
        const { actions, rejected, problem } = report.siteOwnerFile;
        console.log(`\nSite owner file (/.well-known/webrail.json): ${actions} official action(s)`);
        if (problem) console.log(`  ${sanitizeSingleLineDisplay(problem)}`);
        for (const r of rejected.slice(0, 8)) {
          console.log(`  - ${sanitizeSingleLineDisplay(`${r.intent} not used: ${r.reason}`)}`);
        }
      }
      if (report.candidateBlueprints.length > 0) {
        console.log(`\nCandidate Blueprints (${report.candidateBlueprints.length}):`);
        for (const c of report.candidateBlueprints) {
          console.log(
            `  - ${c.blueprint.id} [${c.source === "site_owner" ? "official, " : ""}${c.lifecycle}] (${c.blueprint.tier1_http.method} ${c.blueprint.tier1_http.urlTemplate})`,
          );
        }
      } else {
        console.log("\nCandidate Blueprints: 0 synthesized from static signals.");
      }
      if (report.rejectedCandidates.length > 0) {
        console.log(`Rejected Candidates: ${report.rejectedCandidates.length}`);
      }
      if (wantSave) {
        console.log(`\nSaved ${savedIds.length} candidate blueprint(s) to local registry${savedIds.length > 0 ? `: ${savedIds.join(", ")}` : "."}`);
        if (saveErrors.length > 0) {
          for (const se of saveErrors) {
            console.error(`Error saving blueprint ${se.blueprintId}: ${se.error}`);
          }
          process.exitCode = 1;
        }
      }
      if (flags.quiet !== "true") {
        const promoteSuffix =
          scanHook.persisted && report.candidateBlueprints.length > 0 && scanHook.promoteCommand
            ? `${scanHook.promoteCommand} --with-ci`
            : scanHook.persisted
              ? scanHook.promoteCommand
              : undefined;
        const nextLine =
          scanHook.persisted && scanHook.replayCommand
            ? promoteSuffix
              ? `${scanHook.replayCommand} | ${promoteSuffix}`
              : scanHook.replayCommand
            : "";
        const savedStr =
          scanHook.savings.counted && scanHook.savings.savedUsd > 0
            ? ` | Saved ~$${scanHook.savings.savedUsd.toFixed(2)}`
            : "";
        console.log(
          nextLine
            ? `\nTrace: ${scanHook.traceId}${savedStr}\nNext:  ${nextLine}`
            : `\nTrace: ${scanHook.traceId} (not persisted)${savedStr}`,
        );
      }
      return;
    }

    if (cmd === "replay") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["last", "list", "json", "pretty", "offline", "debug"]),
          values: new Set(["limit", "policy", "export-html"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: REPLAY_HELP,
        });
      }
      const { flags, positionals } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      const { listFlightTraces, replayFlightTrace } = await import("./engine/flight-recorder.js");

      if (flags.list === "true") {
        if (flags["export-html"] || flags.last === "true" || positionals.length > 0) {
          const msg =
            "CONFLICTING_FLAGS: --list cannot be combined with --export-html, --last, or a traceId.";
          if (wantJson) {
            console.log(
              JSON.stringify({ ok: false, errorCode: "CONFLICTING_FLAGS", error: msg }, null, 2),
            );
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
        let limit: number;
        try {
          limit =
            parseStrictNumericFlag(flags.limit, "limit", { min: 1, max: 200, integer: true }) ?? 20;
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        const traces = listFlightTraces({ cwd: process.cwd(), limit });
        if (wantJson) {
          console.log(JSON.stringify({ ok: true, count: traces.length, traces }, null, 2));
          return;
        }
        if (traces.length === 0) {
          console.log("No flight traces recorded yet. Run `webrail read`, `webrail scan`, or `webrail run` first.");
          return;
        }
        console.log(`Recorded Flight Traces (${traces.length}):`);
        for (const t of traces) {
          const status = t.ok ? "OK" : t.errorCode ?? "FAIL";
          console.log(
            `  ${t.traceId} | ${status} | ${t.frontDoor} | ${t.domain}/${t.intent} | ${t.latencyMs}ms | policy=${t.policyDecision}`,
          );
        }
        return;
      }

      if (positionals.length > 1) {
        emitCliValidationError(
          `Unexpected extra argument "${positionals[1]}". Pass a single traceId or --last.`,
          { wantJson },
        );
      }

      if (flags.last === "true" && positionals.length > 0) {
        const msg =
          "CONFLICTING_FLAGS: --last cannot be combined with an explicit traceId.";
        if (wantJson) {
          console.log(
            JSON.stringify({ ok: false, errorCode: "CONFLICTING_FLAGS", error: msg }, null, 2),
          );
        } else {
          console.error(`Error: ${msg}`);
        }
        process.exitCode = 1;
        return;
      }

      const exportHtmlFlag = flags["export-html"];
      if (exportHtmlFlag) {
        try {
          await resolveAndValidateCwdOutputPath(exportHtmlFlag);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.startsWith("SYMLINK_ESCAPE_BLOCKED")
            ? "SYMLINK_ESCAPE_BLOCKED"
            : "INVALID_PATH";
          if (wantJson) {
            console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
      }

      const targetId = flags.last === "true" ? "--last" : (positionals[0] ?? "--last");
      let replayed: ReturnType<typeof replayFlightTrace>;
      try {
        replayed = replayFlightTrace(targetId, {
          cwd: process.cwd(),
          policyPath: flags.policy,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const errorCode = msg.startsWith("INVALID_TRACE_ID")
          ? "INVALID_TRACE_ID"
          : msg.startsWith("TRACE_NOT_FOUND")
            ? "TRACE_NOT_FOUND"
            : msg.startsWith("POLICY_SECRET_REJECTED")
              ? "POLICY_SECRET_REJECTED"
              : msg.startsWith("POLICY_INVALID")
                ? "POLICY_INVALID"
                : "REPLAY_FAILED";
        if (wantJson) {
          console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
        } else {
          console.error(`Error: ${msg}`);
        }
        process.exitCode = 1;
        return;
      }

      if (exportHtmlFlag) {
        const { exportVerifiedPublicReplay } = await import("./share/report-card.js");
        const exported = exportVerifiedPublicReplay(replayed.trace);
        if (!exported.ok) {
          if (wantJson) {
            console.log(
              JSON.stringify(
                {
                  ok: false,
                  exported: false,
                  traceId: replayed.traceId,
                  errorCode: exported.code,
                  error: exported.message,
                },
                null,
                2,
              ),
            );
          } else {
            console.error(`Privacy Gate Blocked (${exported.code}): ${exported.message}`);
          }
          process.exitCode = 1;
          return;
        }

        let htmlOutPath: string;
        try {
          htmlOutPath = await writeSafeOutputWithinCwd(exportHtmlFlag, exported.html);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.match(/^([A-Z0-9_]+):/)?.[1] ?? "REPLAY_EXPORT_FAILED";
          if (wantJson) {
            console.log(
              JSON.stringify(
                {
                  ok: false,
                  exported: false,
                  traceId: replayed.traceId,
                  errorCode,
                  error: msg,
                },
                null,
                2,
              ),
            );
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }

        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: true,
                exported: true,
                traceId: replayed.traceId,
                htmlPath: htmlOutPath,
                integrityVerified: replayed.integrityVerified,
                privacyLocks: {
                  readOnly: true,
                  publicDomain: true,
                  integrityVerified: true,
                  zeroSecretsVerified: true,
                },
                privacyProof: exported.privacyProof,
              },
              null,
              2,
            ),
          );
          return;
        }

        console.log(`Exported standalone replay report: ${htmlOutPath}`);
        console.log(
          `Trace:       ${replayed.traceId} (SHA-256 verified · Public read-only · 0 cookies · 0 auth tokens · 0 secrets)`,
        );
        console.log(
          "Safety:      Strict CSP enabled (0 scripts, 0 external network calls).",
        );
        return;
      }

      if (wantJson) {
        console.log(JSON.stringify(replayed, null, 2));
        return;
      }

      const tr = replayed.trace;
      const curPol = replayed.currentPolicyEvaluation;
      const curDecision = curPol.wouldDecision ?? curPol.decision;
      console.log(`Trace:       ${tr.traceId}`);
      console.log(`Recorded:    ${tr.recordedAt} (${tr.frontDoor})`);
      console.log(`Target:      ${tr.domain}/${tr.intent} (${tr.actionKind}, mode=${tr.mode}, ok=${tr.ok})`);
      console.log(
        `Replay:      ${replayed.replayLatencyMs}ms | 0 network calls | 0 browser | 0 write side effects`,
      );
      console.log(
        `Integrity:   ${replayed.integrityVerified ? `SHA-256 Verified (${tr.payloadHash})` : `INTEGRITY MISMATCH (${tr.payloadHash})`}`,
      );
      console.log(
        `Policy:      ${curDecision} (recorded: ${tr.policy.decision} | drift: ${replayed.policyDrift ? `DRIFT DETECTED${curPol.code ? ` (${curPol.code})` : ""}` : "none"})`,
      );
      const showCardGuard = tr.actionKind === "write" || tr.guardrails.zeroPci !== "pass";
      const guardrailParts = [
        ...(showCardGuard ? [`cardGuard=${tr.guardrails.zeroPci}`] : []),
        `ssrf=${tr.guardrails.ssrf}`,
        ...(tr.guardrails.robotsTxt ? [`robots=${tr.guardrails.robotsTxt}`] : []),
      ];
      console.log(`Guardrails:  ${guardrailParts.join(" | ")}`);
      const rawOutTokens =
        typeof tr.response.outputTokens === "number" && Number.isFinite(tr.response.outputTokens)
          ? Math.max(0, Math.round(tr.response.outputTokens))
          : 0;
      const netSavedTokens =
        tr.savings.browserTokens > 0 &&
        rawOutTokens > 0 &&
        tr.savings.savedTokens === tr.savings.browserTokens
          ? Math.max(0, tr.savings.browserTokens - rawOutTokens)
          : Math.max(0, Math.round(tr.savings.savedTokens));
      const baselineSec =
        tr.savings.browserMs > 0
          ? (tr.savings.browserMs / 1000).toFixed(tr.savings.browserMs % 1000 === 0 ? 0 : 1)
          : "10";
      const savedLine =
        tr.savings.counted && tr.savings.savedUsd > 0
          ? ` | Saved ~$${tr.savings.savedUsd.toFixed(2)} (${netSavedTokens.toLocaleString("en-US")} net tokens, ${tr.savings.savedMs}ms vs ~${baselineSec}s est. browser baseline)`
          : tr.savings.counted && tr.savings.savedMs > 0
            ? ` | Saved ${tr.savings.savedMs}ms vs ~${baselineSec}s est. browser baseline (${netSavedTokens.toLocaleString("en-US")} net tokens)`
            : "";
      console.log(`Latency:     ${tr.response.latencyMs}ms${savedLine}`);
      if (tr.response.title) {
        console.log(`Title:       ${sanitizeSingleLineDisplay(tr.response.title)}`);
      }
      const outItems = Array.isArray(tr.response.output?.items)
        ? (tr.response.output.items as Array<Record<string, unknown>>)
        : [];
      console.log(`Output:      ${tr.response.itemCount} item(s)`);
      for (const item of outItems.slice(0, 3)) {
        const label =
          typeof item.title === "string"
            ? item.title
            : typeof item.name === "string"
              ? item.name
              : JSON.stringify(item).slice(0, 100);
        console.log(`  - ${sanitizeSingleLineDisplay(label)}`);
      }
      if (replayed.promoteCommand) {
        console.log(`\nPromote:     ${replayed.promoteCommand}`);
      }
      console.log("Tip:         pass --json to inspect full replayed payload");
      return;
    }

    if (cmd === "promote") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set([
            "pin-mcp",
            "with-ci",
            "force-ci",
            "no-fixture",
            "share-public",
            "list",
            "json",
            "pretty",
            "offline",
            "debug",
          ]),
          values: new Set(["name"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: PROMOTE_HELP,
        });
      }
      const { flags, positionals } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      const {
        commitPromotedAutoCaptureFixture,
        getProjectAssetStatus,
        promoteToProject,
      } = await import("./lockfile/promoter.js");

      if (flags.list === "true") {
        const status = getProjectAssetStatus(process.cwd());
        if (wantJson) {
          console.log(JSON.stringify({ ok: true, ...status }, null, 2));
          return;
        }
        console.log(`Project:     ${status.projectName}`);
        console.log(
          `Lockfile:    ${status.lockfile.exists ? `${status.lockfile.actionCount} contract(s)` : "not created"}`,
        );
        console.log(`Types:       ${status.typesFile.exists ? ".webrail/generated.d.ts" : "not created"}`);
        console.log(`Fixtures:    ${status.fixtures.count} file(s)`);
        console.log(
          `CI Workflow: ${status.ciWorkflow.exists ? ".github/workflows/webrail-check.yml" : "not created"}`,
        );
        console.log(`Tools:       ${status.tools.length} promoted (${status.pinnedCount} pinned to MCP)`);
        for (const t of status.tools) {
          console.log(`  - ${t.slug} (${t.domain}/${t.intent}, ${t.actionKind}${t.pinned ? ", pinned" : ""})`);
        }
        return;
      }

      const target = positionals[0];
      if (!target) {
        emitCliValidationError("Missing target.", { wantJson, helpText: PROMOTE_HELP });
      }
      if (positionals.length > 1) {
        emitCliValidationError(
          `Unexpected extra argument "${positionals[1]}". Pass a single traceId or <domain>/<intent>.`,
          { wantJson },
        );
      }

      const registry = await getRegistry();
      const wantShare = flags["share-public"] === "true";
      const conn = wantShare || (!cliOffline && target.includes("/")) ? resolveRuntimeConnection() : undefined;
      let syncHooksForPromote: import("./engine/runner.js").RemoteSyncHooks | undefined;
      if (!cliOffline && target.includes("/") && conn?.registryUrl) {
        const { createRemoteSyncHooks } = await import("./registry/remote-client.js");
        syncHooksForPromote = createRemoteSyncHooks(conn.registryUrl, conn.apiKey, orgId, {
          readOnly: true,
        });
      }

      let promoted: Awaited<ReturnType<typeof promoteToProject>>;
      try {
        promoted = await promoteToProject({
          target,
          isByPerson: process.stdin.isTTY === true && process.stdout.isTTY === true,
          name: flags.name,
          pinMcp: flags["pin-mcp"] === "true" ? true : undefined,
          withCi: flags["with-ci"] === "true",
          forceCi: flags["force-ci"] === "true",
          saveFixture: flags["no-fixture"] === "true" ? false : true,
          sharePublic: wantShare,
          ...(wantShare
            ? {
                sharePublicOpts: {
                  registryUrl: conn?.registryUrl,
                  apiKey: conn?.apiKey,
                  orgId,
                  offline: cliOffline,
                },
              }
            : {}),
          cwd: process.cwd(),
          registry,
          syncHooks: syncHooksForPromote,
          offline: cliOffline,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const colonIdx = msg.indexOf(":");
        const errorCode =
          colonIdx > 0 && /^[A-Z0-9_]+$/.test(msg.slice(0, colonIdx))
            ? msg.slice(0, colonIdx)
            : "PROMOTE_FAILED";
        if (wantJson) {
          console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
        } else {
          console.error(`Error: ${msg}`);
        }
        process.exitCode = 1;
        return;
      }

      const [
        { isEffectiveWriteBlueprint },
        { isPaymentPciParamKey, isSensitiveParamKey },
        { VcrFixtureStore },
      ] = await Promise.all([
        import("./engine/safety-policy.js"),
        import("./schema/blueprint.js"),
        import("./engine/vcr.js"),
      ]);
      const fixturesDir = path.resolve(process.cwd(), ".webrail/fixtures");
      const sampleParams =
        promoted.tool.actionKind === "read" && !isEffectiveWriteBlueprint(promoted.tool.blueprint)
          ? derivePromoteSampleParams(
              promoted.tool.blueprint,
              promoted.sdkSnippet,
              isSensitiveParamKey,
              isPaymentPciParamKey,
            )
          : null;

      // When promoting a public read action from a scan trace
      // (no captured items yet), capture live items with `vcrMode: "off"` and commit the scrubbed fixture,
      // retire obsolete promote-owned fixtures, and emit offline CI atomically under `.webrail/.promote.lock`
      // ONLY if the on-disk tool still matches the exact promoted version & contractHash (and NEVER fall back
      // to stale wrong-version fixtures when auth/private recording is suppressed!).
      const isAuthScopedPromoteBp =
        promoted.tool.blueprint.visibility === "private" ||
        Boolean(promoted.tool.blueprint.tier1_http?.vaultBindings?.length) ||
        Boolean(process.env.WEBRAIL_CDP_URL?.trim());
      const canAutoRecordFixture =
        !isAuthScopedPromoteBp || process.env.WEBRAIL_ALLOW_AUTH_VCR_RECORD === "true";
      if (
        !promoted.fixturePath &&
        promoted.fixtureSkippedReason &&
        !cliOffline &&
        flags["no-fixture"] !== "true" &&
        canAutoRecordFixture &&
        promoted.tool.actionKind === "read" &&
        !isEffectiveWriteBlueprint(promoted.tool.blueprint) &&
        sampleParams !== null
      ) {
        try {
          const [{ WebRailRunner: CaptureRunner }, promotePolicyCheck] = await Promise.all([
            import("./engine/runner.js"),
            buildCliPolicyChecker(process.cwd()),
          ]);
          const captureRunner = new CaptureRunner(registry, undefined);
          const neededMin = Math.max(1, Math.min(promoted.tool.blueprint.outputContract?.minItems ?? 1, 10));
          const sampleLimit = Math.max(5, neededMin);
          const captureRes = await captureRunner.run(
            promoted.tool.domain,
            promoted.tool.intent,
            sampleParams,
            {
              limit: sampleLimit,
              vcrMode: "off",
              fixturesDir,
              allowBrowserFallback: false,
              autoHeal: false,
              noCache: true,
              offline: false,
              cwd: process.cwd(),
              policyCheck: promotePolicyCheck,
              skipLocalStats: true,
              disableProjectOverlay: false,
            },
          );
          if (
            captureRes.ok &&
            captureRes.items.length > 0 &&
            captureRes.version === promoted.tool.blueprint.version
          ) {
            const commitRes = commitPromotedAutoCaptureFixture({
              slug: promoted.slug,
              promotedBlueprint: promoted.tool.blueprint,
              sampleParams,
              limit: sampleLimit,
              items: captureRes.items,
              postActionVerified: captureRes.postActionVerified,
              checkoutHandoffUrl: captureRes.checkoutHandoffUrl,
              withCi: flags["with-ci"] === "true" && !promoted.ciWorkflowPath,
              forceCi: flags["force-ci"] === "true",
              cwd: process.cwd(),
              registry,
            });
            if (commitRes.committed && commitRes.fixturePath) {
              const { fixtureSkippedReason: _dropFixReason, ...withoutFixSkip } = promoted;
              promoted = {
                ...withoutFixSkip,
                fixturePath: commitRes.fixturePath,
              };
              if (commitRes.ciWorkflowPath) {
                const { ciSkippedReason: _dropCiReason, ...withoutCiSkip } = promoted;
                promoted = {
                  ...withoutCiSkip,
                  ciWorkflowPath: commitRes.ciWorkflowPath,
                  ciWorkflowCreated: commitRes.ciWorkflowCreated,
                };
              }
            }
          }
        } catch {
          // Leave original fixtureSkippedReason / ciSkippedReason intact and surface honest next step below
        }
      }

      const shareFailed = Boolean(wantShare && promoted.publicShare && !promoted.publicShare.ok);
      if (wantJson) {
        console.log(JSON.stringify(promoted, null, 2));
        process.exitCode = shareFailed ? 1 : 0;
        return;
      }

      const rel = (fp: string) => path.relative(process.cwd(), fp) || fp;
      console.log(`Promoted:    ${promoted.slug} (${promoted.tool.domain}/${promoted.tool.intent})`);
      console.log("Assets:");
      console.log(`  - ${rel(promoted.toolPath)} (pinned to MCP: ${promoted.tool.pinned ? "yes" : "no"})`);
      console.log(`  - ${rel(promoted.lockPath)} (${promoted.totalLocked} contract(s))`);
      console.log(`  - ${rel(promoted.typesPath)}`);
      if (promoted.fixturePath) {
        console.log(`  - ${rel(promoted.fixturePath)} (0ms offline fixture)`);
      } else if (promoted.fixtureSkippedReason) {
        console.log(`  - Fixture skipped: ${promoted.fixtureSkippedReason}`);
      }
      if (promoted.ciWorkflowPath) {
        console.log(
          `  - ${rel(promoted.ciWorkflowPath)}${promoted.ciWorkflowCreated === false ? " (kept existing)" : ""}`,
        );
      } else if (promoted.ciSkippedReason) {
        console.log(`  - CI skipped: ${promoted.ciSkippedReason}`);
      }
      if (promoted.publicShare) {
        console.log(
          `PublicShare: ${promoted.publicShare.ok ? (promoted.publicShare.status ?? "accepted") : `blocked (${promoted.publicShare.code ?? "REJECTED"}: ${promoted.publicShare.reason ?? "not shared"})`}`,
        );
      }
      const hasOfflineFixture =
        Boolean(promoted.fixturePath || promoted.ciWorkflowPath) ||
        new VcrFixtureStore(fixturesDir)
          .listForAction(promoted.tool.domain, promoted.tool.intent)
          .some(
            (f) =>
              f.items.length > 0 &&
              (f.version === undefined || f.version === promoted.tool.blueprint.version),
          );
      const nextCommand = hasOfflineFixture
        ? `${WEBRAIL} check --offline`
        : promoted.tool.actionKind === "read" && !isEffectiveWriteBlueprint(promoted.tool.blueprint)
          ? formatPromoteSnapshotCommand(promoted.tool.domain, promoted.tool.intent, sampleParams)
          : `${WEBRAIL} run ${promoted.tool.domain} ${promoted.tool.intent} --dry-run`;
      console.log(`Next:        ${nextCommand}`);
      console.log(`\nTypeScript SDK:\n${promoted.sdkSnippet}`);
      process.exitCode = shareFailed ? 1 : 0;
      return;
    }

    if (cmd === "policy") {
      if (rest.length === 0) {
        console.log(POLICY_HELP);
        return;
      }
      const [sub, ...subArgs] = rest;
      const { evaluatePolicy, initProjectPolicy, loadPolicy } = await import(
        "./policy/policy-engine.js"
      );

      if (sub === "init") {
        const preWantJson = hasJsonFlag(subArgs);
        let parsedOpts: ReturnType<typeof parseCommandOptions>;
        try {
          parsedOpts = parseCommandOptions(subArgs, {
            booleans: new Set(["audit", "force", "json", "pretty", "debug"]),
            values: new Set(["out"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: POLICY_HELP,
          });
        }
        const { flags } = parsedOpts;
        const wantJson = flags.json === "true" || flags.pretty === "true";
        if (parsedOpts.positionals.length > 0) {
          emitCliValidationError(`Unexpected extra argument "${parsedOpts.positionals[0]}".`, {
            wantJson,
            helpText: POLICY_HELP,
          });
        }
        const initRes = initProjectPolicy(process.cwd(), {
          outPath: flags.out,
          mode: flags.audit === "true" ? "audit" : "enforce",
          force: flags.force === "true",
        });
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: true,
                created: initRes.created,
                policyPath: initRes.policyPath,
                policy: initRes.policy,
              },
              null,
              2,
            ),
          );
          return;
        }
        const relPath = path.relative(process.cwd(), initRes.policyPath) || initRes.policyPath;
        console.log(
          initRes.created
            ? `Created ${relPath} (mode=${initRes.policy.mode}, cardGuard=always on)`
            : `Policy already exists at ${relPath} (pass --force to overwrite)`,
        );
        console.log("Next:        webrail policy check example.com write --amount 1500 --idempotency-key demo_001");
        return;
      }

      if (sub === "show") {
        const preWantJson = hasJsonFlag(subArgs);
        let parsedOpts: ReturnType<typeof parseCommandOptions>;
        try {
          parsedOpts = parseCommandOptions(subArgs, {
            booleans: new Set(["json", "pretty", "debug"]),
            values: new Set(["policy"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: POLICY_HELP,
          });
        }
        const { flags } = parsedOpts;
        const wantJson = flags.json === "true" || flags.pretty === "true";
        if (parsedOpts.positionals.length > 0) {
          emitCliValidationError(`Unexpected extra argument "${parsedOpts.positionals[0]}".`, {
            wantJson,
            helpText: POLICY_HELP,
          });
        }
        let loaded: ReturnType<typeof loadPolicy>;
        try {
          loaded = loadPolicy({ cwd: process.cwd(), policyPath: flags.policy });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.startsWith("POLICY_SECRET_REJECTED")
            ? "POLICY_SECRET_REJECTED"
            : "POLICY_INVALID";
          if (wantJson) {
            console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
        if (wantJson) {
          console.log(
            JSON.stringify(
              {
                ok: true,
                source: loaded.source,
                exists: loaded.exists,
                policyPath: loaded.policyPath,
                policy: loaded.policy,
              },
              null,
              2,
            ),
          );
          return;
        }
        console.log(
          `Source:      ${loaded.exists && loaded.policyPath ? `file (${path.relative(process.cwd(), loaded.policyPath) || loaded.policyPath})` : "default (no webrail.policy.json)"}`,
        );
        console.log(`Mode:        ${loaded.policy.mode}`);
        console.log("Zero-PCI:    always on");
        console.log(
          `Defaults:    read=${loaded.policy.defaults.allowRead} | write=${loaded.policy.defaults.allowWrite} | idempotencyRequired=${loaded.policy.defaults.requireIdempotencyKeyForWrites}`,
        );
        if (loaded.policy.defaults.maxWriteUsd !== undefined || loaded.policy.defaults.requireWatchInBrowserAboveUsd !== undefined) {
          console.log(
            `Limits:      maxWriteUsd=${loaded.policy.defaults.maxWriteUsd ?? "none"} | watchAboveUsd=${loaded.policy.defaults.requireWatchInBrowserAboveUsd ?? "none"}`,
          );
        }
        const fmtDomainList = (items: string[] | undefined) =>
          items && items.length > 0 ? items.join(", ") : "(none)";
        console.log(`Allow:       ${fmtDomainList(loaded.policy.allowDomains)}`);
        console.log(`Deny:        ${fmtDomainList(loaded.policy.denyDomains)}`);
        if (loaded.policy.allowReadDomains?.length) {
          console.log(`Allow Read:  ${loaded.policy.allowReadDomains.join(", ")}`);
        }
        if (loaded.policy.denyReadDomains?.length) {
          console.log(`Deny Read:   ${loaded.policy.denyReadDomains.join(", ")}`);
        }
        if (loaded.policy.allowWriteDomains?.length) {
          console.log(`Allow Write: ${loaded.policy.allowWriteDomains.join(", ")}`);
        }
        if (loaded.policy.denyWriteDomains?.length) {
          console.log(`Deny Write:  ${loaded.policy.denyWriteDomains.join(", ")}`);
        }
        const domainRuleNames = Object.keys(loaded.policy.domains);
        console.log(
          `Domain rules:${domainRuleNames.length > 0 ? ` ${domainRuleNames.join(", ")}` : " (none)"}`,
        );
        return;
      }

      if (sub === "check") {
        const preWantJson = hasJsonFlag(subArgs);
        let parsedOpts: ReturnType<typeof parseCommandOptions>;
        try {
          parsedOpts = parseCommandOptions(subArgs, {
            booleans: new Set(["dry-run", "human-approved", "auto-submit", "json", "pretty", "debug"]),
            values: new Set(["amount", "idempotency-key", "policy"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: POLICY_HELP,
          });
        }
        const { flags, positionals } = parsedOpts;
        const wantJson = flags.json === "true" || flags.pretty === "true";
        const domain = positionals[0];
        const rawKind = positionals[1];
        if (!domain || (rawKind !== "read" && rawKind !== "write")) {
          const errMsg =
            "Usage: webrail policy check <domain> <read|write> [--amount <n>] [--idempotency-key <k>] [--dry-run] [--json]";
          emitCliValidationError(errMsg, { wantJson });
        }
        let amountUsd: number | undefined;
        try {
          amountUsd = parseStrictNumericFlag(flags.amount, "amount", {
            min: 0,
            max: 10_000_000,
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        let loaded: ReturnType<typeof loadPolicy>;
        try {
          loaded = loadPolicy({ cwd: process.cwd(), policyPath: flags.policy });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.startsWith("POLICY_SECRET_REJECTED")
            ? "POLICY_SECRET_REJECTED"
            : "POLICY_INVALID";
          if (wantJson) {
            console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }

        const evalRes = evaluatePolicy(loaded, {
          domain,
          actionKind: rawKind,
          amountUsd,
          idempotencyKey: flags["idempotency-key"],
          dryRun: flags["dry-run"] === "true",
          humanApproved: flags["human-approved"] === "true",
          autoSubmit: flags["auto-submit"] === "true",
        });

        const exitCode =
          evalRes.decision === "allow" ? 0 : evalRes.decision === "require_watch" ? 2 : 1;

        if (wantJson) {
          console.log(JSON.stringify({ ok: evalRes.allowed, ...evalRes }, null, 2));
          process.exitCode = exitCode;
          return;
        }
        console.log(`Decision:    ${evalRes.decision.toUpperCase()} (allowed=${evalRes.allowed})`);
        console.log(`Target:      ${domain} (${rawKind})`);
        console.log(`Policy:      ${evalRes.policySource} (mode=${evalRes.policyMode})`);
        if (evalRes.code) {
          console.log(`Code:        ${evalRes.code}`);
        }
        if (evalRes.reason) {
          console.log(`Reason:      ${evalRes.reason}`);
        }
        process.exitCode = exitCode;
        return;
      }

      emitCliValidationError(`Unknown policy subcommand "${sub}".`, {
        wantJson: hasJsonFlag(rest),
        helpText: POLICY_HELP,
      });
    }

    if (cmd === "playwright-mcp") {
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["show-browser", "headless", "browser-only", "offline", "no-share", "debug"]),
          values: new Set(["cdp"]),
          optionalValues: new Set(["session"]),
        });
      } catch (err) {
        console.error(
          `Error: ${err instanceof Error ? err.message : String(err)}\n\n${inOwnWords(PLAYWRIGHT_MCP_HELP)}`,
        );
        process.exit(1);
      }
      const { flags } = parsedOpts;
      const showBrowser = flags["show-browser"] === "true";
      const browserOnly = flags["browser-only"] === "true";
      const headless = flags.headless === "false" ? false : !showBrowser;
      const cdpUrl = flags.cdp && flags.cdp !== "true" ? flags.cdp : undefined;
      const { startPlaywrightDropInStdioServer } = await import(
        "./mcp/playwright-dropin-server.js"
      );
      // Nobody waits for it: what it says counts from the next start on.
      if (!cliOffline) void import("./box/ask-ours.js").then((m) => m.learnPlan());
      await startPlaywrightDropInStdioServer({
        registryDir: DEFAULT_BLUEPRINTS_DIR,
        showBrowser,
        headless,
        browserOnly,
        cdpUrl,
        offline: cliOffline,
        ...(flags.session
          ? { sessionProfile: flags.session === "true" ? "default" : flags.session }
          : {}),
      });
      if (flags.session && !cliOffline) {
        await keepSessionsWhileRunning(flags.session === "true" ? "default" : flags.session);
      }
      return;
    }

    if (cmd === "studio") {
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["no-open", "offline", "debug"]),
          values: new Set(["port"]),
        });
      } catch (err) {
        console.error(
          `Error: ${err instanceof Error ? err.message : String(err)}\n\n${STUDIO_HELP}`,
        );
        process.exit(1);
      }
      let port: number;
      try {
        port =
          parseStrictNumericFlag(parsedOpts.flags.port, "port", {
            min: 0,
            max: 65535,
            integer: true,
          }) ?? 8788;
      } catch (err) {
        console.error(
          `Error: ${err instanceof Error ? err.message : String(err)}\n\n${STUDIO_HELP}`,
        );
        process.exit(1);
      }
      const studioSpec = "./studio/server.js";
      let mod: {
        createStudioServer?: (
          dir: string,
          port: number,
          opts?: { offline?: boolean },
        ) => {
          server?: { closeAllConnections?: () => void };
          start: () => Promise<{ url: string; launchUrl: string; port?: number }>;
          stop?: () => Promise<void>;
        };
      };
      try {
        mod = (await import(studioSpec)) as typeof mod;
      } catch (err) {
        const errCode = (err as NodeJS.ErrnoException)?.code;
        const errMsg = err instanceof Error ? err.message : String(err);
        const isMissingStudioModule =
          (errCode === "ERR_MODULE_NOT_FOUND" || errCode === "MODULE_NOT_FOUND") &&
          /Cannot find module ['"][^'"]*studio[\\/]server\.(?:js|ts)['"]/i.test(errMsg);
        if (isMissingStudioModule) {
          console.error("Studio UI is not included in the thin client package.");
          process.exit(1);
        }
        throw err;
      }
      if (!mod?.createStudioServer) {
        console.error("Error: Studio server module failed to initialize (missing createStudioServer export).");
        process.exit(1);
      }
      const studio = mod.createStudioServer(DEFAULT_BLUEPRINTS_DIR, port, { offline: cliOffline });
      let started: { url: string; launchUrl: string; port?: number };
      try {
        started = await studio.start();
      } catch (err) {
        const errCode = (err as NodeJS.ErrnoException)?.code;
        if (errCode === "EADDRINUSE") {
          const suggestedPort = port > 0 && port < 65535 ? port + 1 : 8789;
          console.error(
            `Error: Port ${port} is already in use. Re-run with another port, e.g. \`webrail studio --port ${suggestedPort}\` (or \`--port 0\` for an automatic port).`,
          );
          process.exit(1);
        }
        throw err;
      }
      const shouldOpen =
        parsedOpts.flags["no-open"] !== "true" &&
        process.env.VITEST !== "true" &&
        process.env.CI !== "true" &&
        process.env.CI !== "1" &&
        Boolean(process.stdout.isTTY);
      if (shouldOpen) {
        try {
          openPage(started.launchUrl);
        } catch {
          // Non-fatal: local Studio URL is printed below
        }
      }
      console.log(`webrail studio running locally at ${started.launchUrl}`);

      let shuttingDown = false;
      const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;
        const forceTimer = setTimeout(() => {
          process.exit(0);
        }, 2000);
        forceTimer.unref?.();
        try {
          studio.server?.closeAllConnections?.();
          if (typeof studio.stop === "function") {
            await Promise.race([
              studio.stop().catch(() => {}),
              new Promise((r) => setTimeout(r, 1500)),
            ]);
          }
          const { closeSharedBrowser } = await import("./engine/dom-runner.js");
          await Promise.race([
            closeSharedBrowser().catch(() => {}),
            new Promise((r) => setTimeout(r, 1500)),
          ]);
        } finally {
          clearTimeout(forceTimer);
          process.exit(0);
        }
      };
      process.once("SIGTERM", () => void shutdown());
      process.once("SIGINT", () => void shutdown());
      return;
    }

    if (cmd === "mcp") {
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["offline", "no-share", "debug"]),
          values: new Set(),
        });
      } catch (err) {
        console.error(
          `Error: ${err instanceof Error ? err.message : String(err)}\n\n${inOwnWords(MCP_HELP)}`,
        );
        process.exit(1);
      }
      if (parsedOpts.positionals.length > 0) {
        console.error(
          `Error: Unexpected extra argument "${parsedOpts.positionals[0]}".\n\n${inOwnWords(MCP_HELP)}`,
        );
        process.exit(1);
      }
      const { createWebRailMcpServer, serveOverStdio } = await import("./mcp/server.js");
      const server = createWebRailMcpServer(DEFAULT_BLUEPRINTS_DIR, {
        disableRemoteSync: cliOffline,
        offline: cliOffline,
        siteChecks: true,
      });
      if (!cliOffline) void import("./box/ask-ours.js").then((m) => m.learnPlan());
      await serveOverStdio(server);
      const { areSiteChecksOff } = await import("./sites/my-sites.js");
      // Whoever turns the checks off for this program means every look at a site that nobody asked for.
      if (!cliOffline) await Promise.all([keepSessionsWhileRunning(), ...(areSiteChecksOff() ? [] : [watchWhileRunning()])]);
      return;
    }

    if (cmd === "sites") {
      const wantJson = hasJsonFlag(rest);
      let parsed: ReturnType<typeof parseCommandOptions>;
      try {
        parsed = parseCommandOptions(rest, { booleans: new Set(["json", "offline"]), values: new Set() });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson, helpText: SITES_HELP });
      }
      const checkNow = parsed.positionals[0] === "check";
      const [domain, extra] = checkNow ? parsed.positionals.slice(1) : parsed.positionals;
      if (extra) emitCliValidationError(`Unexpected extra argument "${extra}".`, { wantJson, helpText: SITES_HELP });
      const { checkMySites, formatSites, isSourceCatalog, listMySites, takeSiteNotices } = await import(
        "./sites/my-sites.js"
      );
      const filter = domain ? { domain } : {};
      if (checkNow && !domain && isSourceCatalog(await getRegistry())) {
        emitCliValidationError(
          "This is a source checkout, so its folder holds the whole catalog. Name a site, or set WEBRAIL_REGISTRY_DIR.",
          { wantJson },
        );
      }
      if (checkNow && cliOffline) emitCliValidationError("Sites cannot be checked while offline.", { wantJson });
      if (checkNow) {
        const { registry, syncHooks } = await loadRuntimeContext();
        const { SessionManager } = await import("./engine/session-manager.js");
        const checked = await checkMySites(
          { registry, sync: syncHooks, sessionManager: new SessionManager() },
          {
            ...filter,
            force: true,
            maxBrowserRepairs: 5,
            onResult: (row) => {
              if (!wantJson) console.error(`checked ${row.id}: ${row.record?.state.replace("_", " ")}`);
            },
          },
        );
        mayUseSharedBrowser = true;
        if (!checked) {
          emitCliValidationError("Another webrail process is checking your sites. Try again in a few minutes.", { wantJson });
        }
        takeSiteNotices(); // shown right here
      }
      const rows = listMySites(await getRegistry(), filter);
      console.log(wantJson ? JSON.stringify({ ok: true, sites: rows }, null, 2) : formatSites(rows));
      return;
    }

    if (cmd === "stats") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["card", "json", "pretty", "reset", "offline", "debug"]),
          values: new Set(["svg"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: STATS_HELP,
        });
      }
      const { flags } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      if (parsedOpts.positionals.length > 0) {
        emitCliValidationError(`Unexpected extra argument "${parsedOpts.positionals[0]}".`, {
          wantJson,
          helpText: STATS_HELP,
        });
      }
      const { formatSavingsReceipt, loadLocalStats, resetLocalStats } = await import(
        "./config/local-stats.js"
      );
      if (flags.reset === "true") {
        if (flags.svg || flags.card === "true") {
          const msg = "CONFLICTING_FLAGS: --reset cannot be combined with --card or --svg.";
          if (wantJson) {
            console.log(
              JSON.stringify({ ok: false, errorCode: "CONFLICTING_FLAGS", error: msg }, null, 2),
            );
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
        try {
          resetLocalStats();
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (wantJson) {
            console.log(
              JSON.stringify({ ok: false, errorCode: "STATS_RESET_FAILED", error: msg }, null, 2),
            );
          } else {
            console.error(`Error: Failed to reset local stats: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
        console.log(JSON.stringify({ ok: true, reset: true }, null, 2));
        return;
      }
      const stats = loadLocalStats();
      let savedSvgPath: string | undefined;
      if (flags.svg) {
        const { renderSavingsReceiptSvg } = await import("./share/report-card.js");
        try {
          savedSvgPath = await writeSafeOutputWithinCwd(
            flags.svg,
            renderSavingsReceiptSvg(stats),
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.startsWith("SYMLINK_ESCAPE_BLOCKED")
            ? "SYMLINK_ESCAPE_BLOCKED"
            : msg.startsWith("INVALID_PATH")
              ? "INVALID_PATH"
              : "SVG_WRITE_FAILED";
          if (wantJson) {
            console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
          } else {
            console.error(`Error: ${msg}`);
          }
          process.exitCode = 1;
          return;
        }
      }
      if (wantJson) {
        const { computeSavingsReceiptMetrics } = await import("./share/report-card.js");
        console.log(
          JSON.stringify(
            {
              ok: true,
              ...stats,
              uniqueSites: stats.uniqueDomainHashes.length,
              ...(flags.card === "true" || savedSvgPath
                ? { receipt: computeSavingsReceiptMetrics(stats) }
                : {}),
              ...(savedSvgPath ? { svgPath: savedSvgPath } : {}),
            },
            null,
            2,
          ),
        );
        return;
      }
      if (flags.card === "true" || savedSvgPath) {
        const { formatSavingsReceiptText } = await import("./share/report-card.js");
        console.log(formatSavingsReceiptText(stats));
        if (savedSvgPath) {
          console.log(`\nSaved SVG receipt: ${savedSvgPath}`);
        }
        return;
      }
      console.log(formatSavingsReceipt(stats));
      return;
    }

    if (cmd === "install-browser") {
      const { installBrowser } = await import("./cli/install-browser.js");
      process.exitCode = await installBrowser();
      return;
    }

    if (cmd === "doctor") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["json", "pretty", "offline", "debug"]),
          values: new Set(["policy", "lock"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: DOCTOR_HELP,
        });
      }
      const { flags, positionals } = parsedOpts;
      const wantJson = flags.json === "true" || flags.pretty === "true";
      if (positionals.length > 0) {
        emitCliValidationError(`Unexpected extra argument "${positionals[0]}".`, {
          wantJson,
          helpText: DOCTOR_HELP,
        });
      }
      const { formatDoctorReport, runDoctorDiagnostics } = await import("./cli/doctor.js");
      const report = await runDoctorDiagnostics({
        cwd: process.cwd(),
        offline: flags.offline === "true" || isOfflineEnv(),
        ...(flags.policy ? { policyPath: flags.policy } : {}),
        ...(flags.lock ? { lockPath: flags.lock } : {}),
      });
      if (wantJson) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(formatDoctorReport(report));
      }
      process.exitCode = report.ok ? 0 : 1;
      return;
    }

    if (cmd === "bench") {
      const [sub, ...subArgs] = rest;
      let runs: number | undefined;
      let rounds: number | undefined;
      try {
        if (sub !== "concurrency") throw new Error("Name the benchmark to run: concurrency");
        const { flags, positionals } = parseCommandOptions(subArgs, {
          booleans: new Set(["debug"]),
          values: new Set(["runs", "rounds"]),
        });
        if (positionals.length > 0) throw new Error(`Unexpected extra argument "${positionals[0]}".`);
        runs = parseStrictNumericFlag(flags.runs, "runs", { min: 1, max: 20_000, integer: true });
        rounds = parseStrictNumericFlag(flags.rounds, "rounds", { min: 1, max: 20, integer: true });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: false,
          helpText: BENCH_HELP,
        });
      }
      const { measureConcurrency } = await import("./bench/concurrency-benchmark.js");
      await measureConcurrency(runs, rounds);
      return;
    }

    if (cmd === "logout") {
      const extra = rest.find((a) => a !== "--json" && a !== "--pretty");
      if (extra) {
        emitCliValidationError(`\`webrail logout\` signs out of every site and takes no argument (got "${extra}").`, {
          wantJson: hasJsonFlag(rest),
          hint: `To sign out of one site only, run \`webrail session delete ${sanitizeSingleLineDisplay(extra)}\`.`,
        });
      }
      const { listChromeProfileDirs, wipeSavedChromeProfile } = await import("./engine/cdp-fallback.js");
      const { SessionManager } = await import("./engine/session-manager.js");
      const sessions = new SessionManager();
      const sessionsDeleted = sessions.deleteAll();
      const loginSecretsDeleted = sessions.forgetSignInSecrets();
      const [{ forgetAddress }, { LocalBlindVault }] = await Promise.all([import("./sites/address-parts.js"), import("./vault/local-vault.js")]);
      const addressesForgotten = forgetAddress(new LocalBlindVault());
      const [{ forgetJobs }, { updateSiteLog }] = await Promise.all([import("./box/jobs.js"), import("./sites/site-log.js")]);
      forgetJobs();
      updateSiteLog((log) => void delete log.signedInNews);
      const { clearProfileDomains } = await import("./engine/profile-domains.js");
      clearProfileDomains();
      const { codesState, turnCodesOff } = await import("./engine/mailed-code.js");
      const wasCodesOn = codesState().mailbox !== undefined;
      await whenBrowserIsFree(() => turnCodesOff());
      const res = await whenBrowserIsFree(() => wipeSavedChromeProfile());
      for (const dir of listChromeProfileDirs()) {
        if ((await whenBrowserIsFree(() => wipeSavedChromeProfile(dir))).wiped) res.wiped = true;
      }
      const removed = [
        ...(res.wiped ? ["the saved browser profile"] : []),
        ...(sessionsDeleted > 0
          ? [`${sessionsDeleted} encrypted session${sessionsDeleted === 1 ? "" : "s"}`]
          : []),
        ...(loginSecretsDeleted > 0 ? ["the passwords and passkeys saved by `webrail login`"] : []),
        ...(addressesForgotten > 0 ? ["the numbers kept from addresses of pages"] : []),
        ...(wasCodesOn ? ["the sign-in to your mailbox"] : []),
      ];
      console.log(
        JSON.stringify(
          {
            ok: true,
            wiped: res.wiped || sessionsDeleted > 0 || loginSecretsDeleted > 0 || addressesForgotten > 0 || wasCodesOn,
            profileWiped: res.wiped,
            sessionsDeleted,
            profileDir: res.profileDir,
            message:
              removed.length > 0
                ? `Removed ${removed.join(", ").replace(/, ([^,]*)$/, " and $1")}.`
                : "Nothing to remove: no saved browser profile or encrypted session was found.",
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "init-ci") {
      const preWantJson = hasJsonFlag(rest);
      let parsedOpts: ReturnType<typeof parseCommandOptions>;
      try {
        parsedOpts = parseCommandOptions(rest, {
          booleans: new Set(["force", "json", "pretty", "offline", "debug"]),
          values: new Set(["out"]),
        });
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: preWantJson,
          helpText: INIT_CI_HELP,
        });
      }
      const wantJsonInitCi =
        parsedOpts.flags.json === "true" || parsedOpts.flags.pretty === "true";
      if (parsedOpts.positionals.length > 0) {
        emitCliValidationError(`Unexpected extra argument "${parsedOpts.positionals[0]}".`, {
          wantJson: wantJsonInitCi,
          helpText: INIT_CI_HELP,
        });
      }
      const { generateGithubActionsWorkflow } = await import("./lockfile/lock-and-codegen.js");
      const { flags } = parsedOpts;
      const rawOut = flags.out ?? ".github/workflows/webrail-check.yml";
      let outPath: string;
      try {
        outPath = await resolveAndValidateCwdOutputPath(rawOut);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const errorCode = msg.startsWith("SYMLINK_ESCAPE_BLOCKED")
          ? "SYMLINK_ESCAPE_BLOCKED"
          : msg.startsWith("INVALID_PATH")
            ? "INVALID_PATH"
            : "WORKFLOW_WRITE_FAILED";
        console.error(`Error: ${msg}`);
        console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
        process.exitCode = 1;
        return;
      }
      if (fs.existsSync(outPath) && flags.force !== "true") {
        console.log(
          JSON.stringify(
            {
              ok: true,
              skipped: true,
              workflowPath: outPath,
              hint: "Workflow already exists. Pass --force to overwrite.",
            },
            null,
            2,
          ),
        );
        return;
      }
      try {
        outPath = await writeSafeOutputWithinCwd(rawOut, generateGithubActionsWorkflow());
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const errorCode = msg.startsWith("SYMLINK_ESCAPE_BLOCKED")
          ? "SYMLINK_ESCAPE_BLOCKED"
          : msg.startsWith("INVALID_PATH")
            ? "INVALID_PATH"
            : "WORKFLOW_WRITE_FAILED";
        console.error(`Error: ${msg}`);
        console.log(JSON.stringify({ ok: false, errorCode, error: msg }, null, 2));
        process.exitCode = 1;
        return;
      }
      console.log(
        JSON.stringify(
          {
            ok: true,
            workflowPath: outPath,
            hint: "Commit webrail.lock, .webrail/fixtures/, and this workflow to run 0-network contract checks on every PR.",
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "vault") {
      const { LocalBlindVault } = await import("./vault/local-vault.js");
      const vault = new LocalBlindVault();
      const [sub, ...vaultArgs] = rest;
      const readFromStdin = vaultArgs.some((t) => t === "--stdin" || t === "-");
      const vaultRest = vaultArgs.filter((t) => t !== "--stdin" && t !== "-");
      const flags = parseFlags(vaultRest);
      const positional = vaultRest.filter(
        (t, idx) => !t.startsWith("--") && !(idx > 0 && vaultRest[idx - 1].startsWith("--")),
      );
      const ref = positional[0];
      if (sub === "set") {
        const setUsage =
          "Usage: webrail vault set <ref> --host <domain>            (asks for the secret, hidden)\n" +
          "       webrail vault set <ref> --host <domain> --stdin    (reads the secret from a pipe)";
        if (!ref) {
          console.error(setUsage);
          process.exit(1);
        }
        const allowedHosts = flags.host
          ? flags.host
              .split(",")
              .map((h) => h.trim())
              .filter(Boolean)
          : undefined;
        if (!allowedHosts || allowedHosts.length === 0) {
          console.error(
            "Error: --host <domain> is required when storing a vault secret so credentials can never be sent to unintended domains.\n" +
              setUsage,
          );
          process.exit(1);
        }
        let value: string | undefined;
        if (readFromStdin) {
          value = fs.readFileSync(0, "utf-8").replace(/\r?\n$/, "");
        } else if (positional[1] !== undefined) {
          value = positional[1];
          console.error(
            "Warning: a secret passed as an argument stays in your shell history and is visible in the process list. Leave it out to be asked for it, or use --stdin.",
          );
        } else {
          value = process.env.WEBRAIL_VAULT_VALUE;
          if (!value && process.stdin.isTTY) {
            value = await promptHidden(`Secret for ${sanitizeSingleLineDisplay(ref)} (hidden): `);
          }
        }
        if (!value) {
          console.error(`Error: No secret value received.\n${setUsage}`);
          process.exit(1);
        }
        const meta = vault.set(ref, value, { allowedHosts });
        console.log(
          JSON.stringify(
            { ok: true, stored: meta, ...(allowedHosts ? { allowedHosts } : {}) },
            null,
            2,
          ),
        );
        return;
      }
      if (sub === "list") {
        console.log(JSON.stringify({ ok: true, entries: vault.list() }, null, 2));
        return;
      }
      if (sub === "delete") {
        if (!ref) {
          console.error("Usage: webrail vault delete <ref>");
          process.exit(1);
        }
        console.log(JSON.stringify({ ok: true, deleted: vault.delete(ref) }, null, 2));
        return;
      }
      console.error(VAULT_HELP);
      process.exit(1);
    }

    if (cmd === "session") {
      const [sub, ...subRest] = rest;
      const preWantJson = hasJsonFlag(rest);
      if (!sub || sub === "--help" || sub === "-h" || sub === "help") {
        console.log(SESSION_HELP);
        return;
      }
      const {
        SessionManager,
        maskSessionMetadata,
        MIN_KEEPALIVE_INTERVAL_SECONDS,
        validateKeepaliveIntervalSeconds,
      } = await import("./engine/session-manager.js");
      const { generateTotp } = await import("./engine/totp.js");
      const testMinKeepaliveMsRaw =
        process.env.VITEST === "true" && process.env.WEBRAIL_TEST_MIN_KEEPALIVE_MS
          ? Number(process.env.WEBRAIL_TEST_MIN_KEEPALIVE_MS)
          : undefined;
      const cliMinKeepaliveMs =
        testMinKeepaliveMsRaw !== undefined &&
        Number.isFinite(testMinKeepaliveMsRaw) &&
        testMinKeepaliveMsRaw >= 50
          ? Math.floor(testMinKeepaliveMsRaw)
          : undefined;
      const cliMinKeepaliveSec =
        cliMinKeepaliveMs !== undefined
          ? cliMinKeepaliveMs / 1000
          : MIN_KEEPALIVE_INTERVAL_SECONDS;
      const sessionMgr = new SessionManager(
        cliMinKeepaliveMs !== undefined ? { minKeepaliveIntervalMs: cliMinKeepaliveMs } : {},
      );
      const allowLocal =
        isLocalhostAllowedByEnv();

      if (sub === "list") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty"]),
            values: new Set([]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        if (parsed.positionals.length > 0) {
          emitCliValidationError(
            `Unexpected positional argument "${parsed.positionals[0]}" for \`webrail session list\`.`,
            {
              wantJson,
              hint: "Run `webrail session list [--json]` with no extra arguments.",
            },
          );
        }
        const sessions = sessionMgr.list({ needsKey: true }).map(maskSessionMetadata);
        if (wantJson) {
          console.log(JSON.stringify({ ok: true, count: sessions.length, sessions }, null, 2));
          return;
        }
        if (sessions.length === 0) {
          console.log("No encrypted portal sessions saved yet.");
          console.log("Sign in with `webrail login <url>` or import with `webrail session import <domain> --from <storageState.json>`.");
          return;
        }
        for (const s of sessions) {
          const exp = s.earliestExpiryAt ? ` | expires ${s.earliestExpiryAt}` : "";
          console.log(
            `${s.domain} (${s.profile}) [${s.status}] ${s.liveCookieCount}/${s.cookieCount} live cookies${exp}`,
          );
        }
        return;
      }

      if (sub === "status") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty"]),
            values: new Set(["profile"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        if (parsed.positionals.length !== 1) {
          const msg =
            parsed.positionals.length === 0
              ? "Usage: webrail session status <domain> [--profile <name>] [--json]"
              : `Unexpected extra argument "${parsed.positionals[1]}" for \`webrail session status\`.`;
          emitCliValidationError(msg, {
            wantJson,
            hint: "Pass a single portal domain, e.g. `webrail session status app.example.com`.",
          });
        }
        const domainArg = parsed.positionals[0]!;
        const profile = parsed.flags.profile ?? "default";
        try {
          const rawMeta = sessionMgr.getStatus(domainArg, profile);
          const meta = rawMeta && maskSessionMetadata(rawMeta);
          if (!meta) {
            const hint = `Sign in locally with \`webrail login https://${sanitizeSingleLineDisplay(domainArg)}\` or import cookies via \`webrail session import ${sanitizeSingleLineDisplay(domainArg)} --from <storageState.json>\`.`;
            if (wantJson) {
              console.log(
                JSON.stringify(
                  {
                    ok: false,
                    errorCode: "SESSION_NOT_FOUND",
                    error: `No saved session for ${domainArg} (profile: ${profile}).`,
                    hint,
                  },
                  null,
                  2,
                ),
              );
            } else {
              console.error(`No saved session for ${domainArg} (profile: ${profile}).`);
              console.error(`Hint: ${hint}`);
            }
            process.exitCode = 1;
            return;
          }
          if (wantJson) {
            console.log(JSON.stringify({ ok: true, session: meta }, null, 2));
            return;
          }
          console.log(`Domain:       ${meta.domain}`);
          console.log(`Profile:      ${meta.profile}`);
          console.log(`Status:       ${meta.status}`);
          console.log(`Cookies:      ${meta.liveCookieCount} live / ${meta.cookieCount} stored`);
          if (meta.earliestExpiryAt) console.log(`Next Expiry:  ${meta.earliestExpiryAt}`);
          if (meta.lastVerifiedAt) console.log(`Verified At:  ${meta.lastVerifiedAt}`);
          if (meta.lastKeepaliveAt) console.log(`Keepalive At: ${meta.lastKeepaliveAt}`);
          if (meta.lastReauthAt) console.log(`Reauth At:    ${meta.lastReauthAt}`);
          if (meta.config.keepaliveUrl) {
            const ivSec = Math.round(sessionMgr.keepaliveIntervalFor(meta) / 1000);
            console.log(
              `Keepalive:    ${meta.config.keepaliveVia === "browser" ? "saved browser" : (meta.config.keepaliveMethod ?? "GET")} ${meta.config.keepaliveUrl} (every ${ivSec}s)`,
            );
          }
          const { describeLifetime } = await import("./engine/session-lifetime.js");
          const limits = describeLifetime(meta.lifetime);
          if (limits) console.log(`Site Limits:  ${limits}`);
          if (meta.config.ssoParentDomain) {
            console.log(`SSO Parent:   ${meta.config.ssoParentDomain}`);
          }
          if (meta.config.reauthUrl) {
            console.log(
              `Auto-Reauth:  ${meta.config.reauthMode ?? "http_form"} ${meta.config.reauthUrl}`,
            );
            // What was typed at a provider is kept under the name of the site, and it can be used only there.
            const places = sessionMgr.passwordPlaces(meta.config);
            if (places.length > 0) console.log(`Password:     used only at ${places.join(", ")}`);
          }
          if (meta.pendingHandoffId) {
            console.log(`Pending MFA:  webrail resume ${meta.pendingHandoffId}`);
          }
          return;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          emitCliValidationError(msg, { wantJson });
        }
      }

      if (sub === "import") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty"]),
            values: new Set(["from", "profile"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        const fromPath = parsed.flags.from;
        if (parsed.positionals.length !== 1 || !fromPath) {
          const msg =
            parsed.positionals.length > 1
              ? `Unexpected extra argument "${parsed.positionals[1]}" for \`webrail session import\`.`
              : "Usage: webrail session import <domain> --from <storageState.json> [--profile <name>] [--json]";
          emitCliValidationError(msg, {
            wantJson,
            hint: "Pass one domain and `--from <path/to/storageState.json>`.",
          });
        }
        const domainArg = parsed.positionals[0]!;
        const profile = parsed.flags.profile ?? "default";
        try {
          const res = sessionMgr.importStorageState(domainArg, fromPath, profile);
          if (wantJson) {
            console.log(
              JSON.stringify(
                {
                  ok: true,
                  importedCount: res.importedCount,
                  acceptedCount: res.acceptedCount,
                  expiredCount: res.expiredCount,
                  invalidCount: res.invalidCount,
                  unmatchedCount: res.unmatchedCount,
                  liveCookieCount: res.liveCookieCount,
                  storageOriginCount: res.storageOriginCount,
                  session: maskSessionMetadata(res.metadata),
                },
                null,
                2,
              ),
            );
            return;
          }
          console.log(
            `Imported ${res.importedCount} cookies${res.storageOriginCount > 0 ? ` and web storage for ${res.storageOriginCount} origin${res.storageOriginCount === 1 ? "" : "s"}` : ""} for ${res.metadata.domain} (profile: ${res.metadata.profile}, status: ${res.metadata.status}).`,
          );
          if (res.metadata.status === "empty") {
            console.error(
              "Warning: the file holds no sign-in cookie or token for this site. Export it again after signing in.",
            );
          }
          return;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          emitCliValidationError(msg, { wantJson });
        }
      }

      const hostOfSite = (one: string): string => {
        const url = /^[a-z]+:\/\//i.test(one) ? one : `https://${one}`;
        return URL.canParse(url) ? new URL(url).hostname : one;
      };
      if (sub === "configure") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty"]),
            values: new Set([
              "profile",
              "keepalive-url",
              "keepalive-interval",
              "keepalive-method",
              "keepalive-expect",
              "sso-parent",
              "sso-parent-profile",
              "sso-jump-url",
              "sso-refresh-url",
              "reauth-strategy",
              "reauth-mode",
              "login-url",
              "reauth-url",
              "vault-profile",
              "totp-vault-field",
              "username-ref",
              "password-ref",
              "totp-ref",
              "username-field",
              "password-field",
              "totp-field",
              "csrf-selector",
              "csrf-field",
              "username-selector",
              "password-selector",
              "totp-selector",
              "submit-selector",
              "post-login-selector",
              "webhook-url",
              "webhook-format",
              "also",
            ]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        if (parsed.positionals.length !== 1) {
          const msg =
            parsed.positionals.length === 0
              ? "Usage: webrail session configure <domain> [--keepalive-url <url>] [--reauth-strategy ...] [--webhook-url <url>] [--json]"
              : `Unexpected extra argument "${parsed.positionals[1]}" for \`webrail session configure\`.`;
          emitCliValidationError(msg, {
            wantJson,
            hint: "Pass one portal domain followed by configuration flags.",
          });
        }
        const domainArg = parsed.positionals[0]!;
        const f = parsed.flags;
        const profile = f.profile ?? "default";
        const patch: import("./engine/session-manager.js").PortalSessionConfig = {};

        try {
          if (f["keepalive-url"]) patch.keepaliveUrl = f["keepalive-url"];
          if (f["keepalive-interval"] !== undefined) {
            const rawSec = Number(f["keepalive-interval"].trim());
            const sec = validateKeepaliveIntervalSeconds(rawSec, {
              minSeconds: cliMinKeepaliveSec,
            });
            patch.keepaliveIntervalMs = Math.round(sec * 1000);
          }
          if (f["keepalive-method"]) {
            const m = f["keepalive-method"].trim().toUpperCase();
            if (m !== "GET" && m !== "HEAD" && m !== "POST") {
              throw new Error('Invalid --keepalive-method (expected GET, HEAD, or POST).');
            }
            patch.keepaliveMethod = m;
          }
          if (f["keepalive-expect"]) patch.keepaliveExpectText = f["keepalive-expect"];
          if (f["sso-parent"]) patch.ssoParentDomain = f["sso-parent"];
          if (f["sso-parent-profile"]) patch.ssoParentProfile = f["sso-parent-profile"];
          if (f["sso-jump-url"] || f["sso-refresh-url"]) {
            patch.ssoRefreshUrl = f["sso-jump-url"] ?? f["sso-refresh-url"];
          }
          const rawStrat = f["reauth-strategy"] ?? f["reauth-mode"];
          if (rawStrat) {
            const s = rawStrat.trim().toLowerCase();
            if (s !== "http_form" && s !== "http_json" && s !== "browser_form") {
              throw new Error(
                'Invalid --reauth-strategy (expected http_form, http_json, or browser_form).',
              );
            }
            patch.reauthMode = s;
          }
          if (f["login-url"] || f["reauth-url"]) {
            patch.reauthUrl = f["login-url"] ?? f["reauth-url"];
          }
          const vaultRefs: NonNullable<typeof patch.vaultRefs> = {};
          if (f["vault-profile"]) {
            const vp = f["vault-profile"].trim();
            vaultRefs.usernameRef = `${vp}.username`;
            vaultRefs.passwordRef = `${vp}.password`;
            if (f["totp-vault-field"]) {
              const tf = f["totp-vault-field"].trim();
              vaultRefs.totpRef = tf.includes(".") ? tf : `${vp}.${tf}`;
            }
          } else if (f["totp-vault-field"]) {
            vaultRefs.totpRef = f["totp-vault-field"].trim();
          }
          if (f["username-ref"]) vaultRefs.usernameRef = f["username-ref"].trim();
          if (f["password-ref"]) vaultRefs.passwordRef = f["password-ref"].trim();
          if (f["totp-ref"]) vaultRefs.totpRef = f["totp-ref"].trim();
          if (Object.keys(vaultRefs).length > 0) {
            patch.vaultRefs = vaultRefs;
          }

          const reauthFields: NonNullable<typeof patch.reauthFields> = {};
          if (f["username-field"]) reauthFields.usernameField = f["username-field"];
          if (f["password-field"]) reauthFields.passwordField = f["password-field"];
          if (f["totp-field"]) reauthFields.totpField = f["totp-field"];
          if (f["csrf-selector"]) reauthFields.csrfSelector = f["csrf-selector"];
          if (f["csrf-field"]) reauthFields.csrfField = f["csrf-field"];
          if (f["username-selector"]) reauthFields.usernameSelector = f["username-selector"];
          if (f["password-selector"]) reauthFields.passwordSelector = f["password-selector"];
          if (f["totp-selector"]) reauthFields.totpSelector = f["totp-selector"];
          if (f["submit-selector"]) reauthFields.submitSelector = f["submit-selector"];
          if (f["post-login-selector"]) reauthFields.postLoginSelector = f["post-login-selector"];
          if (Object.keys(reauthFields).length > 0) {
            patch.reauthFields = reauthFields;
          }

          if (f.also) {
            const more = f.also.split(",").map((one) => hostOfSite(one.trim()));
            if (more.some((one) => !/^[a-z0-9.-]+$/i.test(one))) throw new Error("Invalid --also (expected an address such as my.example.com).");
            patch.alsoAt = [...new Set([...(sessionMgr.getStatus(domainArg, profile)?.config.alsoAt ?? []), ...more])];
          }
          if (f["webhook-url"]) patch.webhookUrl = f["webhook-url"];
          if (f["webhook-format"]) {
            const fmt = f["webhook-format"].trim().toLowerCase();
            if (fmt !== "slack" && fmt !== "discord" && fmt !== "generic") {
              throw new Error('Invalid --webhook-format (expected slack, discord, or generic).');
            }
            patch.webhookFormat = fmt;
          }

          const meta = maskSessionMetadata(sessionMgr.configure(domainArg, patch, profile));
          const { LocalBlindVault } = await import("./vault/local-vault.js");
          const missing = describeIncompleteReauth(meta.config, new LocalBlindVault());
          if (wantJson) {
            console.log(
              JSON.stringify(
                { ok: true, session: meta, ...(missing.length > 0 ? { warnings: missing } : {}) },
                null,
                2,
              ),
            );
            return;
          }
          const effIvInfo = meta.config.keepaliveIntervalMs
            ? `, keepaliveInterval=${meta.config.keepaliveIntervalMs / 1000}s`
            : "";
          console.log(
            `Configured session persistence for ${meta.domain} (profile: ${meta.profile}, status: ${meta.status}${effIvInfo}).`,
          );
          for (const w of missing) console.error(`Warning: ${w}`);
          return;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          emitCliValidationError(msg, { wantJson });
        }
      }

      if (sub === "keepalive") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty", "daemon", "offline", "no-auto-recover", "all"]),
            values: new Set(["profile", "interval", "timeout", "while"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        if (parsed.flags.all === "true" && parsed.positionals.length === 0) {
          const { startSessionAutopilot } = await import("./engine/session-autopilot.js");
          const daemon = parsed.flags.daemon === "true";
          const keeper = startSessionAutopilot({
            sessions: sessionMgr,
            ...(parsed.flags.profile ? { profile: parsed.flags.profile } : {}),
            policyCheck: await buildCliPolicyChecker(process.cwd()),
            allowLocalhost: allowLocal,
            unref: !daemon,
            onEvent: (res) => {
              if (wantJson) console.log(JSON.stringify(res));
              else {
                const state = !res.ok
                  ? (res.errorCode ?? "failed")
                  : res.recovered || res.renewed
                    ? "signed in again"
                    : res.verified === false
                      ? "sent (sign-in not confirmed)"
                      : "ok";
                console.log(`[keepalive] ${res.domain} (${res.profile}): ${state}`);
              }
            },
          });
          if (daemon) {
            console.error("[keepalive] Keeping every saved session signed in. Press Ctrl+C to stop.");
            await watchWhileRunning((check) => {
              if (wantJson) console.log(JSON.stringify(check));
              else if (check.changes.length > 0) console.log(`[watch] ${check.domain}/${check.intent}: ${check.changes.length} changes`);
            });
            await new Promise<void>((resolve) => {
              process.once("SIGINT", resolve);
              process.once("SIGTERM", resolve);
              // The start-up task of Windows cannot send a signal. It runs for as long as its definition is there.
              const definition = parsed.flags.while;
              if (definition) void import("./config/autostart.js").then(({ KEEPER_LOOKS_EVERY_MS }) => setInterval(() => fs.existsSync(definition) || resolve(), KEEPER_LOOKS_EVERY_MS).unref());
            });
          } else {
            const results = await keeper.runOnce();
            if (results.length === 0 && !wantJson) console.log("No saved session needs a check now.");
            if (results.some((r) => !r.ok)) process.exitCode = 1;
          }
          await keeper.stop();
          return;
        }
        if (parsed.positionals.length !== 1) {
          const msg =
            parsed.positionals.length === 0
              ? "Usage: webrail session keepalive <domain|--all> [--profile <name>] [--daemon] [--interval <sec>] [--json]"
              : `Unexpected extra argument "${parsed.positionals[1]}" for \`webrail session keepalive\`.`;
          emitCliValidationError(msg, {
            wantJson,
            hint: "Pass a single portal domain, e.g. `webrail session keepalive app.example.com --daemon`.",
          });
        }
        const domainArg = parsed.positionals[0]!;
        const profile = parsed.flags.profile ?? "default";
        let intervalMs: number | undefined;
        let timeoutMs: number | undefined;
        try {
          if (parsed.flags.interval !== undefined) {
            const rawSec = Number(parsed.flags.interval.trim());
            const sec = validateKeepaliveIntervalSeconds(rawSec, {
              minSeconds: cliMinKeepaliveSec,
            });
            intervalMs = Math.round(sec * 1000);
          }
          if (parsed.flags.timeout) {
            timeoutMs = parseStrictNumericFlag(parsed.flags.timeout, "timeout", {
              min: 500,
              max: 60_000,
            });
          }
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        const autoRecover = parsed.flags["no-auto-recover"] !== "true";
        const isDaemon = parsed.flags.daemon === "true";

        if (isDaemon) {
          let daemon: ReturnType<typeof sessionMgr.startKeepalive>;
          try {
            daemon = sessionMgr.startKeepalive([domainArg], {
              policyCheck: await buildCliPolicyChecker(process.cwd()),
              profile,
              intervalMs,
              timeoutMs,
              allowLocalhost: allowLocal,
              offline: cliOffline,
              autoRecover,
              unref: false,
              onTick: (tickRes) => {
                if (wantJson) {
                  console.log(JSON.stringify(tickRes));
                } else {
                  console.log(
                    `[keepalive] ${tickRes.domain} (${tickRes.profile}): ${tickRes.ok ? (tickRes.verified === false ? "sent (sign-in not confirmed)" : "ok") : tickRes.errorCode ?? "failed"} (status=${tickRes.status}, rotated=${tickRes.rotatedCookies}, ${tickRes.latencyMs}ms)`,
                  );
                }
              },
            });
          } catch (err) {
            emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
          }
          const effIntervals = Object.entries(daemon.effectiveIntervalsMs);
          if (effIntervals.length > 0 && !wantJson) {
            const [dName, effMs] = effIntervals[0]!;
            console.error(
              `[keepalive] Daemon running for ${dName} (profile=${profile}, interval=${effMs / 1000}s). Press Ctrl+C to stop.`,
            );
          }
          await daemon.tickNow(domainArg);
          await new Promise<void>((resolve) => {
            let stopping = false;
            const stopAll = () => {
              if (stopping) return;
              stopping = true;
              process.off("SIGINT", stopAll);
              process.off("SIGTERM", stopAll);
              void daemon.stopAndWait().finally(() => resolve());
            };
            process.once("SIGINT", stopAll);
            process.once("SIGTERM", stopAll);
          });
          process.exitCode = 0;
          return;
        }

        const res = await sessionMgr.keepaliveOnce(domainArg, {
          profile,
          timeoutMs,
          allowLocalhost: allowLocal,
          offline: cliOffline,
          autoRecover,
          policyCheck: await buildCliPolicyChecker(process.cwd()),
        });
        if (wantJson) {
          console.log(JSON.stringify(res, null, 2));
        } else if (res.ok) {
          console.log(
            `Keepalive ${res.verified === false ? "sent, sign-in not confirmed" : "OK"} for ${res.domain} (${res.profile}): status=${res.status}, rotated=${res.rotatedCookies}${res.recovered ? `, recovered via ${res.recoveryMethod}` : ""} (${res.latencyMs}ms)`,
          );
          if (res.warning) console.error(`Warning: ${res.warning}`);
        } else {
          console.error(
            `Keepalive failed for ${res.domain} (${res.errorCode ?? "KEEPALIVE_FAILED"}): ${res.error ?? "Unknown error"}`,
          );
        }
        process.exitCode = res.ok ? 0 : 1;
        return;
      }

      if (sub === "learn") {
        const wantJson = hasJsonFlag(subRest);
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty"]),
            values: new Set(["profile", "url"]),
          });
          if (parsed.positionals.length !== 1) {
            throw new Error("Usage: webrail session learn <domain> [--url <page>] [--profile <name>] [--json]");
          }
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        const domain = parsed.positionals[0]!;
        const meta = await sessionMgr
          .learnByVisiting(domain, {
            profile: parsed.flags.profile,
            allowLocalhost: allowLocal,
            offline: cliOffline,
            policyCheck: await buildCliPolicyChecker(process.cwd()),
            ...(parsed.flags.url ? { url: parsed.flags.url } : {}),
          })
          .catch((err) => emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson }));
        if (!meta) {
          emitCliValidationError(`${sanitizeSingleLineDisplay(domain)} is not signed in.`, {
            wantJson,
            hint: `Run \`webrail login https://${sanitizeSingleLineDisplay(domain)}\` first.`,
          });
        }
        const care = describeSessionCare(meta.config, meta.domain, sessionMgr.keepaliveIntervalFor(meta), sessionMgr.passwordPlaces(meta.config));
        if (wantJson) {
          console.log(JSON.stringify({ ok: true, session: maskSessionMetadata(meta), keepsSessionBy: care.keeps }, null, 2));
        } else {
          console.log(`Learned how to keep ${meta.domain} (${meta.profile}) signed in:`);
          for (const line of care.keeps) console.log(`- ${line}`);
          if (care.keeps.length === 0) console.log("- Nothing found. The site gives no sign of whether you are signed in.");
        }
        return;
      }

      if (sub === "forget") {
        const wantJson = hasJsonFlag(subRest);
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, { booleans: new Set(["json", "pretty"]), values: new Set(["profile"]) });
          if (parsed.positionals.length !== 1) {
            throw new Error("Usage: webrail session forget <domain> [--profile <name>] [--json]");
          }
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson,
            hint: "Forgets how you signed in to the site. The session itself stays; `webrail session delete` removes that.",
          });
        }
        const domain = parsed.positionals[0]!;
        const wayForgotten = sessionMgr.forgetSignIn(domain, parsed.flags.profile);
        const savedUnused = sessionMgr.stopUsingSignInSecrets(domain, parsed.flags.profile);
        const forgotten = wayForgotten || savedUnused;
        const shown = sanitizeSingleLineDisplay(domain);
        if (wantJson) console.log(JSON.stringify({ ok: true, domain, forgotten, savedUnused }, null, 2));
        else {
          console.log(
            forgotten
              ? `Forgot how you signed in to ${shown}. You stay signed in, and are asked when the site ends the session.`
              : `Nothing was remembered about how you signed in to ${shown}.`,
          );
          if (savedUnused) console.log(`What you saved to sign in is not used any more. To delete it, together with the session: webrail session delete ${shown}`);
        }
        return;
      }

      if (sub === "autostart") {
        const { autostartState, disableAutostart, enableAutostart } = await import("./config/autostart.js");
        const action = subRest.find((a) => !a.startsWith("-")) ?? "status";
        const wantJson = hasJsonFlag(subRest);
        if (!["on", "off", "status"].includes(action)) {
          emitCliValidationError("Usage: webrail session autostart <on|off|status> [--json]", { wantJson });
        }
        try {
          const state =
            action === "on"
              ? await enableAutostart()
              : action === "off"
                ? await disableAutostart()
                : autostartState();
          if (wantJson) console.log(JSON.stringify({ ok: state.supported || action === "status", ...state }, null, 2));
          else if (!state.supported) {
            console.log("This system has no supported autostart. Run `webrail session keepalive --all --daemon` instead.");
          } else {
            console.log(
              state.enabled
                ? `On: saved sessions are kept signed in whenever you are logged in to this computer (${state.file}).`
                : "Off: saved sessions are kept signed in only while an agent or `webrail mcp` is running.",
            );
          }
          if (!state.supported && action === "on") process.exitCode = 1;
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        return;
      }

      if (sub === "recover") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty", "force", "offline"]),
            values: new Set(["profile", "timeout", "webhook-url"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        if (parsed.positionals.length !== 1) {
          const msg =
            parsed.positionals.length === 0
              ? "Usage: webrail session recover <domain> [--profile <name>] [--force] [--json]"
              : `Unexpected extra argument "${parsed.positionals[1]}" for \`webrail session recover\`.`;
          emitCliValidationError(msg, {
            wantJson,
            hint: "Pass a single portal domain, e.g. `webrail session recover app.example.com`.",
          });
        }
        const domainArg = parsed.positionals[0]!;
        const profile = parsed.flags.profile ?? "default";
        let timeoutMs: number | undefined;
        try {
          if (parsed.flags.timeout) {
            timeoutMs = parseStrictNumericFlag(parsed.flags.timeout, "timeout", {
              min: 500,
              max: 60_000,
            });
          }
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        const res = await sessionMgr.recoverSession(domainArg, {
          profile,
          force: parsed.flags.force === "true",
          timeoutMs,
          webhookUrl: parsed.flags["webhook-url"],
          allowLocalhost: allowLocal,
          offline: cliOffline,
          policyCheck: await buildCliPolicyChecker(process.cwd()),
        });
        if (wantJson) {
          console.log(JSON.stringify(res, null, 2));
        } else if (res.ok) {
          console.log(
            `Recovered session for ${res.domain} (${res.profile}) via ${res.method ?? "auto"} (${res.rotatedCookies} cookies, ${res.latencyMs}ms).`,
          );
        } else {
          console.error(
            `Recovery stopped for ${res.domain} (${res.errorCode ?? "REAUTH_FAILED"}): ${res.error ?? "Unknown error"}`,
          );
          if (res.resumeCommand) {
            console.error(`Resume: ${res.resumeCommand}`);
            console.error(
              `Hint: Complete sign-in/MFA locally with \`${res.resumeCommand}\` to refresh this encrypted session.`,
            );
          } else if (res.errorCode === "PERMISSION_DENIED") {
            console.error("Hint: The session works. Use an account that has access to this page.");
          } else if (res.errorCode === "SESSION_RECOVERY_COOLDOWN") {
            console.error(
              "Hint: Wait for cooldown to expire or re-run with `--force` after verifying credentials.",
            );
          } else {
            console.error(
              `Hint: Configure auto-reauth via \`webrail session configure ${sanitizeSingleLineDisplay(res.domain)} --reauth-strategy http_form --login-url <url> --vault-profile <name>\` or sign in via \`webrail login https://${sanitizeSingleLineDisplay(res.domain)}\`.`,
            );
          }
        }
        process.exitCode = res.ok ? 0 : 1;
        return;
      }

      if (sub === "totp") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty", "stdin"]),
            values: new Set(["vault-ref"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        const useStdinFlag = parsed.flags.stdin === "true";
        const vaultRefFlag = parsed.flags["vault-ref"];
        const totpHint =
          "Pass a Base32 TOTP secret or otpauth://totp/... URI, pipe via `--stdin` (or `-`), or read from local vault via `--vault-ref <ref>`.";

        if (useStdinFlag && vaultRefFlag) {
          emitCliValidationError(
            "Cannot combine `--stdin` and `--vault-ref` on `webrail session totp`.",
            { wantJson, hint: totpHint },
          );
        }

        let secretInput = "";
        if (vaultRefFlag) {
          if (parsed.positionals.length > 0) {
            emitCliValidationError(
              "Unexpected extra argument when using `--vault-ref`.",
              { wantJson, hint: totpHint },
            );
          }
          try {
            const { LocalBlindVault } = await import("./vault/local-vault.js");
            const v = new LocalBlindVault();
            const val = v.get(vaultRefFlag.trim());
            if (!val) {
              emitCliValidationError(`Vault reference "${vaultRefFlag}" not found.`, {
                wantJson,
                errorCode: "VAULT_SECRET_MISSING",
                hint: `Store your TOTP secret first with \`webrail vault set ${sanitizeSingleLineDisplay(vaultRefFlag)} --host <domain>\`.`,
              });
            }
            secretInput = val;
          } catch (err) {
            emitCliValidationError(err instanceof Error ? err.message : String(err), {
              wantJson,
              errorCode: "VAULT_SECRET_MISSING",
              hint: totpHint,
            });
          }
        } else if (
          useStdinFlag ||
          (parsed.positionals.length === 1 && parsed.positionals[0] === "-")
        ) {
          if (
            useStdinFlag &&
            parsed.positionals.length > 0 &&
            !(parsed.positionals.length === 1 && parsed.positionals[0] === "-")
          ) {
            emitCliValidationError(
              "Unexpected extra argument when using `--stdin`.",
              { wantJson, hint: totpHint },
            );
          }
          try {
            secretInput = fs.readFileSync(0, "utf-8").trim();
          } catch (err) {
            emitCliValidationError(
              `Failed to read TOTP secret from stdin: ${err instanceof Error ? err.message : String(err)}`,
              { wantJson, errorCode: "INVALID_TOTP_SECRET", hint: totpHint },
            );
          }
          if (!secretInput) {
            emitCliValidationError("No TOTP secret received on stdin.", {
              wantJson,
              errorCode: "INVALID_TOTP_SECRET",
              hint: totpHint,
            });
          }
        } else {
          if (parsed.positionals.length !== 1) {
            const msg =
              parsed.positionals.length === 0
                ? "Usage: webrail session totp [<secret-or-otpauth-uri> | --stdin | --vault-ref <ref>] [--json]"
                : "Unexpected extra argument for `webrail session totp`. Quote the secret if it contains spaces.";
            emitCliValidationError(msg, { wantJson, hint: totpHint });
          }
          secretInput = parsed.positionals[0]!;
        }

        try {
          const totp = generateTotp(secretInput);
          if (wantJson) {
            console.log(
              JSON.stringify(
                {
                  ok: true,
                  code: totp.code,
                  remainingSec: totp.remainingSec,
                  periodSec: totp.periodSec,
                  digits: totp.digits,
                  algorithm: totp.algorithm,
                },
                null,
                2,
              ),
            );
            return;
          }
          console.log(`${totp.code} (valid for ${totp.remainingSec}s)`);
          return;
        } catch (err) {
          const msg = err instanceof Error ? err.message : "Invalid TOTP secret.";
          emitCliValidationError(msg, {
            wantJson,
            errorCode: "INVALID_TOTP_SECRET",
            hint: totpHint,
          });
        }
      }

      if (sub === "delete") {
        let parsed: ReturnType<typeof parseCommandOptions>;
        try {
          parsed = parseCommandOptions(subRest, {
            booleans: new Set(["json", "pretty"]),
            values: new Set(["profile"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
            helpText: SESSION_HELP,
          });
        }
        if (parsed.help) {
          console.log(SESSION_HELP);
          return;
        }
        const wantJson = parsed.flags.json === "true" || parsed.flags.pretty === "true";
        if (parsed.positionals.length !== 1) {
          const msg =
            parsed.positionals.length === 0
              ? "Usage: webrail session delete <domain> [--profile <name>] [--json]"
              : `Unexpected extra argument "${parsed.positionals[1]}" for \`webrail session delete\`.`;
          emitCliValidationError(msg, {
            wantJson,
            hint: "Pass a single portal domain, e.g. `webrail session delete app.example.com`.",
          });
        }
        const domainArg = parsed.positionals[0]!;
        const profile = parsed.flags.profile ?? "default";
        try {
          const origins = sessionMgr.storedOrigins(domainArg, profile);
          const deleted = sessionMgr.signOut(domainArg, profile);
          const [{ signOutInBrowser }, { forgetJobs }, { isSameSiteHost }] = await Promise.all([import("./engine/session-browser.js"), import("./box/jobs.js"), import("./engine/public-suffix.js")]);
          forgetJobs((domain) => isSameSiteHost(domain, domainArg));
          // The other sign-ins keep what they need: one at a second address of the site, or one that came in with the same provider.
          const stays = sessionMgr.list().filter((m) => m.profile === profile).flatMap((m) => [m.domain, ...(m.config.ssoParentDomain ? [m.config.ssoParentDomain] : []), ...(m.config.ssoHosts ?? [])]);
          const isOut = await whenBrowserIsFree(() => signOutInBrowser(hostOfSite(domainArg), profile, origins, stays)).then(() => true, () => false);
          const inBrowser = isOut ? {} : { savedBrowser: "still has the cookies of this site, because it is open. No agent may use them. Close it and run this again to remove them" };
          if (wantJson) {
            console.log(
              JSON.stringify({ ok: true, domain: domainArg, profile, deleted, ...inBrowser }, null, 2),
            );
            return;
          }
          console.log(
            deleted
              ? `Deleted encrypted session for ${domainArg} (profile: ${profile}).`
              : `No saved session found for ${domainArg} (profile: ${profile}).`,
          );
          if (inBrowser.savedBrowser) console.log(`The saved browser ${inBrowser.savedBrowser}.`);
          return;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          emitCliValidationError(msg, { wantJson });
        }
      }

      emitCliValidationError(`Unknown session subcommand "${sub}".`, {
        wantJson: preWantJson,
        helpText: SESSION_HELP,
      });
    }

    if (cmd === "serve") {
      const { startLocalSidecarServer } = await import("./server/local-sidecar.js");
      const flags = parseFlags(rest);
      const allowedServeFlags = new Set([
        "port",
        "host",
        "registry-dir",
        "vault",
        "token",
        "token-file",
        "no-auth",
        "org-id",
        "offline",
        "allow-cdp",
        "allow-client-tenant-scope",
        "max-concurrent",
      ]);
      for (const k of Object.keys(flags)) {
        if (!allowedServeFlags.has(k)) {
          console.error(`Error: Unknown flag "--${k}" for \`webrail serve\`. See \`webrail serve --help\`.`);
          process.exit(1);
        }
      }
      if (flags.token !== undefined && (flags.token === "true" || flags.token.trim() === "")) {
        console.error(
          "Error: --token requires a non-empty secret value (or set WEBRAIL_SIDECAR_TOKEN).",
        );
        process.exit(1);
      }
      if (flags.port !== undefined && (flags.port === "true" || flags.port.trim() === "")) {
        console.error("Error: --port requires an integer port number.");
        process.exit(1);
      }
      if (flags.host !== undefined && (flags.host === "true" || flags.host.trim() === "")) {
        console.error("Error: --host requires a loopback address (127.0.0.1 or ::1).");
        process.exit(1);
      }
      const port = flags.port !== undefined ? Number(flags.port) : 8787;
      const host = flags.host !== undefined ? flags.host : "127.0.0.1";
      const registryDir =
        flags["registry-dir"] && flags["registry-dir"] !== "true"
          ? path.resolve(flags["registry-dir"])
          : DEFAULT_BLUEPRINTS_DIR;
      const vaultPath =
        flags.vault && flags.vault !== "true" ? path.resolve(flags.vault) : undefined;
      const noAuth = flags["no-auth"] === "true";
      let token = flags.token;
      if (flags["token-file"] !== undefined) {
        if (token !== undefined) {
          console.error("Error: Use either --token or --token-file, not both.");
          process.exit(1);
        }
        try {
          token = fs.readFileSync(path.resolve(flags["token-file"]), "utf-8").trim();
        } catch (err) {
          console.error(
            `Error: Could not read --token-file (${(err as NodeJS.ErrnoException).code ?? "unreadable"}).`,
          );
          process.exit(1);
        }
        if (!token) {
          console.error("Error: --token-file is empty.");
          process.exit(1);
        }
      }
      if (noAuth && (token !== undefined || process.env.WEBRAIL_SIDECAR_TOKEN)) {
        console.error("Error: --no-auth cannot be combined with a token.");
        process.exit(1);
      }
      const sidecarOrgId =
        flags["org-id"] && flags["org-id"] !== "true" ? flags["org-id"] : orgId;
      const maxConcurrentRuns =
        flags["max-concurrent"] !== undefined ? Number(flags["max-concurrent"]) : undefined;

      const handle = await startLocalSidecarServer({
        host,
        port,
        registryDir,
        vaultPath,
        token,
        ...(noAuth ? { allowUnauthenticated: true } : {}),
        orgId: sidecarOrgId,
        offline: cliOffline,
        allowCdp: flags["allow-cdp"] === "true",
        allowClientTenantScope: flags["allow-client-tenant-scope"] === "true",
        ...(maxConcurrentRuns !== undefined && Number.isFinite(maxConcurrentRuns)
          ? { maxConcurrentRuns }
          : {}),
      });
      console.log(
        `webrail local sidecar listening at ${handle.url} (loopback-only, auth=${handle.authMode}, registry=${registryDir})`,
      );
      if (handle.generatedToken) {
        console.error(
          `Token for this run: ${handle.generatedToken}\n` +
            "Send it as `Authorization: Bearer <token>`. To keep the same token across restarts, set WEBRAIL_SIDECAR_TOKEN or pass --token-file <path>.",
        );
      } else if (noAuth) {
        console.error(
          "Warning: --no-auth lets any program on this computer run actions with your saved credentials.",
        );
      }

      let shuttingDown = false;
      const shutdown = async (sig: string) => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.error(`Received ${sig}, shutting down webrail local sidecar...`);
        try {
          await handle.close();
          const { closeSharedBrowser } = await import("./engine/dom-runner.js");
          await closeSharedBrowser();
        } finally {
          process.exit(0);
        }
      };
      process.once("SIGTERM", () => void shutdown("SIGTERM"));
      process.once("SIGINT", () => void shutdown("SIGINT"));
      return;
    }

    if (cmd === "whoami" || cmd === "dashboard" || cmd === "upgrade") {
      const conn = resolveRuntimeConnection();
      const remoteUrl = cliOffline ? undefined : conn.registryUrl;
      const apiKey = cliOffline ? undefined : conn.apiKey;

      if (cmd === "dashboard") {
        const flags = parseFlags(rest);
        const wantJson = flags.json === "true" || flags.pretty === "true";
        let webBase: string;
        try {
          webBase = validateDashboardWebBase(
            flags.url ?? process.env.WEBRAIL_DASHBOARD_URL ?? "https://webrail.dev",
          );
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson,
            errorCode: "INVALID_DASHBOARD_URL",
          });
        }
        if (!remoteUrl || !apiKey) {
          emitCliValidationError(
            `No webrail API key configured. Run \`${WEBRAIL} init\` first.`,
            { wantJson, errorCode: "AUTH_NOT_CONFIGURED" },
          );
        }
        const allowedTabs = new Set(["usage", "private", "writes", "team"]);
        const tab = flags.tab && allowedTabs.has(flags.tab) ? flags.tab : undefined;
        const resp = await fetch(
          `${remoteUrl.replace(/\/+$/, "")}/v1/auth/dashboard-ticket`,
          {
            method: "POST",
            headers: { "x-webrail-key": apiKey },
            redirect: "error",
            signal: AbortSignal.timeout(10_000),
          },
        );
        const data = (await resp.json().catch(() => ({}))) as {
          ok?: boolean;
          ticket?: string;
          expiresInSec?: number;
          error?: string;
        };
        if (!resp.ok || !data.ok || !data.ticket) {
          emitCliValidationError(
            data.error ?? `Could not create dashboard login ticket (HTTP ${resp.status})`,
            { wantJson, errorCode: "DASHBOARD_TICKET_FAILED" },
          );
        }
        const hashParts = [`dashboard-ticket=${encodeURIComponent(data.ticket)}`];
        if (tab) hashParts.push(`tab=${encodeURIComponent(tab)}`);
        const dashUrl = `${webBase}/account.html#${hashParts.join("&")}`;
        const skipOpen = flags["no-open"] === "true" || process.env.VITEST === "true";
        let opened = false;
        if (!skipOpen) {
          try {
            openPage(dashUrl);
            opened = true;
          } catch {
            opened = false;
          }
        }
        if (opened) {
          console.log(
            `Opened webrail dashboard (${tab ?? "usage"} tab) in your browser using a single-use ${data.expiresInSec ?? 60}s login ticket.`,
          );
        } else {
          console.log(
            `Open your webrail dashboard (single-use link, valid ${data.expiresInSec ?? 60}s):\n${dashUrl}`,
          );
        }
        return;
      }

      if (cmd === "whoami") {
        const { loadLocalStats } = await import("./config/local-stats.js");
        if (!remoteUrl || !apiKey) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                configured: false,
                configPath: getUserConfigPath(),
                hint: `Run \`${WEBRAIL} init\` to provision a free API key.`,
              },
              null,
              2,
            ),
          );
          return;
        }
        const resp = await fetch(`${remoteUrl.replace(/\/+$/, "")}/v1/keys/me`, {
          headers: { "x-webrail-key": apiKey },
          redirect: "error",
          signal: AbortSignal.timeout(10_000),
        });
        const data = (await resp.json()) as Record<string, unknown>;
        if (resp.ok && !conn.autoProvisioned) {
          const mine = await fetch(`${remoteUrl.replace(/\/+$/, "")}/v1/account/contributions`, {
            headers: { "x-webrail-key": apiKey },
            redirect: "error",
            signal: AbortSignal.timeout(5_000),
          })
            .then((r) => (r.ok ? (r.json() as Promise<Record<string, unknown>>) : null))
            .catch(() => null);
          if (mine) {
            const { ok: _ok, ...contributions } = mine;
            data.contributions = contributions;
          }
        }
        const localStats = loadLocalStats();
        if (localStats.totalCalls > 0) {
          data.localStats = {
            totalCalls: localStats.totalCalls,
            directCalls: localStats.directCalls,
            uniqueSites: localStats.uniqueDomainHashes.length,
            estimatedMsSaved: localStats.estimatedMsSaved,
            estimatedUsdSaved: localStats.estimatedUsdSaved,
          };
        }
        console.log(JSON.stringify(data, null, 2));
        process.exitCode = resp.ok ? 0 : 1;
        return;
      }

      if (cmd === "upgrade") {
        // Nothing is sold here. A workspace that already pays gets the address of its billing page.
        if (remoteUrl && apiKey) {
          const billing = await fetch(`${remoteUrl.replace(/\/+$/, "")}/v1/billing/checkout`, {
            method: "POST",
            headers: { "content-type": "application/json", "x-webrail-key": apiKey },
            redirect: "error",
            signal: AbortSignal.timeout(10_000),
            body: "{}",
          })
            .then((resp) => resp.json() as Promise<{ url?: string }>)
            .catch(() => undefined);
          if (billing?.url) {
            console.log(`Manage your current plan:\n${billing.url}`);
            return;
          }
        }
        console.log(
          "webrail is free on your own machine, without limits.\nFor companies (shared private actions, company sign-in, roles, audit export, your own server): hello@webrail.dev",
        );
        return;
      }
    }

    if (cmd === "login" || cmd === "resume") {
      mayUseSharedBrowser = true;
      if (cmd === "login") {
        const preWantJson = hasJsonFlag(rest);
        let parsedLogin: ReturnType<typeof parseCommandOptions>;
        try {
          parsedLogin = parseCommandOptions(rest, {
            booleans: new Set([
              "status",
              "force",
              "offline",
              "json",
              "pretty",
              "save-password",
              "add-passkey",
              "no-stay-signed-in",
            ]),
            values: new Set(["profile", "session-profile"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
          });
        }
        const flags = parsedLogin.flags;
        const wantJson = flags.json === "true" || flags.pretty === "true";
        if (parsedLogin.positionals.length > 1) {
          emitCliValidationError(
            `Unexpected extra argument "${parsedLogin.positionals[1]}". Pass at most one starting URL.`,
            { wantJson },
          );
        }
        let loginSessionProfile = "default";
        try {
          const rawProfile = flags.profile ?? flags["session-profile"];
          if (rawProfile !== undefined) {
            loginSessionProfile = validateCliSessionProfile(rawProfile);
          }
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        const {
          chromeProfileDirFor,
          hasSavedChromeProfile,
          launchPersistentProfilePage,
          watchInteractiveProfileClose,
        } = await import("./engine/cdp-fallback.js");
        const { assertSafePublicUrl } = await import("./engine/net-guard.js");
        const profileDir = chromeProfileDirFor(loginSessionProfile);
        const savePassword = flags["save-password"] === "true";
        const addPasskey = flags["add-passkey"] === "true";
        if (flags.status === "true") {
          console.log(
            JSON.stringify(
              {
                ok: true,
                loggedInProfileExists: hasSavedChromeProfile(profileDir),
                profileDir,
                hint: `Run \`${WEBRAIL} login [url]\` to sign in locally, or \`${WEBRAIL} logout\` to wipe saved cookies.`,
              },
              null,
              2,
            ),
          );
          return;
        }
        if (cliOffline) {
          console.error(
            "Offline mode (--offline / WEBRAIL_OFFLINE=1): refused to open interactive login browser. Use `webrail login --status` to inspect local profile state.",
          );
          process.exit(1);
        }
        if ((process.env.CI === "true" || process.env.CI === "1") && flags.force !== "true") {
          console.error(
            "Refused to open an interactive browser window in CI (CI=true/1). Use local encrypted vault (`webrail vault set`) for headless backend/CI credentials.",
          );
          process.exit(1);
        }
        const startUrl = parsedLogin.positionals[0];
        if ((savePassword || addPasskey) && !startUrl) {
          emitCliValidationError(
            `${savePassword ? "--save-password" : "--add-passkey"} needs the address of the site, so that what is saved can be used only there.`,
            { wantJson, hint: "For example: webrail login https://app.example.com --save-password" },
          );
        }
        if (startUrl) {
          const allowLocal =
            isLocalhostAllowedByEnv();
          await assertSafePublicUrl(startUrl, { allowLocalhost: allowLocal });
        }
        const { WORDS_MEANWHILE, wordsAtTheEnd, wordsAtTheStart } = await import("./cli/login-words.js");
        /** Somebody sits in front of it. Whatever reads the output of a program gets everything, as before. */
        const isPerson = process.stdout.isTTY === true && !wantJson;
        if (isPerson) console.error(wordsAtTheStart({ savePassword, addPasskey }));
        else console.error(
          `Opening local webrail browser profile (${profileDir}, mode 0700, no debug port).\n` +
            `Sign in, then close the browser window (or press Enter / Ctrl+C here when done).\n` +
            `Agents may use this profile only on sites you signed in to with \`webrail login <url>\`. Run it once per site.\n` +
            `Cookies stay strictly on your machine and are reused headlessly by webrail_act / webrail_learn.\n` +
            `webrail remembers which buttons you press and which fields you fill in to sign in, on this computer only, so that it can sign in again. It does not record what you type.` +
            (addPasskey
              ? `\nTo create the passkey: after signing in, open the site's security settings and press its button to add a passkey.`
              : "") +
            (savePassword ? `\nBecause of --save-password, the name and password you type are saved as well: encrypted, and used only where you type them.` : ""),
        );
        const { SessionManager } = await import("./engine/session-manager.js");
        const { observeLogin } = await import("./engine/login-observer.js");
        const sessMgr = new SessionManager();
        const conn = await whenBrowserIsFree(() => launchPersistentProfilePage({ headless: false, profileDir, endsItself: true, ...(startUrl ? { site: new URL(startUrl).hostname } : {}) }));
        if (startUrl && !savePassword) {
          // Someone who is still signed in finds the window signed in. To save a password it has to be
          // typed, so that starts signed out.
          await sessMgr
            .injectIntoPlaywrightContext(conn.context, new URL(startUrl).hostname, loginSessionProfile)
            .catch(() => null);
        }
        /** Set when the site has moved and answered the given address with its new one. */
        let movedTo: string | undefined;
        const observer = observeLogin(conn.context, {
          targetHost: () => movedTo ?? (startUrl ? new URL(startUrl).hostname : lastVisitedDomain),
          ...(startUrl ? { startUrl } : {}),
          collectCredentials: savePassword,
          saved: startUrl ? sessMgr.savedSignIn(new URL(startUrl).hostname, loginSessionProfile) : undefined,
          tickStaySignedIn: flags["no-stay-signed-in"] !== "true",
        });
        const createdPasskeys: import("./engine/passkey.js").StoredPasskey[] = [];
        if (addPasskey) {
          const { attachPasskeys } = await import("./engine/passkey.js");
          const known = sessMgr.loadSignInPasskeys(new URL(startUrl!).hostname, loginSessionProfile);
          const attach = (page: import("playwright").Page) =>
            attachPasskeys(page, known, (key) => {
              createdPasskeys.push(key);
              console.error(`Passkey created for ${key.rpId}. You can close the window now.`);
            }).then(
              () => {},
              () => {},
            );
          conn.context.on("page", (page) => void attach(page));
          await attach(conn.page);
        }
        const closeWatcher = watchInteractiveProfileClose(conn.context);
        let closedBy: Awaited<typeof closeWatcher.promise> | undefined;
        let sessionCaptured: { domain: string; capturedCount: number; profile: string } | undefined;
        let notSignedIn: { domain: string; reason: string } | undefined;
        let askAbout: string | undefined;
        let lastVisitedDomain = startUrl ? extractDomainFromUrl(startUrl) : "";
        const liveCapture = createLiveBrowserSessionCapture({
          context: conn.context,
          initialPage: conn.page,
          profile: loginSessionProfile,
          sessionManager: sessMgr,
          observer,
          getTargetDomain: () => (startUrl ? extractDomainFromUrl(startUrl) : lastVisitedDomain),
          ...(startUrl ? { onMoved: (host: string | undefined) => void (movedTo = host) } : {}),
          onMainFrameNavigate: (navUrl) => {
            try {
              const u = new URL(navUrl);
              if (u.protocol === "http:" || u.protocol === "https:") {
                lastVisitedDomain = u.hostname.toLowerCase();
              }
            } catch {
              // ignore non-http URLs
            }
          },
        });
        try {
          if (startUrl) {
            await Promise.race([
              conn.page.goto(startUrl, { waitUntil: "domcontentloaded", timeout: 30_000 }).catch(() => {}),
              closeWatcher.promise,
            ]);
            await liveCapture.captureNow();
          }
          closedBy = await closeWatcher.promise;
          if (isPerson) console.error(WORDS_MEANWHILE);
        } finally {
          const finalCap = await liveCapture.finalize({ markVerified: true });
          if (finalCap.captured) {
            sessionCaptured = finalCap.captured;
          }
          notSignedIn = finalCap.notSignedIn;
          askAbout = finalCap.askAbout;
          observer.dispose();
          closeWatcher.dispose();
          await conn.release();
        }
        const isMeant = !askAbout || (await promptYes(`${extractDomainFromUrl(startUrl!)} led to ${askAbout}. Did you sign in to ${askAbout} itself, and may your agent use it there?`));
        if (!isMeant) {
          sessionCaptured = undefined;
          movedTo = undefined;
        }
        if (notSignedIn) {
          const target = startUrl ?? `https://${notSignedIn.domain}`;
          const error = `Not signed in: ${notSignedIn.domain} ${notSignedIn.reason} when the window closed.`;
          const nextStep = `Run \`webrail login ${target}\` again, and close the window after you are signed in.`;
          console.error(`${error} ${nextStep}`);
          if (!isPerson) console.log(JSON.stringify({ ok: false, errorCode: "NOT_SIGNED_IN", error, closedBy, nextStep }, null, 2));
          process.exitCode = 1;
          return;
        }
        const saved = hasSavedChromeProfile(profileDir);
        const signedInUrl = startUrl ?? (lastVisitedDomain ? `https://${lastVisitedDomain}` : "");
        if (saved && signedInUrl) {
          const { recordProfileDomain } = await import("./engine/profile-domains.js");
          recordProfileDomain(signedInUrl, loginSessionProfile);
          (await import("./engine/handoff-store.js")).closeCallsFor(signedInUrl);
          // The place where they did sign in counts as well, and only when a sign-in was found there.
          if (movedTo && sessionCaptured && isSameSiteHost(sessionCaptured.domain, movedTo)) recordProfileDomain(`https://${movedTo}`, loginSessionProfile);
        }
        let care: { keeps: string[]; canSignInAgain: boolean } | undefined;
        let signedInAnotherWay = false;
        const typed = observer.credentials();
        if (sessionCaptured) {
          const { domain, profile } = sessionCaptured;
          const waysBack = () => {
            const config = sessMgr.getStatus(domain, profile)?.config;
            return [config?.ssoParentDomain, config?.vaultRefs?.passwordRef, config?.vaultRefs?.passkeyRef];
          };
          const waysBefore = waysBack();
          if (!isPerson) console.error("Learning how this site keeps you signed in...");
          await sessMgr
            .learnFromLogin(domain, observer.observation(), {
              profile,
              allowLocalhost: isLocalhostAllowedByEnv(),
              policyCheck: await buildCliPolicyChecker(process.cwd()),
            })
            .catch(() => null);
          const waysNow = waysBack();
          signedInAnotherWay = waysBefore.some((way, i) => way !== undefined && way !== waysNow[i]);
          if (addPasskey && createdPasskeys.length > 0) {
            sessMgr.saveSignInPasskeys(
              domain,
              [...sessMgr.loadSignInPasskeys(domain, profile), ...createdPasskeys],
              profile,
            );
          }
          if (savePassword && typed) sessMgr.saveSignInSecrets(domain, typed, profile);
          const meta = sessMgr.getStatus(domain, profile);
          if (meta) care = describeSessionCare(meta.config, domain, sessMgr.keepaliveIntervalFor(meta), sessMgr.passwordPlaces(meta.config));
        }
        const closeSummary =
          closedBy === "all_pages_closed" ||
          closedBy === "context_closed" ||
          closedBy === "browser_disconnected"
            ? "Browser window closed"
            : closedBy === "enter"
              ? "Finished from terminal (Enter)"
              : "Finished from terminal";
        if (!isPerson) console.error(
          `${closeSummary}: local browser profile ${saved ? "saved" : "closed"} (${profileDir})${
            sessionCaptured
              ? ` + ${sessionCaptured.capturedCount} encrypted cookies synced for ${sessionCaptured.domain} (profile: ${sessionCaptured.profile})`
              : askAbout
                ? ` (you signed in at ${askAbout}, which agents may not use)`
                : " (no sign-in cookie or token was found, so no encrypted session was marked as signed in)"
          }.`,
        );
        const notes: string[] = [];
        /** Those of them that a person has to know: something did not go as they had asked for. */
        const open: string[] = [];
        if (askAbout && !isMeant) {
          notes.push(`You signed in at ${askAbout}, and agents may not use it. If they may: webrail login https://${askAbout}`);
        }
        if (movedTo && sessionCaptured && isSameSiteHost(sessionCaptured.domain, movedTo)) {
          notes.push(`${extractDomainFromUrl(startUrl!)} has moved its sign-in to ${movedTo}, so the session is saved for ${movedTo}. Use addresses there.`);
        }
        open.push(...notes);
        if (sessionCaptured && !cliOffline) {
          const { bringSignedInActions } = await import("./registry/signed-in-share.js");
          const ready = await bringSignedInActions(movedTo ?? extractDomainFromUrl(startUrl ?? signedInUrl ?? ""), await getRegistry(), { again: true });
          if (ready.length > 0) notes.push(`${ready.length} ${ready.length === 1 ? "action" : "actions"} that other companies use here too are ready: ${ready.slice(0, 8).join(", ")}. Try: webrail run ${extractDomainFromUrl(startUrl ?? signedInUrl ?? "")} ${ready[0]} --session`);
        }
        if (savePassword && !typed) {
          open.push("No password was typed in this window, so none was saved.");
          notes.push(open.at(-1)!);
        }
        if (addPasskey && createdPasskeys.length === 0) {
          open.push("No passkey was created. Run the command again and press the site's own button to add a passkey before you close the window.");
          notes.push(open.at(-1)!);
        }
        if (signedInAnotherWay) {
          notes.push("You signed in another way than before, so webrail no longer uses what it knew about the way before.");
        }
        if (care && !care.canSignInAgain) {
          notes.push(
            `If the site ends the session completely, you will have to sign in here once more. To let webrail do that by itself: webrail login ${startUrl ?? signedInUrl} --save-password (or --add-passkey)`,
          );
        }
        if (isPerson) {
          console.error(wordsAtTheEnd({ ...(sessionCaptured ? { site: sessionCaptured.domain } : {}), canSignInAgain: care?.canSignInAgain === true, asked: startUrl ?? signedInUrl, open }));
          return;
        }
        for (const line of [...(care?.keeps ?? []), ...notes]) console.error(`- ${line}`);
        console.log(
          JSON.stringify(
            {
              ok: true,
              profileDir,
              saved,
              closedBy,
              sessionCaptureStatus: sessionCaptured ? "captured" : "profile_only",
              ...(sessionCaptured ? { sessionCaptured } : {}),
              ...(care ? { keepsSessionBy: care.keeps } : {}),
              ...(notes.length > 0 ? { notes } : {}),
              nextStep: sessionCaptured
                ? `Your local MCP/CLI agents now reuse this session headlessly (pass --session for 0-RAM direct HTTP). Wipe everything anytime with: ${WEBRAIL} logout`
                : "Browser profile saved locally (no sign-in cookie or token was found). Retry `webrail login <url>` after signing in or import cookies via `webrail session import <domain> --from <storageState.json>`.",
            },
            null,
            2,
          ),
        );
        return;
      }

      if (cmd === "resume") {
        const preWantJson = hasJsonFlag(rest);
        let parsedResume: ReturnType<typeof parseCommandOptions>;
        try {
          parsedResume = parseCommandOptions(rest, {
            booleans: new Set(["force", "offline", "json", "pretty"]),
            values: new Set(["profile", "session-profile"]),
          });
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), {
            wantJson: preWantJson,
          });
        }
        if (parsedResume.help) {
          console.log(
            "Usage: webrail resume [handoffId] [--profile <name>] [--force]\n\nComplete pending human verification or MFA sign-in and sync cookies locally.",
          );
          return;
        }
        const flags = parsedResume.flags;
        const wantJson = flags.json === "true" || flags.pretty === "true";
        if (parsedResume.positionals.length > 1) {
          emitCliValidationError(
            `Unexpected extra argument "${parsedResume.positionals[1]}". Pass at most one handoff ID.`,
            { wantJson },
          );
        }
        let explicitProfileOverride: string | undefined;
        try {
          const rawProfile = flags.profile ?? flags["session-profile"];
          if (rawProfile !== undefined) {
            explicitProfileOverride = validateCliSessionProfile(rawProfile);
          }
        } catch (err) {
          emitCliValidationError(err instanceof Error ? err.message : String(err), { wantJson });
        }
        if (cliOffline) {
          console.error(
            "Offline mode (--offline / WEBRAIL_OFFLINE=1): refused to open interactive verification browser.",
          );
          process.exit(1);
        }
        const {
          chromeProfileDirFor,
          hasSavedChromeProfile,
          installPageSsrfGuards,
          launchPersistentProfilePage,
          watchInteractiveProfileClose,
        } = await import("./engine/cdp-fallback.js");
        const {
          loadHumanHandoff,
          loadLatestPendingHandoff,
          markHumanHandoffResolved,
          redactUrlForLog,
        } = await import("./engine/handoff-store.js");
        if ((process.env.CI === "true" || process.env.CI === "1") && flags.force !== "true") {
          console.error(
            "Refused to open an interactive verification browser in CI (CI=true/1).",
          );
          process.exit(1);
        }
        const allowLocal =
          isLocalhostAllowedByEnv();
        const explicitId = parsedResume.positionals[0];
        const handoff = explicitId
          ? await loadHumanHandoff(explicitId, { allowLocalhost: allowLocal })
          : await loadLatestPendingHandoff({ allowLocalhost: allowLocal });
        if (!handoff) {
          console.error(
            explicitId
              ? `Handoff "${explicitId}" not found or expired.`
              : `No pending human verification or login handoff found. Run \`${WEBRAIL} login [url]\` to sign in manually.`,
          );
          process.exit(1);
        }
        const displayUrl = redactUrlForLog(handoff.url);
        let displayHost = "";
        try {
          displayHost = new URL(handoff.url).hostname;
        } catch {
          displayHost = "(unknown host)";
        }
        const resumeSessionDomain =
          handoff.sessionDomain?.trim() ||
          (displayHost && displayHost !== "(unknown host)" ? displayHost : "");
        const resumeSessionProfile =
          explicitProfileOverride ?? handoff.sessionProfile?.trim() ?? "default";
        const isSessionBoundHandoff = Boolean(handoff.sessionDomain);

        const profileDir = chromeProfileDirFor(resumeSessionProfile);
        console.error(
          `Opening local webrail browser (${profileDir}, mode 0700, no debug port) for human ${handoff.kind}:\n` +
            `  Host   : ${displayHost} (verify this is the site you expect before signing in)\n` +
            (resumeSessionDomain
              ? `  Session: ${resumeSessionDomain} (profile: ${resumeSessionProfile})\n`
              : "") +
            `  URL    : ${displayUrl}\n` +
            `  Reason : ${sanitizeSingleLineDisplay(handoff.reason)}\n` +
            `Complete the check/login in the browser window, then close the window (or press Enter / Ctrl+C here) to save cookies locally and let your agent resume.`,
        );
        const { SessionManager } = await import("./engine/session-manager.js");
        const sessMgr = new SessionManager();
        const conn = await whenBrowserIsFree(() => launchPersistentProfilePage({ headless: false, profileDir, endsItself: true, ...(resumeSessionDomain ? { site: resumeSessionDomain } : {}) }));
        let ssrfBlockReason: string | null = null;
        let gotoFailed = false;
        let gotoError: string | undefined;
        const ssrfGuard = await installPageSsrfGuards(conn.page, {
          allowLocalhost: allowLocal,
          isolatedContext: true,
          allowSafePopups: true,
          onNavigationBlock: (reason) => {
            if (!ssrfBlockReason) ssrfBlockReason = reason;
          },
        });
        const closeWatcher = watchInteractiveProfileClose(conn.context);
        let resumeSessionCaptured:
          | { domain: string; profile: string; capturedCount: number }
          | undefined;
        let liveSnapshotCompleted = false;
        const { observeLogin } = await import("./engine/login-observer.js");
        const observer = observeLogin(conn.context, {
          targetHost: () => resumeSessionDomain,
          startUrl: handoff.url,
          saved: sessMgr.savedSignIn(resumeSessionDomain, resumeSessionProfile),
        });
        const liveCapture = createLiveBrowserSessionCapture({
          context: conn.context,
          initialPage: conn.page,
          profile: resumeSessionProfile,
          sessionManager: sessMgr,
          observer,
          getTargetDomain: () => resumeSessionDomain,
        });
        try {
          // With a password that webrail may keep, only what it cannot know is left to the person, such as the code.
          const began = (async () => {
            // A check for robots, or a page of a site that merely has the same name, is no sign-in that has ended.
            if (!resumeSessionDomain || !isSessionBoundHandoff || handoff.kind !== "login") return "no" as const;
            const policyCheck = await buildCliPolicyChecker(process.cwd());
            return sessMgr.signInWithThePerson(resumeSessionDomain, { profile: resumeSessionProfile, context: conn.context, page: conn.page, begins: () => console.error("webrail is typing your saved name and password. Wait until it says it's your turn."), allowLocalhost: allowLocal, ...(policyCheck ? { policyCheck } : {}) });
          })().catch(() => "no" as const);
          const gotoOutcome = began
            .then((far) => {
              if (far === "no") return conn.page.goto(handoff.url, { waitUntil: "domcontentloaded", timeout: 30_000 });
              console.error(far === "signed in" ? "webrail signed in with your saved password. You can close the window once you see you're signed in." : "Your turn: your name and password are in. Enter the code or whatever else the page asks for, then close the window once you're signed in.");
              return null;
            })
            .then(
              () => ({ ok: true as const }),
              (err) => ({
                ok: false as const,
                error: err instanceof Error ? err.message : String(err),
              }),
            );
          const firstOutcome = await Promise.race([
            gotoOutcome,
            closeWatcher.promise.then(() => ({ ok: true as const })),
          ]);
          if (
            !firstOutcome.ok &&
            !closeWatcher.isClosed() &&
            conn.context.pages().some((p) => !p.isClosed())
          ) {
            gotoFailed = true;
            gotoError = firstOutcome.error;
          }
          if (!ssrfBlockReason && !gotoFailed) {
            await liveCapture.captureNow();
            await closeWatcher.promise;
          }
        } finally {
          const finalCap = await liveCapture.finalize({
            markVerified: !ssrfBlockReason && !gotoFailed,
          });
          liveSnapshotCompleted = finalCap.liveSnapshotCompleted;
          if (!ssrfBlockReason && !gotoFailed && finalCap.captured) {
            resumeSessionCaptured = finalCap.captured;
          }
          observer.dispose();
          ssrfGuard.dispose();
          closeWatcher.dispose();
          await conn.release();
        }
        if (ssrfBlockReason || gotoFailed) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: ssrfBlockReason ? "SSRF_BLOCKED" : "NAVIGATION_FAILED",
                error: ssrfBlockReason ?? gotoError ?? "Failed to open handoff URL",
                handoffId: handoff.id,
                url: displayUrl,
                resolved: false,
              },
              null,
              2,
            ),
          );
          process.exit(1);
        }
        if (resumeSessionCaptured) {
          const meta = sessMgr.getStatus(resumeSessionDomain, resumeSessionProfile);
          if (meta?.config.keepaliveUrl) {
            const probe = await sessMgr.keepaliveOnce(resumeSessionDomain, {
              profile: resumeSessionProfile,
              allowLocalhost: allowLocal,
              autoRecover: false,
              timeoutMs: 10_000,
            });
            if (!probe.ok && probe.status === "expired") resumeSessionCaptured = undefined;
          }
          if (resumeSessionCaptured) {
            await sessMgr
              .learnFromLogin(resumeSessionDomain, observer.observation(), {
                profile: resumeSessionProfile,
                allowLocalhost: allowLocal,
                policyCheck: await buildCliPolicyChecker(process.cwd()),
              })
              .catch(() => null);
          }
        }
        if (isSessionBoundHandoff && !resumeSessionCaptured) {
          console.log(
            JSON.stringify(
              {
                ok: false,
                errorCode: "SESSION_CAPTURE_EMPTY",
                error: `No sign-in cookie or token was found for ${resumeSessionDomain} (profile: ${resumeSessionProfile}) before the browser closed; handoff ${handoff.id} remains unresolved.`,
                handoffId: handoff.id,
                url: displayUrl,
                sessionDomain: resumeSessionDomain,
                sessionProfile: resumeSessionProfile,
                profileDir,
                saved: hasSavedChromeProfile(profileDir),
                liveSnapshotCompleted,
                resolved: false,
                nextStep: `Retry \`${WEBRAIL} resume ${handoff.id}\` and complete sign-in before closing the browser window.`,
              },
              null,
              2,
            ),
          );
          process.exitCode = 1;
          return;
        }
        const resolved = markHumanHandoffResolved(handoff.id);
        if (resolved) {
          const { recordProfileDomain } = await import("./engine/profile-domains.js");
          recordProfileDomain(handoff.url, resumeSessionProfile);
        }
        console.log(
          JSON.stringify(
            {
              ok: resolved,
              handoffId: handoff.id,
              url: displayUrl,
              ...(resumeSessionDomain ? { sessionDomain: resumeSessionDomain } : {}),
              sessionProfile: resumeSessionProfile,
              profileDir,
              saved: hasSavedChromeProfile(profileDir),
              resolved,
              sessionCaptureStatus: resumeSessionCaptured ? "captured" : "profile_only",
              ...(resumeSessionCaptured ? { sessionCaptured: resumeSessionCaptured } : {}),
              nextStep: resumeSessionCaptured
                ? `Verification saved locally in ${profileDir} and encrypted session store. Retry with --session for 0-RAM direct HTTP.`
                : `Browser profile saved locally in ${profileDir} (0 encrypted session cookies captured). Retry your command to continue.`,
            },
            null,
            2,
          ),
        );
        return;
      }
    }

    // Commands below need BlueprintRegistry / WebRailRunner runtime context
    const knownRegistryCmds = new Set([
      "discover",
      "run",
      "snapshot",
      "commerce",
      "jobs",
      "codegen",
      "check",
      "compile",
      "record",
      "learn",
      "init",
    ]);
    if (!knownRegistryCmds.has(cmd)) {
      console.error(unknownCommand(cmd));
      process.exitCode = 1;
      return;
    }

    const { registry, conn, remoteUrl, apiKey, vault, syncHooks, runner, canonical } =
      await loadRuntimeContext();
    const { normalizeDomain } = await import("./registry/store.js");
    mayUseSharedBrowser =
      cmd === "run" ||
      cmd === "snapshot" ||
      cmd === "commerce" ||
      cmd === "jobs" ||
      cmd === "check" ||
      cmd === "compile" ||
      cmd === "record" ||
      cmd === "learn";

    if (cmd === "discover") {
      const flags = parseFlags(rest);
      const localList = registry.list({ domain: flags.domain, intent: flags.intent });
      const seen = new Map<
        string,
        {
          id: string;
          version: number;
          actionKind: string;
          tiers: string;
          avgDirectMs: number;
          description: string;
          catalogTrust?: string;
          official?: boolean;
        }
      >();
      for (const bp of localList) {
        const modes = [
          bp.tier1_http ? "direct HTTP" : null,
          bp.tier2_dom ? "browser" : null,
        ]
          .filter(Boolean)
          .join("+");
        seen.set(bp.id, {
          id: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          tiers: modes || "direct HTTP",
          avgDirectMs: bp.telemetry.avgTier1Ms,
          description: bp.description,
          catalogTrust: bp.catalogTrust,
          official: Boolean(bp.verifiedPublisher),
        });
      }
      if (syncHooks?.list) {
        const remoteList = await syncHooks
          .list({
            domain: flags.domain,
            intent: flags.intent,
            query: flags.query,
            limit: flags.limit ? Number(flags.limit) : undefined,
          })
          .catch(() => []);
        for (const r of remoteList) {
          if (!seen.has(r.id)) {
            seen.set(r.id, {
              id: r.id,
              version: r.version,
              actionKind: r.actionKind,
              tiers: r.preferredMode === "browser" ? "browser" : "direct HTTP",
              avgDirectMs: r.avgDirectMs,
              description: r.description,
              catalogTrust: r.catalogTrust,
            });
          }
        }
      }
      // Functions: those of this computer, and what webrail has written for everybody. Somebody's own goes first.
      const { codeForDiscover } = await import("./mcp/code-tool.js");
      if (flags.domain && syncHooks) await import("./sites/shared-functions.js").then(({ askForShared }) => askForShared(flags.domain!)).catch(() => null);
      for (const c of codeForDiscover(flags.domain) as { id: string; actionKind: string; returns: string[] }[]) {
        if (flags.intent && !c.id.endsWith(`/${flags.intent}`)) continue;
        seen.set(c.id, { id: c.id, version: 1, actionKind: c.actionKind, tiers: "function", avgDirectMs: 0, description: `Returns ${c.returns.join(", ")}.` });
      }
      let allItems = Array.from(seen.values()).sort((a, b) => a.id.localeCompare(b.id));
      if (flags.query) {
        const tokens = flags.query
          .toLowerCase()
          .split(/[\s/_-]+/)
          .filter(Boolean);
        allItems = allItems.filter((item) => {
          const hay = `${item.id} ${item.description}`.toLowerCase();
          return tokens.every((t) => hay.includes(t));
        });
      }
      if (flags.limit && Number.isFinite(Number(flags.limit)) && Number(flags.limit) > 0) {
        allItems = allItems.slice(0, Number(flags.limit));
      }
      const formatLine = (item: (typeof allItems)[number]) => {
        const meta = [
          `v${item.version}`,
          item.actionKind,
          item.tiers,
          ...(item.avgDirectMs > 0 ? [`avg=${item.avgDirectMs}ms`] : []),
          ...(item.catalogTrust === "community" ? ["community"] : []),
          ...(item.official ? ["official"] : []),
        ].join(", ");
        return `${item.id} (${meta}) - ${item.description}`;
      };

      const isUnfiltered = !flags.domain && !flags.intent && !flags.query && !flags.limit && flags.all !== "true";
      if (isUnfiltered && process.stdout.isTTY && allItems.length > 30) {
        const uniqueDomains = new Set(allItems.map((x) => x.id.split("/")[0])).size;
        const featuredIds = [
          "github.com/get_repository",
          "github.com/get_readme",
          "github.com/list_files",
          "news.ycombinator.com/frontpage_stories",
          "news.ycombinator.com/get_comments",
          "huggingface.co/search_models",
          "stackoverflow.com/top_questions",
          "stackoverflow.com/get_answers",
          "status.openai.com/get_status",
          "anthropic.com/list_jobs",
          "openai.com/list_jobs",
          "stripe.com/list_jobs",
          "ridge.com/search_products",
          "ridge.com/add_to_cart",
          "espn.com/nba_scoreboard",
          "store.steampowered.com/featured_deals",
          "world.openfoodfacts.org/get_barcode",
          "open-meteo.com/get_forecast",
          "en.wikipedia.org/search_articles",
          "npmjs.com/search_packages",
        ];
        const byIdMap = new Map(allItems.map((i) => [i.id, i]));
        const featured = featuredIds
          .map((id) => byIdMap.get(id))
          .filter((x): x is (typeof allItems)[number] => Boolean(x));
        const sample = featured.length >= 10 ? featured : allItems.slice(0, 20);
        console.log(
          `webrail catalog: ${allItems.length.toLocaleString("en-US")} live actions across ${uniqueDomains.toLocaleString("en-US")} sites\n`,
        );
        console.log("Popular actions:");
        for (const item of sample) {
          console.log(`  ${formatLine(item)}`);
        }
        const remaining = Math.max(0, allItems.length - sample.length);
        console.log(
          `\n... and ${remaining.toLocaleString("en-US")} more actions.`,
        );
        console.log(
          "Filter with `--domain <site>` or `--intent <name>`, or pass `--all` to print every line.",
        );
        return;
      }

      for (const item of allItems) {
        console.log(formatLine(item));
      }
      if (allItems.length === 0) {
        console.error(noActionHint(flags.domain, flags.intent));
        if (!syncHooks && !cliOffline) {
          console.error("The shared catalog is not connected. Connect it with: webrail init");
        }
      }
      return;
    }

    if (cmd === "run") {
      const wantJsonRunErr = hasJsonFlag(rest);
      const [domain, intent, ...flagArgs] = rest;
      if (!domain || !intent || domain.startsWith("-") || intent.startsWith("-")) {
        const msg = intent?.startsWith("-")
          ? `Invalid intent "${intent}" (looks like a flag). Pass both <domain> and <intent>.`
          : "Pass a site and an action name.";
        emitCliValidationError(msg, { wantJson: wantJsonRunErr, helpText: RUN_HELP });
      }
      let parsedRunSession: ReturnType<typeof extractRunSessionOption>;
      try {
        parsedRunSession = extractRunSessionOption(flagArgs);
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: wantJsonRunErr,
          helpText: RUN_HELP,
        });
      }
      const flags = parseFlags(parsedRunSession.remainingArgs, RUN_BOOLEAN_FLAGS);
      const hasExplicitLimitFlag = flags.limit !== undefined;
      const limit = hasExplicitLimitFlag ? Number(flags.limit) : 5;
      const autoHeal = flags["no-heal"] !== "true";
      const noCache = flags["no-cache"] === "true";
      const debug = flags.debug === "true";
      const forceDirect = flags["force-direct"] === "true";
      const dryRun = flags["dry-run"] === "true";
      const idempotencyKey = flags["idempotency-key"];
      const cdpUrl = flags.cdp && flags.cdp !== "true" ? flags.cdp : undefined;
      const reuseExistingPage =
        flags["reuse-tab"] === "true" || flags["reuse-existing-page"] === "true";
      const useProfile = flags.profile === "true";
      const runUseSession = parsedRunSession.useSession;
      const runSessionProfile = parsedRunSession.sessionProfile;
      const runNoAutoRecover = flags["no-auto-recover"] === "true";
      const showBrowser =
        forceDirect || flags["no-show-browser"] === "true" || flags["show-browser"] === "false"
          ? false
          : flags["show-browser"] === "true"
            ? true
            : getWatchInBrowserPreference();
      const autoSubmit = flags["auto-submit"] === "true";
      const allowLlmAssist =
        flags["no-llm"] === "true" || flags.llm === "false"
          ? false
          : flags.llm === "true" || process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true";
      const maxWritesPerDay = flags["max-writes"] ? Number(flags["max-writes"]) : undefined;
      let runSaveTo: string | undefined;
      let runDownloadDir: string | undefined;
      let runMaxDownloadBytes: number | undefined;
      try {
        if (flags.out !== undefined) {
          if (flags.out === "true" || !flags.out.trim()) {
            throw new Error("Missing value for --out. Pass a file or directory path.");
          }
          runSaveTo = flags.out.trim();
        }
        if (flags["download-dir"] !== undefined) {
          if (flags["download-dir"] === "true" || !flags["download-dir"].trim()) {
            throw new Error("Missing value for --download-dir. Pass a directory path.");
          }
          runDownloadDir = flags["download-dir"].trim();
        }
        if (flags["max-bytes"] !== undefined) {
          if (flags["max-bytes"] === "true" || !flags["max-bytes"].trim()) {
            throw new Error("Missing value for --max-bytes. Pass a positive integer.");
          }
          runMaxDownloadBytes = parseStrictNumericFlag(flags["max-bytes"], "max-bytes", {
            min: 1,
            max: 100 * 1024 * 1024,
            integer: true,
          });
        }
      } catch (err) {
        emitCliValidationError(err instanceof Error ? err.message : String(err), {
          wantJson: wantJsonRunErr,
          helpText: RUN_HELP,
        });
      }
      const runParams: Record<string, string | number | boolean> = {};
      const reservedRunFlags = new Set([
        "limit",
        "params",
        "param-limit",
        "out",
        "download-dir",
        "max-bytes",
        "no-heal",
        "no-share",
        "no-cache",
        "no-discover",
        "no-llm",
        "debug",
        "force-direct",
        "dry-run",
        "idempotency-key",
        "cdp",
        "reuse-tab",
        "reuse-existing-page",
        "show-browser",
        "no-show-browser",
        "auto-submit",
        "profile",
        "session",
        "no-auto-recover",
        "llm",
        "max-writes",
        "quiet",
        "offline",
      ]);
      // Allow explicit `--params '{"limit":7}'` JSON object and `--param-limit 7` so write
      // blueprints requiring a `limit` input can receive it separately from display `--limit`.
      if (flags.params) {
        try {
          const parsedParams = JSON.parse(flags.params) as unknown;
          if (!parsedParams || typeof parsedParams !== "object" || Array.isArray(parsedParams)) {
            throw new Error("--params must be a JSON object");
          }
          for (const [pk, pv] of Object.entries(parsedParams as Record<string, unknown>)) {
            if (typeof pv === "string" || typeof pv === "number" || typeof pv === "boolean") {
              runParams[pk] = pv;
            }
          }
        } catch (err) {
          emitCliValidationError(
            `Invalid --params JSON: ${err instanceof Error ? err.message : String(err)}`,
            { wantJson: wantJsonRunErr },
          );
        }
      }
      for (const [k, v] of Object.entries(flags)) {
        if (!reservedRunFlags.has(k)) runParams[k] = v;
      }
      if (flags["param-limit"] !== undefined) {
        runParams.limit = flags["param-limit"];
      }

      const [
        { RuntimeHook },
        { extractSafeSpendUsd, mergeWritePolicy },
        { actionOfFolder, whyNotYet },
        { isEffectiveWriteBlueprint, normalizeBlueprintProvidedParams },
        { isWriteIntentName },
      ] = await Promise.all([
        import("./engine/runtime-hook.js"),
        import("./policy/policy-engine.js"),
        import("./lockfile/agreed-files.js"),
        import("./engine/safety-policy.js"),
        import("./compiler/recorder.js"),
      ]);

      // Resolve promoted project tools in `.webrail/tools/` (supports `webrail run project <slug>` and `<domain> <intent>`)
      const projectTool = actionOfFolder(registry, domain, intent, process.cwd());
      const withSignIn = flags.session !== undefined || Boolean(showBrowser);
      // Whoever types it at a terminal is asked right here. Everybody else gets the reason as the answer of the run.
      if (projectTool && !cliOffline && whyNotYet(projectTool.blueprint, withSignIn)) await (await import("./cli/trust.js")).askAboutTool(projectTool, withSignIn);
      const effectiveDomain = projectTool ? projectTool.domain : domain;
      const effectiveIntent = projectTool ? projectTool.intent : intent;
      let activeRunner = runner;
      if (projectTool) {
        const { WebRailRunner: RunnerCtor } = await import("./engine/runner.js");
        const projBp = projectTool.blueprint;
        const projNorm = normalizeDomain(projBp.domain);
        const overlayRegistry = Object.create(registry) as BlueprintRegistry;
        overlayRegistry.get = (d: string, i: string) =>
          normalizeDomain(d) === projNorm && i === projBp.intent
            ? projBp
            : registry.get(d, i);
        activeRunner = new RunnerCtor(overlayRegistry, syncHooks, { vault });
      }

      const preExistingBp = projectTool?.blueprint ?? registry.get(effectiveDomain, effectiveIntent);
      const normalizedRunParams = preExistingBp
        ? (normalizeBlueprintProvidedParams(preExistingBp, runParams, {
            limit,
            limitIsDisplayOnly: !hasExplicitLimitFlag,
          }) as Record<string, string | number | boolean>)
        : runParams;
      const { asSaved, findShared, isOwn } = await import("./box/shared-code.js");
      const ofWebrail = projectTool || isOwn(preExistingBp) ? null : findShared(effectiveDomain, effectiveIntent);
      const ownCode = projectTool ? null : ((await import("./box/saved-code.js")).findCode(effectiveDomain, effectiveIntent) ?? (ofWebrail && asSaved(ofWebrail)));
      const effectiveActionKind: "read" | "write" = ownCode
        ? ownCode.changes
          ? "write"
          : "read"
        : preExistingBp
        ? isEffectiveWriteBlueprint(preExistingBp, normalizedRunParams)
          ? "write"
          : "read"
        : isWriteIntentName(effectiveIntent)
          ? "write"
          : "read";
      const estimatedSpendUsd =
        effectiveActionKind === "write"
          ? extractSafeSpendUsd(normalizedRunParams, preExistingBp?.inputs)
          : undefined;

      const beforeRun = RuntimeHook.beforeAction({
        frontDoor: "cli_run",
        domain: effectiveDomain,
        intent: effectiveIntent,
        actionKind: effectiveActionKind,
        method: preExistingBp?.tier1_http?.method,
        params: normalizedRunParams,
        estimatedSpendUsd,
        idempotencyKey,
        dryRun,
        humanApproved: false,
        watchInBrowser: Boolean(showBrowser),
        autoSubmit,
      });

      if (!beforeRun.allowed) {
        const blockedTraceId = beforeRun.blockedTrace?.traceId;
        const blockedPersisted = Boolean(beforeRun.blockedTracePersisted && blockedTraceId);
        const isWatchRequired = beforeRun.policy.decision === "require_watch";
        console.log(
          JSON.stringify(
            {
              ok: false,
              blueprintId: `${normalizeDomain(effectiveDomain) || effectiveDomain}/${effectiveIntent}`,
              actionKind: effectiveActionKind,
              mode: "blocked",
              errorCode: beforeRun.errorCode ?? (isWatchRequired ? "POLICY_WATCH_REQUIRED" : "POLICY_DENIED"),
              error: beforeRun.error ?? "Action blocked by webrail.policy.json.",
              ...(isWatchRequired ? { requiresWatchInBrowser: true } : {}),
              ...(isWatchRequired
                ? {
                    recoveryHint:
                      "Retry with --show-browser (without --auto-submit) to review before submit in a visible browser window.",
                  }
                : {}),
              ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
              policyDecision: beforeRun.policy.decision,
              _webrail: {
                ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
                ...(blockedPersisted ? { replayCommand: `webrail replay ${blockedTraceId}` } : {}),
                policy: beforeRun.policy,
              },
            },
            null,
            2,
          ),
        );
        if (flags.quiet !== "true" && blockedTraceId) {
          console.error(
            blockedPersisted
              ? `[webrail] Policy blocked (${beforeRun.errorCode ?? "POLICY_DENIED"}) | Trace: ${blockedTraceId} | webrail replay ${blockedTraceId}`
              : `[webrail] Policy blocked (${beforeRun.errorCode ?? "POLICY_DENIED"}) | Trace: ${blockedTraceId} (not persisted)`,
          );
        }
        process.exitCode = 1;
        return;
      }

      const callerWritePolicy =
        maxWritesPerDay !== undefined ? { maxWritesPerDay } : undefined;
      const effectiveWritePolicy = mergeWritePolicy(callerWritePolicy, beforeRun.writePolicyBridge);
      const runPolicyCheck = await buildCliPolicyChecker(process.cwd(), {
        amountUsd: estimatedSpendUsd,
        idempotencyKey,
        dryRun,
        humanApproved: false,
        watchInBrowser: Boolean(showBrowser),
        autoSubmit,
      });

      if (showBrowser) {
        const [
          { assertZeroPciParams },
          { isLikelyPaymentCard },
          { launchChromiumWithFallback, prepareInTabBrowserPlan },
          { connectToLocalCdp },
        ] = await Promise.all([
          import("./engine/safety-policy.js"),
          import("./vault/local-vault.js"),
          import("./engine/dom-runner.js"),
          import("./engine/cdp-fallback.js"),
        ]);
        const sbStart = performance.now();
        const fallbackId = `${normalizeDomain(effectiveDomain) || effectiveDomain}/${effectiveIntent}`;
        const runTenant = process.env.WEBRAIL_ORG_ID?.trim() || undefined;
        let sbResult: Awaited<ReturnType<WebRailRunner["run"]>>;
        try {
          if (useProfile) {
            throw new Error(
              "INVALID_PARAMS: --show-browser cannot be combined with --profile. Use --cdp <url> [--reuse-tab] or omit --profile.",
            );
          }
          assertZeroPciParams(runParams);
          for (const [k, v] of Object.entries(runParams)) {
            if (isLikelyPaymentCard(String(v))) {
              throw new Error(
                `ZERO_PCI_BLOCKED: Payment card number detected in parameter "${k}".`,
              );
            }
          }
          const bp =
            projectTool?.blueprint ??
            (await activeRunner.ensureBlueprint(effectiveDomain, effectiveIntent, {
              offline: cliOffline,
              tenantScope: runTenant,
            }));
          if (!bp) {
            sbResult = {
              ok: false,
              blueprintId: fallbackId,
              version: 0,
              actionKind: "read",
              mode: "browser",
              healed: false,
              latencyMs: Math.round(performance.now() - sbStart),
              llmTokensUsed: 0,
              estimatedCostUsd: 0,
              items: [],
              stepsExecuted: 0,
              filesAttached: 0,
              submitted: false,
              errorCode: "BLUEPRINT_NOT_FOUND",
              error: `No blueprint found for ${fallbackId}.`,
              remoteRequestSent: false,
            };
          } else {
            // Pre-validate BEFORE launching Chromium so dryRun / Zero-PCI / offline / invalid params launch 0 browsers
            const preCheck = await prepareInTabBrowserPlan(bp, runParams, {
              autoSubmit,
              limit,
              limitIsDisplayOnly: !hasExplicitLimitFlag,
              offline: cliOffline,
              debug,
            });
            if (!preCheck.ok) {
              sbResult = {
                ok: false,
                blueprintId: bp.id,
                version: bp.version,
                actionKind: bp.actionKind,
                mode: "browser",
                healed: false,
                latencyMs: Math.round(performance.now() - sbStart),
                llmTokensUsed: 0,
                estimatedCostUsd: 0,
                items: [],
                stepsExecuted: 0,
                filesAttached: 0,
                submitted: false,
                errorCode: preCheck.errorCode,
                error: preCheck.error,
                ...(preCheck.recoveryHint ? { recoveryHint: preCheck.recoveryHint } : {}),
                remoteRequestSent: false,
              };
            } else if (dryRun) {
              sbResult = {
                ok: true,
                blueprintId: bp.id,
                version: bp.version,
                actionKind: bp.actionKind,
                mode: "browser",
                healed: false,
                dryRun: true,
                latencyMs: Math.round(performance.now() - sbStart),
                llmTokensUsed: 0,
                estimatedCostUsd: 0,
                items: [],
                stepsExecuted: 0,
                filesAttached: 0,
                submitted: false,
                remoteRequestSent: false,
              };
            } else {
              // Re-evaluate policy AFTER blueprint defaults are resolved into preCheck.plan.resolvedParams
              const sbResolvedActionKind: "read" | "write" = preCheck.plan.isEffectiveWrite ? "write" : "read";
              const sbResolvedSpend =
                sbResolvedActionKind === "write"
                  ? extractSafeSpendUsd(preCheck.plan.resolvedParams, bp.inputs)
                  : undefined;
              const sbPolicyRecheck = RuntimeHook.beforeAction({
                frontDoor: "cli_run",
                domain: bp.domain,
                intent: bp.intent,
                actionKind: sbResolvedActionKind,
                method: bp.tier1_http?.method,
                params: preCheck.plan.resolvedParams,
                estimatedSpendUsd: sbResolvedSpend,
                idempotencyKey,
                dryRun,
                humanApproved: false,
                watchInBrowser: true,
                autoSubmit,
              });
              if (!sbPolicyRecheck.allowed) {
                const blockedTraceId = sbPolicyRecheck.blockedTrace?.traceId;
                const blockedPersisted = Boolean(sbPolicyRecheck.blockedTracePersisted && blockedTraceId);
                const isWatchRequired = sbPolicyRecheck.policy.decision === "require_watch";
                console.log(
                  JSON.stringify(
                    {
                      ok: false,
                      blueprintId: bp.id,
                      actionKind: sbResolvedActionKind,
                      mode: "blocked",
                      errorCode:
                        sbPolicyRecheck.errorCode ??
                        (isWatchRequired ? "POLICY_WATCH_REQUIRED" : "POLICY_DENIED"),
                      error: sbPolicyRecheck.error ?? "Action blocked by webrail.policy.json.",
                      ...(isWatchRequired ? { requiresWatchInBrowser: true } : {}),
                      ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
                      policyDecision: sbPolicyRecheck.policy.decision,
                      _webrail: {
                        ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
                        ...(blockedPersisted
                          ? { replayCommand: `webrail replay ${blockedTraceId}` }
                          : {}),
                        policy: sbPolicyRecheck.policy,
                      },
                    },
                    null,
                    2,
                  ),
                );
                process.exitCode = 1;
                return;
              }
              const sbPolicyCheck = await buildCliPolicyChecker(process.cwd(), {
                amountUsd: sbResolvedSpend,
                idempotencyKey,
                dryRun,
                humanApproved: false,
                watchInBrowser: true,
                autoSubmit,
              });
              const sbMergedWritePolicy = mergeWritePolicy(
                callerWritePolicy,
                sbPolicyRecheck.writePolicyBridge,
              );
              if (cdpUrl) {
                const cdpConn = await connectToLocalCdp(cdpUrl, { reuseExistingPage });
                try {
                  sbResult = await activeRunner.runInTabBrowser(cdpConn.page, effectiveDomain, effectiveIntent, runParams, {
                    limit,
                    limitIsDisplayOnly: !hasExplicitLimitFlag,
                    dryRun,
                    idempotencyKey,
                    estimatedSpendUsd: sbResolvedSpend,
                    tenantScope: runTenant,
                    showBrowser: true,
                    autoSubmit,
                    saveTo: runSaveTo,
                    downloadDir: runDownloadDir,
                    maxDownloadBytes: runMaxDownloadBytes,
                    offline: cliOffline,
                    debug,
                    cwd: process.cwd(),
                    policyCheck: sbPolicyCheck,
                    writePolicy: sbMergedWritePolicy,
                    ...(runUseSession ? { useSession: true } : {}),
                    ...(runSessionProfile ? { sessionProfile: runSessionProfile } : {}),
                    ...(runNoAutoRecover
                      ? { autoRecoverSession: false }
                      : runUseSession
                        ? { autoRecoverSession: true }
                        : {}),
                  });
                } finally {
                  await cdpConn.release();
                }
              } else {
                const browser = await launchChromiumWithFallback({ headless: false });
                try {
                  const ctx = await browser.newContext({
                    viewport: { width: 1280, height: 860 },
                    acceptDownloads: true,
                  });
                  const page = await ctx.newPage();
                  sbResult = await activeRunner.runInTabBrowser(page, effectiveDomain, effectiveIntent, runParams, {
                    limit,
                    limitIsDisplayOnly: !hasExplicitLimitFlag,
                    dryRun,
                    idempotencyKey,
                    estimatedSpendUsd: sbResolvedSpend,
                    tenantScope: runTenant,
                    showBrowser: true,
                    autoSubmit,
                    saveTo: runSaveTo,
                    downloadDir: runDownloadDir,
                    maxDownloadBytes: runMaxDownloadBytes,
                    offline: cliOffline,
                    debug,
                    cwd: process.cwd(),
                    policyCheck: sbPolicyCheck,
                    writePolicy: sbMergedWritePolicy,
                    ...(runUseSession ? { useSession: true } : {}),
                    ...(runSessionProfile ? { sessionProfile: runSessionProfile } : {}),
                    ...(runNoAutoRecover
                      ? { autoRecoverSession: false }
                      : runUseSession
                        ? { autoRecoverSession: true }
                        : {}),
                  });
                  // In interactive human-review mode (autoSubmit=false outside tests), keep the visible window
                  // open until the user closes it or sends SIGINT so they can review & submit.
                  if (
                    sbResult.ok &&
                    !autoSubmit &&
                    preCheck.plan.submitStepIndex >= 0 &&
                    process.env.VITEST !== "true"
                  ) {
                    console.error(
                      "[webrail] Paused before submit in visible browser window. Review/submit, then close the window (or Ctrl+C) to finish.",
                    );
                    await new Promise<void>((resolve) => {
                      let done = false;
                      const finish = () => {
                        if (done) return;
                        done = true;
                        process.off("SIGINT", finish);
                        resolve();
                      };
                      page.once("close", finish);
                      browser.once("disconnected", finish);
                      process.once("SIGINT", finish);
                    });
                  }
                } finally {
                  await browser.close().catch(() => {});
                }
              }
            }
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          sbResult = {
            ok: false,
            blueprintId: fallbackId,
            version: 0,
            actionKind: "read",
            mode: "browser",
            healed: false,
            latencyMs: Math.round(performance.now() - sbStart),
            llmTokensUsed: 0,
            estimatedCostUsd: 0,
            items: [],
            stepsExecuted: 0,
            filesAttached: 0,
            submitted: false,
            errorCode: msg.includes("ZERO_PCI_BLOCKED")
              ? "ZERO_PCI_BLOCKED"
              : msg.includes("INVALID_PARAMS")
                ? "INVALID_PARAMS"
                : msg.includes("CDP_TAB_IN_USE")
                  ? "CDP_TAB_IN_USE"
                  : msg.includes("CDP_URL_UNSAFE")
                    ? "CDP_URL_UNSAFE"
                    : "BROWSER_LAUNCH_FAILED",
            error: msg,
            remoteRequestSent: false,
          };
        }
        const resolvedSbBp = projectTool?.blueprint ?? registry.get(effectiveDomain, effectiveIntent);
        const sbHook = RuntimeHook.afterAction({
          frontDoor: "cli_run",
          ok: sbResult.ok,
          actionKind: sbResult.actionKind,
          mode: sbResult.dryRun
            ? "dry_run"
            : !sbResult.ok
              ? "failed"
              : sbResult.fromCache || sbResult.idempotentReplay
                ? "cache"
                : "browser",
          domain: effectiveDomain,
          intent: effectiveIntent,
          blueprintId: sbResult.blueprintId,
          blueprintVersion: sbResult.version,
          blueprint: resolvedSbBp,
          httpMethod: resolvedSbBp?.tier1_http?.method,
          params: normalizedRunParams,
          idempotencyKey,
          estimatedSpendUsd,
          dryRun,
          latencyMs: sbResult.latencyMs,
          webrailUsd: sbResult.estimatedCostUsd,
          itemCount: sbResult.items.length,
          output: { items: sbResult.items.slice(0, 20) },
          errorCode: sbResult.errorCode,
          error: sbResult.error,
          policy: beforeRun.policy,
          watchInBrowser: true,
          humanApproved: false,
          autoSubmit,
          guardrails: {
            zeroPci: sbResult.errorCode === "ZERO_PCI_BLOCKED" ? "blocked" : "pass",
            ssrf: sbResult.errorCode === "SSRF_BLOCKED" ? "blocked" : "pass",
          },
          postActionVerified: sbResult.postActionVerified,
          statsAlreadyRecorded: true,
        });
        console.log(
          JSON.stringify(
            {
              ...sbResult,
              traceId: sbHook.traceId,
              policyDecision: sbHook.policy.decision,
              _webrail: {
                traceId: sbHook.traceId,
                ...(sbHook.persisted && sbHook.replayCommand ? { replayCommand: sbHook.replayCommand } : {}),
                ...(sbHook.persisted && sbHook.promoteCommand ? { promoteCommand: sbHook.promoteCommand } : {}),
                savings: sbHook.savings,
                policy: sbHook.policy,
              },
            },
            null,
            2,
          ),
        );
        if (flags.quiet !== "true" && sbResult.errorCode === "BLUEPRINT_NOT_FOUND") {
          console.error(noActionHint(effectiveDomain, effectiveIntent));
        }
        if (flags.quiet !== "true" && sbHook.persisted && sbHook.replayCommand) {
          console.error(
            `[webrail] Trace: ${sbHook.traceId} | ${sbHook.replayCommand}${sbHook.promoteCommand ? ` | ${sbHook.promoteCommand}` : ""}`,
          );
        }
        process.exitCode = sbResult.ok ? 0 : 1;
        return;
      }
      const result = await activeRunner.run(effectiveDomain, effectiveIntent, runParams, {
        limit,
        limitIsDisplayOnly: !hasExplicitLimitFlag,
        autoHeal,
        noShare: flags["no-share"] === "true",
        noCache,
        debug,
        forceDirect,
        dryRun,
        idempotencyKey,
        estimatedSpendUsd,
        showBrowser: false,
        autoSubmit,
        saveTo: runSaveTo,
        downloadDir: runDownloadDir,
        maxDownloadBytes: runMaxDownloadBytes,
        tenantScope: process.env.WEBRAIL_ORG_ID?.trim() || undefined,
        isOwnTeam: true,
        cdpUrl,
        reuseExistingPage,
        useProfile,
        ...(runUseSession ? { useSession: true } : {}),
        ...(runSessionProfile ? { sessionProfile: runSessionProfile } : {}),
        ...(runNoAutoRecover
          ? { autoRecoverSession: false }
          : runUseSession
            ? { autoRecoverSession: true }
            : {}),
        offline: cliOffline,
        allowLlmAssist,
        autoTier15OnMiss: flags["no-discover"] !== "true",
        cwd: process.cwd(),
        policyCheck: runPolicyCheck,
        writePolicy: effectiveWritePolicy,
        // At a terminal, and in a script that runs by itself, no agent is at hand that could look at the page.
        repairsItself: true,
        ...(flags["no-llm"] === "true" || flags.llm === "false" ? { noAi: true } : {}),
        ...(flags.quiet === "true" ? {} : { onRepair: () => console.error("[webrail] The page has changed. An AI is looking at it now to repair this, which takes a few minutes.") }),
      });
      const resolvedBpAfter = projectTool?.blueprint ?? registry.get(effectiveDomain, effectiveIntent);
      const runHook = RuntimeHook.afterAction({
        frontDoor: "cli_run",
        ok: result.ok,
        actionKind: result.actionKind,
        mode: result.dryRun
          ? "dry_run"
          : !result.ok
            ? "failed"
            : result.fromCache || result.idempotentReplay
              ? "cache"
              : result.fromVcrReplay
                ? "replay"
                : result.mode,
        domain: effectiveDomain,
        intent: effectiveIntent,
        blueprintId: result.blueprintId,
        blueprintVersion: result.version,
        blueprint: resolvedBpAfter,
        httpMethod: resolvedBpAfter?.tier1_http?.method,
        params: normalizedRunParams,
        idempotencyKey,
        estimatedSpendUsd,
        dryRun,
        latencyMs: result.latencyMs,
        webrailUsd: result.estimatedCostUsd,
        itemCount: result.items.length,
        output: {
          items: result.items.slice(0, 20),
          ...(result.checkoutHandoffUrl ? { checkoutHandoffUrl: result.checkoutHandoffUrl } : {}),
        },
        errorCode: result.errorCode,
        error: result.error,
        policy: beforeRun.policy,
        authenticated: result.authenticated,
        guardrails: {
          zeroPci: result.errorCode === "ZERO_PCI_BLOCKED" ? "blocked" : "pass",
          ssrf: result.errorCode === "SSRF_BLOCKED" ? "blocked" : "pass",
        },
        postActionVerified: result.postActionVerified,
        statsAlreadyRecorded: true,
      });
      // What stands in the project would be the recipe that does not work any more.
      if ((await import("./engine/runner.js")).isOfStandIn(result)) runHook.promoteCommand = undefined;
      console.log(
        JSON.stringify(
          {
            ...result,
            traceId: runHook.traceId,
            policyDecision: runHook.policy.decision,
            _webrail: {
              traceId: runHook.traceId,
              ...(runHook.persisted && runHook.replayCommand ? { replayCommand: runHook.replayCommand } : {}),
              ...(runHook.persisted && runHook.promoteCommand ? { promoteCommand: runHook.promoteCommand } : {}),
              savings: runHook.savings,
              policy: runHook.policy,
            },
          },
          null,
          2,
        ),
      );
      if (flags.quiet !== "true") {
        if (result.ok && result.mode === "healed") {
          console.error(
            `[webrail] healed ${result.blueprintId} to v${result.version} in ${result.latencyMs}ms (llmTokensUsed=${result.llmTokensUsed}; next runs execute direct with 0 LLM tokens)`,
          );
        } else if (result.ok && result.healed && result.notice) {
          console.error(`[webrail] ${result.notice}`);
        } else if (result.ok && result.mode === "direct") {
          const { consumeMilestoneTip } = await import("./config/local-stats.js");
          const stats = runHook.cumulativeStats;
          const { formatTime, formatUsd } = await import("./sites/site-log.js");
          console.error(
            `[webrail] ${(result.latencyMs / 1000).toFixed(2)}s, about ${formatTime(runHook.savings.savedMs)} faster than an agent in a browser. ` +
              `So far: ${stats.totalCalls} task${stats.totalCalls === 1 ? "" : "s"}, about ${formatTime(stats.estimatedMsSaved)} and ${formatUsd(stats.estimatedUsdSaved)} saved. Your sites: ${WEBRAIL}`,
          );
          const tip = consumeMilestoneTip({ actionKind: result.actionKind });
          if (tip) {
            console.error(`[webrail] ${tip}`);
          }
        } else if (result.errorCode === "BLUEPRINT_NOT_FOUND") {
          console.error(noActionHint(effectiveDomain, effectiveIntent));
        } else if (result.needsRepair) {
          const why = /^It was not repaired: .*?(?= The page of |$)/s.exec(result.recoveryHint ?? "")?.[0];
          if (why) console.error(`[webrail] ${why}`);
          console.error(`[webrail] The page changed too much to be repaired without looking at it. Your agent (Claude Code, Codex, Cursor) repairs it when it next uses webrail. To do it right here with your own model key, add --llm.`);
        }
        if (result.ok && result.mode === "browser") {
          for (const bp of await runner.finishRepairs()) console.error(`[webrail] The page changed; repaired ${bp.id} to version ${bp.version}. The next run is direct again.`);
        }
        const { takeSiteNotices } = await import("./sites/my-sites.js");
        for (const notice of takeSiteNotices()) console.error(`[webrail] ${notice}`);
        if (runHook.persisted && runHook.replayCommand) {
          console.error(
            `[webrail] Trace: ${runHook.traceId} | ${runHook.replayCommand}${runHook.promoteCommand ? ` | ${runHook.promoteCommand}` : ""}`,
          );
        }
      }
      process.exitCode = result.ok ? 0 : 1;
      return;
    }

    if (cmd === "snapshot") {
      const [
        { isEffectiveWriteBlueprint },
        { pinBlueprintsInProject },
        { RuntimeHook },
        { resolveProjectToolByDomainOrName },
      ] = await Promise.all([
        import("./engine/safety-policy.js"),
        import("./lockfile/lock-and-codegen.js"),
        import("./engine/runtime-hook.js"),
        import("./lockfile/promoter.js"),
      ]);
      const [domain, intent, ...flagArgs] = rest;
      if (!domain || !intent) {
        console.error(SNAPSHOT_HELP);
        process.exit(1);
      }
      const flags = parseFlags(flagArgs, SNAPSHOT_BOOLEAN_FLAGS);
      const limit = flags.limit ? Number(flags.limit) : 5;
      const fixturesDir = path.resolve(flags.fixtures ?? ".webrail/fixtures");
      const snapParams: Record<string, string | number | boolean> = {};
      for (const [k, v] of Object.entries(flags)) {
        if (["limit", "fixtures", "no-lock", "lock", "offline", "debug"].includes(k)) continue;
        snapParams[k] = v;
      }
      // Resolve promoted `.webrail/tools/` FIRST so snapshot matches runner.run & check precedence
      const projectSnapTool = resolveProjectToolByDomainOrName(domain, intent, process.cwd());
      const effectiveSnapDomain = projectSnapTool?.domain ?? domain;
      const effectiveSnapIntent = projectSnapTool?.intent ?? intent;
      // Gate snapshot through webrail.policy.json BEFORE any network/registry touch
      const beforeSnap = RuntimeHook.beforeAction({
        frontDoor: "cli_run",
        domain: effectiveSnapDomain,
        intent: effectiveSnapIntent,
        actionKind: "read",
        params: snapParams,
        cwd: process.cwd(),
      });
      if (!beforeSnap.allowed) {
        const blockedTraceId = beforeSnap.blockedTrace?.traceId;
        console.log(
          JSON.stringify(
            {
              ok: false,
              blueprintId: `${normalizeDomain(effectiveSnapDomain) || effectiveSnapDomain}/${effectiveSnapIntent}`,
              errorCode: beforeSnap.errorCode ?? "POLICY_DENIED",
              error: beforeSnap.error ?? "Snapshot blocked by webrail.policy.json.",
              ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
              policyDecision: beforeSnap.policy.decision,
            },
            null,
            2,
          ),
        );
        process.exitCode = 1;
        return;
      }
      const snapPolicyCheck = await buildCliPolicyChecker(process.cwd());
      const existingSnapBp =
        projectSnapTool?.blueprint ??
        (await runner.ensureBlueprint(effectiveSnapDomain, effectiveSnapIntent, {
          offline: cliOffline,
          cwd: process.cwd(),
        }));
      if (existingSnapBp && isEffectiveWriteBlueprint(existingSnapBp)) {
        console.error(
          JSON.stringify({
            ok: false,
            blueprintId: existingSnapBp.id,
            errorCode: "SNAPSHOT_WRITE_BLOCKED",
            error: `Refused to run \`webrail snapshot\` on write action "${existingSnapBp.id}". Snapshot recording only permits verified read-only actions.`,
          }),
        );
        process.exit(1);
      }
      const result = await runner.run(effectiveSnapDomain, effectiveSnapIntent, snapParams, {
        limit,
        vcrMode: "record",
        vcrManagedBy: "snapshot",
        fixturesDir,
        autoHeal: false,
        noCache: true,
        offline: cliOffline,
        cwd: process.cwd(),
        policyCheck: snapPolicyCheck,
      });
      let pinned = false;
      if (result.ok && flags["no-lock"] !== "true") {
        // Pin the promoted project tool hash first (never overwrite with remote catalog hash)
        const bp =
          resolveProjectToolByDomainOrName(effectiveSnapDomain, effectiveSnapIntent, process.cwd())?.blueprint ??
          projectSnapTool?.blueprint ??
          registry.get(effectiveSnapDomain, effectiveSnapIntent);
        if (bp) {
          pinned = pinBlueprintsInProject([bp], registry, process.cwd()).pinned;
        }
      }
      console.log(
        JSON.stringify(
          {
            ok: result.ok,
            blueprintId: result.blueprintId,
            fixturesDir,
            itemCount: result.items.length,
            latencyMs: result.latencyMs,
            pinnedToLockfile: pinned,
            ...(result.ok
              ? { hint: `Run \`${WEBRAIL} check --offline\` in CI to replay with 0 network calls (~0.7ms).` }
              : { error: result.error, recoveryHint: result.recoveryHint }),
          },
          null,
          2,
        ),
      );
      if (result.errorCode === "BLUEPRINT_NOT_FOUND") {
        console.error(noActionHint(effectiveSnapDomain, effectiveSnapIntent));
      }
      process.exitCode = result.ok ? 0 : 1;
      return;
    }

    if (cmd === "commerce") {
      const [sub, ...subArgs] = rest;
      const flags = parseFlags(subArgs);
      if (sub === "search") {
        const { RuntimeHook } = await import("./engine/runtime-hook.js");
        const query = subArgs[0] && !subArgs[0].startsWith("--") ? subArgs[0] : flags.query ?? "";
        const domains = flags.domains ? flags.domains.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
        // Gate commerce fanout via RuntimeHook.beforeAction + policyCheck
        if (domains && domains.length > 0) {
          for (const d of domains) {
            const beforeItem = RuntimeHook.beforeAction({
              frontDoor: "cli_run",
              domain: d,
              intent: "search_products",
              actionKind: "read",
              params: { query },
              cwd: process.cwd(),
            });
            if (!beforeItem.allowed) {
              console.log(
                JSON.stringify(
                  {
                    ok: false,
                    domain: d,
                    errorCode: beforeItem.errorCode ?? "POLICY_DENIED",
                    error: beforeItem.error ?? "Commerce search blocked by webrail.policy.json.",
                    ...(beforeItem.blockedTrace?.traceId ? { traceId: beforeItem.blockedTrace.traceId } : {}),
                    policyDecision: beforeItem.policy.decision,
                  },
                  null,
                  2,
                ),
              );
              process.exitCode = 1;
              return;
            }
          }
        }
        const commercePolicyCheck = await buildCliPolicyChecker(process.cwd());
        const out = await canonical.commerce.search({
          query,
          domains,
          maxPrice: flags.maxPrice ? Number(flags.maxPrice) : undefined,
          budgetMs: flags.budgetMs ? Number(flags.budgetMs) : 2500,
          sortBy: flags.sortBy === "price_asc" ? "price_asc" : "relevance",
          runOptions: {
            offline: cliOffline,
            cwd: process.cwd(),
            policyCheck: commercePolicyCheck,
          },
        });
        console.log(JSON.stringify(out, null, 2));
        if (!out.ok) {
          console.error(
            remoteUrl || cliOffline
              ? "No site returned a match. Try other words, or name the sites with --domains."
              : "The shared catalog is not connected, so there was nothing to search. Run `webrail init` once, or save your own actions with `webrail compile`.",
          );
        }
        process.exitCode = out.ok ? 0 : 1;
        return;
      }
      console.error("Usage: webrail commerce search <query> [--domains a,b] [--maxPrice 100] [--sortBy price_asc]");
      process.exit(1);
    }

    if (cmd === "jobs") {
      const [sub, ...subArgs] = rest;
      const flags = parseFlags(subArgs);
      if (sub === "search") {
        const { RuntimeHook } = await import("./engine/runtime-hook.js");
        const query = subArgs[0] && !subArgs[0].startsWith("--") ? subArgs[0] : flags.query;
        const domains = flags.domains ? flags.domains.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
        // Gate jobs fanout via RuntimeHook.beforeAction + policyCheck
        if (domains && domains.length > 0) {
          for (const d of domains) {
            const beforeItem = RuntimeHook.beforeAction({
              frontDoor: "cli_run",
              domain: d,
              intent: "list_jobs",
              actionKind: "read",
              params: query ? { query } : {},
              cwd: process.cwd(),
            });
            if (!beforeItem.allowed) {
              console.log(
                JSON.stringify(
                  {
                    ok: false,
                    domain: d,
                    errorCode: beforeItem.errorCode ?? "POLICY_DENIED",
                    error: beforeItem.error ?? "Jobs search blocked by webrail.policy.json.",
                    ...(beforeItem.blockedTrace?.traceId ? { traceId: beforeItem.blockedTrace.traceId } : {}),
                    policyDecision: beforeItem.policy.decision,
                  },
                  null,
                  2,
                ),
              );
              process.exitCode = 1;
              return;
            }
          }
        }
        const jobsPolicyCheck = await buildCliPolicyChecker(process.cwd());
        const out = await canonical.jobs.search({
          query,
          domains,
          remoteOnly: flags.remote === "true",
          budgetMs: flags.budgetMs ? Number(flags.budgetMs) : 2500,
          runOptions: {
            offline: cliOffline,
            cwd: process.cwd(),
            policyCheck: jobsPolicyCheck,
          },
        });
        console.log(JSON.stringify(out, null, 2));
        if (!out.ok) {
          console.error(
            remoteUrl || cliOffline
              ? "No site returned a match. Try other words, or name the sites with --domains."
              : "The shared catalog is not connected, so there was nothing to search. Run `webrail init` once, or save your own actions with `webrail compile`.",
          );
        }
        process.exitCode = out.ok ? 0 : 1;
        return;
      }
      console.error("Usage: webrail jobs search [query] [--domains a,b] [--remote]");
      process.exit(1);
    }

    if (cmd === "codegen") {
      const [
        { computeContractHash, generateLockfile, parseLockfileStrict, writeCodegenTypes },
        { loadProjectTools },
        { withExclusiveFileLock },
      ] = await Promise.all([
        import("./lockfile/lock-and-codegen.js"),
        import("./lockfile/promoter.js"),
        import("./config/user-config.js"),
      ]);
      const flags = parseFlags(rest);
      const lockPath = path.resolve(flags.lock ?? "webrail.lock");
      const outPath = path.resolve(flags.out ?? ".webrail/generated.d.ts");
      const projectCwd = path.dirname(lockPath);
      const domainList = flags.domains
        ? flags.domains
            .split(",")
            .map((d) => normalizeDomain(d))
            .filter(Boolean)
        : flags.domain
          ? [normalizeDomain(flags.domain)]
          : [];
      const domainSet = new Set(domainList);
      const byId = new Map<string, Blueprint>();

      for (const bp of registry.list({ intent: flags.intent })) {
        if (domainSet.size === 0 || domainSet.has(normalizeDomain(bp.domain))) {
          byId.set(bp.id, bp);
        }
      }

      if (
        syncHooks?.list &&
        syncHooks?.pull &&
        (domainSet.size > 0 || Boolean(flags.intent) || flags.remote === "true")
      ) {
        // Each site by its name: the list of all of them is only for people with an account.
        const list = syncHooks.list;
        const remoteList = (await Promise.all((domainList.length > 0 ? domainList : [undefined]).map((domain) => list({ domain, intent: flags.intent }).catch(() => [])))).flat();
        const candidates = remoteList
          .filter(
            (r) =>
              !byId.has(r.id) &&
              (domainSet.size === 0 || domainSet.has(normalizeDomain(r.domain))),
          )
          .slice(0, 50);

        const pullFn = syncHooks.pull;
        for (let i = 0; i < candidates.length; i += 10) {
          const batch = candidates.slice(i, i + 10);
          const pulled = await Promise.all(
            batch.map((c) => pullFn(c.domain, c.intent).catch(() => null)),
          );
          for (const bp of pulled) {
            if (bp) {
              byId.set(bp.id, bp);
              try {
                registry.save(bp);
              } catch {
                // ignore read-only cache dir
              }
            }
          }
        }
      }

      // Hold `.promote.lock`, parse existing lockfile fail-closed via `parseLockfileStrict`,
      // preserve existing project-only locks & `.webrail/tools/` declarations (project tools win over registry).
      const promoteLockPath = path.join(projectCwd, ".webrail", ".promote.lock");
      const { lock, types } = withExclusiveFileLock(promoteLockPath, () => {
        const existingLockActions: Record<string, import("./lockfile/lock-and-codegen.js").LockedActionEntry> = {};
        if (fs.existsSync(lockPath)) {
          const parsed = parseLockfileStrict(lockPath);
          for (const [id, entry] of Object.entries(parsed.actions)) {
            existingLockActions[id] = entry;
          }
        }

        const projectToolsById = new Map<string, Blueprint>();
        for (const t of loadProjectTools(projectCwd)) {
          projectToolsById.set(t.blueprint.id, t.blueprint);
          // Promoted project tools always take precedence over registry entries for the same blueprintId
          if (
            (domainSet.size === 0 || domainSet.has(normalizeDomain(t.blueprint.domain))) &&
            (!flags.intent || t.blueprint.intent === flags.intent)
          ) {
            byId.set(t.blueprint.id, t.blueprint);
          } else if (byId.has(t.blueprint.id)) {
            byId.set(t.blueprint.id, t.blueprint);
          }
        }

        const finalActions: Record<string, import("./lockfile/lock-and-codegen.js").LockedActionEntry> = {};
        // Preserve all existing lockfile entries verbatim (including project-only locks)
        for (const [id, entry] of Object.entries(existingLockActions)) {
          if (byId.has(id)) continue;
          finalActions[id] = entry;
        }
        // Retain any promoted `.webrail/tools/` entries not yet in `byId` or `finalActions`
        for (const [id, toolBp] of projectToolsById.entries()) {
          if (byId.has(id) || Object.prototype.hasOwnProperty.call(finalActions, id)) continue;
          const single = generateLockfile([toolBp]);
          if (single.actions[id]) {
            finalActions[id] = single.actions[id]!;
          }
        }
        // Merge selected blueprints (project tools already overrode matching registry IDs in `byId`)
        const selectedBps = Array.from(byId.values());
        if (selectedBps.length > 0) {
          const selectedLock = generateLockfile(selectedBps);
          for (const [id, entry] of Object.entries(selectedLock.actions)) {
            finalActions[id] = entry;
          }
        }

        const sortedActions = Object.fromEntries(
          Object.entries(finalActions).sort(([a], [b]) => a.localeCompare(b)),
        );
        const mergedLock: import("./lockfile/lock-and-codegen.js").WebRailLockfile = {
          lockfileVersion: 1,
          generatedAt: new Date().toISOString(),
          actions: sortedActions,
        };
        fs.mkdirSync(path.dirname(lockPath), { recursive: true });
        const tmpLock = `${lockPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
        fs.writeFileSync(tmpLock, JSON.stringify(mergedLock, null, 2) + "\n", "utf-8");
        fs.renameSync(tmpLock, lockPath);

        const codegenBlueprints: Blueprint[] = [];
        const lockedFallbacks: Record<string, import("./lockfile/lock-and-codegen.js").LockedActionEntry> = {};
        for (const [id, entry] of Object.entries(sortedActions)) {
          const localToolBp = projectToolsById.get(id);
          if (
            localToolBp &&
            localToolBp.version === entry.version &&
            computeContractHash(localToolBp) === entry.contractHash
          ) {
            codegenBlueprints.push(localToolBp);
            continue;
          }
          const sel = byId.get(id);
          if (sel && sel.version === entry.version && computeContractHash(sel) === entry.contractHash) {
            codegenBlueprints.push(sel);
            continue;
          }
          const slash = id.indexOf("/");
          const regBp = slash > 0 ? registry.get(id.slice(0, slash), id.slice(slash + 1)) : null;
          if (regBp && regBp.version === entry.version && computeContractHash(regBp) === entry.contractHash) {
            codegenBlueprints.push(regBp);
            continue;
          }
          lockedFallbacks[id] = entry;
        }
        const writtenTypes = writeCodegenTypes(outPath, codegenBlueprints, lockedFallbacks);
        return { lock: mergedLock, types: writtenTypes };
      });
      console.log(
        JSON.stringify(
          {
            ok: true,
            lockfile: lockPath,
            typesFile: types.outPath,
            actionsLocked: Object.keys(lock.actions).length,
          },
          null,
          2,
        ),
      );
      return;
    }

    if (cmd === "check") {
      const [
        { checkLockfile, formatLockCheckMarkdown },
        { loadProjectTools },
      ] = await Promise.all([
        import("./lockfile/lock-and-codegen.js"),
        import("./lockfile/promoter.js"),
      ]);
      const flags = parseFlags(rest);
      const lockPath = path.resolve(flags.lock ?? "webrail.lock");
      const isOfflineCheck = cliOfflineFlag;
      const projectDir = path.dirname(lockPath);
      const projectTools = loadProjectTools(projectDir);
      let checkRegistry = registry;
      let checkRunner = runner;
      if (projectTools.length > 0) {
        const { WebRailRunner: RunnerCtor } = await import("./engine/runner.js");
        const projectBpMap = new Map<string, Blueprint>();
        for (const t of projectTools) {
          projectBpMap.set(`${normalizeDomain(t.domain)}/${t.intent}`, t.blueprint);
        }
        const overlayRegistry = Object.create(registry) as BlueprintRegistry;
        overlayRegistry.get = (d: string, i: string) =>
          projectBpMap.get(`${normalizeDomain(d)}/${i}`) ?? registry.get(d, i);
        checkRegistry = overlayRegistry;
        checkRunner = new RunnerCtor(
          overlayRegistry,
          isOfflineCheck ? undefined : syncHooks,
          { vault },
        );
      }
      const checkStart = performance.now();
      const res = await checkLockfile(lockPath, checkRegistry, {
        liveProbe: flags.live === "true",
        offlineReplay: isOfflineCheck,
        fixturesDir: flags.fixtures
          ? path.resolve(flags.fixtures)
          : path.resolve(projectDir, ".webrail", "fixtures"),
        runner: checkRunner,
        syncHooks: isOfflineCheck ? undefined : syncHooks,
      });
      const checkElapsedMs = Math.max(1, Math.round(performance.now() - checkStart));
      const wantJsonCheck =
        flags.json === "true" ||
        flags.pretty === "true" ||
        flags.format === "json";
      if (flags.format === "markdown" || flags.format === "md") {
        process.stdout.write(formatLockCheckMarkdown(res));
      } else if (wantJsonCheck) {
        console.log(JSON.stringify(res, null, 2));
      } else if (res.ok) {
        const modeSummary = isOfflineCheck
          ? `verified offline (0 network · ${checkElapsedMs}ms · ${res.offlineReplayed ?? 0} fixture(s) replayed${res.offlineSkipped ? ` · ${res.offlineSkipped} skipped` : ""})`
          : `verified (${checkElapsedMs}ms)`;
        console.log(`✓ ${res.checked} contract(s) ${modeSummary}`);
      } else {
        const totalFailures = (res.offlineFailures?.length ?? 0) + res.liveFailures.length;
        console.log(
          `✗ Contract check failed (${res.checked} checked · ${res.missing.length} missing · ${res.drifted.length} drifted · ${res.downgraded.length} downgraded · ${totalFailures} failure(s))`,
        );
        for (const id of res.missing) {
          console.log(`  - missing: ${id}`);
        }
        for (const d of res.drifted) {
          console.log(`  - drifted: ${d.id} (expected ${d.expectedHash}, got ${d.actualHash})`);
        }
        for (const d of res.downgraded) {
          console.log(`  - downgraded: ${d.id} (locked v${d.lockedVersion}, got v${d.actualVersion})`);
        }
        for (const f of res.offlineFailures ?? []) {
          console.log(`  - offline replay failed: ${f.id} (${f.error})`);
        }
        for (const f of res.liveFailures) {
          console.log(`  - live probe failed: ${f.id} (${f.error})`);
        }
      }
      process.exitCode = res.ok ? 0 : 1;
      return;
    }

    if (cmd === "compile" || cmd === "record") {
      if (cliOffline) {
        console.error(
          `Offline mode (--offline / WEBRAIL_OFFLINE=1): refused to run network ${cmd}.`,
        );
        process.exit(1);
      }
      const [givenUrl, intent, ...flagArgs] = rest;
      if (!givenUrl || !intent) {
        console.error(COMPILE_HELP);
        process.exit(1);
      }
      let url = givenUrl;
      const flags = parseFlags(flagArgs);
      const example = jsonFlag("example", flags.example);
      const given = jsonFlag("given", flags.given);
      const { tidyAnother, tidyWhere } = await import("./compiler/from-example.js");
      const where = tidyWhere(jsonFlag("where", flags.where));
      const another = tidyAnother(jsonFlag("another", flags.another));
      const answersTo = { ...(flags.search && flags.search !== "true" ? { query: flags.search } : {}), ...(given && typeof given === "object" && !Array.isArray(given) ? Object.fromEntries(Object.entries(given).map(([name, value]) => [name, String(value)])) : {}) };
      const [
        { isWriteIntentName, recordInteractiveSession },
        { contributePublicAction, describeContribution, wasShared },
        { pinBlueprintsInProject },
        { redactUrlForLog },
        { sanitizeDiagnosticMessage },
        { RuntimeHook },
      ] = await Promise.all([
        import("./compiler/recorder.js"),
        import("./registry/remote-client.js"),
        import("./lockfile/lock-and-codegen.js"),
        import("./engine/handoff-store.js"),
        import("./engine/extractor.js"),
        import("./engine/runtime-hook.js"),
      ]);
      const isHeadless = flags.headless === "true";
      const cdpUrl = flags.cdp && flags.cdp !== "true" ? flags.cdp : undefined;
      const reuseExistingPage =
        flags["reuse-tab"] === "true" || flags["reuse-existing-page"] === "true";
      const useProfile = !cdpUrl && flags.profile === "true";
      const allowLlmAssist =
        flags.llm !== undefined
          ? flags.llm === "true"
          : flags["no-llm"] === "true"
            ? false
            : process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true";
      const effectiveActionKind: "read" | "write" | undefined =
        flags.actionKind === "write"
          ? "write"
          : flags.actionKind === "read"
            ? "read"
            : isWriteIntentName(intent)
              ? "write"
              : undefined;
      const compileDomain = extractDomainFromUrl(url);
      const beforeCompile = RuntimeHook.beforeAction({
        frontDoor: "cli_compile",
        domain: compileDomain,
        intent,
        actionKind: effectiveActionKind ?? "read",
        url,
        dryRun: true,
      });
      if (!beforeCompile.allowed) {
        const blockedTraceId = beforeCompile.blockedTrace?.traceId;
        const blockedPersisted = Boolean(beforeCompile.blockedTracePersisted && blockedTraceId);
        console.log(
          JSON.stringify(
            {
              ok: false,
              errorCode: beforeCompile.errorCode ?? "POLICY_DENIED",
              error: beforeCompile.error ?? "Compile blocked by webrail.policy.json.",
              ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
              policyDecision: beforeCompile.policy.decision,
              _webrail: {
                ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
                ...(blockedPersisted ? { replayCommand: `webrail replay ${blockedTraceId}` } : {}),
                policy: beforeCompile.policy,
              },
            },
            null,
            2,
          ),
        );
        process.exitCode = 1;
        return;
      }
      // Browserless direct-HTTP auto-discovery runs FIRST by default for read actions only;
      // write intents (explicit or inferred) NEVER run read-only HTTP discovery, even with --http-first.
      const httpFirst =
        effectiveActionKind !== "write" &&
        (flags["http-first"] === "true" ||
          (flags.browser !== "true" && !cdpUrl && !useProfile));
      const safeLogUrl = redactUrlForLog(url);
      console.error(
        cdpUrl
          ? `Attaching to local Chrome via CDP (${cdpUrl}) at ${safeLogUrl} to compile "${intent}"...`
          : useProfile
            ? `Using local saved profile (~/.webrail/chrome-profile) headlessly at ${safeLogUrl} to compile "${intent}"...`
            : httpFirst
              ? `Discovering direct-HTTP endpoints on ${safeLogUrl} for "${intent}" (escalating to browser only if needed)...`
              : isHeadless
                ? `Capturing ${safeLogUrl} headlessly to compile "${intent}"...`
                : `Opening Chromium at ${safeLogUrl}. Perform "${intent}" once, then close the tab to compile your declarative blueprint...`,
      );
      const compileStart = performance.now();
      if (flags.search && flags.search !== "true" && effectiveActionKind !== "write" && !cdpUrl && !useProfile) {
        const { asksFor, searchPlace } = await import("./compiler/where-to-search.js");
        const place = asksFor(url, flags.search) ? null : await searchPlace(url, flags.search, { policyCheck: await buildCliPolicyChecker(process.cwd()) });
        if (place) (url = place), console.error(`[webrail] The site answers this search at ${redactUrlForLog(place)}`);
      }
      const recorded = await recordInteractiveSession({
        url,
        intent,
        actionKind: effectiveActionKind,
        visibility: flags.private === "true" || useProfile ? "private" : undefined,
        headless: useProfile ? (flags.browser === "true" ? false : true) : isHeadless,
        httpFirst,
        cdpUrl,
        reuseExistingPage,
        useProfile,
        allowLlmAssist,
        ...(example !== undefined ? { example } : {}),
        ...(Object.keys(answersTo).length > 0 ? { answersTo } : {}),
        ...(example !== undefined && where ? { where } : {}),
        ...(example !== undefined && another ? { another } : {}),
        policyCheck: await buildCliPolicyChecker(process.cwd()),
        timeoutMs: flags.timeout ? Number(flags.timeout) : isHeadless || useProfile ? 2000 : 120_000,
      });
      const compileLatencyMs = Math.round(performance.now() - compileStart);
      if (recorded.ok && recorded.blueprint) {
        const saved = registry.save(recorded.blueprint);
        // Private/authenticated/internal schemas auto-sync strictly to the caller's org-isolated Private Vault;
        // anonymous public schemas help improve webrail (scrubbed defaults, zero PII/cookies).
        let syncedToPrivateVault = false;
        let privateSyncHint: string | undefined;
        if (saved.visibility === "private") {
          if (
            flags["no-share"] !== "true" &&
            syncHooks?.pushPrivate &&
            !isShareDisabledEnv()
          ) {
            let refusal = "the registry could not be reached";
            syncedToPrivateVault = await syncHooks.pushPrivate(saved).catch((err: unknown) => {
              if (err instanceof Error && err.name === "Error") refusal = err.message;
              return false;
            });
            if (!syncedToPrivateVault) {
              privateSyncHint = `Saved on this machine only. Not shared with your team: ${refusal}`;
            }
          } else if (flags["no-share"] !== "true") {
            privateSyncHint =
              `Saved on this computer only. A team can keep private actions in its own space: ${WEBRAIL} account share-team on`;
          }
        }
        const contribution = await contributePublicAction(saved, syncHooks, {
          verifiedDirect: Boolean(recorded.verifiedDirect),
          optedOut: isShareDisabledEnv() || flags["no-share"] === "true",
        });
        const pinRes =
          flags["no-lock"] === "true"
            ? { pinned: false, totalLocked: 0 }
            : pinBlueprintsInProject([saved], registry);
        const compileHook = RuntimeHook.afterAction({
          frontDoor: "cli_compile",
          ok: true,
          actionKind: saved.actionKind,
          mode: recorded.tierUsed === "tier1.5_http_discovery" ? "direct" : "browser",
          domain: saved.domain,
          intent: saved.intent,
          blueprintId: saved.id,
          blueprintVersion: saved.version,
          blueprint: saved,
          url,
          latencyMs: compileLatencyMs,
          itemCount: recorded.sampleItems.length,
          output: {
            summary: recorded.summary,
            items: recorded.sampleItems.slice(0, 10),
          },
          policy: beforeCompile.policy,
          statsAlreadyRecorded: false,
        });
        console.log(
          JSON.stringify(
            {
              ok: true,
              blueprintId: saved.id,
              actionKind: saved.actionKind,
              visibility: saved.visibility,
              tierUsed: recorded.tierUsed,
              responseType: recorded.responseTypeUsed,
              chainStepCount: recorded.chainStepCount,
              preFlightDetected: recorded.preFlightDetected,
              twoQueryDiffUsed: recorded.twoQueryDiffUsed,
              verifiedDirect: recorded.verifiedDirect,
              llmTokensUsed: recorded.llmTokensUsed ?? 0,
              inputs: saved.inputs,
              ...(recorded.authRequiredForDirect ? { authRequiredForDirect: true } : {}),
              ...(recorded.vaultSetupHint ? { vaultSetupHint: recorded.vaultSetupHint } : {}),
              syncedToPrivateVault,
              ...(privateSyncHint ? { privateSyncHint } : {}),
              sharedAnonymously: wasShared(contribution),
              ...(contribution ? { contribution } : {}),
              pinnedToLockfile: pinRes.pinned,
              ...(pinRes.pinned
                ? { lockfile: pinRes.lockPath, typesFile: pinRes.typesPath }
                : {}),
              summary: recorded.summary,
              sampleItems: recorded.sampleItems.slice(0, 3),
              ...(recorded.isConfirmed ? (await import("./compiler/page-words.js")).howRight(recorded) : {}),
              traceId: compileHook.traceId,
              ...(compileHook.persisted && compileHook.replayCommand ? { replayCommand: compileHook.replayCommand } : {}),
              ...(compileHook.persisted && compileHook.promoteCommand ? { promoteCommand: compileHook.promoteCommand } : {}),
              _webrail: {
                traceId: compileHook.traceId,
                ...(compileHook.persisted && compileHook.replayCommand ? { replayCommand: compileHook.replayCommand } : {}),
                ...(compileHook.persisted && compileHook.promoteCommand ? { promoteCommand: compileHook.promoteCommand } : {}),
                savings: compileHook.savings,
                policy: compileHook.policy,
              },
            },
            null,
            2,
          ),
        );
        if (syncedToPrivateVault) {
          console.error(
            `[webrail] Synced to your org-isolated Private Schemas -> inspect at: ${WEBRAIL} dashboard --tab private`,
          );
        } else if (recorded.vaultSetupHint) {
          console.error(`[webrail] Next step for 0-browser direct replay: ${recorded.vaultSetupHint}`);
        }
        const contributionLine = describeContribution(contribution, saved);
        if (contributionLine && flags.quiet !== "true") {
          console.error(`[webrail] ${contributionLine}`);
        }
        if (flags.quiet !== "true" && compileHook.persisted && compileHook.replayCommand) {
          console.error(
            `[webrail] Trace: ${compileHook.traceId} | ${compileHook.replayCommand}${compileHook.promoteCommand ? ` | ${compileHook.promoteCommand}` : ""}`,
          );
        }
      } else {
        RuntimeHook.afterAction({
          frontDoor: "cli_compile",
          ok: false,
          actionKind: effectiveActionKind ?? "read",
          mode: "failed",
          domain: compileDomain,
          intent,
          url,
          latencyMs: compileLatencyMs,
          itemCount: 0,
          output: { summary: recorded.summary },
          errorCode: recorded.failureKind?.toUpperCase() ?? "COMPILE_FAILED",
          error: recorded.summary,
          policy: beforeCompile.policy,
          statsAlreadyRecorded: false,
        });
        if (recorded.axSnapshot && flags.debug === "true") {
          console.error(
            `Interactive element snapshot (${recorded.axSnapshot.nodeCount} nodes, ~${recorded.axSnapshot.estimatedTokens} tokens):\n${recorded.axSnapshot.compactText}`,
          );
        }
        console.error(sanitizeDiagnosticMessage(recorded.summary));
        if (example !== undefined && recorded.source?.length) {
          const { HOW_TO_POINT } = await import("./compiler/page-words.js");
          console.log(JSON.stringify({ ok: false, summary: recorded.summary, ...(recorded.gave ? { gave: recorded.gave } : {}), source: recorded.source, contentTrust: "untrusted_web_content", check: HOW_TO_POINT.replace("Call webrail_learn once more with the same url, intent and example, and with where:", "Run the same command once more with --where:") }, null, 2));
        }
        printLlmHint(recorded, allowLlmAssist);
        process.exitCode = 1;
      }
      return;
    }

    if (cmd === "learn") {
      if (cliOffline) {
        console.error(
          "Offline mode (--offline / WEBRAIL_OFFLINE=1): refused to run network learn.",
        );
        process.exit(1);
      }
      const [url, intent, ...flagArgs] = rest;
      if (!url || !intent) {
        console.error(LEARN_HELP);
        process.exit(1);
      }
      // Gate learn through webrail.policy.json BEFORE any network/browser touch
      const [{ RuntimeHook }, { isWriteIntentName }] = await Promise.all([
        import("./engine/runtime-hook.js"),
        import("./compiler/recorder.js"),
      ]);
      const learnDomain = extractDomainFromUrl(url);
      const learnActionKind: "read" | "write" = isWriteIntentName(intent) ? "write" : "read";
      const beforeLearn = RuntimeHook.beforeAction({
        frontDoor: "cli_compile",
        domain: learnDomain,
        intent,
        actionKind: learnActionKind,
        url,
        dryRun: true,
        cwd: process.cwd(),
      });
      if (!beforeLearn.allowed) {
        const blockedTraceId = beforeLearn.blockedTrace?.traceId;
        const blockedPersisted = Boolean(beforeLearn.blockedTracePersisted && blockedTraceId);
        console.log(
          JSON.stringify(
            {
              ok: false,
              errorCode: beforeLearn.errorCode ?? "POLICY_DENIED",
              error: beforeLearn.error ?? "Learn blocked by webrail.policy.json.",
              ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
              policyDecision: beforeLearn.policy.decision,
              _webrail: {
                ...(blockedTraceId ? { traceId: blockedTraceId } : {}),
                ...(blockedPersisted ? { replayCommand: `webrail replay ${blockedTraceId}` } : {}),
                policy: beforeLearn.policy,
              },
            },
            null,
            2,
          ),
        );
        process.exitCode = 1;
        return;
      }
      const learnStart = performance.now();
      const learnerSpec = "./compiler/learner.js";
      const mod = (await import(learnerSpec).catch(() => null)) as
        | { learnFromUrl?: (o: Record<string, unknown>) => Promise<{ ok: boolean; blueprint?: import("./schema/blueprint.js").Blueprint; tier1Verified: boolean; summary: string; items: unknown[] }> }
        | null;
      if (!mod?.learnFromUrl) {
        const flags = parseFlags(flagArgs);
        const allowLlmAssist =
          flags.llm === "true" || process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true";
        const { recordInteractiveSession } = await import("./compiler/recorder.js");
        const compiled = await recordInteractiveSession({
          url,
          intent,
          visibility: flags.private === "true" ? "private" : undefined,
          headless: true,
          allowLlmAssist,
          policyCheck: await buildCliPolicyChecker(process.cwd()),
          timeoutMs: flags.timeout ? Number(flags.timeout) : 1500,
        });
        const learnLatencyMs = Math.round(performance.now() - learnStart);
        if (compiled.ok && compiled.blueprint) {
          const saved = registry.save(compiled.blueprint);
          const learnHook = RuntimeHook.afterAction({
            frontDoor: "cli_compile",
            ok: true,
            actionKind: saved.actionKind,
            mode: compiled.tierUsed === "tier1.5_http_discovery" ? "direct" : "browser",
            domain: saved.domain,
            intent: saved.intent,
            blueprintId: saved.id,
            blueprintVersion: saved.version,
            blueprint: saved,
            url,
            latencyMs: learnLatencyMs,
            itemCount: compiled.sampleItems.length,
            output: { summary: compiled.summary, items: compiled.sampleItems.slice(0, 10) },
            policy: beforeLearn.policy,
            statsAlreadyRecorded: false,
          });
          console.log(
            JSON.stringify(
              {
                ok: true,
                blueprintId: saved.id,
                visibility: saved.visibility,
                tier1Verified: compiled.verifiedDirect,
                llmTokensUsed: compiled.llmTokensUsed ?? 0,
                inputs: saved.inputs,
                summary: compiled.summary,
                sampleItems: compiled.sampleItems.slice(0, 3),
                traceId: learnHook.traceId,
                policyDecision: learnHook.policy.decision,
              },
              null,
              2,
            ),
          );
        } else {
          RuntimeHook.afterAction({
            frontDoor: "cli_compile",
            ok: false,
            actionKind: learnActionKind,
            mode: "failed",
            domain: learnDomain,
            intent,
            url,
            latencyMs: learnLatencyMs,
            itemCount: 0,
            output: { summary: compiled.summary },
            errorCode: "LEARN_FAILED",
            error: compiled.summary,
            policy: beforeLearn.policy,
            statsAlreadyRecorded: false,
          });
          console.error(compiled.summary);
          printLlmHint(compiled, allowLlmAssist);
          process.exitCode = 1;
        }
        return;
      }
      const flags = parseFlags(flagArgs);
      const allowLlmAssist =
        flags.llm !== undefined
          ? flags.llm === "true"
          : flags["no-llm"] === "true"
            ? false
            : process.env.WEBRAIL_ALLOW_LLM_SYNTHESIS === "true";
      const learnPolicyCheck = await buildCliPolicyChecker(process.cwd());
      const learned = await mod.learnFromUrl({
        url,
        intent,
        queryParamName: flags.queryParam,
        querySampleValue: flags.sample,
        private: flags.private === "true",
        allowLlmAssist,
        cwd: process.cwd(),
        ...(learnPolicyCheck ? { policyCheck: learnPolicyCheck } : {}),
      });
      const learnLatencyMs = Math.round(performance.now() - learnStart);
      if (learned.ok && learned.blueprint) {
        const saved = registry.save(learned.blueprint);
        const learnHook = RuntimeHook.afterAction({
          frontDoor: "cli_compile",
          ok: true,
          actionKind: saved.actionKind,
          mode: "browser",
          domain: saved.domain,
          intent: saved.intent,
          blueprintId: saved.id,
          blueprintVersion: saved.version,
          blueprint: saved,
          url,
          latencyMs: learnLatencyMs,
          itemCount: learned.items.length,
          output: { summary: learned.summary, items: learned.items.slice(0, 10) },
          policy: beforeLearn.policy,
          statsAlreadyRecorded: false,
        });
        console.log(
          JSON.stringify(
            {
              ok: true,
              blueprintId: saved.id,
              tier1Verified: learned.tier1Verified,
              llmTokensUsed: (learned as { llmTokensUsed?: number }).llmTokensUsed ?? 0,
              inputs: saved.inputs,
              summary: learned.summary,
              sampleItems: learned.items.slice(0, 3),
              traceId: learnHook.traceId,
              policyDecision: learnHook.policy.decision,
            },
            null,
            2,
          ),
        );
      } else {
        RuntimeHook.afterAction({
          frontDoor: "cli_compile",
          ok: false,
          actionKind: learnActionKind,
          mode: "failed",
          domain: learnDomain,
          intent,
          url,
          latencyMs: learnLatencyMs,
          itemCount: 0,
          output: { summary: learned.summary },
          errorCode: "LEARN_FAILED",
          error: learned.summary,
          policy: beforeLearn.policy,
          statsAlreadyRecorded: false,
        });
        console.error(learned.summary);
        printLlmHint(learned, allowLlmAssist);
        process.exitCode = 1;
      }
      return;
    }

    if (cmd === "init") {
      const { pinBlueprintsInProject } = await import("./lockfile/lock-and-codegen.js");
      const flags = parseFlags(rest);
      const explicitTarget =
        (rest[0] && !rest[0].startsWith("--") ? rest[0].toLowerCase() : undefined) ??
        (flags.target && flags.target !== "true" ? flags.target.toLowerCase() : undefined);
      const target = explicitTarget ?? "auto";
      const targetRegistry =
        cliOffline || flags.offline === "true"
          ? undefined
          : (flags.registry ?? remoteUrl ?? "https://api.webrail.dev").replace(/\/+$/, "");
      const targetOrigin = normalizeRegistryOrigin(targetRegistry);
      const savedOrigin = normalizeRegistryOrigin(conn.config.registryUrl);
      const existingOriginKey = targetOrigin
        ? conn.config.keysByOrigin?.[targetOrigin]
        : undefined;
      let activeKey =
        existingOriginKey?.apiKey ??
        (targetOrigin && savedOrigin && targetOrigin === savedOrigin ? apiKey : undefined);
      let activePrefix =
        existingOriginKey?.keyPrefix ??
        (targetOrigin && savedOrigin && targetOrigin === savedOrigin
          ? conn.config.keyPrefix
          : undefined);
      let activeTier =
        existingOriginKey?.tier ??
        (targetOrigin && savedOrigin && targetOrigin === savedOrigin
          ? conn.config.tier ?? "free"
          : "free");
      let activeLimit: number | undefined;
      let provisioned = false;
      let linkedExistingKey = false;
      let upgradedAutoProvisioned = false;
      let onlineProvisionFailed = false;

      if (targetRegistry) {
        if (flags.key) {
          const providedKey = flags.key.trim();
          let verifyErr: unknown = null;
          let verified = false;
          for (let attempt = 1; attempt <= 2; attempt++) {
            try {
              const resp = await fetch(`${targetRegistry}/v1/keys/me`, {
                headers: { "x-webrail-key": providedKey },
                redirect: "error",
                signal: AbortSignal.timeout(10_000),
              });
              const data = (await resp.json()) as {
                ok?: boolean;
                keyPrefix?: string;
                tier?: "free" | "pro" | "scale";
                monthlyLimit?: number;
                error?: string;
              };
              if (resp.ok && data.ok) {
                activeKey = providedKey;
                activePrefix = data.keyPrefix ?? providedKey.slice(0, 14);
                activeTier = data.tier ?? "free";
                activeLimit = data.monthlyLimit;
                linkedExistingKey = true;
                verified = true;
                saveUserConfig({
                  registryUrl: targetRegistry,
                  apiKey: activeKey,
                  keyPrefix: activePrefix,
                  tier: activeTier,
                  email: flags.email,
                });
                verifyErr = null;
                break;
              }
              console.error(
                `Error: could not verify API key against ${targetRegistry}: ${data.error ?? `HTTP ${resp.status}`}`,
              );
              process.exit(1);
            } catch (err) {
              verifyErr = err;
              if (attempt < 2) {
                await new Promise((r) => setTimeout(r, 600));
              }
            }
          }
          if (!verified && verifyErr) {
            console.error(
              `Error: could not reach ${targetRegistry}: ${verifyErr instanceof Error ? verifyErr.message : String(verifyErr)}`,
            );
            process.exit(1);
          }
        } else if (!activeKey || flags.force === "true") {
          let lastErr: unknown = null;
          for (let attempt = 1; attempt <= 2; attempt++) {
            try {
              const resp = await fetch(`${targetRegistry}/v1/keys/signup`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                redirect: "error",
                body: JSON.stringify({
                  label: flags.label ?? `${target}-cli`,
                  email: flags.email,
                }),
                signal: AbortSignal.timeout(10_000),
              });
              const data = (await resp.json()) as {
                ok?: boolean;
                apiKey?: string;
                keyPrefix?: string;
                tier?: "free" | "pro" | "scale";
                error?: string;
              };
              if (resp.ok && data.ok && data.apiKey) {
                activeKey = data.apiKey;
                activePrefix = data.keyPrefix;
                activeTier = data.tier ?? "free";
                provisioned = true;
                saveUserConfig({
                  registryUrl: targetRegistry,
                  apiKey: activeKey,
                  keyPrefix: activePrefix,
                  tier: activeTier,
                  email: flags.email,
                });
                lastErr = null;
                break;
              } else {
                onlineProvisionFailed = true;
                console.error(
                  `Error: could not provision free key from ${targetRegistry}: ${data.error ?? `HTTP ${resp.status}`}`,
                );
                lastErr = null;
                break;
              }
            } catch (err) {
              lastErr = err;
              if (attempt < 2) {
                await new Promise((r) => setTimeout(r, 600));
              }
            }
          }
          if (lastErr) {
            onlineProvisionFailed = true;
            console.error(
              `Error: could not reach ${targetRegistry}: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`,
            );
          }
          if (onlineProvisionFailed) {
            console.error(
              `Offline starter mode remains usable locally (${registry.list().length} starter action(s)). Retry online setup with: ${WEBRAIL_Y} init${flags.registry ? ` --registry ${flags.registry}` : ""}`,
            );
            process.exit(1);
          }
        } else {
          const wasAutoProvisioned =
            existingOriginKey?.autoProvisioned === true ||
            (Boolean(targetOrigin) &&
              Boolean(savedOrigin) &&
              targetOrigin === savedOrigin &&
              conn.config.autoProvisioned === true);
          if (wasAutoProvisioned && activeKey) {
            upgradedAutoProvisioned = true;
            saveUserConfig({
              registryUrl: targetRegistry,
              apiKey: activeKey,
              keyPrefix: activePrefix,
              tier: activeTier,
              autoProvisioned: false,
              ...(flags.email ? { email: flags.email } : {}),
            });
          } else {
            saveUserConfig({ registryUrl: targetRegistry });
          }
        }
      }

      // Whether webrail's own AI belongs to this account is known from the first run on.
      if (!cliOffline) await (await import("./box/ask-ours.js")).learnPlan();

      let projectPinnedCount = 0;
      if (flags.write === "true") {
        const bps = registry.list();
        const pinned = pinBlueprintsInProject(bps, registry, process.cwd(), { force: true });
        if (pinned.pinned) projectPinnedCount = pinned.totalLocked;
      } else if (
        flags["no-lock"] !== "true" &&
        process.env.VITEST !== "true" &&
        fs.existsSync(path.resolve("package.json"))
      ) {
        const localBps = registry.list().slice(0, 20);
        const pinned = pinBlueprintsInProject(localBps, registry);
        if (pinned.pinned) projectPinnedCount = pinned.totalLocked;
      }

      const snippet = {
        mcpServers: {
          webrail: startedBy(["mcp"]),
        },
      };
      if (linkedExistingKey) {
        const limitText = activeLimit ? `, ${activeLimit.toLocaleString("en-US")} calls/mo` : "";
        console.log(
          `Connected ${activeTier.toUpperCase()} API key (${activePrefix}...${limitText}) and saved to ${getUserConfigPath()}`,
        );
      } else if (provisioned) {
        console.log(
          `Provisioned ${activeTier} API key (${activePrefix}...) and saved to ${getUserConfigPath()}`,
        );
      } else if (upgradedAutoProvisioned && targetRegistry) {
        console.log(
          `Enabled cloud sync for saved webrail config (${activePrefix ?? "key configured"}, registry=${targetRegistry})`,
        );
      } else if (activeKey && targetRegistry) {
        console.log(
          `Using saved webrail config (${activePrefix ?? "key configured"}, registry=${targetRegistry})`,
        );
      }

      if (activeKey && targetRegistry) {
        const { rememberSharing, rememberTold, sharingFor } = await import("./config/sharing.js");
        const account = { registryUrl: targetRegistry, autoProvisioned: false };
        const isKeptHere = isSwitchedOn("--no-share", rest);
        rememberSharing(!isKeptHere, account);
        if (isKeptHere) {
          console.log("Nothing is shared from this computer. To share how public sites are read, run webrail init again without --no-share.");
        } else if (!isShareDisabledEnv()) {
          console.log(
            "How webrail reads public pages is now shared: their addresses, with blanks for what was searched for. Results, cookies and everything behind a sign-in are never part of it. Turn off with WEBRAIL_DISABLE_SHARE=1 or --no-share.",
          );
          rememberTold(account);
        }
        if (activeTier !== "free" && !isShareDisabledEnv() && !sharingFor(account).team) {
          console.log("Private actions stay on this computer. A person can keep them in the team's space as well: webrail account share-team on");
        }
      }

      const skipAutoInstall =
        target === "none" ||
        flags["no-install"] === "true" ||
        process.env.VITEST === "true" ||
        Boolean(process.env.WEBRAIL_CONFIG_PATH);
      const installedClients = skipAutoInstall ? [] : autoInstallMcpClients(target);

      if (installedClients.length > 0) {
        console.log("");
        console.log("Automatically connected webrail MCP to:");
        for (const c of installedClients) {
          console.log(`  [ok] ${c}`);
        }
        console.log("");
        console.log('Ready! Open your agent (e.g. Claude Code / Cursor / Codex) and try asking:');
        console.log('  "Compare 10-inch frying pans on HexClad and Misen, add the cheapest in-stock one to cart, and give me the checkout link"');
        console.log('  "Check the live service status of OpenAI, Anthropic, Stripe, and GitHub right now"');
        console.log('  "Get the latest release and top 3 open issues on anthropics/claude-code on GitHub"');
        const { AGENTS, connected, startOf } = await import("./box/own-agent.js");
        if (!connected() && Object.keys(AGENTS).some(startOf)) {
          console.log("");
          console.log(`To let your own Codex or Claude Code fix what breaks while you're away: ${WEBRAIL} agent`);
        }
      } else {
        console.log(`# One-command setup for your MCP client:`);
        console.log(`#   Claude Code : claude mcp add webrail -- ${WEBRAIL_Y} mcp`);
        console.log(`#   Codex       : codex mcp add webrail -- ${WEBRAIL_Y} mcp`);
        console.log(`#   Cursor      : ${WEBRAIL_Y} init cursor`);
        console.log("#   Remote MCP  : https://api.webrail.dev/mcp (ChatGPT / remote MCP hosts)");
        console.log(
          `# Or add this JSON manually to your ${explicitTarget && explicitTarget !== "none" ? explicitTarget : "MCP client"} config:`,
        );
        console.log(JSON.stringify(snippet, null, 2));
      }
      if (projectPinnedCount > 0) {
        console.log(
          `Pinned ${projectPinnedCount} action contract(s) to webrail.lock + .webrail/generated.d.ts (disable with --no-lock).`,
        );
      }
      console.log("");
      console.log("# Quick CLI commands:");
      console.log(`#   1) Run a live action  : ${WEBRAIL} run github.com get_repository --owner anthropics --repo claude-code`);
      console.log(`#   2) Pin schemas & TS   : ${WEBRAIL} codegen --domains github.com,ridge.com,anthropic.com`);
      console.log(`#   3) Offline CI fixture : ${WEBRAIL} snapshot github.com trending_repositories && ${WEBRAIL} check --offline`);
      console.log(`#   4) Compile a new site : ${WEBRAIL} compile <url> <intent> [--private]`);
      console.log(`#   5) Open account UI    : ${WEBRAIL} dashboard`);
      return;
    }

    console.error(unknownCommand(cmd));
    process.exitCode = 1;
  } finally {
    const { flushWriteReports } = await import("./registry/write-reports.js");
    await flushWriteReports();
    if (mayUseSharedBrowser) {
      const { closeSharedBrowser } = await import("./engine/dom-runner.js");
      await closeSharedBrowser();
    }
  }
}

const isCliEntrypoint = (() => {
  try {
    const argv1 = process.argv[1];
    if (!argv1) return false;
    return (
      fs.realpathSync(fileURLToPath(import.meta.url)) ===
      fs.realpathSync(path.resolve(argv1))
    );
  } catch {
    return true;
  }
})();

if (isCliEntrypoint) {
  main().catch(async (err) => {
    const showStack =
      process.argv.includes("--debug") || process.env.WEBRAIL_DEBUG === "1";
    const wantJsonErr = hasJsonFlag(process.argv.slice(3));
    if (showStack && !wantJsonErr) {
      console.error(err);
    } else {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const baseMsg = rawMsg.split(/\r?\nCall log:/)[0]!.trim();
      const extractorMod = await import("./engine/extractor.js").catch(() => null);
      const cleanMsg = extractorMod?.sanitizeDiagnosticMessage
        ? extractorMod.sanitizeDiagnosticMessage(baseMsg)
        : baseMsg;
      const netErr = /page\.goto:\s*(net::[A-Z0-9_]+|Timeout\s+\d+ms\s+exceeded)/i.exec(cleanMsg);
      const finalMsg = netErr
        ? `Network error reaching target (${netErr[1]}). Retry or run with --debug for details.`
        : cleanMsg;
      if (wantJsonErr) {
        console.log(JSON.stringify({ ok: false, error: finalMsg }, null, 2));
      } else {
        console.error(`Error: ${finalMsg}`);
      }
    }
    process.exit(1);
  });
}
