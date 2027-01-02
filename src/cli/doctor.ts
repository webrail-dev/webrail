import { chromiumHere } from "../engine/browser-start.js";
import { INSTALL_BROWSER, WEBRAIL, WEBRAIL_Y } from "../config/own-command.js";
import { keyIsInKeychain } from "../vault/key-store.js";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import {
  DEFAULT_PUBLIC_REGISTRY_URL,
  isTruthyEnvFlag,
  type WebRailUserConfig,
} from "../config/user-config.js";
import {
  assertSafePublicUrlWithIps,
  hasRawUrlUserinfo,
  isPrivateOrReservedIp,
  type VerifiedPublicUrl,
} from "../engine/net-guard.js";
import { parseLockfileStrict } from "../lockfile/lock-and-codegen.js";
import {
  assertNotSymlink,
  assertPathWithinRoot,
  loadPolicy,
} from "../policy/policy-engine.js";

export type DoctorCheckStatus = "pass" | "warn" | "fail";

export type DoctorCheckId =
  | "node"
  | "browser"
  | "mcp_clients"
  | "local_state"
  | "project_contracts"
  | "registry";

export interface DoctorCheckResult {
  id: DoctorCheckId;
  label: string;
  status: DoctorCheckStatus;
  summary: string;
  details?: Record<string, unknown>;
  hints?: string[];
  latencyMs?: number;
}

export interface DoctorSummary {
  total: number;
  pass: number;
  warn: number;
  fail: number;
  durationMs: number;
}

export interface DoctorReport {
  ok: boolean;
  status: DoctorCheckStatus;
  generatedAt: string;
  checks: DoctorCheckResult[];
  summary: DoctorSummary;
}

export interface DoctorBrowserProbeResult {
  playwrightInstalled: boolean;
  executablePath?: string | null;
  executableExists: boolean;
  error?: string;
}

export interface DoctorOptions {
  cwd?: string;
  homeDir?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  nodeVersion?: string;
  offline?: boolean;
  policyPath?: string;
  lockPath?: string;
  registryTimeoutMs?: number;
  fetchImpl?: typeof fetch;
  browserProbe?: () => Promise<DoctorBrowserProbeResult> | DoctorBrowserProbeResult;
  now?: () => Date;
}

const REQUIRED_NODE_MIN: readonly [number, number, number] = [20, 19, 0];
const REQUIRED_NODE_LABEL = "20.19.0";
const MAX_CONFIG_READ_BYTES = 2 * 1024 * 1024;
const DEFAULT_REGISTRY_TIMEOUT_MS = 2_000;
const MCP_INSTALL_HINT = `claude mcp add webrail -- ${WEBRAIL_Y} playwright-mcp`;

const SECRET_SCRUB_PATTERNS: readonly RegExp[] = [
  /\bwr_(?:live|test)_[a-zA-Z0-9_-]{4,}\b/gi,
  /\bwrs_[a-zA-Z0-9_-]{6,}\b/gi,
  /\bsk_(?:live|test)_[a-zA-Z0-9_-]{4,}\b/gi,
  /\bsk-(?:ant|proj)-[a-zA-Z0-9_-]{6,}\b/gi,
  /\bgh[pousr]_[a-zA-Z0-9_-]{8,}\b/gi,
  /\bxox[baprs]-[a-zA-Z0-9-]{8,}\b/gi,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bnpm_[A-Za-z0-9]{24,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\bbearer\s+[a-zA-Z0-9._~+/=-]{8,}/gi,
];

function sanitizeDoctorText(input: string): string {
  let out = String(input ?? "")
    .replace(/[\r\n\x00-\x1f\x7f]+/g, " ")
    .replace(/\u2014/g, "-")
    .replace(/\bBlind\s+Local\s+Vault\b/gi, "local encrypted vault")
    .replace(/\bBlind\s+Vault\b/gi, "local encrypted vault")
    .replace(/\b(https?:\/\/)[^\s/@]+@/gi, "$1[REDACTED]@");
  for (const re of SECRET_SCRUB_PATTERNS) {
    out = out.replace(re, "[REDACTED]");
  }
  return out.replace(/\s+/g, " ").trim();
}

function resolveHomeDir(opts?: DoctorOptions, platform: NodeJS.Platform = process.platform): string {
  if (opts?.homeDir?.trim()) {
    return path.resolve(opts.homeDir.trim());
  }
  if (opts?.env) {
    const candidate =
      platform === "win32"
        ? opts.env.USERPROFILE?.trim() || opts.env.HOME?.trim()
        : opts.env.HOME?.trim();
    if (candidate) {
      return path.resolve(candidate);
    }
  }
  return path.resolve(os.homedir());
}

function formatDisplayPath(targetPath: string, homeDir: string): string {
  const resolvedTarget = path.resolve(targetPath);
  const resolvedHome = path.resolve(homeDir);
  if (resolvedTarget === resolvedHome) return "~";
  const prefix = resolvedHome.endsWith(path.sep) ? resolvedHome : `${resolvedHome}${path.sep}`;
  if (resolvedTarget.startsWith(prefix)) {
    const rel = resolvedTarget.slice(prefix.length).split(path.sep).join("/");
    return `~/${rel}`;
  }
  return resolvedTarget;
}

function formatShellPath(displayPath: string): string {
  return /\s/.test(displayPath) ? JSON.stringify(displayPath) : displayPath;
}

function formatOctalMode(mode: number): string {
  return (mode & 0o777).toString(8).padStart(4, "0");
}

function parseSemverTriplet(
  rawVersion: string,
): { major: number; minor: number; patch: number; hasPrerelease: boolean } | null {
  const match = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
    rawVersion.trim(),
  );
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isInteger(major) || !Number.isInteger(minor) || !Number.isInteger(patch)) {
    return null;
  }
  return { major, minor, patch, hasPrerelease: Boolean(match[4]) };
}

function isNodeVersionSupported(rawVersion: string): boolean {
  const parsed = parseSemverTriplet(rawVersion);
  if (!parsed) return false;
  const [reqMajor, reqMinor, reqPatch] = REQUIRED_NODE_MIN;
  if (parsed.major !== reqMajor) return parsed.major > reqMajor;
  if (parsed.minor !== reqMinor) return parsed.minor > reqMinor;
  if (parsed.patch !== reqPatch) return parsed.patch > reqPatch;
  return !parsed.hasPrerelease;
}

function checkNodeRuntime(nodeVersion: string): DoctorCheckResult {
  const cleanVersion = sanitizeDoctorText(nodeVersion).replace(/^v/i, "");
  const supported = isNodeVersionSupported(cleanVersion);
  if (supported) {
    return {
      id: "node",
      label: "Node.js Runtime",
      status: "pass",
      summary: `Node.js v${cleanVersion} (>= ${REQUIRED_NODE_LABEL})`,
      details: {
        current: cleanVersion,
        required: `>=${REQUIRED_NODE_LABEL}`,
      },
    };
  }
  return {
    id: "node",
    label: "Node.js Runtime",
    status: "fail",
    summary: `Node.js v${cleanVersion || "unknown"} is below required >= ${REQUIRED_NODE_LABEL}`,
    details: {
      current: cleanVersion || "unknown",
      required: `>=${REQUIRED_NODE_LABEL}`,
    },
    hints: [
      `Upgrade Node.js to v${REQUIRED_NODE_LABEL} or newer (for example: nvm install 22 or https://nodejs.org/).`,
    ],
  };
}

async function defaultBrowserProbe(): Promise<DoctorBrowserProbeResult> {
  try {
    const pw = await import("playwright");
    const chromium = pw?.chromium;
    if (!chromium || typeof chromium.executablePath !== "function") {
      return {
        playwrightInstalled: false,
        executablePath: null,
        executableExists: false,
        error: "Playwright chromium API unavailable",
      };
    }
    const execPath = chromiumHere() ?? chromium.executablePath();
    const exists = Boolean(execPath && fs.existsSync(execPath));
    return {
      playwrightInstalled: true,
      executablePath: execPath || null,
      executableExists: exists,
    };
  } catch (err) {
    return {
      playwrightInstalled: false,
      executablePath: null,
      executableExists: false,
      error: sanitizeDoctorText(err instanceof Error ? err.message : String(err)),
    };
  }
}

async function checkPlaywrightBrowser(
  homeDir: string,
  probeFn: () => Promise<DoctorBrowserProbeResult> | DoctorBrowserProbeResult,
): Promise<DoctorCheckResult> {
  const t0 = performance.now();
  let probe: DoctorBrowserProbeResult;
  try {
    probe = await probeFn();
  } catch (err) {
    probe = {
      playwrightInstalled: false,
      executablePath: null,
      executableExists: false,
      error: sanitizeDoctorText(err instanceof Error ? err.message : String(err)),
    };
  }
  const latencyMs = Math.max(0, Math.round(performance.now() - t0));
  const displayExecPath = probe.executablePath
    ? formatDisplayPath(probe.executablePath, homeDir)
    : null;

  if (probe.playwrightInstalled && probe.executableExists) {
    return {
      id: "browser",
      label: "Playwright & Chromium",
      status: "pass",
      summary: "Playwright package and Chromium binary are ready",
      details: {
        playwrightInstalled: true,
        executableExists: true,
        executablePath: displayExecPath,
      },
      latencyMs,
    };
  }

  if (probe.playwrightInstalled) {
    return {
      id: "browser",
      label: "Playwright & Chromium",
      status: "warn",
      summary:
        "Playwright is installed, but Chromium executable was not found on disk (direct HTTPS mode still works)",
      details: {
        playwrightInstalled: true,
        executableExists: false,
        executablePath: displayExecPath,
      },
      hints: [`${INSTALL_BROWSER}`],
      latencyMs,
    };
  }

  return {
    id: "browser",
    label: "Playwright & Chromium",
    status: "warn",
    summary: "Playwright package is not resolvable (direct HTTPS mode still works)",
    details: {
      playwrightInstalled: false,
      executableExists: false,
      ...(probe.error ? { error: sanitizeDoctorText(probe.error) } : {}),
    },
    hints: [`${INSTALL_BROWSER}`],
    latencyMs,
  };
}

interface McpClientCandidate {
  id: "claude-code" | "cursor" | "codex" | "claude-desktop";
  name: string;
  format: "json" | "toml";
  paths: string[];
}

interface McpClientCheckDetail {
  id: McpClientCandidate["id"];
  name: string;
  configured: boolean;
  configFound: boolean;
  parseError?: boolean;
  incompleteConfig?: boolean;
  configPathsChecked: string[];
  matchedModes?: string[];
}

function isWebRailServerKey(key: string): boolean {
  return /^webrail(?:$|[-_])/i.test(key.trim());
}

function isWebRailCommandToken(token: string): boolean {
  const t = token.trim().toLowerCase();
  return (
    t === "webrail" ||
    /^webrail@/i.test(t) ||
    /(?:^|[\\/])webrail(?:\.cmd|\.exe|\.js|\.ts)?$/i.test(t)
  );
}

function isWebRailRemoteUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl.trim());
    const host = u.hostname.toLowerCase();
    return host === "api.webrail.dev" || host === "webrail.dev" || host.endsWith(".webrail.dev");
  } catch {
    return false;
  }
}

function inspectJsonMcpServerEntry(
  key: string,
  entry: unknown,
): { mode: string | null; incomplete: boolean } {
  const keyMatched = isWebRailServerKey(key);
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    return { mode: null, incomplete: keyMatched };
  }
  // Intentionally inspect ONLY enabled/disabled, command, args, and url (NEVER read or copy env / headers / secrets).
  const rec = entry as Record<string, unknown>;
  if (rec.disabled === true || rec.enabled === false) {
    return { mode: null, incomplete: false };
  }
  const cmd = typeof rec.command === "string" ? rec.command.trim() : "";
  const args = Array.isArray(rec.args)
    ? rec.args.filter((item): item is string => typeof item === "string")
    : [];
  const url = (
    typeof rec.url === "string"
      ? rec.url
      : typeof rec.serverUrl === "string"
        ? rec.serverUrl
        : ""
  ).trim();

  const hasUsableCommand = cmd.length > 0;
  const hasUsableUrl = /^https?:\/\/\S+$/i.test(url);
  if (!hasUsableCommand && !hasUsableUrl) {
    return { mode: null, incomplete: keyMatched };
  }

  const cmdMatches = Boolean(hasUsableCommand && isWebRailCommandToken(cmd));
  const argsMatch = hasUsableCommand && args.some((a) => isWebRailCommandToken(a));
  const urlMatches = Boolean(hasUsableUrl && isWebRailRemoteUrl(url));

  if (!keyMatched && !cmdMatches && !argsMatch && !urlMatches) {
    return { mode: null, incomplete: false };
  }
  if (urlMatches) return { mode: "remote", incomplete: false };
  if (args.some((a) => a.trim().toLowerCase() === "playwright-mcp")) {
    return { mode: "playwright-mcp", incomplete: false };
  }
  if (args.some((a) => a.trim().toLowerCase() === "mcp")) {
    return { mode: "mcp", incomplete: false };
  }
  return { mode: "custom", incomplete: false };
}

function inspectJsonMcpServerMap(
  serversObj: unknown,
  modesOut: Set<string>,
): { matched: boolean; incomplete: boolean } {
  if (!serversObj || typeof serversObj !== "object" || Array.isArray(serversObj)) {
    return { matched: false, incomplete: false };
  }
  let matched = false;
  let incomplete = false;
  for (const [key, entry] of Object.entries(serversObj as Record<string, unknown>)) {
    const inspected = inspectJsonMcpServerEntry(key, entry);
    if (inspected.mode) {
      matched = true;
      modesOut.add(inspected.mode);
    } else if (inspected.incomplete) {
      incomplete = true;
    }
  }
  return { matched, incomplete };
}

function inspectJsonMcpConfigText(
  rawText: string,
  includeClaudeProjects: boolean,
): { configured: boolean; parseError: boolean; incomplete: boolean; modes: string[] } {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { configured: false, parseError: false, incomplete: false, modes: [] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { configured: false, parseError: true, incomplete: false, modes: [] };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { configured: false, parseError: true, incomplete: false, modes: [] };
  }
  const rec = parsed as Record<string, unknown>;
  const modes = new Set<string>();
  const topRes = inspectJsonMcpServerMap(rec.mcpServers, modes);
  let configured = topRes.matched;
  let incomplete = topRes.incomplete;

  if (includeClaudeProjects) {
    const disabledSet = new Set<string>(
      Array.isArray(rec.disabledMcpjsonServers)
        ? rec.disabledMcpjsonServers
            .filter((x): x is string => typeof x === "string")
            .map((x) => x.trim().toLowerCase())
        : [],
    );
    if (Array.isArray(rec.enabledMcpjsonServers)) {
      for (const item of rec.enabledMcpjsonServers) {
        if (
          typeof item === "string" &&
          isWebRailServerKey(item) &&
          !disabledSet.has(item.trim().toLowerCase())
        ) {
          configured = true;
          modes.add("custom");
        }
      }
    }
    if (rec.projects && typeof rec.projects === "object" && !Array.isArray(rec.projects)) {
      for (const projVal of Object.values(rec.projects as Record<string, unknown>)) {
        if (projVal && typeof projVal === "object" && !Array.isArray(projVal)) {
          const projRes = inspectJsonMcpServerMap(
            (projVal as Record<string, unknown>).mcpServers,
            modes,
          );
          if (projRes.matched) configured = true;
          if (projRes.incomplete) incomplete = true;
        }
      }
    }
  }

  return { configured, parseError: false, incomplete, modes: Array.from(modes).sort() };
}

function stripTomlInlineComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

function hasUnclosedTomlArray(raw: string): boolean {
  let depth = 0;
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (inDouble) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') inDouble = true;
    else if (ch === "'") inSingle = true;
    else if (ch === "[") depth++;
    else if (ch === "]") depth = Math.max(0, depth - 1);
  }
  return depth > 0;
}

function unquoteTomlScalar(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function extractTomlStringLiterals(raw: string): string[] {
  const out: string[] = [];
  const re = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    out.push(m[1] ?? m[2] ?? "");
  }
  return out;
}

function inspectCodexTomlText(rawText: string): {
  configured: boolean;
  incomplete: boolean;
  modes: string[];
} {
  interface TomlServerEntry {
    name: string;
    command: string;
    args: string[];
    url: string;
    disabled: boolean;
  }

  const servers = new Map<string, TomlServerEntry>();
  let currentServer: TomlServerEntry | null = null;
  let inSensitiveSubtable = false;
  const lines = rawText.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const line = stripTomlInlineComment(lines[idx]!).trim();
    if (!line) continue;

    const sectionMatch = /^\[\s*([^\]]+?)\s*\]$/.exec(line);
    if (sectionMatch) {
      const header = sectionMatch[1]!.trim();
      const mcpMatch = /^mcp_servers\.("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)(?:\.(.+))?$/.exec(header);
      if (mcpMatch) {
        const serverName = unquoteTomlScalar(mcpMatch[1]!);
        const subtable = (mcpMatch[2] ?? "").trim().toLowerCase();
        inSensitiveSubtable = Boolean(subtable);
        if (!inSensitiveSubtable) {
          let entry = servers.get(serverName);
          if (!entry) {
            entry = { name: serverName, command: "", args: [], url: "", disabled: false };
            servers.set(serverName, entry);
          }
          currentServer = entry;
        } else {
          currentServer = null;
        }
      } else {
        currentServer = null;
        inSensitiveSubtable = false;
      }
      continue;
    }

    if (!currentServer || inSensitiveSubtable) continue;

    // Inspect ONLY enabled, disabled, command, args, and url lines inside [mcp_servers.<name>] (NEVER env/headers).
    const kvMatch = /^(command|args|url|enabled|disabled)\s*=\s*(.+)$/.exec(line);
    if (!kvMatch) continue;
    const key = kvMatch[1]!;
    let val = kvMatch[2]!.trim();

    if (key === "enabled") {
      if (val.toLowerCase() === "false") currentServer.disabled = true;
      else if (val.toLowerCase() === "true") currentServer.disabled = false;
    } else if (key === "disabled") {
      if (val.toLowerCase() === "true") currentServer.disabled = true;
      else if (val.toLowerCase() === "false") currentServer.disabled = false;
    } else if (key === "command") {
      currentServer.command = unquoteTomlScalar(val).trim();
    } else if (key === "args") {
      // Support multiline TOML arrays (`args = [\n  "-y",\n  "webrail",\n  "mcp"\n]`)
      if (val.startsWith("[") && hasUnclosedTomlArray(val)) {
        const parts = [val];
        const maxExtraLines = 64;
        for (let j = 0; j < maxExtraLines && idx + 1 < lines.length; j++) {
          const nextStripped = stripTomlInlineComment(lines[idx + 1]!).trim();
          if (/^\[\s*[^\]]+\s*\]$/.test(nextStripped) && !nextStripped.startsWith('["') && !nextStripped.startsWith("['")) {
            break;
          }
          idx++;
          if (nextStripped) parts.push(nextStripped);
          if (!hasUnclosedTomlArray(parts.join(" "))) break;
        }
        val = parts.join(" ");
      }
      currentServer.args = extractTomlStringLiterals(val);
    } else if (key === "url") {
      currentServer.url = unquoteTomlScalar(val).trim();
    }
  }

  const modes = new Set<string>();
  let configured = false;
  let incomplete = false;

  for (const srv of servers.values()) {
    if (srv.disabled) continue;
    const keyMatched = isWebRailServerKey(srv.name);
    const hasUsableCommand = srv.command.length > 0;
    const hasUsableUrl = /^https?:\/\/\S+$/i.test(srv.url);
    if (!hasUsableCommand && !hasUsableUrl) {
      if (keyMatched) incomplete = true;
      continue;
    }
    const cmdMatches = hasUsableCommand && isWebRailCommandToken(srv.command);
    const argsMatch = hasUsableCommand && srv.args.some((t) => isWebRailCommandToken(t));
    const urlMatches = hasUsableUrl && isWebRailRemoteUrl(srv.url);
    if (!keyMatched && !cmdMatches && !argsMatch && !urlMatches) {
      continue;
    }
    configured = true;
    if (urlMatches) {
      modes.add("remote");
    } else if (srv.args.some((t) => t.trim().toLowerCase() === "playwright-mcp")) {
      modes.add("playwright-mcp");
    } else if (srv.args.some((t) => t.trim().toLowerCase() === "mcp")) {
      modes.add("mcp");
    } else {
      modes.add("custom");
    }
  }

  return { configured, incomplete, modes: Array.from(modes).sort() };
}

function readBoundedFile(filePath: string, maxBytes = MAX_CONFIG_READ_BYTES): string | null {
  let fd: number | undefined;
  try {
    // Reject non-regular files (FIFOs, devices, directories) BEFORE open() so openSync cannot block
    const preStat = fs.statSync(filePath);
    if (!preStat.isFile() || preStat.size > maxBytes) {
      return null;
    }
    fd = fs.openSync(filePath, "r");
    const postStat = fs.fstatSync(fd);
    if (!postStat.isFile() || postStat.size > maxBytes) {
      return null;
    }
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const buf = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
    while (true) {
      const toRead = Math.min(buf.length, maxBytes + 1 - totalBytes);
      const n = fs.readSync(fd, buf, 0, toRead, null);
      if (n <= 0) break;
      totalBytes += n;
      if (totalBytes > maxBytes) {
        return null;
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return Buffer.concat(chunks, totalBytes).toString("utf-8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

function readBoundedFileWithinHome(filePath: string, homeDir: string): string | null {
  try {
    assertPathWithinRoot(filePath, homeDir, { rejectTargetSymlink: false });
    return readBoundedFile(filePath, MAX_CONFIG_READ_BYTES);
  } catch {
    return null;
  }
}

function resolveClaudeDesktopConfigPath(
  homeDir: string,
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
): string {
  if (platform === "darwin") {
    return path.join(
      homeDir,
      "Library",
      "Application Support",
      "Claude",
      "claude_desktop_config.json",
    );
  }
  if (platform === "win32") {
    const appData = env.APPDATA?.trim();
    if (appData) {
      const candidate = path.join(path.resolve(appData), "Claude", "claude_desktop_config.json");
      try {
        assertPathWithinRoot(candidate, homeDir, { rejectTargetSymlink: false });
        return candidate;
      } catch {
        // Fall through to home-scoped AppData path to stay strictly inside homeDir
      }
    }
    return path.join(homeDir, "AppData", "Roaming", "Claude", "claude_desktop_config.json");
  }
  return path.join(homeDir, ".config", "Claude", "claude_desktop_config.json");
}

/** Names of the agents on this machine that have webrail connected. */
export function findConnectedAgents(homeDir: string): string[] {
  try {
    const { details } = checkMcpClients(homeDir, process.platform, process.env);
    return (details as { configuredClients?: string[] } | undefined)?.configuredClients ?? [];
  } catch {
    return [];
  }
}

function checkMcpClients(
  homeDir: string,
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
): DoctorCheckResult {
  const candidates: McpClientCandidate[] = [
    {
      id: "claude-code",
      name: "Claude Code",
      format: "json",
      paths: [
        path.join(homeDir, ".claude.json"),
        path.join(homeDir, ".claude", "settings.json"),
      ],
    },
    {
      id: "cursor",
      name: "Cursor",
      format: "json",
      paths: [path.join(homeDir, ".cursor", "mcp.json")],
    },
    {
      id: "codex",
      name: "Codex",
      format: "toml",
      paths: [path.join(homeDir, ".codex", "config.toml")],
    },
    {
      id: "claude-desktop",
      name: "Claude Desktop",
      format: "json",
      paths: [resolveClaudeDesktopConfigPath(homeDir, platform, env)],
    },
  ];

  const clientResults: McpClientCheckDetail[] = [];
  const configuredNames: string[] = [];

  for (const candidate of candidates) {
    let configFound = false;
    let configured = false;
    let parseError = false;
    let incompleteConfig = false;
    const matchedModes = new Set<string>();

    for (const cfgPath of candidate.paths) {
      const raw = readBoundedFileWithinHome(cfgPath, homeDir);
      if (raw === null) continue;
      configFound = true;
      if (candidate.format === "json") {
        const res = inspectJsonMcpConfigText(raw, candidate.id === "claude-code");
        if (res.configured) configured = true;
        if (res.parseError) parseError = true;
        if (res.incomplete) incompleteConfig = true;
        for (const m of res.modes) matchedModes.add(m);
      } else {
        const res = inspectCodexTomlText(raw);
        if (res.configured) configured = true;
        if (res.incomplete) incompleteConfig = true;
        for (const m of res.modes) matchedModes.add(m);
      }
    }

    if (configured) {
      configuredNames.push(candidate.name);
    }

    clientResults.push({
      id: candidate.id,
      name: candidate.name,
      configured,
      configFound,
      ...(parseError ? { parseError: true } : {}),
      ...(incompleteConfig && !configured ? { incompleteConfig: true } : {}),
      configPathsChecked: candidate.paths.map((p) => formatDisplayPath(p, homeDir)),
      ...(matchedModes.size > 0 ? { matchedModes: Array.from(matchedModes).sort() } : {}),
    });
  }

  if (configuredNames.length > 0) {
    const noun = configuredNames.length === 1 ? "MCP client" : "MCP clients";
    return {
      id: "mcp_clients",
      label: "MCP Client Integrations",
      status: "pass",
      summary: `Configured in ${configuredNames.length} ${noun}: ${configuredNames.join(", ")}`,
      details: {
        configuredClients: configuredNames,
        clients: clientResults,
      },
    };
  }

  return {
    id: "mcp_clients",
    label: "MCP Client Integrations",
    status: "warn",
    summary: "No local MCP client has webrail configured yet",
    details: {
      configuredClients: [],
      clients: clientResults,
    },
    hints: [MCP_INSTALL_HINT, `Or run: ${WEBRAIL_Y} init`],
  };
}

interface LocalStateFileInspection {
  path: string;
  exists: boolean;
  isSymlink?: boolean;
  mode?: string;
  expectedMode?: string;
  permissive?: boolean;
  parseError?: boolean;
}

interface LocalStateCheckOutcome {
  check: DoctorCheckResult;
  configRegistryUrl?: string;
}

function inspectPathMode(
  targetPath: string,
  homeDir: string,
  platform: NodeJS.Platform,
  expectedOctal: "0600" | "0700",
  expectedType: "file" | "dir",
): { info: LocalStateFileInspection; hint?: string; canReadFile: boolean } {
  const displayPath = formatDisplayPath(targetPath, homeDir);
  let st: fs.Stats;
  try {
    st = fs.lstatSync(targetPath);
  } catch {
    return {
      info: { path: displayPath, exists: false },
      canReadFile: false,
    };
  }

  if (st.isSymbolicLink()) {
    return {
      info: {
        path: displayPath,
        exists: true,
        isSymlink: true,
        expectedMode: expectedOctal,
      },
      hint: `Replace symbolic link at ${displayPath} with a private local ${expectedType === "dir" ? "directory" : "file"}.`,
      canReadFile: false,
    };
  }

  const info: LocalStateFileInspection = {
    path: displayPath,
    exists: true,
  };

  let hint: string | undefined;
  if (platform !== "win32") {
    const modeBits = st.mode & 0o777;
    const modeStr = formatOctalMode(modeBits);
    const permissive = (modeBits & 0o077) !== 0;
    info.mode = modeStr;
    info.expectedMode = expectedOctal;
    info.permissive = permissive;
    if (permissive) {
      const chmodTarget = expectedOctal === "0700" ? "700" : "600";
      hint = `chmod ${chmodTarget} ${formatShellPath(displayPath)}`;
    }
  }

  const canReadFile = expectedType === "file" && st.isFile() && st.size <= MAX_CONFIG_READ_BYTES;
  return { info, hint, canReadFile };
}

function hasConfiguredApiKeyInConfig(config: WebRailUserConfig): boolean {
  if (typeof config.apiKey === "string" && config.apiKey.trim().length > 0) {
    return true;
  }
  if (config.keysByOrigin && typeof config.keysByOrigin === "object") {
    for (const entry of Object.values(config.keysByOrigin)) {
      if (entry && typeof entry.apiKey === "string" && entry.apiKey.trim().length > 0) {
        return true;
      }
    }
  }
  return false;
}

function checkLocalState(
  homeDir: string,
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
): LocalStateCheckOutcome {
  const webrailDir = path.join(homeDir, ".webrail");
  const configExplicit = Boolean(env.WEBRAIL_CONFIG_PATH?.trim());
  const vaultExplicit = Boolean(env.WEBRAIL_VAULT_PATH?.trim());
  const profileExplicit = Boolean(env.WEBRAIL_CHROME_PROFILE_DIR?.trim());
  const configPath = configExplicit
    ? path.resolve(env.WEBRAIL_CONFIG_PATH!.trim())
    : path.join(webrailDir, "config.json");
  const vaultPath = vaultExplicit
    ? path.resolve(env.WEBRAIL_VAULT_PATH!.trim())
    : path.join(webrailDir, "vault.enc.json");
  const vaultKeyPath = path.join(path.dirname(vaultPath), "vault.key");
  const chromeProfilePath = profileExplicit
    ? path.resolve(env.WEBRAIL_CHROME_PROFILE_DIR!.trim())
    : path.join(webrailDir, "chrome-profile");

  const warnings: string[] = [];
  const hints: string[] = [];

  let webrailDirSymlink = false;
  try {
    if (fs.lstatSync(webrailDir).isSymbolicLink()) {
      webrailDirSymlink = true;
      warnings.push("~/.webrail is a symbolic link");
      hints.push("Replace symbolic link at ~/.webrail with a private local directory (mode 0700).");
    }
  } catch {
    // ~/.webrail may not exist yet
  }

  const configCheck =
    !configExplicit && webrailDirSymlink
      ? {
          info: { path: formatDisplayPath(configPath, homeDir), exists: false, isSymlink: true },
          canReadFile: false,
        }
      : inspectPathMode(configPath, homeDir, platform, "0600", "file");
  const vaultCheck =
    !vaultExplicit && webrailDirSymlink
      ? {
          info: { path: formatDisplayPath(vaultPath, homeDir), exists: false, isSymlink: true },
          canReadFile: false,
        }
      : inspectPathMode(vaultPath, homeDir, platform, "0600", "file");
  const vaultKeyCheck =
    !vaultExplicit && webrailDirSymlink
      ? {
          info: { path: formatDisplayPath(vaultKeyPath, homeDir), exists: false, isSymlink: true },
          canReadFile: false,
        }
      : keyIsInKeychain(vaultKeyPath)
        ? { info: { path: `${formatDisplayPath(vaultKeyPath, homeDir)} (${platform === "win32" ? "key sealed for this Windows account" : "key in the login keychain"})`, exists: true }, canReadFile: false }
        : inspectPathMode(vaultKeyPath, homeDir, platform, "0600", "file");
  const profileCheck =
    !profileExplicit && webrailDirSymlink
      ? {
          info: {
            path: formatDisplayPath(chromeProfilePath, homeDir),
            exists: false,
            isSymlink: true,
          },
          canReadFile: false,
        }
      : inspectPathMode(chromeProfilePath, homeDir, platform, "0700", "dir");

  for (const [label, res] of [
    ["config.json", configCheck],
    ["vault.enc.json", vaultCheck],
    ["vault.key", vaultKeyCheck],
    ["chrome-profile", profileCheck],
  ] as const) {
    if (res.info.isSymlink && !webrailDirSymlink) {
      warnings.push(`${label} is a symbolic link`);
      if (res.hint) hints.push(res.hint);
    } else if (res.info.permissive) {
      warnings.push(`${label} has mode ${res.info.mode} (expected ${res.info.expectedMode})`);
      if (res.hint) hints.push(res.hint);
    }
  }

  let parsedConfig: WebRailUserConfig = {};
  if (configCheck.canReadFile) {
    try {
      const rawText = readBoundedFile(configPath, MAX_CONFIG_READ_BYTES)?.trim() ?? "";
      if (rawText) {
        const parsed = JSON.parse(rawText) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          parsedConfig = parsed as WebRailUserConfig;
        } else {
          configCheck.info.parseError = true;
          warnings.push("config.json is not a valid JSON object");
          hints.push(`Inspect or recreate ${configCheck.info.path}.`);
        }
      }
    } catch {
      configCheck.info.parseError = true;
      warnings.push("config.json contains malformed JSON");
      hints.push(`Inspect or recreate ${configCheck.info.path}.`);
    }
  }

  if (vaultCheck.canReadFile) {
    try {
      const rawVault = readBoundedFile(vaultPath, MAX_CONFIG_READ_BYTES)?.trim() ?? "";
      if (rawVault) {
        const parsedVault = JSON.parse(rawVault) as unknown;
        if (!parsedVault || typeof parsedVault !== "object" || Array.isArray(parsedVault)) {
          vaultCheck.info.parseError = true;
          warnings.push("vault.enc.json is not a valid JSON object");
        }
      }
    } catch {
      vaultCheck.info.parseError = true;
      warnings.push("vault.enc.json contains malformed JSON");
    }
  }

  // NEVER expose plaintext API keys, prefixes, or raw tokens in any output field!
  const envApiKeyConfigured = Boolean(env.WEBRAIL_API_KEY?.trim());
  const configApiKeyConfigured = hasConfiguredApiKeyInConfig(parsedConfig);
  const apiKeyConfigured = envApiKeyConfigured || configApiKeyConfigured;
  const apiKeyStatus: "configured" | "not set" = apiKeyConfigured ? "configured" : "not set";
  const apiKeySource: "env" | "config" | "none" = envApiKeyConfigured
    ? "env"
    : configApiKeyConfigured
      ? "config"
      : "none";

  const privacyFlags = {
    WEBRAIL_OFFLINE: isTruthyEnvFlag(env.WEBRAIL_OFFLINE),
    WEBRAIL_NO_AUTO_INIT: isTruthyEnvFlag(env.WEBRAIL_NO_AUTO_INIT),
    WEBRAIL_DISABLE_SHARE: isTruthyEnvFlag(env.WEBRAIL_DISABLE_SHARE),
  };
  const activePrivacyFlags = Object.entries(privacyFlags)
    .filter(([, active]) => active)
    .map(([key]) => key);

  const privacyText =
    activePrivacyFlags.length > 0
      ? `privacy flags: ${activePrivacyFlags.join(", ")}`
      : "privacy flags: none";

  const status: DoctorCheckStatus = warnings.length > 0 ? "warn" : "pass";
  const summary =
    warnings.length > 0
      ? `Local state warnings: ${warnings.join("; ")} (API key: ${apiKeyStatus}, ${privacyText})`
      : `Local state OK (API key: ${apiKeyStatus}, ${privacyText})`;

  const configRegistryUrl =
    typeof parsedConfig.registryUrl === "string" && parsedConfig.registryUrl.trim()
      ? parsedConfig.registryUrl.trim()
      : undefined;

  return {
    check: {
      id: "local_state",
      label: "Local State & Permissions",
      status,
      summary,
      details: {
        apiKey: apiKeyStatus,
        apiKeySource,
        permissionsChecked: platform !== "win32",
        privacyFlags,
        files: {
          config: configCheck.info,
          vault: vaultCheck.info,
          ...(vaultKeyCheck.info.exists ? { vaultKey: vaultKeyCheck.info } : {}),
          chromeProfile: profileCheck.info,
        },
      },
      ...(hints.length > 0 ? { hints } : {}),
    },
    configRegistryUrl,
  };
}

function checkProjectContracts(
  cwd: string,
  env: NodeJS.ProcessEnv,
  explicitLockPath?: string,
  explicitPolicyPath?: string,
): DoctorCheckResult {
  const failures: string[] = [];
  const summaryParts: string[] = [];
  const hints: string[] = [];

  // 1) Lockfile check
  let lockPresent = false;
  let lockRequested = false;
  let lockValid = false;
  let lockCount = 0;
  let lockError: string | undefined;
  let lockFileLabel: string | null = null;

  const lockExplicit = Boolean(explicitLockPath?.trim());
  const targetLockPath = lockExplicit
    ? path.resolve(cwd, explicitLockPath!.trim())
    : path.resolve(cwd, "webrail.lock");
  const lockExistsOnDisk = fs.existsSync(targetLockPath);

  if (lockExplicit || lockExistsOnDisk) {
    lockRequested = lockExplicit;
    lockPresent = lockExistsOnDisk;
    lockFileLabel = path.relative(cwd, targetLockPath) || path.basename(targetLockPath);
    try {
      if (lockExplicit) {
        assertNotSymlink(targetLockPath);
      } else {
        assertPathWithinRoot(targetLockPath, cwd);
      }
      if (!lockExistsOnDisk) {
        throw new Error(`LOCKFILE_NOT_FOUND: Lockfile not found at ${lockFileLabel}.`);
      }
      const parsedLock = parseLockfileStrict(targetLockPath);
      lockValid = true;
      lockCount = Object.keys(parsedLock.actions).length;
      const contractWord = lockCount === 1 ? "contract" : "contracts";
      summaryParts.push(`${lockFileLabel} valid (${lockCount} ${contractWord})`);
    } catch (err) {
      lockError = sanitizeDoctorText(err instanceof Error ? err.message : String(err));
      failures.push(`lockfile: ${lockError}`);
      if (!lockExistsOnDisk) {
        hints.push(
          `Verify the path ${lockFileLabel} or generate a lockfile with \`${WEBRAIL} promote <domain/intent>\`.`,
        );
      } else {
        hints.push(
          `Fix or back up and remove ${lockFileLabel}, then regenerate it with \`${WEBRAIL} promote <domain/intent>\` or \`${WEBRAIL} codegen\`.`,
        );
      }
    }
  }

  // 2) Policy check
  let policyPresent = false;
  let policyRequested = false;
  let policyValid = false;
  let policyMode: "enforce" | "audit" | undefined;
  let policyDomainRuleCount = 0;
  let policyError: string | undefined;
  let policyFileLabel: string | null = null;

  let resolvedPolicyTarget: {
    filePath: string;
    projectScoped: boolean;
    mustExist: boolean;
    requested: boolean;
  } | null = null;

  if (explicitPolicyPath?.trim()) {
    resolvedPolicyTarget = {
      filePath: path.resolve(cwd, explicitPolicyPath.trim()),
      projectScoped: false,
      mustExist: true,
      requested: true,
    };
  } else if (env.WEBRAIL_POLICY_PATH?.trim()) {
    resolvedPolicyTarget = {
      filePath: path.resolve(cwd, env.WEBRAIL_POLICY_PATH.trim()),
      projectScoped: false,
      mustExist: true,
      requested: true,
    };
  }

  if (!resolvedPolicyTarget) {
    const rootPolicy = path.resolve(cwd, "webrail.policy.json");
    const nestedPolicy = path.resolve(cwd, ".webrail", "policy.json");
    if (fs.existsSync(rootPolicy)) {
      resolvedPolicyTarget = {
        filePath: rootPolicy,
        projectScoped: true,
        mustExist: true,
        requested: false,
      };
    } else if (fs.existsSync(nestedPolicy)) {
      resolvedPolicyTarget = {
        filePath: nestedPolicy,
        projectScoped: true,
        mustExist: true,
        requested: false,
      };
    }
  }

  if (resolvedPolicyTarget) {
    const policyExistsOnDisk = fs.existsSync(resolvedPolicyTarget.filePath);
    policyRequested = resolvedPolicyTarget.requested;
    policyPresent = policyExistsOnDisk;
    policyFileLabel =
      path.relative(cwd, resolvedPolicyTarget.filePath) ||
      path.basename(resolvedPolicyTarget.filePath);
    try {
      if (resolvedPolicyTarget.projectScoped) {
        assertPathWithinRoot(resolvedPolicyTarget.filePath, cwd);
      } else {
        assertNotSymlink(resolvedPolicyTarget.filePath);
      }
      const loaded = loadPolicy({
        cwd,
        policyPath: resolvedPolicyTarget.filePath,
        mustExist: resolvedPolicyTarget.mustExist,
      });
      policyValid = true;
      policyMode = loaded.policy.mode;
      const perDomainRules = Object.keys(loaded.policy.domains).length;
      const listRules =
        loaded.policy.allowDomains.length +
        loaded.policy.denyDomains.length +
        (loaded.policy.allowReadDomains?.length ?? 0) +
        (loaded.policy.denyReadDomains?.length ?? 0) +
        (loaded.policy.allowWriteDomains?.length ?? 0) +
        (loaded.policy.denyWriteDomains?.length ?? 0);
      policyDomainRuleCount = perDomainRules + listRules;
      const ruleWord = policyDomainRuleCount === 1 ? "domain rule" : "domain rules";
      summaryParts.push(
        `${policyFileLabel} valid (mode: ${policyMode}, ${policyDomainRuleCount} ${ruleWord}, Zero-PCI card guard always on)`,
      );
    } catch (err) {
      policyError = sanitizeDoctorText(err instanceof Error ? err.message : String(err));
      failures.push(`policy: ${policyError}`);
      const isCustomPolicyPath =
        policyRequested || (policyFileLabel !== "webrail.policy.json" && Boolean(policyFileLabel));
      if (!policyExistsOnDisk) {
        hints.push(
          isCustomPolicyPath
            ? `Verify the path ${policyFileLabel}, or create a starter policy at that path with \`${WEBRAIL} policy init --out ${formatShellPath(policyFileLabel)}\`.`
            : `Create a starter policy with \`${WEBRAIL} policy init\`.`,
        );
      } else {
        hints.push(
          isCustomPolicyPath
            ? `Fix ${policyFileLabel}, or overwrite it with \`${WEBRAIL} policy init --out ${formatShellPath(policyFileLabel)} --force\`.`
            : `Fix webrail.policy.json, or overwrite it with \`${WEBRAIL} policy init --force\`.`,
        );
      }
    }
  }

  if (failures.length > 0) {
    return {
      id: "project_contracts",
      label: "Project Lockfile & Policy",
      status: "fail",
      summary: `Validation failed (${failures.join("; ")})`,
      details: {
        lockfile: {
          present: lockPresent,
          ...(lockRequested ? { requested: true } : {}),
          ...(lockFileLabel ? { path: lockFileLabel } : {}),
          ...(lockPresent || lockRequested ? { valid: lockValid } : {}),
          ...(lockValid ? { contractCount: lockCount } : {}),
          ...(lockError ? { error: lockError } : {}),
        },
        policy: {
          present: policyPresent,
          ...(policyRequested ? { requested: true } : {}),
          ...(policyFileLabel ? { path: policyFileLabel } : {}),
          ...(policyPresent || policyRequested ? { valid: policyValid } : {}),
          ...(policyMode ? { mode: policyMode } : {}),
          ...(policyValid ? { domainRuleCount: policyDomainRuleCount } : {}),
          zeroPci: true,
          ...(policyError ? { error: policyError } : {}),
        },
      },
      hints,
    };
  }

  if (!lockPresent && !policyPresent) {
    return {
      id: "project_contracts",
      label: "Project Lockfile & Policy",
      status: "pass",
      summary:
        "No project webrail.lock or webrail.policy.json found in current directory (optional; Zero-PCI card guard is always on)",
      details: {
        lockfile: { present: false },
        policy: { present: false, zeroPci: true },
      },
      hints: [
        `Pin project contracts with: ${WEBRAIL} promote <domain/intent>`,
        `Create a project policy with: ${WEBRAIL} policy init`,
      ],
    };
  }

  return {
    id: "project_contracts",
    label: "Project Lockfile & Policy",
    status: "pass",
    summary: summaryParts.join("; "),
    details: {
      lockfile: {
        present: lockPresent,
        ...(lockFileLabel ? { path: lockFileLabel } : {}),
        ...(lockPresent ? { valid: lockValid, contractCount: lockCount } : {}),
      },
      policy: {
        present: policyPresent,
        ...(policyFileLabel ? { path: policyFileLabel } : {}),
        ...(policyPresent
          ? {
              valid: policyValid,
              mode: policyMode,
              domainRuleCount: policyDomainRuleCount,
            }
          : {}),
        zeroPci: true,
      },
    },
  };
}

function isLoopbackHostName(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

function isBlockedMetadataOrInternalHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return (
    h === "metadata.google.internal" ||
    h === "metadata.goog" ||
    h === "169.254.169.254" ||
    h === "169.254.170.2" ||
    h === "fd00:ec2::254" ||
    h.endsWith(".internal") ||
    h.endsWith(".local") ||
    h.endsWith(".arpa")
  );
}

function validateRegistryOriginUrl(rawUrl: string): { origin?: string; error?: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    return { error: "Registry URL must be a valid https:// or loopback http:// origin." };
  }
  if (hasRawUrlUserinfo(trimmed)) {
    return { error: "Registry URL must not contain embedded credentials." };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { error: "Registry URL is malformed." };
  }
  if (parsed.username || parsed.password) {
    return { error: "Registry URL must not contain embedded credentials." };
  }
  if (parsed.search || parsed.hash || parsed.pathname.replace(/\/+$/, "") !== "") {
    return { error: "Registry URL must be an origin only (no path, query, or fragment)." };
  }
  const hostOk = /^[a-z0-9.-]+$/i.test(parsed.hostname) || parsed.hostname === "[::1]";
  const isHttps = parsed.protocol === "https:" && hostOk;
  const isLoopbackHttp =
    parsed.protocol === "http:" && hostOk && isLoopbackHostName(parsed.hostname);
  if (!isHttps && !isLoopbackHttp) {
    return {
      error: "Only https:// origins or loopback http:// (localhost, 127.0.0.1, [::1]) are allowed.",
    };
  }
  const bareHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (isBlockedMetadataOrInternalHost(bareHost)) {
    return { error: "Registry URL points to a blocked internal or metadata host." };
  }
  if (net.isIP(bareHost) && isPrivateOrReservedIp(bareHost) && !isLoopbackHostName(bareHost)) {
    return { error: "Registry URL points to a blocked private or reserved IP address." };
  }
  return { origin: parsed.origin };
}

function probeHealthzPinned(
  verified: VerifiedPublicUrl,
  signal: AbortSignal,
): Promise<{ status: number; isOpaqueRedirect: boolean }> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason instanceof Error ? signal.reason : new Error("Request aborted"));
      return;
    }
    const targetUrl = verified.url;
    const pinnedIp = verified.resolvedIps[0];
    if (!pinnedIp) {
      reject(new Error("No verified IP address available"));
      return;
    }
    const isHttps = targetUrl.protocol === "https:";
    const bareHost = targetUrl.hostname.replace(/^\[|\]$/g, "");
    const pinnedLookup: NonNullable<http.RequestOptions["lookup"]> = ((
      _hostname: string,
      optsOrCb: unknown,
      maybeCb?: unknown,
    ) => {
      const cb = typeof optsOrCb === "function" ? optsOrCb : maybeCb;
      const wantsAll =
        typeof optsOrCb === "object" && optsOrCb !== null && (optsOrCb as { all?: boolean }).all === true;
      if (typeof cb === "function") {
        if (wantsAll) {
          (cb as (err: null, addrs: Array<{ address: string; family: number }>) => void)(
            null,
            verified.resolvedIps.map((entry) => ({
              address: entry.address,
              family: entry.family,
            })),
          );
        } else {
          (cb as (err: null, address: string, family: number) => void)(
            null,
            pinnedIp.address,
            pinnedIp.family,
          );
        }
      }
    }) as NonNullable<http.RequestOptions["lookup"]>;

    const reqOpts: https.RequestOptions = {
      protocol: targetUrl.protocol,
      hostname: bareHost,
      port: targetUrl.port ? Number(targetUrl.port) : isHttps ? 443 : 80,
      path: `${targetUrl.pathname}${targetUrl.search}`,
      method: "GET",
      headers: {
        host: targetUrl.host,
        accept: "application/json",
      },
      lookup: pinnedLookup,
      ...(isHttps && !net.isIP(bareHost) ? { servername: bareHost } : {}),
    };

    let settled = false;
    const req = (isHttps ? https.request : http.request)(reqOpts, (res) => {
      const status = res.statusCode ?? 0;
      res.resume();
      res.destroy();
      if (!settled) {
        settled = true;
        signal.removeEventListener("abort", onAbort);
        resolve({ status, isOpaqueRedirect: false });
      }
    });

    const onAbort = () => {
      req.destroy(signal.reason instanceof Error ? signal.reason : new Error("Request aborted"));
    };
    signal.addEventListener("abort", onAbort, { once: true });

    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        signal.removeEventListener("abort", onAbort);
        reject(err);
      }
    });
    req.end();
  });
}

async function checkRegistryReachability(opts: {
  offline: boolean;
  env: NodeJS.ProcessEnv;
  configRegistryUrl?: string;
  timeoutMs: number;
  fetchImpl?: typeof fetch;
}): Promise<DoctorCheckResult> {
  if (opts.offline) {
    return {
      id: "registry",
      label: "Hosted Catalog Reachability",
      status: "pass",
      summary: "Offline mode enabled; network check skipped",
      details: {
        offline: true,
        skipped: true,
      },
    };
  }

  const rawRegistryUrl =
    opts.env.WEBRAIL_REGISTRY_URL?.trim() ||
    opts.configRegistryUrl?.trim() ||
    DEFAULT_PUBLIC_REGISTRY_URL;

  const validated = validateRegistryOriginUrl(rawRegistryUrl);
  if (!validated.origin) {
    return {
      id: "registry",
      label: "Hosted Catalog Reachability",
      status: "warn",
      summary: `Custom registry URL rejected (${validated.error ?? "invalid URL"}); local CLI works offline`,
      details: {
        reachable: false,
        rejectedUrl: true,
      },
      hints: [
        `Unset WEBRAIL_REGISTRY_URL to use ${DEFAULT_PUBLIC_REGISTRY_URL}, or pass --offline.`,
      ],
    };
  }

  const healthzUrl = `${validated.origin}/healthz`;
  const allowLoopback = isLoopbackHostName(new URL(validated.origin).hostname);
  const timeoutMs = Math.max(100, Math.min(10_000, Math.round(opts.timeoutMs)));
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new Error(`Timed out after ${timeoutMs}ms`));
  }, timeoutMs);
  timer.unref?.();

  const t0 = performance.now();
  try {
    let statusCode: number;
    let isOpaqueRedirect = false;

    if (opts.fetchImpl) {
      const resp = await opts.fetchImpl(healthzUrl, {
        method: "GET",
        headers: { accept: "application/json" },
        redirect: "manual",
        signal: controller.signal,
      });
      statusCode = resp.status;
      isOpaqueRedirect = resp.type === "opaqueredirect";
      try {
        await resp.body?.cancel();
      } catch {
        // Ignore body cancellation errors
      }
    } else {
      // Live probe: resolve DNS strictly with allowLocalhost ONLY for explicit loopback origins,
      // then connect directly to the verified pinned IP (closes DNS-rebinding & loopback SSRF).
      const verified = await assertSafePublicUrlWithIps(healthzUrl, {
        allowLocalhost: allowLoopback,
        signal: controller.signal,
      });
      const pinnedRes = await probeHealthzPinned(verified, controller.signal);
      statusCode = pinnedRes.status;
      isOpaqueRedirect = pinnedRes.isOpaqueRedirect;
    }

    const latencyMs = Math.max(1, Math.round(performance.now() - t0));

    if (statusCode === 200) {
      return {
        id: "registry",
        label: "Hosted Catalog Reachability",
        status: "pass",
        summary: `Reachable at ${healthzUrl} (HTTP 200, ${latencyMs}ms)`,
        details: {
          url: healthzUrl,
          reachable: true,
          statusCode: 200,
        },
        latencyMs,
      };
    }

    if (isOpaqueRedirect || (statusCode >= 300 && statusCode < 400)) {
      const codeLabel = statusCode > 0 ? `HTTP ${statusCode}` : "redirect";
      return {
        id: "registry",
        label: "Hosted Catalog Reachability",
        status: "warn",
        summary: `Health endpoint returned redirect ${codeLabel} (redirects are not followed; local CLI works offline)`,
        details: {
          url: healthzUrl,
          reachable: false,
          statusCode,
          redirectBlocked: true,
        },
        hints: ["Verify WEBRAIL_REGISTRY_URL or run with --offline for local-only mode."],
        latencyMs,
      };
    }

    return {
      id: "registry",
      label: "Hosted Catalog Reachability",
      status: "warn",
      summary: `Health endpoint returned HTTP ${statusCode} (local CLI works offline)`,
      details: {
        url: healthzUrl,
        reachable: false,
        statusCode,
      },
      hints: ["Local commands work without hosted catalog access, or pass --offline."],
      latencyMs,
    };
  } catch (err) {
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));
    const errText = sanitizeDoctorText(err instanceof Error ? err.message : String(err));
    const summary = timedOut
      ? `Hosted catalog health check timed out after ${timeoutMs}ms (local CLI works offline)`
      : `Hosted catalog unreachable at ${validated.origin} (local CLI works offline)`;
    return {
      id: "registry",
      label: "Hosted Catalog Reachability",
      status: "warn",
      summary,
      details: {
        url: healthzUrl,
        reachable: false,
        timedOut,
        ...(errText ? { error: errText } : {}),
      },
      hints: ["Local commands work without hosted catalog access. Pass --offline to skip this check."],
      latencyMs,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runDoctorDiagnostics(opts: DoctorOptions = {}): Promise<DoctorReport> {
  const start = performance.now();
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const cwd = path.resolve(opts.cwd ?? process.cwd());
  const homeDir = resolveHomeDir(opts, platform);
  const nodeVersion = opts.nodeVersion ?? process.versions.node;
  const offline = opts.offline === true || isTruthyEnvFlag(env.WEBRAIL_OFFLINE);
  const timeoutMs = opts.registryTimeoutMs ?? DEFAULT_REGISTRY_TIMEOUT_MS;
  const nowFn = opts.now ?? (() => new Date());

  const nodeCheck = checkNodeRuntime(nodeVersion);
  const mcpCheck = checkMcpClients(homeDir, platform, env);
  const localStateOutcome = checkLocalState(homeDir, platform, env);
  const contractsCheck = checkProjectContracts(cwd, env, opts.lockPath, opts.policyPath);

  const [browserCheck, registryCheck] = await Promise.all([
    checkPlaywrightBrowser(homeDir, opts.browserProbe ?? defaultBrowserProbe),
    checkRegistryReachability({
      offline,
      env,
      configRegistryUrl: localStateOutcome.configRegistryUrl,
      timeoutMs,
      fetchImpl: opts.fetchImpl,
    }),
  ]);

  const checks: DoctorCheckResult[] = [
    nodeCheck,
    browserCheck,
    mcpCheck,
    localStateOutcome.check,
    contractsCheck,
    registryCheck,
  ];

  let pass = 0;
  let warn = 0;
  let fail = 0;
  for (const c of checks) {
    if (c.status === "pass") pass++;
    else if (c.status === "warn") warn++;
    else fail++;
  }

  const overallStatus: DoctorCheckStatus = fail > 0 ? "fail" : warn > 0 ? "warn" : "pass";
  const durationMs = Math.max(1, Math.round(performance.now() - start));

  return {
    ok: fail === 0,
    status: overallStatus,
    generatedAt: nowFn().toISOString(),
    checks,
    summary: {
      total: checks.length,
      pass,
      warn,
      fail,
      durationMs,
    },
  };
}

export function formatDoctorReport(report: DoctorReport): string {
  const lines: string[] = ["Webrail Doctor", ""];

  for (const check of report.checks) {
    const tag =
      check.status === "pass" ? "[PASS]" : check.status === "warn" ? "[WARN]" : "[FAIL]";
    lines.push(`  ${tag} ${check.label}: ${check.summary}`);
    if (check.hints && check.hints.length > 0) {
      for (const hint of check.hints) {
        lines.push(`         -> ${hint}`);
      }
    }
  }

  const warnWord = report.summary.warn === 1 ? "warning" : "warnings";
  lines.push("");
  lines.push(
    `Summary: ${report.summary.pass} passed, ${report.summary.warn} ${warnWord}, ${report.summary.fail} failed (${report.summary.durationMs}ms)`,
  );

  if (report.status === "pass") {
    lines.push("Overall status: PASS");
  } else if (report.status === "warn") {
    lines.push("Overall status: WARN (ready to use with optional recommendations above)");
  } else {
    lines.push(
      `Overall status: FAIL (fix the failed checks above and re-run \`${WEBRAIL} doctor\`)`,
    );
  }

  return lines.join("\n");
}
