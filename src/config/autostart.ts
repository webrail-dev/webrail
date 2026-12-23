import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const LABEL = "dev.webrail.sessions";
const UNIT = "webrail-sessions.service";

export interface AutostartState {
  supported: boolean;
  enabled: boolean;
  file?: string;
}

function definitionPath(): string | null {
  if (process.platform === "darwin") {
    return path.join(os.homedir(), "Library", "LaunchAgents", `${LABEL}.plist`);
  }
  if (process.platform === "linux") {
    const base = process.env.XDG_CONFIG_HOME?.trim() || path.join(os.homedir(), ".config");
    return path.join(base, "systemd", "user", UNIT);
  }
  return null;
}

/** Command that keeps every saved session signed in. An npx cache can be emptied, so npx itself is used then. */
export function keeperCommand(cliPath = process.argv[1] ?? "", nodePath = process.execPath): string[] {
  let real = cliPath;
  try {
    real = fs.realpathSync(cliPath);
  } catch {
    // keep the path as given
  }
  const args = ["session", "keepalive", "--all", "--daemon"];
  return /[\\/]_npx[\\/]/.test(real)
    ? [path.join(path.dirname(nodePath), "npx"), "-y", "webrail", ...args]
    : [nodePath, real, ...args];
}

const xml = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function launchdDefinition(command: string[], logFile: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
${command.map((c) => `    <string>${xml(c)}</string>`).join("\n")}
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>${xml(`${path.dirname(command[0]!)}:/usr/local/bin:/usr/bin:/bin`)}</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>60</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardErrorPath</key><string>${xml(logFile)}</string>
</dict>
</plist>
`;
}

export function systemdDefinition(command: string[]): string {
  const quoted = command.map((c) => `"${c.replace(/(["\\$%])/g, (m) => (m === "%" ? "%%" : `\\${m}`))}"`).join(" ");
  return `[Unit]
Description=Keep saved webrail sessions signed in

[Service]
ExecStart=${quoted}
Restart=on-failure
RestartSec=60

[Install]
WantedBy=default.target
`;
}

function run(file: string, args: string[]): Promise<{ ok: boolean; output: string }> {
  return new Promise((resolve) => {
    execFile(file, args, { timeout: 15_000 }, (err, stdout, stderr) => {
      resolve({ ok: !err, output: `${stdout}${stderr}`.trim() });
    });
  });
}

const launchdTarget = () => `gui/${process.getuid?.() ?? 0}`;

export function autostartState(): AutostartState {
  const file = definitionPath();
  return file ? { supported: true, enabled: fs.existsSync(file), file } : { supported: false, enabled: false };
}

export async function enableAutostart(command = keeperCommand()): Promise<AutostartState> {
  const file = definitionPath();
  if (!file) return { supported: false, enabled: false };
  const logDir = path.join(os.homedir(), ".webrail");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
  const mac = process.platform === "darwin";
  const before = fs.existsSync(file);
  if (before && mac) await run("launchctl", ["bootout", `${launchdTarget()}/${LABEL}`]);
  fs.writeFileSync(
    file,
    mac ? launchdDefinition(command, path.join(logDir, "sessions.log")) : systemdDefinition(command),
    { encoding: "utf-8", mode: 0o644 },
  );
  const started = mac
    ? await run("launchctl", ["bootstrap", launchdTarget(), file])
    : await run("systemctl", ["--user", "enable", "--now", UNIT]);
  if (!started.ok) {
    fs.rmSync(file, { force: true });
    throw new Error(`AUTOSTART_FAILED: ${started.output || "The system refused to start the background check."}`);
  }
  return autostartState();
}

export async function disableAutostart(): Promise<AutostartState> {
  const file = definitionPath();
  if (!file || !fs.existsSync(file)) return autostartState();
  if (process.platform === "darwin") await run("launchctl", ["bootout", `${launchdTarget()}/${LABEL}`]);
  else await run("systemctl", ["--user", "disable", "--now", UNIT]);
  fs.rmSync(file, { force: true });
  return autostartState();
}
