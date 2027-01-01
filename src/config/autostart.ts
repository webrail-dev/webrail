import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const LABEL = "dev.webrail.sessions";
const UNIT = "webrail-sessions.service";
/** All accounts of a computer share one list of tasks, so the name says whose this is. */
const taskOf = (userId: string) => `webrail sessions ${userId}`;
/** How often a keeper that was started with `--while <file>` looks whether the file is still there. */
export const KEEPER_LOOKS_EVERY_MS = 1_500;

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
  if (process.platform === "win32") return path.join(os.homedir(), ".webrail", "sessions-task.xml");
  return null;
}

/** The folder of a project goes one day, and what was installed in it with it. */
const isInProject = (cli: string): boolean => {
  const at = cli.indexOf(`${path.sep}node_modules${path.sep}`);
  return at > 0 && fs.existsSync(path.join(cli.slice(0, at), "package.json"));
};

/** Command that keeps every saved session signed in. An npx cache can be emptied, so npx itself is used then. A starter outlives the version that it starts. */
export function keeperCommand(cliPath = process.argv[1] ?? "", nodePath = process.execPath, starter = process.env.WEBRAIL_STARTER?.trim()): string[] {
  let real = cliPath;
  try {
    real = fs.realpathSync(cliPath);
  } catch {
    // keep the path as given
  }
  const args = ["session", "keepalive", "--all", "--daemon"];
  if (starter) return [starter, ...args];
  const npx = path.join(path.dirname(nodePath), process.platform === "win32" ? "npx.cmd" : "npx");
  return (/[\\/]_npx[\\/]/.test(real) || isInProject(real)) && fs.existsSync(npx)
    ? [npx, "-y", "webrail", ...args]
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
Environment="PATH=${path.dirname(command[0]!).replace(/%/g, "%%")}:/usr/local/bin:/usr/bin:/bin"
ExecStart=${quoted}
Restart=on-failure
RestartSec=60

[Install]
WantedBy=default.target
`;
}

/**
 * Task for the Windows Task Scheduler, for the account of this person only and without administrator rights.
 * - A program for the terminal would put a window on the screen, so it runs in a terminal that has none.
 * - The scheduler does not start a program again that ended with an error. So it looks every five minutes and does
 *   nothing while the program is running.
 * - Without a time limit of zero it would end the program after three days.
 * - Ending the task would end only that terminal, and what runs in it would go on alone. So the program looks itself
 *   whether its definition is still there (`--while`), and stops when it is gone.
 */
export function windowsTaskDefinition(command: string[], logFile: string, userId: string, system32: string): string {
  const inner = `${command.map((c) => `"${c}"`).join(" ")} 2>>"${logFile}"`;
  // cmd.exe replaces %NAME% also between quotes, and there is no safe way to write it so that it does not.
  if (inner.split("%").length > 2) {
    throw new Error("AUTOSTART_FAILED: The folder of webrail or of your account has % signs in its name, and Windows would start something else. Install webrail in another folder, or run `webrail session keepalive --all --daemon` yourself.");
  }
  const args = `--headless "${path.win32.join(system32, "cmd.exe")}" /d /v:off /s /c "${inner}"`;
  return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Keep saved webrail sessions signed in</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>${xml(userId)}</UserId></LogonTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>${xml(userId)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>${xml(path.win32.join(system32, "conhost.exe"))}</Command><Arguments>${xml(args)}</Arguments></Exec>
  </Actions>
</Task>
`;
}

const system32 = () => path.win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32");
const schtasks = (...args: string[]) => run(path.win32.join(system32(), "schtasks.exe"), args);

/** Number of the account that is signed in. Its name may hold letters that a program of the terminal writes differently. */
async function windowsUserId(): Promise<string> {
  const { output } = await run(path.win32.join(system32(), "whoami.exe"), ["/user", "/fo", "csv", "/nh"]);
  const id = /"(S-1-[\d-]+)"/.exec(output)?.[1];
  if (!id) throw new Error("AUTOSTART_FAILED: Windows did not say which account is signed in.");
  return id;
}

function run(file: string, args: string[]): Promise<{ ok: boolean; output: string }> {
  return new Promise((resolve) => {
    execFile(file, args, { timeout: 15_000, windowsHide: true }, (err, stdout, stderr) => {
      resolve({ ok: !err, output: `${stdout}${stderr}`.trim() });
    });
  });
}

const launchdTarget = () => `gui/${process.getuid?.() ?? 0}`;

export function autostartState(): AutostartState {
  const file = definitionPath();
  return file ? { supported: true, enabled: fs.existsSync(file), file } : { supported: false, enabled: false };
}

/** Of two programs that set it up at the same moment the later one waits, or the keeper of the first would stay beside it. */
async function oneByOne<T>(work: () => Promise<T>): Promise<T> {
  const lock = path.join(os.homedir(), ".webrail", "autostart.lock");
  for (const until = Date.now() + 30_000; ; await new Promise((r) => setTimeout(r, 200))) {
    try {
      fs.mkdirSync(lock);
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      // Whoever held it was ended in the middle of it.
      if (Date.now() > until) fs.rmSync(lock, { recursive: true, force: true });
    }
  }
  try {
    return await work();
  } finally {
    fs.rmSync(lock, { recursive: true, force: true });
  }
}

export async function enableAutostart(command = keeperCommand()): Promise<AutostartState> {
  const file = definitionPath();
  if (!file) return { supported: false, enabled: false };
  const logDir = path.join(os.homedir(), ".webrail");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
  return oneByOne(() => setUp(file, command, path.join(logDir, "sessions.log")));
}

async function setUp(file: string, command: string[], logFile: string): Promise<AutostartState> {
  let started: { ok: boolean; output: string };
  if (process.platform === "win32") {
    // The scheduler reads the file as UTF-16, and only with the mark at its start.
    const userId = await windowsUserId();
    const task = taskOf(userId);
    const definition = `\ufeff${windowsTaskDefinition([...command, "--while", file], logFile, userId, system32())}`;
    if (fs.existsSync(file)) {
      fs.rmSync(file);
      await new Promise((resolve) => setTimeout(resolve, 2 * KEEPER_LOOKS_EVERY_MS));
    }
    fs.writeFileSync(file, definition, { encoding: "utf16le", mode: 0o600 });
    started = await schtasks("/Create", "/TN", task, "/XML", file, "/F");
    if (started.ok) started = await schtasks("/Run", "/TN", task);
    if (!started.ok) await schtasks("/Delete", "/TN", task, "/F");
  } else {
    const mac = process.platform === "darwin";
    if (fs.existsSync(file) && mac) await run("launchctl", ["bootout", `${launchdTarget()}/${LABEL}`]);
    fs.writeFileSync(file, mac ? launchdDefinition(command, logFile) : systemdDefinition(command), { encoding: "utf-8", mode: 0o644 });
    started = mac
      ? await run("launchctl", ["bootstrap", launchdTarget(), file])
      : await run("systemctl", ["--user", "enable", "--now", UNIT]);
  }
  if (!started.ok) {
    fs.rmSync(file, { force: true });
    const why = started.output || "The system refused to start the background check.";
    // Often nobody is there who could read it (`replaceKeeper`).
    fs.appendFileSync(logFile, `${new Date().toISOString()} The background check could not be started: ${why.replace(/\s+/g, " ").slice(0, 500)}\n`, { mode: 0o600 });
    throw new Error(`AUTOSTART_FAILED: ${why}`);
  }
  return autostartState();
}

let isReplaced = false;
/**
 * A keeper of an earlier version cannot read a key that has moved. It goes on without a word and keeps nobody signed in,
 * so this version takes its place. That goes on by itself: whoever is at work does not wait for it.
 */
export function replaceKeeper(): void {
  const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "cli.js");
  if (isReplaced || process.argv.includes("--while") || !autostartState().enabled || !fs.existsSync(cli)) return;
  isReplaced = true;
  spawn(process.execPath, [cli, "session", "autostart", "on"], { detached: true, stdio: "ignore", windowsHide: true }).on("error", () => {}).unref();
}

export async function disableAutostart(): Promise<AutostartState> {
  const file = definitionPath();
  if (!file || !fs.existsSync(file)) return autostartState();
  if (process.platform === "darwin") await run("launchctl", ["bootout", `${launchdTarget()}/${LABEL}`]);
  else if (process.platform === "win32") {
    const task = taskOf(await windowsUserId());
    const gone = await schtasks("/Delete", "/TN", task, "/F");
    if (!gone.ok && (await schtasks("/Query", "/TN", task)).ok) throw new Error(`AUTOSTART_FAILED: ${gone.output || "Windows did not remove the task."}`);
  } else await run("systemctl", ["--user", "disable", "--now", UNIT]);
  fs.rmSync(file, { force: true });
  return autostartState();
}
