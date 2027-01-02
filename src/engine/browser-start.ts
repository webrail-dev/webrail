import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { stripVTControlCharacters } from "node:util";
import { chromium } from "playwright";
import { INSTALL_BROWSER } from "../config/own-command.js";
import { sanitizeDiagnosticMessage } from "./extractor.js";
import { sanitizeForTerminal } from "./text-sanitize.js";

const IS_NOT_THERE = /executable doesn't exist|distribution '[^']*' is not (?:found|supported)/i;
const MAX_REASON = 300;

/** What the browser itself said before it ended. The rest of the message is the command line and a log of it. */
function reasonOf(message: string): string {
  const [head = "", log = ""] = message.split(/\r?\n(?:Browser logs|Call log):/);
  const said = [...log.matchAll(/^(?:\s*- )?\[pid=\d+\]\[err\] (.+)$/gm)].map((line) => line[1]!);
  const fatal = said.find((line) => /:FATAL:/.test(line));
  const ended = /<process did exit: ([^>\n]+)>/.exec(message)?.[1];
  const reason =
    fatal ??
    (said.length > 0 ? said.slice(-2).join("; ") : ended ? `it ended at once (${ended})` : head.replace(/^browserType\.\w+: /, "").replace(/[\u2500-\u257f]+/g, " "));
  const clean = sanitizeForTerminal(sanitizeDiagnosticMessage(reason.replaceAll(os.homedir(), "~")))
    .replace(/\[[^\]\s]*:(?:FATAL|ERROR|WARNING|INFO):[^\]\s]*\] /g, "")
    .replace(/\s+/g, " ")
    .replace(/[.\s]+$/, "");
  return clean.length > MAX_REASON ? `${clean.slice(0, MAX_REASON)}...` : clean;
}

/**
 * Chrome and Edge do not start on Windows where the home has no AppData\\Local, and say something about another folder. Every
 * person has it. An agent that runs with an empty folder as its home does not.
 */
export function makeRoomForBrowser(): void {
  if (process.platform !== "win32") return;
  try {
    fs.mkdirSync(path.join(os.homedir(), "AppData", "Local"), { recursive: true });
  } catch {
    // then the browser says what is wrong
  }
}

/**
 * The Chromium that webrail starts. Each version of Playwright brings its own, and people install it once. So after an update
 * of webrail, or beside a project with another Playwright, the one that is there is used. Undefined where none is.
 */
export function chromiumHere(own = chromium.executablePath()): string | undefined {
  if (fs.existsSync(own)) return own;
  const parts = own.split(path.sep);
  const at = parts.findIndex((part) => /^chromium-\d+$/.test(part));
  if (at < 0) return undefined;
  const all = parts.slice(0, at).join(path.sep);
  const inside = parts.slice(at + 2).join(path.sep);
  try {
    return fs
      .readdirSync(all)
      .filter((name) => /^chromium-\d+$/.test(name))
      .sort((a, b) => Number(b.slice(9)) - Number(a.slice(9)))
      .flatMap((name) => fs.readdirSync(path.join(all, name)).filter((sub) => sub.startsWith("chrome-")).map((sub) => path.join(all, name, sub, inside)))
      .find((file) => fs.existsSync(file));
  } catch {
    return undefined;
  }
}

/**
 * The error for a launch in which every browser failed. "Install one" helps only where none is installed. One that is
 * there and does not start has a reason of its own, and whoever reads the message needs that one.
 */
export function noBrowserStarted(failures: readonly unknown[]): Error {
  const messages = failures.map((err) => stripVTControlCharacters(err instanceof Error ? err.message : String(err)));
  const there = messages.find((message) => !IS_NOT_THERE.test(message));
  if (there === undefined) {
    return new Error(`No Chromium/Chrome browser found on this machine. Install Google Chrome or run: ${INSTALL_BROWSER}`);
  }
  // macOS ties a program to the login it was started in. After a logout it runs on, but starts no browser any more.
  const hint = /bootstrap_check_in/.test(there)
    ? " macOS did not let this program start it. If this program has been running since before the last logout, stop it and start it again."
    : "";
  return new Error(`BROWSER_LAUNCH_FAILED: A browser is installed on this machine, but it did not start: ${reasonOf(there)}.${hint}`);
}
