import os from "node:os";
import { stripVTControlCharacters } from "node:util";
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
