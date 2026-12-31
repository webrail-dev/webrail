import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** What the agent of the person says when it is done. Everything else was written down while it worked. */
export interface Goal {
  domain: string;
  intent: string;
  task: string;
  /** What came from the person, by name, with the values of this time. */
  given: Record<string, string | number | boolean>;
  /** What was found, or what the page showed after a change. */
  answer: Record<string, unknown>;
  changes: boolean;
  record: string[];
  files: string[];
  signedIn: boolean;
  /** Other values that the person may ask for. Chosen before anything was written, and not by who writes it. */
  others?: Record<string, string | number | boolean>[];
  /** Somebody has read the recording, and the first run did what it says. */
  isRead?: true;
  /** The first run did not find the answer, and what it said is not one. Whoever writes looks for it. */
  notFound?: string;
}
export interface Recording {
  id: string;
  at: string;
  goal: Goal;
  steps: { tool: string; args: unknown; result: string }[];
  requests: { method: string; url: string; status: number; sent?: string; got: string }[];
}

/** Every tool is written down but the one that ends the recording: whichever way a task was done, it can be learned from. */
const ENDS = "webrail_remember";
const cut = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n)}…` : s);
export const recordingsDir = (): string => path.join(os.homedir(), ".webrail", "recordings");

/** Writes down a first run while it happens, whatever the agent is and whether or not it thinks of it. */
export class FirstRun {
  private steps: Recording["steps"] = [];
  private requests = new Map<string, Recording["requests"]>();

  note(tool: string, args: unknown, result: string, requestsOf: (sessionId: string) => Recording["requests"]): void {
    if (tool === ENDS) return;
    this.steps.push({ tool, args, result: cut(result, 5000) });
    if (this.steps.length > 60) this.steps.shift();
    const session = /"sessionId"\s*:\s*"([^"]+)"/.exec(result)?.[1];
    const seen = session ? requestsOf(session) : [];
    if (session && seen.length > 0) this.requests.set(session, seen);
  }

  hasSteps(): boolean {
    return this.steps.length > 0;
  }

  /** What has been recorded so far. It goes on when the task was not done yet. */
  soFar(): Recording["steps"] {
    return this.steps;
  }

  finish(goal: Goal): Recording {
    const rec: Recording = { id: crypto.randomBytes(6).toString("hex"), at: new Date().toISOString(), goal, steps: this.steps, requests: [...this.requests.values()].flat().slice(-60) };
    this.steps = [];
    this.requests.clear();
    return rec;
  }
}

/** Hands the recording to a process of its own, so that it is finished also when the agent goes away. */
export function startCompiling(rec: Recording): string {
  fs.mkdirSync(recordingsDir(), { recursive: true, mode: 0o700 });
  const file = path.join(recordingsDir(), `${rec.id}.json`);
  fs.writeFileSync(file, JSON.stringify(rec), { mode: 0o600 });
  const main = path.join(path.dirname(fileURLToPath(import.meta.url)), "compile-main.js");
  spawn(process.execPath, [main, file], { detached: true, stdio: "ignore", env: process.env, windowsHide: true }).unref();
  return file;
}
