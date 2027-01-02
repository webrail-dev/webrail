import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { OwnAnswer } from "./run-own.js";

/**
 * An agent and a timetable may start the same change at the same moment, each in a program of its own. The first one does
 * it. The others wait and get its answer, and send nothing themselves.
 */
const dir = (): string => path.join(os.homedir(), ".webrail", "under-way");
const WAITS_MS = 5 * 60_000;
const isAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
};
/** The one at work says every minute that it still is. A mark that nobody has touched for longer, or from before the computer was started, is left over. */
const TOUCHES_MS = 60_000;
const IS_OLD_MS = 15 * 60_000;
const touchedAt = (file: string): number => { try { return fs.statSync(file).mtimeMs; } catch { return Date.now(); } };
async function isLeftOver(file: string, pid: number): Promise<boolean> {
  if (!isAlive(pid)) return true;
  const at = touchedAt(file);
  if (at < Date.now() - os.uptime() * 1000) return true;
  if (Date.now() - at < IS_OLD_MS) return false;
  // The computer may have slept. Whoever is still at work says so within a moment.
  await new Promise((r) => setTimeout(r, 2500));
  return touchedAt(file) === at;
}
const read = <T>(file: string): T | null => { try { return JSON.parse(fs.readFileSync(file, "utf8")) as T; } catch { return null; } };

const fileOf = (name: string): string => path.join(dir(), `${crypto.createHash("sha256").update(name).digest("hex").slice(0, 24)}.json`);
/** Somebody is at it at this moment. */
export const isUnderWay = (name: string): boolean => {
  const pid = read<{ pid: number }>(fileOf(name))?.pid;
  return pid !== undefined && isAlive(pid) && Date.now() - touchedAt(fileOf(name)) < IS_OLD_MS;
};

export async function oneAtATime(name: string, go: () => Promise<OwnAnswer | null>): Promise<OwnAnswer | null> {
  fs.mkdirSync(dir(), { recursive: true, mode: 0o700 });
  const file = fileOf(name);
  const [isWaitedFor, answered] = [`${file}.wait`, `${file}.answer`];
  const by = `${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  for (let i = 0; i < 5; i++) {
    try {
      fs.writeFileSync(file, JSON.stringify({ by, pid: process.pid }), { flag: "wx", mode: 0o600 });
      for (const f of [isWaitedFor, answered]) fs.rmSync(f, { force: true });
      const touching = setInterval(() => { try { fs.utimesSync(file, new Date(), new Date()); } catch { /* it is gone */ } }, TOUCHES_MS);
      touching.unref();
      try {
        const r = await go();
        // The answer lies there only when somebody waits for it.
        if (r && fs.existsSync(isWaitedFor)) fs.writeFileSync(answered, JSON.stringify({ by, answer: { ok: r.ok, body: r.body } }), { mode: 0o600 });
        return r;
      } finally {
        clearInterval(touching);
        fs.rmSync(file, { force: true });
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
    const first = read<{ by: string; pid: number }>(file);
    if (first && (await isLeftOver(file, first.pid))) {
      // It ended in the middle, some time ago. Somebody else may have seen that as well, and be at work already.
      if (read<{ by: string }>(file)?.by === first.by) fs.rmSync(file, { force: true });
      continue;
    }
    fs.writeFileSync(isWaitedFor, "", { mode: 0o600 });
    for (const until = Date.now() + WAITS_MS; Date.now() < until && fs.existsSync(file) && (!first || isAlive(first.pid)); ) await new Promise((r) => setTimeout(r, 200));
    const r = read<{ by: string; answer: OwnAnswer }>(answered);
    fs.rmSync(answered, { force: true });
    // It was not allowed to, by rules that hold where it was started. Whether this one is allowed is another question.
    if (r && r.answer.body.mode === "blocked") continue;
    if (r && (!first || r.by === first.by)) return { ...r.answer, body: { ...r.answer.body, note: "Another program was doing the same at this moment. This is its answer, and nothing was sent a second time." } };
    break;
  }
  return { ok: false, body: { ok: false, errorCode: "WRITE_OUTCOME_UNCERTAIN", error: "Another program was doing the same at this moment, and its answer is not known here. Look on the site. This one has sent nothing." } };
}
