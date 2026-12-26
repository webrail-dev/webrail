import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isPidAliveForLock } from "./user-config.js";

/**
 * One at a time on this computer, also when several programs want the same thing. Returns how to end the turn, or null
 * when it did not come within `maxWaitMs`. A program that was ended leaves its file behind; nobody waits for that.
 */
export async function takeFileTurn(file: string, { maxWaitMs, longestMs = 4 * 60_000 }: { maxWaitMs: number; longestMs?: number }): Promise<(() => void) | null> {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const mine = `${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  for (const until = Date.now() + maxWaitMs; ; ) {
    try {
      fs.writeFileSync(file, mine, { flag: "wx", mode: 0o600 });
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    }
    try {
      const holder = fs.readFileSync(file, "utf8");
      const age = Date.now() - fs.statSync(file).mtimeMs;
      // Between making the file and writing into it there is a moment in which it is empty.
      if (age > longestMs || (holder ? !isPidAliveForLock(Number(holder.split(".")[0])) : age > 5_000)) {
        if (fs.readFileSync(file, "utf8") === holder) fs.rmSync(file, { force: true });
        continue;
      }
    } catch {
      continue;
    }
    if (Date.now() > until) return null;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return () => {
    try {
      if (fs.readFileSync(file, "utf8") === mine) fs.rmSync(file, { force: true });
    } catch {
      // already gone
    }
  };
}
