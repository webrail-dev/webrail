import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { withExclusiveFileLock } from "../config/user-config.js";

const SERVICE = "webrail";
const TOOL = "/usr/bin/security";
const KEY_RE = /^[0-9a-f]{64}$/;
/** What `security` exits with when there is no such item. */
const NOT_FOUND = 44;

export type KeyName = "vault" | "sessions";

export interface Keychain {
  /** The key, or null when the keychain has none. Throws when the keychain cannot be read. */
  get(name: KeyName): string | null;
  set(name: KeyName, value: string): void;
  delete(name: KeyName): void;
}

/** The keychain of the person who is signed in to this Mac, or the keychain file given (for tests). */
export function macKeychain(file?: string): Keychain {
  const where = file ? [file] : [];
  const item = (name: KeyName) => ["-s", SERVICE, "-a", name];
  const run = (args: string[], input?: string) =>
    execFileSync(TOOL, args, { input, encoding: "utf-8", timeout: 10_000, stdio: ["pipe", "pipe", "pipe"] });
  return {
    get(name) {
      try {
        return run(["find-generic-password", ...item(name), "-w", ...where]).trim() || null;
      } catch (err) {
        if ((err as { status?: number }).status === NOT_FOUND) return null;
        throw new Error("the keychain did not answer");
      }
    },
    set(name, value) {
      if (!KEY_RE.test(value) || where.some((f) => /["\\\n]/.test(f))) throw new Error("not a webrail key");
      // Through standard input: arguments are visible to every program on the computer.
      const target = where.map((f) => ` "${f}"`).join("");
      run(["-i"], `add-generic-password -U -s ${SERVICE} -a ${name} -l "webrail encryption key (${name})" -w ${value}${target}\n`);
    },
    delete(name) {
      run(["delete-generic-password", ...item(name), ...where]);
    },
  };
}

/** Only the two keys of the person's own `~/.webrail` use the keychain. Any other folder keeps its key beside it. */
function keychainFor(name: KeyName, keyPath: string): Keychain | null {
  if (process.platform !== "darwin") return null;
  let home: string;
  try {
    home = os.userInfo().homedir;
  } catch {
    return null;
  }
  const own = { vault: ["vault.key"], sessions: ["sessions", "session.key"] }[name];
  return path.resolve(keyPath) === path.join(home, ".webrail", ...own) ? macKeychain() : null;
}

const NOTE = "moved-to-keychain.txt";

/**
 * A folder in the place of the key file says that the key is in the keychain. Versions of webrail that
 * do not know the keychain stop at a folder. They would make a new key when there is nothing, and 1.3
 * takes an empty file for a key.
 */
export function keyIsInKeychain(keyPath: string): boolean {
  return fs.statSync(keyPath, { throwIfNoEntry: false })?.isDirectory() === true;
}

function leaveNote(keyPath: string): void {
  if (keyIsInKeychain(keyPath)) return;
  const old = `${keyPath}.${process.pid}.old`;
  if (fs.existsSync(keyPath)) fs.renameSync(keyPath, old);
  try {
    fs.mkdirSync(keyPath, { mode: 0o700 });
    fs.writeFileSync(
      path.join(keyPath, NOTE),
      "The key is in the login keychain of this Mac (item \"webrail\"). Keep this folder: it tells webrail where to look.\n",
      { mode: 0o600 },
    );
  } catch (err) {
    if (!keyIsInKeychain(keyPath) && fs.existsSync(old)) fs.renameSync(old, keyPath);
    throw err;
  }
  fs.rmSync(old, { force: true });
}

/** Makes room for the key file. Whatever else somebody put into the folder stays, under another name. */
function takeNoteAway(keyPath: string): void {
  fs.rmSync(path.join(keyPath, NOTE), { force: true });
  if (fs.readdirSync(keyPath).length === 0) fs.rmdirSync(keyPath);
  else fs.renameSync(keyPath, `${keyPath}.${process.pid}.folder`);
}

/** A stop in the middle of a move or of a write can leave the key under another name. Only a copy of `key` goes. */
function removeLeftovers(keyPath: string, key: string): void {
  const dir = path.dirname(keyPath);
  const base = `${path.basename(keyPath)}.`;
  for (const file of fs.readdirSync(dir)) {
    const name = file.replace(/^\./, "");
    if (!name.startsWith(base) || !/^\d+\.(?:old|[0-9a-f]+\.tmp)$/.test(name.slice(base.length))) continue;
    const at = path.join(dir, file);
    try {
      if (fs.lstatSync(at).isFile() && fs.readFileSync(at, "utf-8").trim() === key) fs.rmSync(at);
    } catch {
      // Another process removed it.
    }
  }
}

/** True when a person wants the keys in files, also on a Mac. */
export const keptOut = () => /^(?:off|0|false|no)$/i.test(process.env.WEBRAIL_KEYCHAIN?.trim() ?? "");

/** Keys that came from the keychain, so that it is asked once for each process. */
const known = new Map<string, string>();
/** Key files that could not move to the keychain. They are not tried again in this process. */
const stay = new Set<string>();

/**
 * The key that encrypts what is saved on this computer. On a Mac it is in the login keychain.
 *
 * With a new key everything saved before is lost. So a key that is saved somewhere but cannot be read
 * is an error here, never a reason to make another one.
 */
export function loadOrCreateKey(opts: {
  name: KeyName;
  keyPath: string;
  /** The content of the key file, or null when there is none. Not asked when the key is in the keychain. */
  readFile: () => string | null;
  writeFile: (content: string) => void;
  /** Whether something was saved with a key before. */
  hasData: () => boolean;
  keychain?: Keychain | null;
}): string {
  const { name, keyPath, readFile, writeFile } = opts;
  const keychain = opts.keychain === undefined ? keychainFor(name, keyPath) : opts.keychain;
  const cached = known.get(keyPath);
  if (keyIsInKeychain(keyPath)) {
    if (cached && !keptOut()) return cached;
  } else {
    const first = readFile();
    if (first && (!keychain || keptOut() || stay.has(keyPath) || !KEY_RE.test(first))) return first;
  }

  return withExclusiveFileLock(
    keyPath,
    () => {
      if (keyIsInKeychain(keyPath)) {
        const key = fromKeychain(keychain, name, keyPath);
        removeLeftovers(keyPath, key);
        if (!keptOut()) return remember(keyPath, key);
        takeNoteAway(keyPath);
        writeFile(key + "\n");
        known.delete(keyPath);
        try {
          keychain?.delete(name);
        } catch {
          // The key is in the file again. A copy left in the keychain does no harm.
        }
        return key;
      }
      const inFile = readFile();
      if (inFile && !KEY_RE.test(inFile)) return inFile;
      if (keychain && !keptOut()) {
        let existing: string | null = null;
        let answers = true;
        try {
          existing = keychain.get(name);
        } catch {
          answers = false;
        }
        // The key file is gone and the keychain is locked: the key can well be in there.
        if (!answers && !inFile && opts.hasData()) throw locked();
        // Another key is there: data somewhere may still need it, so it is left alone. So is an item that is no key.
        if (answers && !(existing && (!KEY_RE.test(existing) || (inFile && existing !== inFile)))) {
          const key = inFile ?? existing ?? crypto.randomBytes(32).toString("hex");
          try {
            if (existing !== key) keychain.set(name, key);
            if (keychain.get(name) === key) {
              leaveNote(keyPath);
              removeLeftovers(keyPath, key);
              return remember(keyPath, key);
            }
          } catch {
            // The key stays in the file.
          }
          stay.add(keyPath);
          if (!inFile) writeFile(key + "\n");
          return key;
        }
        // No keychain here, for example over SSH. The key stays in the file until the next start.
        stay.add(keyPath);
      }
      if (inFile) return inFile;
      // The key goes back to its file with "off". A stop on the way leaves it in the keychain only.
      if (keychain && keptOut() && opts.hasData()) {
        let left: string | null;
        try {
          left = keychain.get(name);
        } catch {
          throw locked();
        }
        if (left && KEY_RE.test(left)) {
          writeFile(left + "\n");
          return left;
        }
      }
      const key = crypto.randomBytes(32).toString("hex");
      writeFile(key + "\n");
      return key;
    },
    { timeoutMs: 15_000, staleMs: 60_000 },
  );
}

function remember(keyPath: string, key: string): string {
  known.set(keyPath, key);
  return key;
}

function fromKeychain(keychain: Keychain | null, name: KeyName, keyPath: string): string {
  let key: string | null = null;
  try {
    key = keychain?.get(name) ?? null;
  } catch {
    throw locked();
  }
  if (key && !KEY_RE.test(key)) {
    throw new Error(`KEY_NOT_FOUND: The item "webrail" (${name}) in this Mac's keychain is not a key of webrail, so what was saved cannot be read.`);
  }
  if (!key && !keychain) {
    throw new Error(
      `KEY_NOT_FOUND: The key for what webrail saved is in the keychain of the Mac that "${keyPath}" comes from, so it cannot be read here.`,
    );
  }
  if (!key) {
    throw new Error(
      `KEY_NOT_FOUND: The key for what webrail saved is not in this Mac's keychain, so it cannot be read. ` +
        `If you moved the folder from another Mac, sign in again here: run \`webrail logout\`, then delete "${keyPath}".`,
    );
  }
  return key;
}

function locked(): Error {
  return new Error(
    `KEYCHAIN_LOCKED: The key for what webrail saved is in your Mac's keychain, and this terminal cannot read it. ` +
      `Over SSH, run \`security unlock-keychain\` first. To keep the key in a file instead, run ` +
      `\`WEBRAIL_KEYCHAIN=off webrail session list\` and \`WEBRAIL_KEYCHAIN=off webrail vault list\` once in Terminal on the Mac itself.`,
  );
}

/** For tests: forget the keys read from the keychain. */
export function forgetKnownKeys(): void {
  known.clear();
  stay.clear();
}
