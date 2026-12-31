import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { replaceKeeper } from "../config/autostart.js";
import { WEBRAIL } from "../config/own-command.js";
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
  /** What is said about it. Without this it is the keychain of a Mac. */
  words?: Words;
}

interface Words {
  /** Stands in the folder that takes the place of the key file. */
  note: string;
  /** The key is there and cannot be read now. */
  locked: string;
  /** There is no key. */
  missing: string;
  /** The key could not be put there and stays in its file. */
  notMoved?: string;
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

/** What Windows does for one account: only the same account on the same computer opens what it has sealed (DPAPI). */
export interface Sealer {
  seal(plain: string): string;
  open(sealed: string): string;
}

/** Windows itself, asked through the PowerShell that is part of it, so that nothing has to be installed. */
export const windowsSealer: Sealer = {
  seal: (plain) => askWindows("[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($given), $null, 'CurrentUser'))", plain),
  open: (sealed) => askWindows("[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($given), $null, 'CurrentUser'))", sealed),
};

function askWindows(what: string, given: string): string {
  const tool = path.win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  // A PowerShell of another version hands down where its own parts are, and this one cannot use them.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^PSModulePath$/i.test(k)));
  // Through standard input: arguments are visible to every program on the computer.
  const script = `$ErrorActionPreference = 'Stop'; [void][Reflection.Assembly]::LoadWithPartialName('System.Security'); $given = [Console]::In.ReadToEnd().Trim(); [Console]::Out.Write((${what}))`;
  return execFileSync(tool, ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], { input: given, env, encoding: "utf-8", timeout: 10_000, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] }).trim();
}

/** The key, sealed for this Windows account, in a file beside the place where it would lie open. */
export function windowsKeychain(keyPath: string, sealer: Sealer = windowsSealer): Keychain {
  const at = `${keyPath}.sealed`;
  const file = path.basename(keyPath);
  return {
    get() {
      let sealed: string;
      try {
        sealed = fs.readFileSync(at, "utf-8").trim();
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
        throw err;
      }
      try {
        return sealer.open(sealed);
      } catch {
        // What the program said is left out: it repeats what it was given.
        throw new Error("Windows did not open the key");
      }
    },
    set(_name, value) {
      if (!KEY_RE.test(value)) throw new Error("not a webrail key");
      let sealed: string;
      try {
        sealed = sealer.seal(value);
      } catch {
        throw new Error("Windows did not seal the key");
      }
      const tmp = `${at}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      try {
        const fd = fs.openSync(tmp, "wx", 0o600);
        try {
          fs.writeSync(fd, `${sealed}\n`);
          // The open key goes away right after this, so this one has to be on the disk by then.
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        fs.renameSync(tmp, at);
      } catch (err) {
        fs.rmSync(tmp, { force: true });
        throw err;
      }
    },
    delete() {
      fs.rmSync(at, { force: true });
    },
    words: {
      note: `The key is in "${file}.sealed" beside this folder, sealed for the Windows account that uses it. Keep both: this folder tells webrail where to look.\n`,
      locked:
        `KEYCHAIN_LOCKED: The key for what webrail saved is sealed for your Windows account, and Windows did not open it here. ` +
        `It cannot be opened over SSH, in another account, on another computer, or after somebody else has reset the password of your account. ` +
        `Try again in an ordinary window of your own account. To keep the key in a file instead, set WEBRAIL_KEYCHAIN=off in such a window and run ` +
        `\`${WEBRAIL} session list\` and \`${WEBRAIL} vault list\` there once. If the folder came from another computer, sign in again here: run \`${WEBRAIL} logout\`, then delete "${keyPath}" and "${at}".`,
      missing:
        `KEY_NOT_FOUND: The key for what webrail saved is not in "${at}", so it cannot be read. ` +
        `If you moved the folder from another computer, sign in again here: run \`${WEBRAIL} logout\`, then delete "${keyPath}".`,
      notMoved: `webrail: Windows did not seal the key for your account, so it stays in the file "${keyPath}" and everything works as before. Set WEBRAIL_KEYCHAIN=off to stop trying.\n`,
    },
  };
}

/**
 * Only the two keys of the person's own `~/.webrail` go to the keychain of the Mac or are sealed by Windows. Any other folder
 * keeps its key beside it.
 */
function keychainFor(name: KeyName, keyPath: string): Keychain | null {
  if (process.platform !== "darwin" && process.platform !== "win32") return null;
  let home: string;
  try {
    home = os.userInfo().homedir;
  } catch {
    return null;
  }
  const own = { vault: ["vault.key"], sessions: ["sessions", "session.key"] }[name];
  const [asked, theirs] = [path.resolve(keyPath), path.join(home, ".webrail", ...own)];
  if (process.platform === "win32") return asked.toLowerCase() === theirs.toLowerCase() ? windowsKeychain(asked) : null;
  return asked === theirs ? macKeychain() : null;
}

const NOTE = "moved-to-keychain.txt";
const MAC_NOTE = "The key is in the login keychain of this Mac (item \"webrail\"). Keep this folder: it tells webrail where to look.\n";

/**
 * A folder in the place of the key file says that the key is in the keychain. Versions of webrail that
 * do not know the keychain stop at a folder. They would make a new key when there is nothing, and 1.3
 * takes an empty file for a key.
 */
export function keyIsInKeychain(keyPath: string): boolean {
  return fs.statSync(keyPath, { throwIfNoEntry: false })?.isDirectory() === true;
}

function leaveNote(keyPath: string, note: string): void {
  if (keyIsInKeychain(keyPath)) return;
  const old = `${keyPath}.${process.pid}.old`;
  if (fs.existsSync(keyPath)) fs.renameSync(keyPath, old);
  try {
    fs.mkdirSync(keyPath, { mode: 0o700 });
    fs.writeFileSync(path.join(keyPath, NOTE), note, { mode: 0o600 });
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

/** What a stop in the middle of a move or of a write can leave under another name. */
function leftovers(keyPath: string): string[] {
  const base = `${path.basename(keyPath)}.`;
  return fs.readdirSync(path.dirname(keyPath)).filter((file) => {
    const name = file.replace(/^\./, "");
    return name.startsWith(base) && /^\d+\.(?:old|[0-9a-f]+\.tmp)$/.test(name.slice(base.length));
  });
}
const hasLeftovers = (keyPath: string): boolean => leftovers(keyPath).length > 0;

/** Only a copy of `key` goes. */
function removeLeftovers(keyPath: string, key: string): void {
  for (const file of leftovers(keyPath)) {
    const at = path.join(path.dirname(keyPath), file);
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
 * The key that encrypts what is saved on this computer. On a Mac it is in the login keychain, on Windows it is
 * sealed for the account of the person.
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
  /** The key without a change to anything, so programs that start at the same time do not wait for each other. */
  const asItIs = (): string | null => {
    if (!keyIsInKeychain(keyPath)) {
      const inFile = readFile();
      return inFile && (!keychain || keptOut() || stay.has(keyPath) || !KEY_RE.test(inFile)) ? inFile : null;
    }
    if (keptOut()) return null;
    const cached = known.get(keyPath);
    if (cached) return cached;
    try {
      const key = keychain?.get(name);
      return key && KEY_RE.test(key) && !hasLeftovers(keyPath) ? remember(keyPath, key) : null;
    } catch {
      // It is asked once more below, and there it is said what is wrong.
      return null;
    }
  };
  const settle = (): string => {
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
      if (!answers && !inFile && opts.hasData()) throw locked(keychain);
      // Another key is there: data somewhere may still need it, so it is left alone. So is an item that is no key.
      if (answers && !(existing && (!KEY_RE.test(existing) || (inFile && existing !== inFile)))) {
        const key = inFile ?? existing ?? crypto.randomBytes(32).toString("hex");
        try {
          if (existing !== key) keychain.set(name, key);
          if (keychain.get(name) === key) {
            leaveNote(keyPath, keychain.words?.note ?? MAC_NOTE);
            if (process.platform === "win32" && opts.keychain === undefined) replaceKeeper();
            removeLeftovers(keyPath, key);
            return remember(keyPath, key);
          }
        } catch {
          // The key stays in the file.
        }
        stay.add(keyPath);
        if (!inFile) writeFile(key + "\n");
        if (keychain.words?.notMoved) process.stderr.write(keychain.words.notMoved);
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
        throw locked(keychain);
      }
      if (left && KEY_RE.test(left)) {
        writeFile(left + "\n");
        return left;
      }
    }
    const key = crypto.randomBytes(32).toString("hex");
    writeFile(key + "\n");
    return key;
  };

  for (let tries = 1; ; tries++) {
    const key = asItIs();
    if (key) return key;
    let isIn = false;
    try {
      return withExclusiveFileLock(keyPath, () => ((isIn = true), settle()), { timeoutMs: 3_000, staleMs: 60_000 });
    } catch (err) {
      if (isIn) throw err;
      // Another program is at it and is through soon, or nothing can be written in this folder. Then the key stays where it is.
      const isClosed = /^E(?:ACCES|PERM|ROFS)$/.test((err as NodeJS.ErrnoException).code ?? "");
      const inFile = (isClosed || tries === 5) && !keyIsInKeychain(keyPath) ? readFile() : null;
      if (inFile) return inFile;
      if (tries === 5) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    }
  }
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
    throw locked(keychain);
  }
  if (key && !KEY_RE.test(key)) {
    throw new Error(keychain?.words?.missing ?? `KEY_NOT_FOUND: The item "webrail" (${name}) in this Mac's keychain is not a key of webrail, so what was saved cannot be read.`);
  }
  if (!key && !keychain) {
    throw new Error(
      `KEY_NOT_FOUND: The key for what webrail saved is in the keychain of the Mac or sealed for the Windows account that "${keyPath}" comes from, so it cannot be read here.`,
    );
  }
  if (!key) {
    throw new Error(
      keychain?.words?.missing ??
      `KEY_NOT_FOUND: The key for what webrail saved is not in this Mac's keychain, so it cannot be read. ` +
        `If you moved the folder from another Mac, sign in again here: run \`webrail logout\`, then delete "${keyPath}".`,
    );
  }
  return key;
}

function locked(keychain: Keychain | null): Error {
  return new Error(
    keychain?.words?.locked ??
    `KEYCHAIN_LOCKED: The key for what webrail saved is in your Mac's keychain, and this terminal cannot read it. ` +
      `Over SSH, run \`security unlock-keychain\` first. To keep the key in a file instead, run ` +
      `\`WEBRAIL_KEYCHAIN=off webrail session list\` and \`WEBRAIL_KEYCHAIN=off webrail vault list\` once in Terminal on the Mac itself.`,
  );
}

/** The key is somewhere and cannot be read here, so nobody can say what is saved. */
export const isKeyError = (err: unknown): boolean => err instanceof Error && /^(?:KEYCHAIN_LOCKED|KEY_NOT_FOUND):/.test(err.message);

/** For tests: forget the keys read from the keychain. */
export function forgetKnownKeys(): void {
  known.clear();
  stay.clear();
}
