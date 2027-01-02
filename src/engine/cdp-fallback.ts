import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium, type Browser, type BrowserContext, type CDPSession, type Frame, type Page } from "playwright";
import { WEBRAIL } from "../config/own-command.js";
import { waitOutProofs } from "./bound-sign-in.js";
import { chromiumHere, makeRoomForBrowser, noBrowserStarted } from "./browser-start.js";
import { getEgressProxy, introduceProxy, startEgressProxy, type EgressProxy } from "./egress-proxy.js";
import {
  assertSafePublicUrl,
  assertSafePublicUrlSync,
  assertSafePublicUrlWithIps,
  assertTlsOrLoopback,
  requireTlsForPublicUrl,
} from "./net-guard.js";
import { redactUrlForLog } from "./handoff-store.js";
import { HELD_ELEMENTS, knowHeldElements, SAFE_REF_RE, type HeldElements } from "./held-elements.js";
import {
  addressNamesChange,
  bodyNamesChange,
  isLikelyReadOnlySearchPost,
  isReplaySafeHttpRequest,
  isStateChangingGetUrl,
} from "./safety-policy.js";
import { isSameSiteHost } from "./public-suffix.js";
import { stripInvisibleText } from "./text-sanitize.js";
import {
  createPolicyUrlChecker,
  evaluatePolicy,
  getLoadedPolicyFromChecker,
  loadActivePolicy,
  type LoadedPolicy,
} from "../policy/policy-engine.js";
import {
  isSensitiveSecretValue,
} from "../schema/blueprint.js";
import { forgetStoredAside, putStoredBack, setStoredAside } from "./stored-by-sites.js";

function scrubUrlForAxSnapshot(rawUrl: string): string {
  if (!rawUrl || rawUrl === "about:blank") return rawUrl;
  const redacted = redactUrlForLog(rawUrl);
  return redacted === "[INVALID_URL]" ? rawUrl : redacted;
}

export interface CompactAxNode {
  ref: string;
  role: string;
  name: string;
  /** For a control without a name: what its picture is made of and what stands beside it. */
  hint?: string;
  href?: string;
  inputType?: string;
  valuePreview?: string;
  disabled?: boolean;
  isSensitiveField?: boolean;
  /** It is there and no scrolling brings it onto the screen: a menu or panel that is closed holds it. */
  isAway?: boolean;
}

/** Hosts whose iframes hold card fields. Their contents are never read or operated. */
export const PAYMENT_IFRAME_HOST_RE =
  /(?:stripe\.com|paypal\.com|braintreegateway\.com|adyen\.com|square(?:up)?\.com|square\.site|klarna\.com|shop\.app|pay\.google\.com|apple\.com\/apple-pay|toss\.im|tosspayments\.com|iamport\.kr|inicis\.com|kakaopay\.com|checkout\.com|worldpay\.com|cybersource\.com|authorize\.net)/i;

export interface CompactAxFrame {
  url: string;
  /** Text at the top of the frame, or why its contents are not listed. */
  text?: string;
  nodes: CompactAxNode[];
}

export interface CompactAxSnapshot {
  url: string;
  title: string;
  nodeCount: number;
  estimatedTokens: number;
  nodes: CompactAxNode[];
  /** Short visible main-area text snippet (~280 chars) so agents see confirmation/status banners without screenshots. */
  visibleTextSnippet?: string;
  /** Visible iframes, when requested with `includeFrames`. Their refs continue the page's numbering. */
  frames?: CompactAxFrame[];
  compactText: string;
}

export interface LocalCdpConnection {
  browser: Browser;
  context: BrowserContext;
  page: Page;
  cdpUrl: string;
  /** True when webrail opened a dedicated new tab; false when reusing an existing tab (`reuseExistingPage: true`). */
  createdPage: boolean;
  /** Closes ONLY a tab opened by webrail (never closes a reused existing tab) and disconnects cleanly without killing user's Chrome. */
  release: () => Promise<void>;
}

export interface PersistentProfileConnection {
  context: BrowserContext;
  page: Page;
  profileDir: string;
  /** For whoever closes the pages before the browser: what a site keeps in a window goes with it. */
  beforePagesClose?: () => Promise<void>;
  /** Closes the persistent browser context cleanly without deleting saved cookies. */
  release: () => Promise<void>;
  /** With `canTakeBack`: what sites write down for themselves is gone after the release, as if they had not been opened. */
  takeBack: () => void;
}

const PROFILE_CHANNEL_FILE = ".webrail-channel";
const PROFILE_LOCK_FILE = ".webrail-profile.lock";
const PROFILE_MARKER_FILE = ".webrail-profile-marker";
const PROFILE_USER_AGENT_FILE = ".webrail-user-agent";
const PROFILE_OWNER_FILE = ".webrail-session-profile";
type SupportedBrowserChannel = "chromium" | "chrome" | "msedge";

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

/** The locks that this program holds itself. */
const heldHere = new Set<string>();
/**
 * Whether the program that wrote this lock still runs. A number belongs to another program after the computer was started
 * anew, and in a container it is often the same one each time. So a program that began after the lock has not written it.
 */
function isHeld(lock: { pid?: number; nonce?: string; at?: number }): boolean {
  const pid = Number(lock.pid ?? 0);
  // Another thread of this program may hold it, which knows its own locks only. One from before this program began is left over.
  if (pid === process.pid) return lock.nonce === undefined || heldHere.has(lock.nonce) || (lock.at ?? 0) > Date.now() - process.uptime() * 1000;
  if (!isPidAlive(pid)) return false;
  if (lock.at === undefined) return true;
  if (lock.at < Date.now() - os.uptime() * 1000) return false;
  try {
    const [, days = "0", hours = "0", minutes, seconds] = /^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)$/.exec(execFileSync("ps", ["-o", "etime=", "-p", String(pid)], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim()) ?? [];
    if (minutes === undefined) return true;
    const beganAt = Date.now() - (((Number(days) * 24 + Number(hours)) * 60 + Number(minutes)) * 60 + Number(seconds)) * 1000;
    return beganAt < lock.at + 2000;
  } catch {
    // Nobody can say, as on Windows.
    return true;
  }
}

/** A sign-in check holds the browser for seconds and lets go by itself, unlike a window a person has open. */
const BRIEF_WAIT_MS = 30_000;
class ProfileBusy extends Error {
  constructor(message: string, readonly briefly: boolean) {
    super(message);
  }
}

/** Longer than anybody takes to sign in. A window that is forgotten behind the others must not keep a sign-in from being looked after. */
const LEFT_ALONE_MS = 30 * 60_000;
const WORKS_MS = LEFT_ALONE_MS / 3;
/**
 * Whether the browser of the person is open with this site. Many sites give a new cookie with each answer, so whoever asks
 * the site beside it takes the sign-in away from the window, where somebody may be signing in at this moment.
 */
export function isOpenFor(domain: string, sessionProfile = "default"): boolean {
  const lock = lockOf(sessionProfile);
  return lock !== null && Date.now() - (lock.at ?? 0) <= LEFT_ALONE_MS && (!lock.site || isSameSiteHost(lock.site, domain));
}
/** Whether anybody has the browser of the person at this moment, for whatever site. Nobody else can open it then. */
export const isInUse = (sessionProfile = "default"): boolean => lockOf(sessionProfile) !== null;

function lockOf(sessionProfile: string): { at?: number; site?: string } | null {
  try {
    const lock = JSON.parse(fs.readFileSync(path.join(chromeProfileDirFor(sessionProfile), PROFILE_LOCK_FILE), "utf-8")) as { pid?: number; nonce?: string; at?: number; site?: string };
    return lock.pid && isHeld(lock) ? lock : null;
  } catch {
    return null;
  }
}

async function lockProfile(profileDir: string, brief: boolean, site?: string, isAtWork?: () => boolean): Promise<() => void> {
  const until = Date.now() + BRIEF_WAIT_MS;
  for (;;) {
    try {
      const unlock = acquireProfileLock(profileDir, brief, site, isAtWork);
      try {
        // Left by a program that ended before it could put this back. The browser is not opened with it.
        if (!isBrowserIn(profileDir)) putStoredBack(profileDir);
      } catch (why) {
        unlock();
        throw new Error(`PROFILE_NOT_READY: What a change that was not sent has left in the browser could not be taken out of ${profileDir}: ${why instanceof Error ? why.message : String(why)}`);
      }
      return unlock;
    } catch (err) {
      if (!(err instanceof ProfileBusy) || !err.briefly || Date.now() > until) throw err;
      await new Promise((r) => setTimeout(r, 250));
    }
  }
}

/** `isAtWork`: whether the script that has it has done something since this was asked last. Then the lock says from time to time that it is in use, and is not taken for a window that somebody has forgotten (`LEFT_ALONE_MS`). */
function acquireProfileLock(profileDir: string, brief: boolean, site?: string, isAtWork?: () => boolean): () => void {
  const lockPath = path.join(profileDir, PROFILE_LOCK_FILE);
  const nonce = crypto.randomBytes(8).toString("hex");
  const payload = JSON.stringify({ pid: process.pid, nonce, at: Date.now(), ...(brief ? { brief: true } : {}), ...(site ? { site } : {}) });

  // Atomic publish: write full PID+nonce payload to a private temp file first, then link()
  // into lockPath so no concurrent caller ever observes an empty/partial lock file.
  const tryLink = () => {
    const tmpPath = `${lockPath}.${process.pid}.${nonce}.tmp`;
    fs.writeFileSync(tmpPath, payload, { encoding: "utf-8", mode: 0o600 });
    try {
      fs.linkSync(tmpPath, lockPath);
    } finally {
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // ignore temp cleanup error
      }
    }
  };

  try {
    tryLink();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== "EEXIST") throw err;
    // Inspect lock holder safely; never unlink a newly created unreadable lock
    let rawText = "";
    let holderPid = 0;
    let briefly = false;
    let held = false;
    let mtimeMs = Date.now();
    try {
      const st = fs.statSync(lockPath);
      mtimeMs = st.mtimeMs;
      rawText = fs.readFileSync(lockPath, "utf-8");
      const parsed = JSON.parse(rawText) as { pid?: number; nonce?: string; at?: number; brief?: boolean };
      holderPid = Number(parsed.pid ?? 0);
      held = holderPid > 0 && isHeld(parsed);
      briefly = parsed.brief === true;
    } catch {
      holderPid = 0;
    }
    const isFreshCorrupt = holderPid <= 0 && Date.now() - mtimeMs < 5000;
    if (held || isFreshCorrupt) {
      throw new ProfileBusy(
        `PROFILE_IN_USE: The webrail browser profile (${profileDir}) is already open${holderPid > 0 ? ` (pid ${holderPid})` : ""}. Close the active session or 'webrail login' window and retry.`,
        briefly,
      );
    }
    // Stale lock from a dead process; re-verify unchanged before removing and retrying once
    try {
      const currentText = fs.readFileSync(lockPath, "utf-8");
      if (currentText === rawText) {
        fs.rmSync(lockPath, { force: true });
      }
    } catch {
      // ignore if already removed
    }
    try {
      tryLink();
    } catch {
      throw new Error(
        `PROFILE_IN_USE: The webrail browser profile (${profileDir}) is already open. Close the active session or 'webrail login' window and retry.`,
      );
    }
  }
  let unlocked = false;
  heldHere.add(nonce);
  const working = isAtWork
    ? setInterval(() => {
        try {
          const lock = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as { nonce?: string };
          if (lock.nonce !== nonce || !isAtWork()) return;
          const next = `${lockPath}.${process.pid}.${nonce}.tmp`;
          fs.writeFileSync(next, JSON.stringify({ ...lock, at: Date.now() }), { encoding: "utf-8", mode: 0o600 });
          fs.renameSync(next, lockPath);
        } catch {
          // the next time
        }
      }, WORKS_MS).unref()
    : undefined;
  return () => {
    if (unlocked) return;
    unlocked = true;
    clearInterval(working);
    heldHere.delete(nonce);
    try {
      const raw = JSON.parse(fs.readFileSync(lockPath, "utf-8")) as {
        pid?: number;
        nonce?: string;
      };
      if (raw.pid === process.pid && raw.nonce === nonce) {
        fs.rmSync(lockPath, { force: true });
      }
    } catch {
      // ignore if already removed or owned by another process
    }
  };
}

export function getDefaultChromeProfileDir(): string {
  const override = process.env.WEBRAIL_CHROME_PROFILE_DIR?.trim();
  if (override) return path.resolve(override);
  return path.join(os.homedir(), ".webrail", "chrome-profile");
}

/**
 * Browser profile of one session profile. Each named profile has its own, so two accounts on the same
 * site never share cookies.
 */
export function chromeProfileDirFor(sessionProfile = "default"): string {
  const base = getDefaultChromeProfileDir();
  return sessionProfile === "default" ? base : `${base}@${sessionProfile}`;
}

/**
 * Session profile a browser profile belongs to. Version 1.4.0 kept every account in one folder, so a
 * folder without an owner may hold someone else's sign-in and is not used in the background.
 */
export function chromeProfileOwner(profileDir: string): string | null {
  try {
    return fs.readFileSync(path.join(profileDir, PROFILE_OWNER_FILE), "utf-8").trim() || null;
  } catch {
    return null;
  }
}

export function setChromeProfileOwner(sessionProfile = "default"): void {
  const dir = chromeProfileDirFor(sessionProfile);
  if (fs.existsSync(dir)) {
    fs.writeFileSync(path.join(dir, PROFILE_OWNER_FILE), `${sessionProfile}\n`, { encoding: "utf-8", mode: 0o600 });
  }
}

/** Browser profiles that exist on this machine, the default one included. */
export function listChromeProfileDirs(): string[] {
  const base = getDefaultChromeProfileDir();
  let names: string[] = [];
  try {
    names = fs.readdirSync(path.dirname(base));
  } catch {
    return [];
  }
  return names
    .filter((n) => {
      const suffix = n.startsWith(path.basename(base)) ? n.slice(path.basename(base).length) : null;
      return suffix === "" || (suffix !== null && /^@[a-zA-Z0-9_-]{1,48}$/.test(suffix));
    })
    .map((n) => path.join(path.dirname(base), n));
}

/**
 * Returns true ONLY when the user has explicitly signed in via `webrail login` on this machine
 * (creating `~/.webrail/chrome-profile` with real browser profile data) and ephemeral mode is not forced.
 * On fresh backend servers, CI runners, and Docker containers, this is always `false`.
 */
export function hasSavedChromeProfile(profileDir?: string): boolean {
  if (
    process.env.WEBRAIL_EPHEMERAL === "true" ||
    process.env.WEBRAIL_NO_PROFILE === "true"
  ) {
    return false;
  }
  if (
    process.env.VITEST === "true" &&
    !profileDir &&
    !process.env.WEBRAIL_CHROME_PROFILE_DIR?.trim()
  ) {
    return false;
  }
  const dir = profileDir ? path.resolve(profileDir) : getDefaultChromeProfileDir();
  try {
    if (!fs.existsSync(dir)) return false;
    const entries = fs
      .readdirSync(dir)
      .filter((name) => name !== PROFILE_LOCK_FILE && name !== ".DS_Store");
    return entries.length > 0;
  } catch {
    return false;
  }
}

export function wipeSavedChromeProfile(profileDir?: string): { wiped: boolean; profileDir: string } {
  const dir = profileDir ? path.resolve(profileDir) : getDefaultChromeProfileDir();
  if (!fs.existsSync(dir)) {
    return { wiped: false, profileDir: dir };
  }
  const home = path.resolve(os.homedir());
  const root = path.parse(dir).root;
  const cwd = path.resolve(process.cwd());
  if (
    dir === root ||
    dir === home ||
    dir === cwd ||
    cwd.startsWith(`${dir}${path.sep}`) ||
    home.startsWith(`${dir}${path.sep}`)
  ) {
    throw new Error(
      `UNSAFE_PROFILE_WIPE: Refused to delete unsafe directory "${dir}".`,
    );
  }
  // Require the explicit webrail ownership marker unconditionally on ALL directories (including defaultDir!)
  const hasMarker = fs.existsSync(path.join(dir, PROFILE_MARKER_FILE));
  if (!hasMarker) {
    throw new Error(
      `UNSAFE_PROFILE_WIPE: Refused to delete "${dir}" because it does not contain a webrail profile ownership marker (${PROFILE_MARKER_FILE}).`,
    );
  }
  // Ensure profile is not actively locked by a running browser session before removing it
  const releaseLock = acquireProfileLock(dir, false);
  try {
    fs.rmSync(dir, { recursive: true, force: true });
    return { wiped: true, profileDir: dir };
  } finally {
    releaseLock();
  }
}

async function rememberUserAgent(page: Page, file: string): Promise<void> {
  try {
    const cdp = await page.context().newCDPSession(page);
    const { userAgent } = (await cdp.send("Browser.getVersion")) as { userAgent: string };
    await cdp.detach().catch(() => {});
    const plain = userAgent.replace("HeadlessChrome/", "Chrome/");
    const known = fs.existsSync(file) ? fs.readFileSync(file, "utf-8").trim() : "";
    if (plain && plain !== known) fs.writeFileSync(file, `${plain}\n`, { encoding: "utf-8", mode: 0o600 });
  } catch {
    // The browser still works; only its name differs without a window.
  }
}

/** How a kept browser is started, by whomever. */
function switchesOf(profileDir: string, headless: boolean): { args: string[]; headless: boolean; chromiumSandbox: boolean; viewport: { width: number; height: number } } {
  const disableSandbox = fs.existsSync("/.dockerenv") || process.env.WEBRAIL_CHROMIUM_NO_SANDBOX === "true";
  const args = ["--disable-blink-features=AutomationControlled"];
  // A sign-in made in a visible window is reused without one. The site must keep seeing the same
  // browser, or it treats the session as moved to another device and ends it.
  if (headless) {
    try {
      const saved = fs.readFileSync(path.join(profileDir, PROFILE_USER_AGENT_FILE), "utf-8").trim();
      if (/^Mozilla\/[\x20-\x7e]{10,400}$/.test(saved)) args.push(`--user-agent=${saved}`);
    } catch {
      // not known yet
    }
  }
  if (disableSandbox) args.push("--no-sandbox");
  return { args, headless: headless || process.env.WEBRAIL_TEST_UNSEEN === "1", chromiumSandbox: !disableSandbox, viewport: { width: 1280, height: 860 } };
}

function pinnedChannelOf(profileDir: string): SupportedBrowserChannel | null {
  try {
    const raw = fs.readFileSync(path.join(profileDir, PROFILE_CHANNEL_FILE), "utf-8").trim();
    return raw === "chromium" || raw === "chrome" || raw === "msedge" ? raw : null;
  } catch {
    return null;
  }
}

export interface LentProfile {
  /** What another program's Playwright has to be given so that the site sees the browser that it knows. */
  how: { dir: string; options: Record<string, unknown>; first: string[] };
  /** The script has done something. As long as it does now and then, nobody asks its site beside it. */
  works: () => void;
  /** Gives the lock back, when the browser is gone. */
  release: () => Promise<void>;
}

/** After the browser is closed: what sites have written down is undone. While it is still open, whoever opens it next does that. */
async function undoStored(profileDir: string): Promise<void> {
  for (const until = Date.now() + 5000; isBrowserIn(profileDir) && Date.now() < until; ) await new Promise((r) => setTimeout(r, 50));
  if (!isBrowserIn(profileDir)) putStoredBack(profileDir);
}

/**
 * The kept browser of the person for a program that opens it itself (`wrap/lend.ts`). Until `release` nobody else gets it.
 * After a trial nothing stays of what sites have written down in it.
 */
export async function lendSavedProfile(opts: { headless?: boolean; isTrial?: boolean; site?: string } = {}): Promise<LentProfile> {
  const profileDir = getDefaultChromeProfileDir();
  if (!hasSavedChromeProfile(profileDir)) throw new Error(`PROFILE_NOT_FOUND: No saved webrail browser profile found at ${profileDir}.`);
  let isAtWork = false;
  const releaseLock = await lockProfile(profileDir, false, opts.site, () => {
    const was = isAtWork;
    isAtWork = false;
    return was;
  });
  try {
    if (opts.isTrial) setStoredAside(profileDir);
    const egress = await startEgressProxy();
    const { args, headless, chromiumSandbox, viewport } = switchesOf(profileDir, opts.headless ?? true);
    const channel = pinnedChannelOf(profileDir) ?? "chromium";
    return {
      how: {
        dir: profileDir,
        options: {
          // The browser file of webrail, for the other program may have brought another version of it.
          ...(channel === "chromium" ? { executable_path: chromiumHere() ?? chromium.executablePath() } : { channel }),
          args: [...args, ...(egress?.args ?? [])],
          headless,
          chromium_sandbox: chromiumSandbox,
          viewport,
          ...(egress ? { proxy: egress.proxy } : {}),
        },
        // See `introduceProxy`.
        first: egress ? [egress.readyUrl, "about:blank"] : [],
      },
      works: () => void (isAtWork = true),
      release: async () => {
        for (const until = Date.now() + 5000; isBrowserIn(profileDir) && Date.now() < until; ) await new Promise((r) => setTimeout(r, 100));
        egress?.close();
        if (opts.isTrial) await undoStored(profileDir).catch(() => {});
        releaseLock();
      },
    };
  } catch (err) {
    releaseLock();
    throw err;
  }
}

/** Chromium leaves a link there that names its process, where links are known. */
export function isBrowserIn(profileDir: string): boolean {
  if (process.platform === "win32") {
    try {
      // Windows leaves this file to nobody else for writing as long as the browser runs, and it goes with it.
      fs.closeSync(fs.openSync(path.join(profileDir, "lockfile"), "r+"));
      return false;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code !== "ENOENT";
    }
  }
  try {
    const pid = Number(fs.readlinkSync(path.join(profileDir, "SingletonLock")).split("-").at(-1));
    return pid > 0 && isPidAlive(pid);
  } catch {
    return false;
  }
}

/**
 * Launches a Chromium persistent context backed by `~/.webrail/chrome-profile` (owner-only 0700).
 * Always uses the SAME full browser binary (`channel: "chromium"`, falling back to `"chrome"` / `"msedge"`,
 * pinned in `.webrail-channel`) for both headed `webrail login` and headless reuse so cookie encryption
 * stays 100% compatible across headed -> headless sessions.
 * Enables Chromium's OS sandbox outside containers and never exposes a localhost debugging TCP port.
 */
export async function launchPersistentProfilePage(opts: {
  headless?: boolean;
  profileDir?: string;
  /** When true, fails closed with PROFILE_NOT_FOUND instead of creating an empty profile folder. */
  requireExisting?: boolean;
  /** For a check of a few seconds: whoever needs the browser meanwhile waits for it instead of failing. */
  brief?: boolean;
  /** The host that it is opened for. */
  site?: string;
  /** Whoever opens it waits for Ctrl+C and still has something to save and to say. Otherwise the browser ends the program. */
  endsItself?: boolean;
  /** Whoever opens it may say afterwards that nothing was meant to happen. See stored-by-sites.ts. */
  canTakeBack?: boolean;
} = {}): Promise<PersistentProfileConnection> {
  const profileDir = opts.profileDir ? path.resolve(opts.profileDir) : getDefaultChromeProfileDir();
  if (opts.requireExisting && !hasSavedChromeProfile(profileDir)) {
    throw new Error(
      `PROFILE_NOT_FOUND: No saved webrail browser profile found at ${profileDir}. Run \`${WEBRAIL} login [url]\` once in your terminal to sign in first.`,
    );
  }
  // Track whether the directory was absent or empty BEFORE launching so we NEVER auto-stamp
  // `.webrail-profile-marker` onto a pre-existing unrelated user folder.
  const existedBefore = fs.existsSync(profileDir);
  const existingEntries = existedBefore
    ? fs.readdirSync(profileDir).filter((n) => n !== PROFILE_LOCK_FILE && n !== ".DS_Store")
    : [];
  const wasEmptyOrNew = !existedBefore || existingEntries.length === 0;
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(profileDir, 0o700);
  } catch {
    // ignore on platforms without POSIX chmod
  }

  const releaseLock = await lockProfile(profileDir, opts.brief === true, opts.site);
  if (wasEmptyOrNew) {
    try {
      const markerPath = path.join(profileDir, PROFILE_MARKER_FILE);
      if (!fs.existsSync(markerPath)) {
        fs.writeFileSync(
          markerPath,
          JSON.stringify({ owner: "webrail", createdAt: new Date().toISOString() }) + "\n",
          { encoding: "utf-8", mode: 0o600 },
        );
      }
    } catch {
      // non-fatal marker write
    }
  }
  const userAgentFile = path.join(profileDir, PROFILE_USER_AGENT_FILE);
  const { args, ...baseLaunchOpts } = switchesOf(profileDir, opts.headless ?? true);

  // Pin the browser channel so headed `webrail login` and headless reuse always launch the exact same binary
  // (avoids Playwright's default headless-shell vs full-chromium cookie encryption mismatch!).
  const channelFile = path.join(profileDir, PROFILE_CHANNEL_FILE);
  const pinnedChannel = pinnedChannelOf(profileDir);
  const candidateChannels: SupportedBrowserChannel[] = pinnedChannel
    ? [pinnedChannel, ...(["chromium", "chrome", "msedge"] as const).filter((c) => c !== pinnedChannel)]
    : ["chromium", "chrome", "msedge"];

  let context: BrowserContext | null = null;
  let usedChannel: SupportedBrowserChannel | null = null;
  const failures: unknown[] = [];
  let page: Page;
  let egress: EgressProxy | null = null;
  try {
    if (opts.canTakeBack) setStoredAside(profileDir);
    makeRoomForBrowser();
    egress = await startEgressProxy();
    const own = chromium.executablePath();
    const other = chromiumHere(own);
    for (const channel of candidateChannels) {
      try {
        context = await chromium.launchPersistentContext(profileDir, {
          ...baseLaunchOpts,
          args: [...args, ...(egress?.args ?? [])],
          ...(egress ? { proxy: egress.proxy } : {}),
          ...(opts.endsItself ? { handleSIGINT: false, handleSIGTERM: false } : {}),
          ...(channel === "chromium" && other && other !== own ? { executablePath: other } : { channel }),
        });
        egress?.bindTo(context);
        usedChannel = channel;
        break;
      } catch (chErr) {
        failures.push(chErr);
        const chMsg = chErr instanceof Error ? chErr.message : String(chErr);
        if (/SingletonLock|profile.*in use|user data directory is already in use|ProcessSingleton/i.test(chMsg)) {
          throw new Error(
            `PROFILE_IN_USE: The webrail browser profile (${profileDir}) is already open. Close the open 'webrail login' browser window and retry.`,
          );
        }
        if (!/executable doesn't exist|browserType\.launch|not found|failed to launch|channel/i.test(chMsg)) {
          throw chErr;
        }
      }
    }
    if (!context) throw noBrowserStarted(failures);
    const isOwnedDir =
      wasEmptyOrNew || fs.existsSync(path.join(profileDir, PROFILE_MARKER_FILE));
    if (usedChannel && usedChannel !== pinnedChannel && isOwnedDir) {
      try {
        fs.writeFileSync(channelFile, `${usedChannel}\n`, { encoding: "utf-8", mode: 0o600 });
      } catch {
        // non-fatal
      }
    }
    page = context.pages()[0] ?? (await context.newPage());
    if (egress) await introduceProxy(page, egress);
    if (isOwnedDir) await rememberUserAgent(page, userAgentFile);
    await waitOutProofs(context, page, profileDir);
  } catch (err) {
    if (context) {
      await context.close().catch(() => {});
    }
    egress?.close();
    releaseLock();
    throw err;
  }

  let released = false;
  let isTakenBack = false;
  const release = async () => {
    if (released) return;
    released = true;
    try {
      // Force a bounded cookie-store roundtrip while the context is still alive
      // (important on macOS when the last window closes while Chromium stays alive in the Dock),
      // then close the context cleanly so Chromium flushes SQLite Cookies/LocalStorage to disk.
      let flushTimer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([
          context!.cookies().catch(() => {}),
          new Promise<void>((r) => {
            flushTimer = setTimeout(r, 1500);
            if (typeof flushTimer.unref === "function") flushTimer.unref();
          }),
        ]);
      } finally {
        if (flushTimer) clearTimeout(flushTimer);
      }
      await context!.close().catch(() => {});
      if (isTakenBack) await undoStored(profileDir);
      else if (opts.canTakeBack) forgetStoredAside(profileDir);
    } finally {
      releaseLock();
    }
  };

  return { context, page, profileDir, release, takeBack: () => void (isTakenBack = opts.canTakeBack === true) };
}

export type InteractiveProfileCloseReason =
  | "all_pages_closed"
  | "context_closed"
  | "browser_disconnected"
  | "enter"
  | "sigint"
  | "sigterm";

export interface InteractiveClosePageLike {
  isClosed(): boolean;
  once(event: "close", listener: () => void): unknown;
  off(event: "close", listener: () => void): unknown;
}

export interface InteractiveCloseBrowserLike {
  once(event: "disconnected", listener: () => void): unknown;
  off(event: "disconnected", listener: () => void): unknown;
}

export interface InteractiveCloseContextLike {
  pages(): InteractiveClosePageLike[];
  on(event: "page", listener: (page: InteractiveClosePageLike) => void): unknown;
  off(event: "page", listener: (page: InteractiveClosePageLike) => void): unknown;
  once(event: "close", listener: () => void): unknown;
  off(event: "close", listener: () => void): unknown;
  browser?: () => InteractiveCloseBrowserLike | null;
}

export interface InteractiveStdinLike {
  isTTY?: boolean;
  on(event: "data", listener: (chunk: Buffer | string) => void): unknown;
  off(event: "data", listener: (chunk: Buffer | string) => void): unknown;
  resume?: () => unknown;
  pause?: () => unknown;
}

export interface InteractiveProfileCloseWatcher {
  /** Resolves once the user closes the last page/window, quits Chrome, or finishes manually in the terminal. */
  promise: Promise<InteractiveProfileCloseReason>;
  /** Synchronously true once any close/exit trigger has settled. */
  isClosed: () => boolean;
  /** Removes all browser, signal, timer, and stdin listeners so Node can exit promptly. */
  dispose: () => void;
}

/**
 * Watches an interactive persistent browser session (`webrail login` / `webrail resume`) until the
 * user finishes. On macOS, closing the last Chrome/Chromium window leaves the app process alive in
 * the Dock so `BrowserContext`'s `"close"` event never fires on its own; this watcher tracks all
 * open pages (including newly opened tabs & OAuth popups) and cleanly triggers exit once zero open
 * pages remain (after a short grace window to avoid tab-swap races), while also supporting full
 * browser quit/disconnect, Ctrl+C (SIGINT/SIGTERM), and pressing Enter in an interactive terminal.
 */
export function watchInteractiveProfileClose(
  context: InteractiveCloseContextLike,
  opts: {
    allPagesClosedGraceMs?: number;
    pollIntervalMs?: number;
    stdin?: InteractiveStdinLike;
    listenStdin?: boolean;
    listenSignals?: boolean;
  } = {},
): InteractiveProfileCloseWatcher {
  const graceMs = Math.max(0, opts.allPagesClosedGraceMs ?? 250);
  const pollMs = Math.max(50, opts.pollIntervalMs ?? 500);
  const listenSignals = opts.listenSignals ?? true;

  let closed = false;
  let sawAnyPage = false;
  let graceTimer: NodeJS.Timeout | null = null;
  let pollTimer: NodeJS.Timeout | null = null;
  let attachedStdin = false;
  const trackedPages = new Set<InteractiveClosePageLike>();
  const pageCloseHandlers = new Map<InteractiveClosePageLike, () => void>();

  let resolvePromise!: (reason: InteractiveProfileCloseReason) => void;
  const promise = new Promise<InteractiveProfileCloseReason>((resolve) => {
    resolvePromise = resolve;
  });

  const countOpenPages = (): number => {
    try {
      return context.pages().filter((p) => {
        try {
          return !p.isClosed();
        } catch {
          return false;
        }
      }).length;
    } catch {
      return 0;
    }
  };

  const clearGraceTimer = () => {
    if (graceTimer) {
      clearTimeout(graceTimer);
      graceTimer = null;
    }
  };

  const stdinStream: InteractiveStdinLike | undefined = opts.stdin ?? process.stdin;
  const shouldListenStdin =
    opts.listenStdin === true || (opts.listenStdin !== false && Boolean(stdinStream?.isTTY));
  const browser = typeof context.browser === "function" ? context.browser() : null;

  const onContextClose = () => finish("context_closed");
  const onBrowserDisconnected = () => finish("browser_disconnected");
  const onSigInt = () => finish("sigint");
  const onSigTerm = () => finish("sigterm");
  const onStdinData = (chunk: Buffer | string) => {
    const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
    if (text.includes("\n") || text.includes("\r")) {
      finish("enter");
    } else if (text.includes("\x03")) {
      finish("sigint");
    }
  };

  const scheduleAllPagesClosedCheck = () => {
    if (closed || !sawAnyPage) return;
    if (countOpenPages() > 0) {
      clearGraceTimer();
      return;
    }
    if (graceTimer) return;
    if (graceMs === 0) {
      if (countOpenPages() === 0) {
        finish("all_pages_closed");
      }
      return;
    }
    graceTimer = setTimeout(() => {
      graceTimer = null;
      if (!closed && sawAnyPage && countOpenPages() === 0) {
        finish("all_pages_closed");
      }
    }, graceMs);
  };

  const trackPage = (p: InteractiveClosePageLike) => {
    if (closed || trackedPages.has(p)) return;
    sawAnyPage = true;
    clearGraceTimer();
    trackedPages.add(p);
    const onPageClose = () => {
      trackedPages.delete(p);
      pageCloseHandlers.delete(p);
      scheduleAllPagesClosedCheck();
    };
    pageCloseHandlers.set(p, onPageClose);
    p.once("close", onPageClose);
    try {
      if (p.isClosed()) {
        onPageClose();
      }
    } catch {
      onPageClose();
    }
  };

  const dispose = () => {
    clearGraceTimer();
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    context.off("page", trackPage);
    context.off("close", onContextClose);
    if (browser) {
      browser.off("disconnected", onBrowserDisconnected);
    }
    for (const [p, handler] of pageCloseHandlers) {
      p.off("close", handler);
    }
    pageCloseHandlers.clear();
    trackedPages.clear();
    if (listenSignals) {
      process.off("SIGINT", onSigInt);
      process.off("SIGTERM", onSigTerm);
    }
    if (attachedStdin && stdinStream) {
      attachedStdin = false;
      stdinStream.off("data", onStdinData);
      if (typeof stdinStream.pause === "function") {
        stdinStream.pause();
      }
    }
  };

  const finish = (reason: InteractiveProfileCloseReason) => {
    if (closed) return;
    closed = true;
    dispose();
    resolvePromise(reason);
  };

  context.once("close", onContextClose);
  context.on("page", trackPage);
  if (browser) {
    browser.once("disconnected", onBrowserDisconnected);
  }
  for (const existingPage of context.pages()) {
    trackPage(existingPage);
  }

  if (listenSignals) {
    process.on("SIGINT", onSigInt);
    process.on("SIGTERM", onSigTerm);
  }
  if (shouldListenStdin && stdinStream) {
    attachedStdin = true;
    stdinStream.on("data", onStdinData);
    if (typeof stdinStream.resume === "function") {
      stdinStream.resume();
    }
  }

  pollTimer = setInterval(() => {
    if (closed) return;
    const openCount = countOpenPages();
    if (openCount > 0) {
      sawAnyPage = true;
      clearGraceTimer();
    } else if (sawAnyPage) {
      scheduleAllPagesClosedCheck();
    }
  }, pollMs);
  if (typeof pollTimer.unref === "function") {
    pollTimer.unref();
  }

  return {
    promise,
    isClosed: () => closed,
    dispose,
  };
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Strictly validates that a Chrome DevTools Protocol (CDP) endpoint is loopback-only.
 * Blocks remote hosts, credentials in URL, non-http/ws protocols, and invalid ports
 * so `--cdp` / `WEBRAIL_CDP_URL` can never be abused as an SSRF or remote-hijack primitive.
 */
export function assertSafeLocalCdpUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("CDP_URL_UNSAFE: empty CDP URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`CDP_URL_UNSAFE: invalid CDP URL "${trimmed}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "ws:") {
    throw new Error(
      `CDP_URL_UNSAFE: protocol "${parsed.protocol}" is not allowed (only local http: or ws: permitted)`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error("CDP_URL_UNSAFE: embedded credentials in CDP URL are forbidden");
  }
  const host = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(
      `CDP_URL_UNSAFE: non-loopback CDP host "${host}" is blocked. Only 127.0.0.1, localhost, or [::1] are permitted.`,
    );
  }
  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error(`CDP_URL_UNSAFE: invalid port "${parsed.port}"`);
    }
  }
  return parsed.toString();
}

export function resolveConfiguredCdpUrl(explicit?: string): string | undefined {
  const raw = explicit?.trim() || process.env.WEBRAIL_CDP_URL?.trim();
  if (!raw) return undefined;
  return assertSafeLocalCdpUrl(raw);
}

export interface ConnectLocalCdpOptions {
  timeoutMs?: number;
  /**
   * When true and the attached Chrome context already has open pages (`context.pages().length > 0`),
   * reuses the existing page (`context.pages()[0]`) instead of calling `context.newPage()`,
   * and NEVER closes that tab on `release()`.
   */
  reuseExistingPage?: boolean;
}

/**
 * Attaches to the user's already-running local Chrome over CDP (e.g. `http://127.0.0.1:9222`),
 * reusing their logged-in browser context in a fresh dedicated tab (or reusing the existing tab
 * when `opts.reuseExistingPage` is true).
 * Validates `/json/version`'s `webSocketDebuggerUrl` against `assertSafeLocalCdpUrl` so a
 * local HTTP endpoint can never redirect CDP to a non-loopback host.
 * Calling `release()` closes ONLY a tab opened by webrail and never kills the user's Chrome.
 */
const activeCdpTargetLeases = new Map<string, string>(); // `${cdpOrigin}::${targetId}` -> leaseId
const ownedCdpCreatedTargets = new Set<string>(); // `${cdpOrigin}::${targetId}` created by webrail

async function resolveCdpPageTargetId(page: Page): Promise<string | null> {
  try {
    const ctx = page.context();
    if (typeof ctx.newCDPSession !== "function") return null;
    const cdp = await ctx.newCDPSession(page);
    try {
      const info = (await cdp.send("Target.getTargetInfo")) as {
        targetInfo?: { targetId?: string };
      };
      return info?.targetInfo?.targetId ?? null;
    } finally {
      await cdp.detach().catch(() => {});
    }
  } catch {
    return null;
  }
}

const CDP_CONNECT_FAILED_MESSAGE =
  "CDP_CONNECT_FAILED: Could not attach to Chrome at the given local address. Start Chrome with --remote-debugging-port=<port> and pass that same port.";

export async function connectToLocalCdp(
  rawCdpUrl: string,
  opts: ConnectLocalCdpOptions = {},
): Promise<LocalCdpConnection> {
  const safeUrl = assertSafeLocalCdpUrl(rawCdpUrl);
  const timeoutMs = opts.timeoutMs ?? 8000;
  let connectEndpoint = safeUrl;

  const parsed = new URL(safeUrl);
  const cdpScopeKey = parsed.origin.toLowerCase();
  // Every failure below reads the same. Telling "nothing listens there" apart from "something else
  // answered" would let a caller use this as a probe of local ports and read what they reply.
  let browser: Browser;
  try {
    if (parsed.protocol === "http:") {
      const res = await fetch(new URL("/json/version", parsed.origin), {
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(Math.min(timeoutMs, 5000)),
      });
      if (!res.ok) throw new Error("unexpected status");
      const meta = (await res.json()) as { webSocketDebuggerUrl?: unknown };
      connectEndpoint = assertSafeLocalCdpUrl(String(meta.webSocketDebuggerUrl ?? ""));
      if (!connectEndpoint.startsWith("ws://")) throw new Error("unexpected protocol");
    }
    browser = await chromium.connectOverCDP(connectEndpoint, { timeout: timeoutMs });
    await knowHeldElements().catch(() => {});
  } catch {
    throw new Error(CDP_CONNECT_FAILED_MESSAGE);
  }
  let context: BrowserContext;
  let page: Page;
  let createdPage = false;
  const leaseId = crypto.randomBytes(8).toString("hex");
  let leaseKey: string | null = null;
  try {
    const contexts = browser.contexts();
    context = contexts[0] ?? (await browser.newContext({ viewport: { width: 1280, height: 860 } }));
    const openPages = context.pages().filter((p) => !p.isClosed());
    if (opts.reuseExistingPage && openPages.length > 0) {
      let chosen: Page | null = null;
      let chosenKey: string | null = null;
      for (let i = 0; i < openPages.length; i++) {
        const candidate = openPages[i]!;
        const tid = (await resolveCdpPageTargetId(candidate)) ?? `idx:${i}`;
        const key = `${cdpScopeKey}::${tid}`;
        if (activeCdpTargetLeases.has(key) || ownedCdpCreatedTargets.has(key)) {
          continue;
        }
        chosen = candidate;
        chosenKey = key;
        break;
      }
      if (!chosen || !chosenKey) {
        throw new Error(
          "CDP_TAB_IN_USE: All existing browser tabs are already leased by active webrail sessions. Retry after the active session releases or omit --reuse-tab.",
        );
      }
      page = chosen;
      createdPage = false;
      leaseKey = chosenKey;
      activeCdpTargetLeases.set(leaseKey, leaseId);
    } else {
      page = await context.newPage();
      createdPage = true;
      const tid = (await resolveCdpPageTargetId(page)) ?? `created:${leaseId}`;
      leaseKey = `${cdpScopeKey}::${tid}`;
      activeCdpTargetLeases.set(leaseKey, leaseId);
      ownedCdpCreatedTargets.add(leaseKey);
    }
  } catch (err) {
    if (leaseKey && activeCdpTargetLeases.get(leaseKey) === leaseId) {
      activeCdpTargetLeases.delete(leaseKey);
      if (createdPage) ownedCdpCreatedTargets.delete(leaseKey);
    }
    if (createdPage && page!) {
      await page.close().catch(() => {});
    }
    await browser.close().catch(() => {});
    throw err;
  }

  let released = false;
  const release = async () => {
    if (released) return;
    released = true;
    const stillOwner = Boolean(leaseKey && activeCdpTargetLeases.get(leaseKey) === leaseId);
    try {
      if (createdPage && stillOwner) {
        await page.close().catch(() => {});
      }
      // On connectOverCDP, Playwright's browser.close() disconnects the CDP session cleanly
      // without terminating the externally launched Chrome process.
      await browser.close().catch(() => {});
    } finally {
      if (leaseKey && activeCdpTargetLeases.get(leaseKey) === leaseId) {
        activeCdpTargetLeases.delete(leaseKey);
      }
      if (createdPage && leaseKey) {
        ownedCdpCreatedTargets.delete(leaseKey);
      }
    }
  };

  return { browser, context, page, cdpUrl: safeUrl, createdPage, release };
}

/** One line, without characters a person would not see but a model would read. */
function cleanAxText(text: string): string {
  return stripInvisibleText(text).replace(/\s+/g, " ").trim();
}

/**
 * A page chooses its aria-labels freely, so when one disagrees with the text drawn on the control
 * both are shown. Otherwise "Delete my account" could be announced to the agent as "Cancel".
 */
function describeAxName(name: string, visibleText: string): string {
  if (!visibleText || name.toLowerCase() === visibleText.toLowerCase()) return name || visibleText;
  return name ? `${name} (visible text: "${visibleText}")` : visibleText;
}

const MAX_SNAPSHOT_FRAMES = 6;

/** Runs inside the page: lists visible controls and headings, and stamps each with its ref. */
function collectAxNodes({
  limit,
  firstRef,
  textChars,
  find = "",
  keep = false,
}: {
  limit: number;
  firstRef: number;
  textChars: number;
  find?: string;
  /** A control keeps its number for as long as it is there, so that an older view of the page stays right. */
  keep?: boolean;
}) {
  // The list of HeldElements: a mark on the element can be taken away by the page, and a copy would carry it too.
  const place = Symbol.for("held-elements");
  const kept = keep ? ((window as never)[place] as HeldElements | undefined) : undefined;
  const held: HeldElements = kept ?? { byRef: new Map(), next: firstRef };
  Object.defineProperty(window, place, { value: held, configurable: true, enumerable: false });
  const refOf = new Map<Element, string>();
  for (const [ref, at] of held.byRef) {
    const el = at.deref();
    if (el?.isConnected) refOf.set(el, ref);
    else held.byRef.delete(ref);
  }

  const selector = [
    "h1",
    "h2",
    "h3",
    "a[href]",
    "button",
    "input",
    "select",
    "textarea",
    "[role='button']",
    "[role='link']",
    "[role='textbox']",
    "[role='searchbox']",
    "[role='combobox']",
    "[role='checkbox']",
    "[role='radio']",
    "[role='switch']",
    "[role='tab']",
    "[role='menuitem']",
    "[role='option']",
    "[onclick]",
    "label",
    "[contenteditable]:not([contenteditable='false'])",
  ].join(",");
  /** An editor with bold and lists is a box one can write in. The field it writes for stays in the form, unseen. */
  const isEditor = (el: Element): boolean => (el as HTMLElement).isContentEditable && !/^(?:INPUT|TEXTAREA|SELECT)$/.test(el.tagName);
  const writesFor = (el: Element): HTMLTextAreaElement | null => {
    for (let box = el.parentElement, i = 0; box && i < 6; box = box.parentElement, i++) {
      const fields = [...box.querySelectorAll("textarea")].filter((t) => !t.checkVisibility());
      if (fields.length === 0) continue;
      const editors = [...box.querySelectorAll("[contenteditable]")].filter((e) => isEditor(e) && !e.parentElement?.isContentEditable);
      return fields.length === 1 && editors.length === 1 ? fields[0]! : null;
    }
    return null;
  };

  const SENSITIVE_FIELD_RE =
    /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|debit[-_ ]?card|cardholder|cvv|cvc|(?:^|[^a-z])csc(?:$|[^a-z])|card[_-]?csc|verification[_-]?value|security[-_ ]?code|\bpan\b|expir(?:ation|y)|password|passwd|passcode|otp|totp|ssn|token|api[-_ ]?key|secret|cookie|session|auth|bearer|\uCE74\uB4DC\s*\uBC88\uD638|\uBCF4\uC548\s*\uCF54\uB4DC|\uC720\uD6A8\s*\uAE30\uAC04|\uCE74\uB4DC\s*\uBE44\uBC00\uBC88\uD638|\u30AB\u30FC\u30C9\u756A\u53F7|\u30BB\u30AD\u30E5\u30EA\u30C6\u30A3\u30B3\u30FC\u30C9|\u5361\u53F7|\u5B89\u5168\u7801)/i;

  const results: Array<{
    ref: string;
    role: string;
    name: string;
    visibleText?: string;
    hint?: string;
    href?: string;
    inputType?: string;
    valuePreview?: string;
    disabled?: boolean;
    isSensitiveField?: boolean;
    isAway?: boolean;
  }> = [];
  const isAway = (el: Element): boolean => {
    const r = el.getBoundingClientRect();
    if (r.right + window.scrollX <= 0 || r.bottom + window.scrollY <= 0) return true;
    for (let box = el.parentElement; box && box !== document.body; box = box.parentElement) {
      const style = getComputedStyle(box);
      if (style.position === "fixed" && (r.top >= innerHeight || r.bottom <= 0 || r.left >= innerWidth || r.right <= 0)) return true;
      if (/hidden|clip/.test(style.overflow) && (box.clientHeight < 2 || box.clientWidth < 2)) return true;
    }
    return false;
  };
  const seen = new Set<string>();
  // What a person knows by the hand that the mouse becomes: it can be pressed, though the page calls it nothing.
  const isPointed = (el: Element): boolean =>
    el instanceof HTMLElement && getComputedStyle(el).cursor === "pointer" && el.parentElement !== null && getComputedStyle(el.parentElement).cursor !== "pointer" && !el.closest(selector) && !el.querySelector(selector);
  // The field for a file is often hidden under a button of its own. A file can be put into it all the same.
  const isFileField = (el: Element): boolean => el.matches("input[type='file']:not([disabled])");
  // Controls can be part of components with a tree of their own.
  const inTree = (root: Document | ShadowRoot): HTMLElement[] => {
    const all = [...root.querySelectorAll<HTMLElement>("*")];
    return all.flatMap((el) => [...(el.matches(selector) || isPointed(el) ? [el] : []), ...(el.shadowRoot ? inTree(el.shadowRoot) : [])]);
  };
  let els = inTree(document).slice(0, 4_000).filter((el) => {
    // What stands inside an editor is its text.
    if (el.parentElement?.isContentEditable && !el.matches("a[href], button, input, select, textarea, [role='button']")) return false;
    // The words of an option stand for it where the option itself is hidden. Other labels are no controls.
    if (el.tagName === "LABEL") {
      const option = (el as HTMLLabelElement).control as HTMLInputElement | null;
      if (!option || !/^(?:radio|checkbox)$/.test(option.type)) return false;
      const size = option.getBoundingClientRect();
      if (size.width >= 2 && size.height >= 2 && option.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    }
    if (isFileField(el)) return true;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity || "1") === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width >= 2 && rect.height >= 2;
  });
  const wanted = find.toLowerCase().split(/\s+/).filter(Boolean);
  if (wanted.length > 0) {
    els = els.filter((el) => {
      const said = [el.innerText ?? el.textContent, ...(isEditor(el) ? [...(writesFor(el)?.labels ?? [])].map((l) => l.textContent) : []), el.getAttribute("aria-label"), el.getAttribute("title"), el.getAttribute("placeholder"), ...[...((el as HTMLInputElement).labels ?? [])].map((l) => l.innerText), el.getAttribute("href"), (el as HTMLInputElement).type === "password" ? "" : (el as HTMLInputElement).value, ...[...el.querySelectorAll("img[alt]")].slice(0, 3).map((i) => i.getAttribute("alt"))].join(" ").toLowerCase();
      return wanted.every((word) => said.includes(word));
    });
  }
  const total = els.length;
  if (total > limit) {
    // The menus of a shop alone can fill the list. What one came for stands in the page itself, or in a dialog over it.
    const MAX_CHOICES = 40;
    const isAround = (el: Element) => el.closest("header, nav, footer, [role='navigation'], [role='banner'], [role='contentinfo']") !== null;
    const places = new Set<string>();
    const named = new Map<string, { times: number; box: Element | null; said: Set<string> }>();
    /** The way a person tells them apart, also when only a picture stands on it. */
    const saidOn = (el: HTMLElement) => (el.getAttribute("aria-label") || el.innerText || (el as HTMLLabelElement).control?.getAttribute("aria-label") || el.querySelector("img[alt]")?.getAttribute("alt") || "").replace(/\s+/g, " ").trim().slice(0, 60);
    const worth = (el: HTMLElement): number => {
      // A link that leads nowhere is a button.
      const isLink = el.matches("a[href]:not([role='button'])") && !/^(?:#|javascript:)/i.test(el.getAttribute("href") ?? "");
      const place = isLink ? (el as HTMLAnchorElement).href : "";
      const isAgain = isLink && places.has(place);
      if (isLink) places.add(place);
      if (el.closest("dialog[open], [aria-modal='true'], [role='dialog'], [role='alertdialog']")) return 6;
      const isHeading = /^H[1-3]$/.test(el.tagName);
      if (isAround(el)) return isLink ? 0 : isHeading ? 0 : 3;
      if (isAgain) return 1;
      // A heart at each of a hundred products says no more than the first few.
      const said = saidOn(el);
      const name = `${el.tagName} ${said.replace(/\d+/g, "#")}`;
      const box = el.parentElement?.parentElement ?? null;
      const known = named.get(name) ?? { times: 0, box: null, said: new Set<string>() };
      // The sizes of a shoe stand side by side and differ in their number alone. One left out can never be chosen.
      const isChoice = known.box !== null && (known.box === box || known.box === el.parentElement) && !known.said.has(said) && known.said.size < MAX_CHOICES;
      if (!isChoice) known.times++;
      known.said.add(said);
      known.box ??= box;
      named.set(name, known);
      if (!isLink && known.times > 3) return 1;
      return isLink ? 2 : el.tagName === "H1" ? 6 : isHeading ? 2 : 5;
    };
    const ranked = els.map((el, i) => ({ el, i, worth: worth(el) }));
    els = ranked.sort((a, b) => b.worth - a.worth || a.i - b.i).slice(0, limit).sort((a, b) => a.i - b.i).map(({ el }) => el);
  }

  for (let i = 0; i < els.length && results.length < limit; i++) {
    const el = els[i]!;
    const tag = el.tagName.toLowerCase();
    const explicitRole = el.getAttribute("role");
    let role = explicitRole || tag;
    let inputType: string | undefined;
    if (!explicitRole) {
      if (tag === "a") role = "link";
      else if (tag === "input") {
        const t = (el.getAttribute("type") || "text").trim().toLowerCase();
        if (t === "hidden") continue;
        inputType = t;
        if (t === "submit" || t === "button" || t === "reset" || t === "image") role = "button";
        else if (t === "search") role = "searchbox";
        else if (t === "checkbox") role = "checkbox";
        else if (t === "radio") role = "radio";
        else if (t === "file") role = "file field";
        else role = "textbox";
      } else if (tag === "textarea") role = "textbox";
      else if (tag === "select") role = "combobox";
      else if (/^h[1-3]$/.test(tag)) role = "heading";
      else if (tag === "label") role = ((el as HTMLLabelElement).control as HTMLInputElement).type;
      else if (isEditor(el)) role = "textbox";
      else if (!el.matches(selector)) role = "clickable";
    } else if (tag === "input") {
      inputType = (el.getAttribute("type") || "text").trim().toLowerCase();
    }

    const elId = el.getAttribute("id");
    let labelText = "";
    if (elId) {
      const lbl = document.querySelector(`label[for="${CSS.escape(elId)}"]`);
      if (lbl) labelText = (lbl.textContent || "").replace(/\s+/g, " ").trim();
    }
    // A label around its field needs no number to belong to it.
    if (!labelText && tag !== "label") labelText = ((el as HTMLInputElement).labels?.[0]?.textContent || "").replace(/\s+/g, " ").trim();
    // Shops hide the round button itself and show a color or a picture in its place. What it is called stands on the hidden one.
    const behind = tag === "label" ? (el as HTMLLabelElement).control : null;
    // Words that stand somewhere else can be the name of a control, and for the browser they go before all others.
    const tree = el.getRootNode() as Document | ShadowRoot;
    const elsewhere = (el.getAttribute("aria-labelledby") ?? "")
      .split(/\s+/)
      .map((id) => (id ? tree.getElementById?.(id) : null))
      .map((at) => (at ? at.getAttribute("aria-label") || at.textContent || "" : ""))
      .join(" ")
      .replace(/\s+/g, " ")
      .trim();
    const ariaLabel = elsewhere || el.getAttribute("aria-label") || behind?.getAttribute("aria-label") || "";
    const placeholder = el.getAttribute("placeholder") || "";
    const written = isEditor(el) && role === "textbox";
    const inner = written ? "" : (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
    if (written && !labelText) labelText = (writesFor(el)?.labels?.[0]?.textContent || el.getAttribute("data-placeholder") || "").replace(/\s+/g, " ").trim();
    const inputValueLabel =
      tag === "input" &&
      (inputType === "submit" ||
        inputType === "button" ||
        inputType === "reset" ||
        inputType === "image")
        ? (el.getAttribute("value") || el.getAttribute("alt") || "").replace(/\s+/g, " ").trim()
        : "";
    const name = (
      ariaLabel ||
      labelText ||
      inner ||
      inputValueLabel ||
      placeholder ||
      el.getAttribute("title") ||
      behind?.getAttribute("title") ||
      el.querySelector("img[alt]")?.getAttribute("alt") ||
      el.querySelector("svg > title")?.textContent ||
      el.getAttribute("name") ||
      ""
    )
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 100);
    // A picture without any words is a button for a person all the same. What can be said about it goes along.
    let hint = "";
    if (!name && role !== "textbox" && role !== "searchbox" && role !== "combobox") {
      if (role === "heading") continue;
      const picture = [el, ...el.querySelectorAll("i, span, svg, use, img")].slice(0, 6).flatMap((at) => [at.id, at.getAttribute("class"), at.getAttribute("data-icon"), ...[at.getAttribute("href") ?? at.getAttribute("xlink:href"), at.getAttribute("src")].map((address) => address?.replace(/^data:.*$|[?].*$/s, "").split("/").pop())]).filter(Boolean).join(" ").replace(/\s+/g, " ").trim();
      let box = el.parentElement;
      while (box && box !== document.body && !(box.innerText ?? "").trim()) box = box.parentElement;
      const beside = box && box !== document.body ? (box.innerText ?? "").replace(/\s+/g, " ").trim() : "";
      hint = ["no name", picture && `made of "${picture.slice(0, 80)}"`, beside && `beside "${beside.slice(0, 80)}"`].filter(Boolean).join(", ");
    }

    const fieldMeta = [
      el.getAttribute("autocomplete") || "",
      el.getAttribute("name") || "",
      elId || "",
      labelText,
      placeholder,
      ariaLabel,
    ].join(" ");
    const isSensitiveField =
      inputType === "password" || SENSITIVE_FIELD_RE.test(fieldMeta) ? true : undefined;

    let valuePreview: string | undefined;
    if (tag === "label") valuePreview = ((el as HTMLLabelElement).control as HTMLInputElement).checked ? "checked" : "unchecked";
    if (written && !isSensitiveField) valuePreview = (el.innerText || "").replace(/\s+/g, " ").trim().slice(0, 48) || undefined;
    if (tag === "input" || tag === "textarea" || tag === "select") {
      if (inputType === "checkbox" || inputType === "radio") {
        valuePreview = (el as HTMLInputElement).checked ? "checked" : "unchecked";
      } else if (!isSensitiveField) {
        const rawVal = ((el as HTMLInputElement).value || "").replace(/\s+/g, " ").trim();
        if (rawVal) valuePreview = rawVal.slice(0, 48);
      }
    }

    const href =
      tag === "a" ? (el as HTMLAnchorElement).href || undefined : undefined;
    const disabled =
      (el as HTMLButtonElement).disabled === true ||
      el.getAttribute("aria-disabled") === "true"
        ? true
        : undefined;

    // Avoid deduping distinct interactive buttons/inputs so every clickable control gets a ref
    const isInteractive = role !== "heading";
    if (!isInteractive) {
      const dedupeKey = `${role}|${name}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
    }

    // Text a person sees on the control, kept when aria-label overrides it. Form fields are left
    // out: their inner text is an option list or typed content, not a label.
    const isFormField =
      tag === "select" ||
      tag === "textarea" ||
      (tag === "input" && !inputValueLabel) ||
      role === "textbox" ||
      role === "searchbox" ||
      role === "combobox";
    const visibleText =
      isInteractive && ariaLabel && !isFormField ? (inner || inputValueLabel).slice(0, 100) : "";

    const ref = refOf.get(el) ?? `e${held.next++}`;
    held.byRef.set(ref, new WeakRef(el));
    el.setAttribute("data-wr-ref", ref);

    results.push({
      ref,
      role,
      name: name || `[${inputType ?? role}]`,
      ...(hint ? { hint } : {}),
      ...(visibleText ? { visibleText } : {}),
      ...(href ? { href } : {}),
      ...(inputType ? { inputType } : {}),
      ...(valuePreview ? { valuePreview } : {}),
      ...(disabled ? { disabled } : {}),
      ...(isSensitiveField ? { isSensitiveField } : {}),
      ...(isInteractive && !isFileField(el) && isAway(el) ? { isAway: true } : {}),
    });
  }

  const mainRoot =
    (document.querySelector("main, [role='main'], [role='status'], [role='alert']") as HTMLElement | null) ||
    document.body;
  const wholeText = (mainRoot?.innerText || "").replace(/\s+/g, " ").trim();
  const visibleTextSnippet = wholeText.slice(0, textChars);

  // A record, a price or a date is no control. Read what stands on one line of the screen, as an eye does: a table can be made of two.
  const rows: string[] = [];
  if (wanted.length > 0) {
    const pieces: Array<{ text: string; top: number; bottom: number; left: number; cell: HTMLTableCellElement | null }> = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    for (let node = walker.nextNode(), n = 0; node && n < 20_000; node = walker.nextNode(), n++) {
      const text = (node.nodeValue ?? "").replace(/\s+/g, " ").trim();
      const parent = node.parentElement;
      if (!text || !parent || parent.closest("script, style, noscript, textarea, select, option")) continue;
      if (!parent.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue;
      range.selectNodeContents(node);
      const r = range.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) continue;
      pieces.push({ text, top: r.top, bottom: r.bottom, left: r.left, cell: parent.closest("td, th") });
    }
    const used = new Set<number>();
    for (let i = 0; i < pieces.length && rows.length < 12; i++) {
      const at = pieces[i]!;
      if (used.has(i) || !wanted.some((word) => at.text.toLowerCase().includes(word))) continue;
      const middle = (at.top + at.bottom) / 2;
      const line = pieces
        .map((p, k) => ({ p, k }))
        .filter(({ p }) => p === at || (p.top <= middle && p.bottom >= middle && p.bottom - p.top <= 3 * (at.bottom - at.top)))
        .sort((a, b) => a.p.left - b.p.left);
      const said = line.map(({ p }) => p.text).join(" ").toLowerCase();
      if (!wanted.every((word) => said.includes(word))) continue;
      for (const { k } of line) used.add(k);
      rows.push(
        line
          .map(({ p }) => {
            const table = p.cell?.closest("table");
            const head = p.cell?.tagName === "TD" ? (table?.tHead?.rows[table.tHead.rows.length - 1]?.cells[p.cell.cellIndex]?.innerText ?? "").replace(/\s+/g, " ").trim().slice(0, 24) : "";
            return `${head && head !== p.text ? `${head}: ` : ""}${p.text.slice(0, 160)}`;
          })
          .join(" | ")
          .slice(0, 400),
      );
    }
  }

  return { nodes: results, visibleTextSnippet, rows, moreText: Math.max(0, wholeText.length - textChars), more: Math.max(0, total - els.length) };
}

/** What a picture is made of can carry a key, as an address of it or as the name of a button that copies one. */
const withoutSecrets = (text: string): string => text.split(/(\s+|["/?=&])/).map((word) => (isSensitiveSecretValue(word) ? "..." : word)).join("");

/** The page has a hand in this list, and could write lines of its own into it or give two controls one number. */
function cleanAxNodes(nodes: Array<CompactAxNode & { visibleText?: string }>, given = new Set<string>()): CompactAxNode[] {
  return nodes.flatMap((node) => {
    if (typeof node?.ref !== "string" || !SAFE_REF_RE.test(node.ref) || given.has(node.ref)) return [];
    given.add(node.ref);
    return [cleanAxNode(node)];
  });
}

function cleanAxNode({ visibleText, ...n }: CompactAxNode & { visibleText?: string }): CompactAxNode {
  const value = n.valuePreview ? cleanAxText(n.valuePreview) : undefined;
  const role = cleanAxText(n.role).slice(0, 40) || "element";
  return {
    ...n,
    role,
    name: describeAxName(cleanAxText(n.name), cleanAxText(visibleText ?? "")) || `[${role}]`,
    ...(n.hint ? { hint: withoutSecrets(cleanAxText(n.hint)).slice(0, 220) } : {}),
    ...(n.inputType ? { inputType: cleanAxText(n.inputType).slice(0, 40) } : {}),
    ...(n.href ? { href: scrubUrlForAxSnapshot(n.href) } : {}),
    valuePreview: value && isSensitiveSecretValue(value) ? undefined : value,
  };
}

function formatAxNode(n: CompactAxNode): string {
  const extra = n.href ? ` (${n.href})` : n.inputType ? ` [${n.inputType}]` : "";
  const val = n.valuePreview ? ` = "${n.valuePreview}"` : "";
  return `[${n.ref}] ${n.role}: ${n.hint ? `(${n.hint})` : n.name}${extra}${val}${n.disabled ? " [disabled]" : ""}${n.isAway ? " [not on the screen]" : ""}`;
}

/** The frames that a person sees, as far as they have an address of their own. */
async function visibleFrames(page: Page, given: Set<string>): Promise<Array<{ ref: string; url: string }>> {
  const all = page.frames().filter((frame) => frame !== page.mainFrame() && frame.parentFrame() === page.mainFrame() && /^https?:/i.test(frame.url())).slice(0, 30);
  const sized = await Promise.race([
    Promise.all(all.map(async (frame) => ({ frame, box: await frame.frameElement().then((el) => el.boundingBox()).catch(() => null) }))),
    new Promise<[]>((resolve) => setTimeout(() => resolve([]), 1_000).unref()),
  ]);
  const shown = sized
    .filter(({ frame, box }) => box && box.width >= 20 && box.height >= 20 && !PAYMENT_IFRAME_HOST_RE.test(frame.url()))
    .sort((a, b) => b.box!.width * b.box!.height - a.box!.width * a.box!.height)
    .slice(0, MAX_SNAPSHOT_FRAMES);
  const refs = await Promise.all(
    shown.map(({ frame }) =>
      frame
        .frameElement()
        .then((el) =>
          el.evaluate((node, place) => {
            const held = (window as never as Record<symbol, HeldElements | undefined>)[Symbol.for(place)];
            if (!held) return "";
            const known = [...held.byRef].find(([, at]) => at.deref() === node)?.[0];
            const ref = known ?? `e${held.next++}`;
            held.byRef.set(ref, new WeakRef(node as Element));
            return ref;
          }, HELD_ELEMENTS),
        )
        .catch(() => ""),
    ),
  );
  return shown.flatMap(({ frame }, i) => {
    const ref = refs[i]!;
    if (typeof ref !== "string" || !SAFE_REF_RE.test(ref) || given.has(ref)) return [];
    given.add(ref);
    return [{ ref, url: scrubUrlForAxSnapshot(frame.url()) }];
  });
}

async function captureAxFrames(page: Page, limit: number, firstRef: number, given: Set<string>): Promise<CompactAxFrame[]> {
  // Refs left over from an earlier snapshot would point at the wrong control.
  await Promise.race([
    Promise.allSettled(
      page
        .frames()
        .slice(1)
        .map((f) =>
          f.evaluate((place) => void ((window as never as Record<symbol, HeldElements | undefined>)[Symbol.for(place)]?.byRef.clear()), HELD_ELEMENTS),
        ),
    ),
    new Promise((resolve) => setTimeout(resolve, 1_000).unref()),
  ]);
  const out: CompactAxFrame[] = [];
  let used = 0;
  for (const frame of page.frames()) {
    if (frame === page.mainFrame() || out.length >= MAX_SNAPSHOT_FRAMES) continue;
    if (!/^(?:https?:|about:srcdoc)/i.test(frame.url())) continue;
    const box = await frame
      .frameElement()
      .then((el) => el.boundingBox())
      .catch(() => null);
    if (!box || box.width < 20 || box.height < 20) continue;
    const url = scrubUrlForAxSnapshot(frame.url());
    if (PAYMENT_IFRAME_HOST_RE.test(frame.url())) {
      out.push({ url, text: "Payment form. Card fields must be completed by a person.", nodes: [] });
      continue;
    }
    if (used >= limit) break;
    // A frame that never finishes loading must not hold up the snapshot.
    const data = await Promise.race([
      frame.evaluate(collectAxNodes, { limit: limit - used, firstRef: firstRef + used, textChars: 1_500 }).catch(() => null),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 2_000).unref()),
    ]);
    if (!data) continue;
    used += data.nodes.length;
    if (data.nodes.length === 0 && !data.visibleTextSnippet) continue;
    out.push({
      url,
      ...(data.visibleTextSnippet ? { text: cleanAxText(data.visibleTextSnippet) } : {}),
      nodes: cleanAxNodes(data.nodes, given),
    });
  }
  return out;
}

/**
 * Extracts an ultra-compact interactive & semantic Accessibility-Tree snapshot from a live Page.
 * Produces ~500-2,000 tokens (instead of 50k-100k raw DOM HTML) with stable `[e1]..[eN]` refs.
 */
export async function captureCompactAxTree(
  page: Page,
  opts: { maxNodes?: number; includeFrames?: boolean; /** Only what has these words. */ find?: string } = {},
): Promise<CompactAxSnapshot> {
  const maxNodes = Math.max(10, Math.min(opts.maxNodes ?? 80, 200));
  const rawUrl = page.url();
  const url = scrubUrlForAxSnapshot(rawUrl);
  const title = cleanAxText(await page.title().catch(() => ""));

  const rawData = await page
    .evaluate(collectAxNodes, { limit: maxNodes, firstRef: 1, textChars: 280, keep: !opts.includeFrames, ...(opts.find ? { find: opts.find } : {}) })
    .catch(() => ({ nodes: [] as CompactAxNode[], visibleTextSnippet: "", rows: [] as string[], moreText: 0, more: 0 }));

  // Half a page looks to a reader like a page that has nothing on it.
  const isLoading = await page.evaluate(() => document.readyState !== "complete").catch(() => true);
  const given = new Set<string>();
  const nodes: CompactAxNode[] = cleanAxNodes(rawData.nodes, given);
  const visibleTextSnippet = cleanAxText(rawData.visibleTextSnippet) || undefined;
  // Refs are numbered up to 999, and a long page still leaves room for the controls in its frames.
  const frames = opts.includeFrames
    ? await captureAxFrames(page, Math.max(30, maxNodes - nodes.length), nodes.length + 1, given)
    : [];
  const unread = opts.includeFrames ? [] : await visibleFrames(page, given);

  const lines = [
    `# ${title || url}`,
    `url: ${url}`,
    ...(visibleTextSnippet ? [`text: ${visibleTextSnippet}`] : []),
    ...(rawData.moreText > 0 && !opts.find ? [`(${rawData.moreText} more characters of text are not shown. To read the lines and table rows with certain words, take a snapshot with find)`] : []),
    ...rawData.rows.map((row) => `line: ${withoutSecrets(cleanAxText(row))}`),
    ...nodes.map(formatAxNode),
    ...(nodes.some((n) => n.role === "file field") ? ["(file field: put a file into it with action='attach', this ref and file, the path)"] : []),
    ...(nodes.some((n) => n.isAway) ? ["([not on the screen]: a menu or panel that is closed holds it. Press what opens that first.)"] : []),
    ...(rawData.more > 0 ? [`(${rawData.more} more, mostly links of menus and lists, are not shown. Take a snapshot with find to see those with certain words, such as find: "cart")`] : []),
    ...frames.flatMap((f) => [
      `iframe: ${f.url}`,
      ...(f.text ? [`text: ${f.text}`] : []),
      ...f.nodes.map(formatAxNode),
    ]),
    // Without this an agent looks for a form that a person has before their eyes, and is never told where it is.
    ...(isLoading ? ["(The page is still loading, and more may come. When something is missing here, take a snapshot: it waits for the page.)"] : []),
    ...unread.map(({ ref, url }) => `[${ref}] iframe: ${url} (a page inside this page; its content is not listed here. To work in it, open it with action='open', this sessionId and this ref)`),
  ];
  const compactText = lines.join("\n");
  const estimatedTokens = Math.max(1, Math.ceil(compactText.length / 4));

  return {
    url,
    title,
    nodeCount: nodes.length + frames.reduce((n, f) => n + f.nodes.length, 0),
    estimatedTokens,
    nodes,
    ...(frames.length > 0 ? { frames } : {}),
    ...(visibleTextSnippet ? { visibleTextSnippet } : {}),
    compactText,
  };
}

const activeGuardedPages = new WeakSet<Page>();
const pageToTargetId = new WeakMap<Page, string>();
const activeGuardedTargets = new Map<
  string,
  {
    allowSafePopups: boolean;
    allowLocal: boolean;
    onNavigationBlock?: (reason: string) => void;
    browserCdp: CDPSession | null;
  }
>();
const globalGuardedPopups = new Map<
  string,
  { openerId: string; url?: string; destroyedAt?: number }
>();

function pruneDestroyedGlobalPopups(): void {
  const cutoff = Date.now() - 2500;
  for (const [tid, info] of globalGuardedPopups.entries()) {
    if (info.destroyedAt !== undefined && info.destroyedAt < cutoff) {
      globalGuardedPopups.delete(tid);
    }
  }
}

function safeOriginOf(rawUrl?: string): string | null {
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return null;
  try {
    return new URL(rawUrl).origin.toLowerCase();
  } catch {
    return null;
  }
}

/** Starts every block reason that means "this recipe is labelled read but tried to write". */
export const DOM_MUTATION_BLOCKED = "DOM_MUTATION_BLOCKED";

/** Starts every block reason raised after the browser itself connected to a private address. */
export const PRIVATE_REMOTE_ADDRESS_BLOCKED =
  "SSRF_BLOCKED: The browser connected to a private or reserved address";

export interface OutgoingBrowserRequest {
  url: string;
  method: string;
  body?: string | null;
  contentType?: string;
  /** The request carries a body that could not be read (file uploads, blobs). */
  hasUnreadableBody?: boolean;
  isDocument: boolean;
  /** Sent to report something, without waiting for an answer. */
  isBeacon?: boolean;
  /** Asked for by a script of the page, and not a file the page is made of. */
  isData?: boolean;
  /** The address of the frame or the worker that sends it, when that is known. */
  from?: string;
}

const STATIC_FILE_SEGMENT_RE =
  /\/[^/?#]+\.(?:pdf|png|jpe?g|gif|webp|svg|csv|tsv|xlsx?|docx?|pptx?|zip|gz|txt|ics|xml)(?=$|[?#])/i;

/** `isStateChangingGetUrl` for real browser URLs: a file called `refund-policy.pdf` is not a refund. */
export function isStateChangingBrowserGet(url: string): boolean {
  return isStateChangingGetUrl(url.replace(STATIC_FILE_SEGMENT_RE, "/x"));
}

/** Rewrites a multipart form as `name=value&...` so its fields are classified like any other form. */
function multipartToFormPairs(body: string): string | null {
  const pairs: string[] = [];
  for (const part of body.split(/\r?\n?--[^\r\n]+(?:\r?\n|$)/)) {
    if (!part.trim()) continue;
    const field = /^[\s\S]*?\bname="([^"]*)"([^\r\n]*)[\s\S]*?\r?\n\r?\n([\s\S]*)$/i.exec(part);
    if (!field || /filename/i.test(field[2]!)) return null;
    pairs.push(`${encodeURIComponent(field[1]!)}=${encodeURIComponent(field[3]!)}`);
  }
  return pairs.join("&");
}

/** True when a request may change state on the server, so a read recipe must not send it. */
export function isStateChangingBrowserRequest(req: OutgoingBrowserRequest): boolean {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD") {
    return (req.isDocument || req.isData === true) && isStateChangingBrowserGet(req.url);
  }
  if (method === "OPTIONS") return false;
  if (method !== "POST" || req.hasUnreadableBody) return true;
  let body = req.body ?? "";
  if (/^multipart\/form-data/i.test(req.contentType ?? "")) {
    const pairs = multipartToFormPairs(body);
    if (pairs === null) return true;
    body = pairs;
  }
  // An address with `list` in it can hold a second call, and a search can be named beside something else.
  if (addressNamesChange(req.url) || bodyNamesChange(body)) return true;
  return !(
    isReplaySafeHttpRequest({
      method,
      actionKind: "read",
      urlTemplate: req.url,
      bodyTemplate: body,
    }) || isLikelyReadOnlySearchPost({ url: req.url, bodyTemplate: body })
  );
}

/**
 * A question of the page to its own site, while the page is only being opened. A frame of another site
 * asks nothing here, and neither does a request that says by its address or its body that it changes
 * something. What the first of the two checks of a request cannot see is left to the second (`isLast`).
 */
function isAskedByOwnPage(req: OutgoingBrowserRequest, host: string, isLast: boolean): boolean {
  // What nobody waits for shows nothing on the page.
  if (req.method.toUpperCase() !== "POST" || req.isDocument || req.isBeacon || !URL.canParse(req.url)) return false;
  if (!isSameSiteHost(new URL(req.url).hostname, host) || addressNamesChange(req.url)) return false;
  if (req.from === undefined ? isLast : !URL.canParse(req.from) || !isSameSiteHost(new URL(req.from).hostname, host)) return false;
  if (req.hasUnreadableBody) return !isLast;
  const isMultipart = /^multipart\/form-data/i.test(req.contentType ?? "");
  const body = isMultipart ? multipartToFormPairs(req.body ?? "") : (req.body ?? "");
  return body !== null && !bodyNamesChange(body);
}

export function mutationBlockedReason(url: string, method: string): string {
  let host = "the site";
  try {
    host = new URL(url).host;
  } catch {
    // keep the generic wording
  }
  return `${DOM_MUTATION_BLOCKED}: This action is declared as a read, but it tried to send a state-changing ${method.toUpperCase()} request to ${host}. If that is intended, declare actionKind "write".`;
}

/** How long an answer to a service worker may take. A stream that never ends is no part of a page. */
const WORKER_ANSWER_MS = 30_000;

/** The parts of a paused CDP `Fetch` request that the mutation check needs. */
export function describePausedRequest(ev: {
  resourceType?: string;
  request?: {
    url?: string;
    method?: string;
    postData?: string;
    hasPostData?: boolean;
    headers?: Record<string, string>;
  };
}): OutgoingBrowserRequest {
  const headers = Object.entries(ev.request?.headers ?? {});
  return {
    url: ev.request?.url ?? "",
    method: ev.request?.method ?? "GET",
    body: ev.request?.postData,
    contentType: headers.find(([k]) => k.toLowerCase() === "content-type")?.[1],
    hasUnreadableBody: ev.request?.hasPostData === true && ev.request.postData === undefined,
    isDocument: ev.resourceType === "Document",
    isBeacon: ev.resourceType === "Ping",
    isData: ev.resourceType === "XHR" || ev.resourceType === "Fetch",
    from: headers.find(([k]) => k.toLowerCase() === "origin")?.[1],
  };
}

export function describeRoutedRequest(
  req: import("playwright").Request,
): OutgoingBrowserRequest {
  const body = req.postData();
  const headers = req.headers();
  const contentType = headers["content-type"];
  return {
    url: req.url(),
    method: req.method(),
    body,
    contentType,
    hasUnreadableBody: body === null && Boolean(contentType),
    isDocument: req.isNavigationRequest(),
    isBeacon: req.resourceType() === "ping",
    isData: /^(?:xhr|fetch)$/.test(req.resourceType()),
    from: senderOf(req) ?? headers["origin"] ?? headers["referer"],
  };
}

/** A frame without an address of its own belongs to the one around it. A worker has the address of its script. */
function senderOf(req: import("playwright").Request): string | undefined {
  try {
    const worker = typeof req.serviceWorker === "function" ? req.serviceWorker() : null;
    if (worker) return worker.url();
    for (let frame: import("playwright").Frame | null = req.frame(); frame; frame = frame.parentFrame()) {
      if (/^https?:/i.test(frame.url())) return frame.url();
    }
  } catch {
    // The request belongs to no frame.
  }
  return undefined;
}

/**
 * For browsers webrail did not launch, which resolve names on their own: explains why a response
 * must be discarded when it was served from a private address, or returns null when it is fine.
 */
export function privateRemoteAddressReason(
  rawUrl: string,
  remoteAddress: string | undefined,
  remotePort: number | undefined,
  allowLocalhost: boolean,
): string | null {
  if (!remoteAddress || !/^https?:\/\//i.test(rawUrl)) return null;
  try {
    const url = new URL(rawUrl);
    // A direct connection always goes to the port in the URL. Another port means the browser went
    // through a proxy the user configured, and this is that proxy's address, not the site's.
    const urlPort = Number(url.port || (url.protocol === "https:" ? 443 : 80));
    if (remotePort && remotePort !== urlPort) return null;
    const bare = remoteAddress.replace(/^\[|\]$/g, "");
    assertSafePublicUrlSync(`http://${bare.includes(":") ? `[${bare}]` : bare}/`, { allowLocalhost });
    return null;
  } catch {
    return `${PRIVATE_REMOTE_ADDRESS_BLOCKED}, so the page was discarded.`;
  }
}

interface PausedResponse {
  requestId: string;
  responseStatusCode?: number;
  responseStatusText?: string;
  responseHeaders?: Array<{ name: string; value: string }>;
}

/** Covers the main script of a worker, which Chrome reports as "Other". */
const SCRIPT_RESOURCE_TYPES = new Set(["Script", "Other"]);
const SCRIPT_MIME_RE = /javascript|ecmascript/i;

/**
 * Policy for pages in a browser webrail did not launch. Requests from inside a worker cannot all be
 * intercepted, so Chrome itself is told to connect only over TLS. A hostname that is repointed at an
 * internal server then fails the certificate check before anything is sent.
 */
function tlsOnlyConnectPolicy(allowLocalhost: boolean): string {
  const local = ["localhost", "127.0.0.1"].flatMap((h) => [`http://${h}:*`, `ws://${h}:*`]);
  return `connect-src https: wss: data: blob: filesystem:${allowLocalhost ? ` ${local.join(" ")}` : ""}`;
}

/** Runs in every frame before the page's own code. */
function restrictBackgroundConnections(connectPolicy: string): void {
  // Shared and service workers live outside the page, where neither the request guard nor the page's
  // policy reaches them. Sites already cope without: Chrome on Android has no SharedWorker, and
  // service worker registration may be refused anywhere.
  delete (window as { SharedWorker?: unknown }).SharedWorker;
  if (typeof ServiceWorkerContainer === "function") {
    ServiceWorkerContainer.prototype.register = () =>
      Promise.reject(new DOMException("Service workers are off in this tab.", "SecurityError"));
  }
  // Workers built from a blob inherit the policy of the page. Chrome ignores a policy header added
  // through DevTools for documents, so it goes in as a <meta>, before the first script can run.
  if (location.protocol !== "https:") return;
  const observer = new MutationObserver(() => {
    if (!document.head) return;
    observer.disconnect();
    const meta = document.createElement("meta");
    meta.httpEquiv = "Content-Security-Policy";
    meta.content = connectPolicy;
    document.head.prepend(meta);
    meta.remove(); // the policy stays in force
  });
  observer.observe(document, { childList: true, subtree: true });
}

/**
 * Installs full-surface SSRF guards on a Playwright/CDP Page using Chromium's native
 * CDP Fetch domain (zero Node.js `route.fetch()` TLS downgrade, zero proxy bypass):
 * - Intercepts ALL http(s) requests AND every redirect hop (1-hop, 2-hop, N-hop) and subresource
 *   (document, fetch, XHR, ping/beacon, img, script, EventSource, sub_frame, same-origin SW) inside Chrome
 *   before any packet leaves the browser.
 * - Scopes popup blocking strictly to popups whose CDP `openerId` matches an active guarded agent page
 *   so in shared `--cdp` Chrome: user's existing tabs, user's pre-existing Service Workers, user-opened new tabs,
 *   and concurrent webrail sessions are NEVER blocked and user URLs NEVER leak into agent results.
 * - Blocks ws:// and wss:// WebSocket connections to non-public hosts on `page`, popups, and isolated contexts.
 */
export async function installPageSsrfGuards(
  page: Page,
  opts: {
    allowLocalhost: boolean;
    onNavigationBlock?: (reason: string) => void;
    onPopup?: (popup: Page) => void;
    /** True when the context is dedicated to webrail (not user's shared --cdp Chrome). */
    isolatedContext?: boolean;
    /** Other runs use this browser at the same time and later, so what is set belongs to the page alone. */
    isShared?: boolean;
    /** True ONLY for human-interactive `webrail resume` so OAuth popups can open safely while still SSRF-guarded. */
    allowSafePopups?: boolean;
    /** When true (e.g. borrowed reused user tab), avoid non-configurable page global overrides (`window.open`). */
    preservePageGlobals?: boolean;
    /** Optional policy hook enforced on browser navigations, redirect hops, and mutating/denied requests. */
    policyCheck?: (url: string, actionKind: "read" | "write") => void;
    /** Optional project directory for automatic `webrail.policy.json` loading when `policyCheck` is omitted. */
    cwd?: string;
    /** Optional explicit policy file path override. */
    policyPath?: string;
    /** Skip automatic policy file loading inside browser guards. */
    skipPolicy?: boolean;
    /** Default actionKind for navigation policy checks ("read" | "write"). */
    actionKind?: "read" | "write";
    /**
     * Holds the page to its "read" label: requests that may change state on the server are aborted.
     * `onNavigationBlock` is told only when that stopped a main-frame navigation, so a blocked
     * analytics beacon does not fail an otherwise valid read.
     */
    blockStateChanges?: boolean;
    /**
     * The host of the page while it is only being opened, before anything is pressed or typed. Its scripts
     * may then ask their own site by POST, as they do when somebody opens the page: many sites read that
     * way. What is named as a change stays blocked, and so does every other site. Only for the person's own
     * page, and for a visitor in a browser that holds no sign-in.
     */
    ownVisit?: () => string | undefined;
    /**
     * Host and path of a page that refused a visitor who has pressed nothing yet. Such a page may send its form to
     * its own address: that is the check at the door handing the page over. Never in a browser that holds a sign-in.
     */
    atDoor?: () => string | undefined;
    /** True while a window shows a person the check of a site. What the check sends has to go through. */
    isAtCheck?: () => boolean;
    /**
     * True once a button was pressed that belongs to no search. What the page then sends over an open
     * connection cannot be read, so in a run that only reads it is held back, and so is every request of a
     * script to an address that names a change.
     */
    hasPressed?: () => boolean;
    /**
     * Told why, when a request of a script was held back, and what it carried. `isNamed`: it says itself
     * that it changes something.
     */
    onHeld?: (reason: string, isNamed: boolean, body: string) => void;
  },
): Promise<{ dispose: () => void }> {
  const allowLocal = opts.allowLocalhost;
  const allowSafePopups = opts.allowSafePopups === true;
  let routeAttached = false;
  let loadedBrowserPolicy: LoadedPolicy | null = getLoadedPolicyFromChecker(opts.policyCheck);
  let effectivePolicyCheck = opts.policyCheck;
  if (!loadedBrowserPolicy && !opts.skipPolicy) {
    // Throws when an explicitly configured policy file is missing, which has to stop the session.
    const policyCwd = opts.cwd ?? process.cwd();
    loadedBrowserPolicy = loadActivePolicy({ cwd: policyCwd, policyPath: opts.policyPath });
    if (loadedBrowserPolicy && !effectivePolicyCheck) {
      effectivePolicyCheck = createPolicyUrlChecker(loadedBrowserPolicy);
    }
  }
  const enforceBrowserPolicy = (
    reqUrl: string,
    method: string | undefined,
    isNav: boolean,
    resourceType?: string,
  ): void => {
    if (!effectivePolicyCheck && !loadedBrowserPolicy) return;
    const upper = String(method ?? "GET").toUpperCase();
    const isMutating =
      upper === "POST" || upper === "PUT" || upper === "PATCH" || upper === "DELETE";
    const kind: "read" | "write" = isMutating ? "write" : (opts.actionKind ?? "read");
    if (isNav || isMutating) {
      if (effectivePolicyCheck) {
        effectivePolicyCheck(reqUrl, kind);
      } else if (loadedBrowserPolicy) {
        createPolicyUrlChecker(loadedBrowserPolicy)(reqUrl, kind);
      }
      return;
    }
    // For GET subresources (fetch/XHR/scripts/etc.), ALWAYS enforce denyDomains,
    // denyReadDomains, and per-domain allowRead:false, even when an explicit opts.policyCheck
    // was supplied, without breaking legitimate CDN assets under allowDomains.
    if (loadedBrowserPolicy) {
      const hasSubresourceDeny =
        loadedBrowserPolicy.policy.denyDomains.length > 0 ||
        (loadedBrowserPolicy.policy.denyReadDomains?.length ?? 0) > 0 ||
        Object.values(loadedBrowserPolicy.policy.domains).some((r) => r.allowRead === false);
      if (hasSubresourceDeny) {
        const subEval = evaluatePolicy(
          {
            ...loadedBrowserPolicy,
            policy: {
              ...loadedBrowserPolicy.policy,
              defaults: {
                ...loadedBrowserPolicy.policy.defaults,
                allowRead: true,
              },
              allowDomains: [],
              allowReadDomains: undefined,
            },
          },
          { domain: reqUrl, actionKind: "read" },
        );
        if (!subEval.allowed) {
          throw new Error(
            `${subEval.code ?? "POLICY_DOMAIN_DENIED"}: ${subEval.reason ?? "Blocked by webrail.policy.json."}`,
          );
        }
      }
      return;
    }
    // If a custom inline opts.policyCheck was provided without a LoadedPolicy object,
    // enforce it on GET fetch/XHR data requests too so denied domains cannot be fetched over XHR/fetch.
    const normResType = String(resourceType ?? "").toLowerCase();
    if (effectivePolicyCheck && (normResType === "fetch" || normResType === "xhr")) {
      effectivePolicyCheck(reqUrl, "read");
    }
  };
  /** Returns true when the request must be aborted because the page may only read. */
  const isForbiddenStateChange = (
    describe: () => OutgoingBrowserRequest,
    isMainFrame: boolean,
    /** A second check of the same request follows, which sees its frame and its whole body. */
    isCheckedAgain = false,
  ): boolean => {
    if (!opts.blockStateChanges || opts.isAtCheck?.()) return false;
    const req = describe();
    // A button without a word about searching was pressed. What it asks for by address may be the change itself.
    if (req.isData && opts.hasPressed?.() && (addressNamesChange(req.url, req.method) || bodyNamesChange(req.body ?? ""))) {
      opts.onHeld?.(mutationBlockedReason(req.url, req.method), true, req.body ?? "");
      return true;
    }
    const visited = opts.ownVisit?.();
    if (visited && isAskedByOwnPage(req, visited, !isCheckedAgain)) return false;
    const door = req.isDocument && isMainFrame && req.method.toUpperCase() === "POST" ? opts.atDoor?.() : undefined;
    if (door && URL.canParse(req.url) && `${new URL(req.url).host}${new URL(req.url).pathname}` === door && !addressNamesChange(req.url) && !bodyNamesChange(req.body ?? "")) return false;
    if (!isStateChangingBrowserRequest(req)) return false;
    if (req.isData) opts.onHeld?.(mutationBlockedReason(req.url, req.method), false, req.body ?? "");
    if (req.isDocument && isMainFrame) {
      opts.onNavigationBlock?.(mutationBlockedReason(req.url, req.method));
    }
    return true;
  };
  const context = page.context();
  // Our own proxy already pins the address. Any other browser has to be checked after it connects.
  const egress = getEgressProxy(context);
  const releaseLoopback = allowLocal ? egress?.allowLoopback() : undefined;
  activeGuardedPages.add(page);
  const exemptUserPages = new Set<Page>(
    context.pages().filter((p) => p !== page && !activeGuardedPages.has(p)),
  );
  const exemptUserOrigins = new Set<string>();
  for (const up of exemptUserPages) {
    const o = safeOriginOf(up.url());
    if (o) exemptUserOrigins.add(o);
  }
  const exemptUserSWOrigins = new Set<string>();
  if (typeof context.serviceWorkers === "function") {
    for (const sw of context.serviceWorkers()) {
      const o = safeOriginOf(sw.url());
      if (o) exemptUserSWOrigins.add(o);
    }
  }
  const sessionOrigins = new Set<string>();
  const recordSessionOrigin = (rawUrl?: string) => {
    const o = safeOriginOf(rawUrl);
    if (o) sessionOrigins.add(o);
  };
  recordSessionOrigin(page.url());

  const ownedPopupPages = new WeakSet<Page>();
  const knownGuardedPopups = new Map<string, string>(); // popupTargetId -> openerTargetId
  const cdpSessions: CDPSession[] = [];
  const attachedPages = new WeakSet<Page>();
  const resumePopupWaiters: Array<(p: Page) => void> = [];
  let browserCdp: CDPSession | null = null;
  let pageTargetId: string | null = null;
  let ownedTargetGuardEntry: {
    allowSafePopups: boolean;
    allowLocal: boolean;
    onNavigationBlock?: (reason: string) => void;
    browserCdp: CDPSession | null;
  } | null = null;
  let disposed = false;

  /** Fails closed on content that has already arrived: reports it and empties the page. */
  const discardIfPrivate = (
    targetPage: Page,
    url: string,
    remoteAddress: string | undefined,
    remotePort: number | undefined,
  ): void => {
    if (disposed) return;
    const reason = privateRemoteAddressReason(url, remoteAddress, remotePort, allowLocal);
    if (!reason) return;
    opts.onNavigationBlock?.(reason);
    void targetPage.goto("about:blank").catch(() => {});
  };
  // Cross-site iframes run outside the page's own CDP session, so read their address here.
  const frameResponseHandler = (res: import("playwright").Response) => {
    let isMainFrame = false;
    try {
      isMainFrame = res.frame() === page.mainFrame();
    } catch {
      // service worker responses belong to no frame
    }
    if (isMainFrame && attachedPages.has(page)) return;
    void (async () => {
      const addr = await res.serverAddr().catch(() => null);
      discardIfPrivate(page, res.url(), addr?.ipAddress, addr?.port);
    })();
  };
  if (!egress) page.on("response", frameResponseHandler);

  const attachCdpFetchGuard = async (targetPage: Page): Promise<boolean> => {
    if (disposed || attachedPages.has(targetPage)) return true;
    attachedPages.add(targetPage);
    try {
      const cdp = await targetPage.context().newCDPSession(targetPage);
      cdpSessions.push(cdp);
      if (targetPage === page && !pageTargetId) {
        try {
          const info = (await cdp.send("Target.getTargetInfo")) as {
            targetInfo?: { targetId?: string };
          };
          pageTargetId = info?.targetInfo?.targetId ?? null;
          if (pageTargetId) {
            pageToTargetId.set(page, pageTargetId);
            ownedTargetGuardEntry = {
              allowSafePopups,
              allowLocal,
              onNavigationBlock: opts.onNavigationBlock,
              browserCdp,
            };
            activeGuardedTargets.set(pageTargetId, ownedTargetGuardEntry);
          }
        } catch {
          // ignore if Target.getTargetInfo unavailable
        }
      }
      const failRequest = (requestId: string) =>
        cdp
          .send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" })
          .catch(() => {});
      const continueWithTlsOnlyPolicy = async (ev: PausedResponse) => {
        const headers = ev.responseHeaders ?? [];
        const mime = headers.find((h) => h.name.toLowerCase() === "content-type")?.value ?? "";
        const addPolicy = ev.responseStatusCode !== undefined && SCRIPT_MIME_RE.test(mime);
        await cdp
          .send("Fetch.continueResponse", {
            requestId: ev.requestId,
            ...(addPolicy
              ? {
                  responseCode: ev.responseStatusCode,
                  ...(ev.responseStatusText ? { responsePhrase: ev.responseStatusText } : {}),
                  // Policies add up: a page's own, stricter one keeps applying.
                  responseHeaders: [
                    ...headers,
                    { name: "Content-Security-Policy", value: tlsOnlyConnectPolicy(allowLocal) },
                  ],
                }
              : {}),
          })
          .catch(() => {});
      };
      await cdp.send("Fetch.enable", {
        patterns: [{ urlPattern: "*", requestStage: "Request" }],
      });
      cdp.on("Fetch.requestPaused", async (ev) => {
        if (disposed) {
          await cdp.send("Fetch.continueRequest", { requestId: ev.requestId }).catch(() => {});
          return;
        }
        const reqUrl = ev.request?.url ?? "";
        if (!reqUrl || !/^https?:\/\//i.test(reqUrl)) {
          await cdp.send("Fetch.continueRequest", { requestId: ev.requestId }).catch(() => {});
          return;
        }
        if (targetPage === page && ev.resourceType === "Document") {
          recordSessionOrigin(reqUrl);
        }
        const isMainFrame = !pageTargetId || targetPage !== page || ev.frameId === pageTargetId;
        if (isForbiddenStateChange(() => describePausedRequest(ev), isMainFrame, routeAttached)) {
          await failRequest(ev.requestId);
          return;
        }
        if (ev.responseStatusCode !== undefined || ev.responseErrorReason) {
          await continueWithTlsOnlyPolicy(ev);
          return;
        }
        try {
          const verified = await assertSafePublicUrlWithIps(reqUrl, { allowLocalhost: allowLocal });
          enforceBrowserPolicy(
            reqUrl,
            ev.request?.method,
            ev.resourceType === "Document",
            ev.resourceType,
          );
          const secureUrl = ev.resourceType === "Document" ? requireTlsForPublicUrl(reqUrl) : reqUrl;
          if (secureUrl !== reqUrl) {
            // 307 keeps the method and body, and Chrome re-checks the new address like any redirect.
            await cdp
              .send("Fetch.fulfillRequest", {
                requestId: ev.requestId,
                responseCode: 307,
                responseHeaders: [{ name: "Location", value: secureUrl }],
              })
              .catch(() => {});
            return;
          }
          if (ev.resourceType === "Document") assertTlsOrLoopback(verified);
          const interceptResponse =
            !egress && /^https:/i.test(reqUrl) && SCRIPT_RESOURCE_TYPES.has(ev.resourceType);
          await cdp
            .send("Fetch.continueRequest", {
              requestId: ev.requestId,
              ...(interceptResponse ? { interceptResponse } : {}),
            })
            .catch(() => {});
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (ev.resourceType === "Document") {
            opts.onNavigationBlock?.(msg);
          }
          await failRequest(ev.requestId);
        }
      });
      if (!egress) {
        cdp.on("Network.responseReceived", (ev) => {
          const { url, remoteIPAddress, remotePort } = ev.response;
          discardIfPrivate(targetPage, url, remoteIPAddress, remotePort);
        });
      }
      // Only addresses are needed, so keep Chrome from buffering bodies for this session.
      await cdp.send("Network.enable", { maxTotalBufferSize: 1, maxResourceBufferSize: 1 });
      // A service worker asks in the name of the page, and nobody is told where its requests are sent on
      // to. Without it the page asks for itself, and every step of the way passes the check above.
      await cdp.send("Network.setBypassServiceWorker", { bypass: true });
      return true;
    } catch {
      attachedPages.delete(targetPage);
      return false;
    }
  };

  const frameNavHandler = (frame: import("playwright").Frame) => {
    if (frame === page.mainFrame()) {
      recordSessionOrigin(frame.url());
    }
  };
  page.on("framenavigated", frameNavHandler);

  if (!egress) {
    await page
      .addInitScript(restrictBackgroundConnections, tlsOnlyConnectPolicy(allowLocal))
      .catch(() => {});
  }
  const cdpAttached = await attachCdpFetchGuard(page);

  // When single-tab popup blocking is active (!allowSafePopups), neutralize same-process
  // `window.open(url)` races on the agent's own `page` (NEVER user tabs) by forcing the call
  // to open `about:blank` (0 network packets) so `page.on("popup")` synchronously records POPUP_BLOCKED
  // and closes the blank popup before any packet can ever leave Chrome.
  if (!allowSafePopups && !opts.preservePageGlobals) {
    const neutralizeWindowOpen = () => {
      try {
        const origOpen = window.open;
        Object.defineProperty(window, "open", {
          configurable: false,
          writable: false,
          value: function () {
            const target = arguments[1];
            if (typeof target === "string" && target.toLowerCase() === "_self") {
              return origOpen.apply(
                window,
                arguments as unknown as Parameters<typeof origOpen>,
              );
            }
            try {
              const blank = origOpen.call(window, "about:blank", "_blank");
              if (blank) blank.close();
            } catch {
              // ignore
            }
            return null;
          },
        });
      } catch {
        // ignore if window.open is already non-configurable
      }
    };
    await page.addInitScript(neutralizeWindowOpen).catch(() => {});
    if (page.url() && page.url() !== "about:blank") {
      await page.evaluate(neutralizeWindowOpen).catch(() => {});
    }
  }

  // In shared --cdp mode, attach a lightweight non-pausing browser CDP session to inspect exact
  // `openerId` via browser-level `Target.getTargets` (NEVER calling `newCDPSession(otherPage)` inside
  // `ctxRouteHandler`, which would deadlock concurrent --cdp sessions on their first navigation!).
  const browser = context.browser();
  if (!opts.isolatedContext && browser && typeof browser.newBrowserCDPSession === "function") {
    try {
      browserCdp = await browser.newBrowserCDPSession();
      if (pageTargetId && activeGuardedTargets.has(pageTargetId)) {
        activeGuardedTargets.get(pageTargetId)!.browserCdp = browserCdp;
      }
      await browserCdp.send("Target.setDiscoverTargets", { discover: true }).catch(() => {});
      browserCdp.on(
        "Target.targetCreated",
        (ev: { targetInfo?: { targetId?: string; type?: string; openerId?: string; url?: string } }) => {
          if (disposed) return;
          const ti = ev?.targetInfo;
          if (ti?.type === "page" && ti.targetId && ti.openerId && activeGuardedTargets.has(ti.openerId)) {
            knownGuardedPopups.set(ti.targetId, ti.openerId);
            globalGuardedPopups.set(ti.targetId, { openerId: ti.openerId, url: ti.url });
          }
        },
      );
      browserCdp.on(
        "Target.targetInfoChanged",
        (ev: { targetInfo?: { targetId?: string; type?: string; openerId?: string; url?: string } }) => {
          if (disposed) return;
          const ti = ev?.targetInfo;
          if (ti?.type === "page" && ti.targetId && ti.openerId && activeGuardedTargets.has(ti.openerId)) {
            knownGuardedPopups.set(ti.targetId, ti.openerId);
            globalGuardedPopups.set(ti.targetId, { openerId: ti.openerId, url: ti.url });
          }
        },
      );
      browserCdp.on("Target.targetDestroyed", (ev: { targetId?: string }) => {
        if (ev?.targetId) {
          knownGuardedPopups.delete(ev.targetId);
          const existing = globalGuardedPopups.get(ev.targetId);
          if (existing) existing.destroyedAt = Date.now();
        }
      });
    } catch {
      browserCdp = null;
    }
  }

  const findGuardedPopupTarget = async (
    reqUrl?: string,
  ): Promise<{ targetId: string; openerId: string } | null> => {
    pruneDestroyedGlobalPopups();
    if (browserCdp) {
      try {
        const res = (await browserCdp.send("Target.getTargets")) as {
          targetInfos?: Array<{ targetId?: string; type?: string; openerId?: string; url?: string }>;
        };
        const infos = res?.targetInfos ?? [];
        const guardedTargets = infos.filter(
          (t) => t.type === "page" && t.targetId && t.openerId && activeGuardedTargets.has(t.openerId),
        );
        for (const t of guardedTargets) {
          knownGuardedPopups.set(t.targetId!, t.openerId!);
          globalGuardedPopups.set(t.targetId!, { openerId: t.openerId!, url: t.url });
        }
        // 1) Exact URL match identifies the exact owning session when multiple sessions pop simultaneously
        if (reqUrl) {
          const urlMatch = guardedTargets.find((t) => t.url === reqUrl);
          if (urlMatch?.targetId && urlMatch.openerId) {
            return { targetId: urlMatch.targetId, openerId: urlMatch.openerId };
          }
        }
        const ownMatch = pageTargetId
          ? guardedTargets.find((t) => t.openerId === pageTargetId)
          : undefined;
        if (ownMatch?.targetId && ownMatch.openerId) {
          return { targetId: ownMatch.targetId, openerId: ownMatch.openerId };
        }
        const first = guardedTargets[0];
        if (first?.targetId && first.openerId) {
          return { targetId: first.targetId, openerId: first.openerId };
        }
      } catch {
        // fall back to event cache
      }
    }
    if (reqUrl) {
      for (const [tid, info] of globalGuardedPopups.entries()) {
        if (info.url === reqUrl && activeGuardedTargets.has(info.openerId)) {
          return { targetId: tid, openerId: info.openerId };
        }
      }
    }
    if (pageTargetId) {
      for (const [tid, oid] of knownGuardedPopups.entries()) {
        if (oid === pageTargetId) return { targetId: tid, openerId: oid };
      }
    }
    for (const [tid, oid] of knownGuardedPopups.entries()) {
      if (activeGuardedTargets.has(oid)) return { targetId: tid, openerId: oid };
    }
    return null;
  };

  const isOwnedPopupPage = async (
    candidate: Page,
    reqUrl?: string,
  ): Promise<{ owned: boolean; targetId?: string; ownerTargetId?: string }> => {
    if (ownedPopupPages.has(candidate)) {
      return { owned: true, ownerTargetId: pageTargetId ?? undefined };
    }
    if (opts.isolatedContext) {
      return { owned: true, ownerTargetId: pageTargetId ?? undefined };
    }
    if (activeGuardedPages.has(candidate) || exemptUserPages.has(candidate)) {
      return { owned: false };
    }
    try {
      const opener = await candidate.opener();
      if (opener === page) {
        ownedPopupPages.add(candidate);
        return { owned: true, ownerTargetId: pageTargetId ?? undefined };
      }
      if (opener && activeGuardedPages.has(opener)) {
        const siblingTargetId = pageToTargetId.get(opener);
        return { owned: true, ownerTargetId: siblingTargetId };
      }
      // Do NOT immediately exempt when `opener !== page`: in concurrent `connectOverCDP` connections,
      // another guarded session's Page appears as a distinct JS Page object in this context!
      // Always verify via Chrome's authoritative browser-level CDP `Target.getTargets` `openerId`.
    } catch {
      // fall through to browser-level openerId check (handles rel=noopener)
    }
    const guarded = await findGuardedPopupTarget(reqUrl);
    if (guarded) {
      if (guarded.openerId === pageTargetId) ownedPopupPages.add(candidate);
      return { owned: true, targetId: guarded.targetId, ownerTargetId: guarded.openerId };
    }
    // Chrome confirms no target has an active guarded openerId -> belongs to user!
    exemptUserPages.add(candidate);
    return { owned: false };
  };

  const notifyPopupBlocked = (
    ownerTargetId: string | undefined,
    isUnsafeUrl: boolean,
  ) => {
    const msg = isUnsafeUrl
      ? "SSRF_BLOCKED: Popup navigation to unsafe host blocked by SSRF guard"
      : "POPUP_BLOCKED: Popup navigation aborted (webrail operates single-tab to prevent popup redirect SSRF)";
    const owner = ownerTargetId ? activeGuardedTargets.get(ownerTargetId) : undefined;
    if (owner?.onNavigationBlock) {
      owner.onNavigationBlock(msg);
    } else {
      opts.onNavigationBlock?.(msg);
    }
  };

  const attachResumePopupGuardBeforeContinue = async (knownPage: Page | null): Promise<void> => {
    let targetPopup: Page | null = knownPage;
    if (!targetPopup) {
      targetPopup =
        context.pages().find((p) => p !== page && !exemptUserPages.has(p) && !attachedPages.has(p)) ??
        null;
    }
    if (!targetPopup) {
      targetPopup = await new Promise<Page | null>((resolve) => {
        const timer = setTimeout(() => resolve(null), 150);
        resumePopupWaiters.push((p) => {
          clearTimeout(timer);
          resolve(p);
        });
      });
    }
    if (targetPopup && !attachedPages.has(targetPopup)) {
      // Race against a tight timeout so CDP session creation can never deadlock an initial navigation
      await Promise.race([
        attachCdpFetchGuard(targetPopup),
        new Promise((r) => setTimeout(r, 200)),
      ]);
    }
  };

  // Context-level route intercepts popup FIRST requests before any packet leaves Chrome.
  // In shared --cdp mode (`isolatedContext=false`), ONLY guarded agent pages, their same-origin SWs,
  // and popups strictly owned by an active guarded page (`openerId` in `activeGuardedTargets`) are filtered,
  // user tabs, pre-existing user Service Workers, user-opened links, and concurrent webrail sessions
  // are never broken and NO URL is ever included in POPUP_BLOCKED.
  const ctxRouteHandler = async (route: import("playwright").Route) => {
    const req = route.request();
    const reqUrl = req.url();
    if (!reqUrl || !/^https?:\/\//i.test(reqUrl)) {
      await route.continue().catch(() => {});
      return;
    }
    let reqPage: Page | null = null;
    try {
      reqPage = req.frame().page();
    } catch {
      reqPage = null;
    }

    // 1) Guarded `page` itself
    if (reqPage === page) {
      if (req.isNavigationRequest()) {
        recordSessionOrigin(reqUrl);
      }
      if (
        isForbiddenStateChange(
          () => describeRoutedRequest(req),
          req.frame() === page.mainFrame(),
        )
      ) {
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }
      try {
        await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
        enforceBrowserPolicy(reqUrl, req.method(), req.isNavigationRequest(), req.resourceType());
        await route.continue().catch(() => {});
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (req.isNavigationRequest()) {
          opts.onNavigationBlock?.(msg);
        }
        await route.abort("blockedbyclient").catch(() => {});
      }
      return;
    }

    // 2) Other known page in context
    if (reqPage) {
      if (reqPage.isClosed()) {
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }
      if (exemptUserPages.has(reqPage)) {
        await route.continue().catch(() => {});
        return;
      }
      if (activeGuardedPages.has(reqPage)) {
        // Let sibling guarded session's own page/CDP handler validate it
        await route.continue().catch(() => {});
        return;
      }
      const ownedCheck = await isOwnedPopupPage(reqPage, reqUrl);
      if (!ownedCheck.owned) {
        await route.continue().catch(() => {});
        return;
      }
      const ownerEntry = ownedCheck.ownerTargetId
        ? activeGuardedTargets.get(ownedCheck.ownerTargetId)
        : undefined;
      const effectiveAllowSafePopups = ownerEntry ? ownerEntry.allowSafePopups : allowSafePopups;
      const effectiveAllowLocal = ownerEntry ? ownerEntry.allowLocal : allowLocal;
      // Owned popup spawned by an active guarded agent page
      if (!effectiveAllowSafePopups) {
        if (req.isNavigationRequest()) {
          let isUnsafeUrl = false;
          try {
            await assertSafePublicUrl(reqUrl, { allowLocalhost: effectiveAllowLocal });
          } catch {
            isUnsafeUrl = true;
          }
          notifyPopupBlocked(ownedCheck.ownerTargetId, isUnsafeUrl);
        }
        await route.abort("blockedbyclient").catch(() => {});
        if (ownedCheck.targetId) {
          knownGuardedPopups.delete(ownedCheck.targetId);
          if (ownedCheck.ownerTargetId) {
            globalGuardedPopups.set(ownedCheck.targetId, {
              openerId: ownedCheck.ownerTargetId,
              url: reqUrl,
              destroyedAt: Date.now(),
            });
          }
          void browserCdp?.send("Target.closeTarget", { targetId: ownedCheck.targetId }).catch(() => {});
        } else {
          if (ownedCheck.ownerTargetId) {
            globalGuardedPopups.set(`aborted:${reqUrl}`, {
              openerId: ownedCheck.ownerTargetId,
              url: reqUrl,
              destroyedAt: Date.now(),
            });
          }
          void reqPage.close().catch(() => {});
        }
        return;
      }
      // Human-interactive `webrail resume`: validate URL, attach CDP Fetch guard BEFORE continue
      // so OAuth loads cleanly AND 302 redirects to loopback/metadata are blocked inside Chrome.
      try {
        await assertSafePublicUrl(reqUrl, { allowLocalhost: effectiveAllowLocal });
        enforceBrowserPolicy(reqUrl, req.method(), req.isNavigationRequest(), req.resourceType());
        await attachResumePopupGuardBeforeContinue(reqPage);
        await route.continue().catch(() => {});
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (req.isNavigationRequest()) {
          opts.onNavigationBlock?.(msg);
        }
        await route.abort("blockedbyclient").catch(() => {});
      }
      return;
    }

    // 3) Unattached request (`reqPage === null`): could be initial popup navigation OR a Service Worker fetch.
    // A site whose worker was registered on an earlier visit loads its whole page through that worker,
    // so its requests are held to the rules for the page itself and are not taken for a popup.
    if (!req.isNavigationRequest()) {
      const headers = req.headers();
      const callerOrigin =
        safeOriginOf(headers["origin"]) ?? safeOriginOf(headers["referer"]);
      const reqOrigin = safeOriginOf(reqUrl);
      const isStrictlyExemptUserSw =
        !opts.isolatedContext &&
        Boolean(callerOrigin) &&
        (exemptUserOrigins.has(callerOrigin!) || exemptUserSWOrigins.has(callerOrigin!)) &&
        !sessionOrigins.has(callerOrigin!);
      if (isStrictlyExemptUserSw) {
        await route.continue().catch(() => {});
        return;
      }

      // First check direct destination SSRF + policy safety
      try {
        await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
        enforceBrowserPolicy(reqUrl, req.method(), false, req.resourceType());
      } catch {
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }

      // If this SW fetch originates from (or targets) an agent session origin, inspect 3xx redirects
      // hop-by-hop with maxRedirects=0 so a public URL redirecting to loopback/metadata is blocked cleanly!
      const isAgentOriginSw =
        opts.isolatedContext === true ||
        (callerOrigin !== null && sessionOrigins.has(callerOrigin)) ||
        (reqOrigin !== null && sessionOrigins.has(reqOrigin) && !exemptUserOrigins.has(reqOrigin) && !exemptUserSWOrigins.has(reqOrigin));
      if (!isAgentOriginSw) {
        await route.continue().catch(() => {});
        return;
      }
      // A service worker shared with one of the user's own tabs is left alone: its requests cannot
      // be told apart from theirs.
      const isSharedWithUserTab =
        !opts.isolatedContext &&
        callerOrigin !== null &&
        (exemptUserOrigins.has(callerOrigin) || exemptUserSWOrigins.has(callerOrigin));
      if (
        !isSharedWithUserTab &&
        isForbiddenStateChange(() => describeRoutedRequest(req), false)
      ) {
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }
      // No further check follows for a redirect of a worker, so where it leads is looked at beforehand. The
      // browser then goes there itself: handed over by us, the page could read what another site answers.
      try {
        const first = await route.fetch({ maxRedirects: 0, timeout: WORKER_ANSWER_MS });
        const isRedirect = (r: typeof first) => r.status() >= 300 && r.status() < 400 && Boolean(r.headers()["location"]);
        const asked = describeRoutedRequest(req);
        const isRead = /^(?:GET|HEAD)$/i.test(asked.method);
        let answer = first;
        let at = reqUrl;
        for (let hop = 0; isRedirect(answer); hop++) {
          // Sent on with its body, a request would arrive somewhere that nobody has looked at.
          if (hop >= 5 || (!isRead && /^30[78]$/.test(String(answer.status())))) throw new Error("REDIRECT_BLOCKED");
          at = new URL(answer.headers()["location"]!, at).toString();
          await assertSafePublicUrl(at, { allowLocalhost: allowLocal });
          enforceBrowserPolicy(at, "GET", false, req.resourceType());
          if (!isSharedWithUserTab && isForbiddenStateChange(() => ({ ...asked, url: at, method: "GET", body: null }), false)) throw new Error(DOM_MUTATION_BLOCKED);
          answer = await route.fetch({ url: at, method: "GET", postData: "", maxRedirects: 0, timeout: WORKER_ANSWER_MS });
        }
        await route.fulfill({ response: first }).catch(() => {});
      } catch {
        await route.abort("blockedbyclient").catch(() => {});
      }
      return;
    }

    if (!opts.isolatedContext) {
      // Shared --cdp initial navigation with unattached frame: block if Chrome confirms
      // a popup target whose openerId belongs to ANY active guarded agent session!
      const guarded = await findGuardedPopupTarget(reqUrl);
      if (!guarded) {
        await route.continue().catch(() => {});
        return;
      }
      const ownerEntry = activeGuardedTargets.get(guarded.openerId);
      const effectiveAllowSafePopups = ownerEntry ? ownerEntry.allowSafePopups : allowSafePopups;
      const effectiveAllowLocal = ownerEntry ? ownerEntry.allowLocal : allowLocal;
      if (!effectiveAllowSafePopups) {
        let isUnsafeUrl = false;
        try {
          await assertSafePublicUrl(reqUrl, { allowLocalhost: effectiveAllowLocal });
        } catch {
          isUnsafeUrl = true;
        }
        notifyPopupBlocked(guarded.openerId, isUnsafeUrl);
        await route.abort("blockedbyclient").catch(() => {});
        knownGuardedPopups.delete(guarded.targetId);
        globalGuardedPopups.set(guarded.targetId, {
          openerId: guarded.openerId,
          url: reqUrl,
          destroyedAt: Date.now(),
        });
        void browserCdp?.send("Target.closeTarget", { targetId: guarded.targetId }).catch(() => {});
        return;
      }
    }

    // Isolated context (Playwright / ~/.webrail/chrome-profile) unattached popup request
    if (!allowSafePopups) {
      if (req.isNavigationRequest()) {
        let isUnsafeUrl = false;
        try {
          await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
        } catch {
          isUnsafeUrl = true;
        }
        opts.onNavigationBlock?.(
          isUnsafeUrl
            ? "SSRF_BLOCKED: Popup navigation to unsafe host blocked by SSRF guard"
            : "POPUP_BLOCKED: Popup navigation aborted (webrail operates single-tab to prevent popup redirect SSRF)",
        );
      }
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }

    // Human-interactive `webrail resume` (`allowSafePopups=true`): validate first popup URL AND
    // attach CDP Fetch guard to the popup target BEFORE continuing so 302 redirects to loopback/metadata are blocked.
    try {
      await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
      enforceBrowserPolicy(reqUrl, req.method(), req.isNavigationRequest(), req.resourceType());
      await attachResumePopupGuardBeforeContinue(null);
      await route.continue().catch(() => {});
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (req.isNavigationRequest()) {
        opts.onNavigationBlock?.(msg);
      }
      await route.abort("blockedbyclient").catch(() => {});
    }
  };
  let routeAttachedOn: "context" | "page" | null = null;
  try {
    await context.route("**/*", ctxRouteHandler);
    routeAttached = true;
    routeAttachedOn = "context";
  } catch {
    try {
      await page.route("**/*", ctxRouteHandler);
      routeAttached = true;
      routeAttachedOn = "page";
    } catch {
      routeAttached = false;
    }
  }
  if (!cdpAttached && !routeAttached) {
    activeGuardedPages.delete(page);
    releaseLoopback?.();
    if (pageTargetId && ownedTargetGuardEntry && activeGuardedTargets.get(pageTargetId) === ownedTargetGuardEntry) {
      activeGuardedTargets.delete(pageTargetId);
    }
    page.off("framenavigated", frameNavHandler);
    throw new Error(
      "SSRF_GUARD_INSTALL_FAILED: Could not install CDP Fetch or Playwright route SSRF guards on browser page.",
    );
  }

  const attachWsGuard = async (target: Page | BrowserContext) => {
    if (typeof target.routeWebSocket === "function") {
      await target.routeWebSocket("**/*", async (ws) => {
        const wsUrl = ws.url();
        const httpEquiv = wsUrl.replace(/^ws:/i, "http:").replace(/^wss:/i, "https:");
        try {
          await assertSafePublicUrl(httpEquiv, { allowLocalhost: allowLocal });
          const site = ws.connectToServer();
          if (opts.blockStateChanges && opts.hasPressed) {
            ws.onMessage((message) => {
              if (!opts.hasPressed!()) site.send(message);
            });
          }
        } catch {
          ws.close({ code: 1008, reason: "SSRF_BLOCKED" }).catch(() => {});
        }
      });
    }
  };

  if (opts.isolatedContext && !opts.isShared) {
    await attachWsGuard(context);
  } else {
    await attachWsGuard(page);
  }

  const contextPageHandler = (newPage: Page) => {
    if (!allowSafePopups || newPage === page || exemptUserPages.has(newPage)) return;
    while (resumePopupWaiters.length > 0) {
      const fn = resumePopupWaiters.shift();
      fn?.(newPage);
    }
  };
  if (allowSafePopups) {
    context.on("page", contextPageHandler);
  }

  const popupHandler = (popup: Page) => {
    ownedPopupPages.add(popup);
    opts.onPopup?.(popup);
    if (!allowSafePopups) {
      if (pageTargetId) {
        const pUrl = popup.url();
        if (pUrl && pUrl !== "about:blank") {
          globalGuardedPopups.set(`closed:${pUrl}`, {
            openerId: pageTargetId,
            url: pUrl,
            destroyedAt: Date.now(),
          });
        }
      }
      opts.onNavigationBlock?.(
        "POPUP_BLOCKED: Popup navigation aborted (webrail operates single-tab to prevent popup redirect SSRF)",
      );
      void popup.close().catch(() => {});
      return;
    }
    while (resumePopupWaiters.length > 0) {
      const fn = resumePopupWaiters.shift();
      fn?.(popup);
    }
    void (async () => {
      try {
        await attachCdpFetchGuard(popup);
        if (!opts.isolatedContext || opts.isShared) {
          await attachWsGuard(popup);
        }
        const popUrl = popup.url();
        if (popUrl && popUrl !== "about:blank") {
          await assertSafePublicUrl(popUrl, { allowLocalhost: allowLocal });
        }
      } catch {
        await popup.close().catch(() => {});
      }
    })();
  };
  page.on("popup", popupHandler);

  return {
    dispose: () => {
      disposed = true;
      releaseLoopback?.();
      if (!egress) page.off("response", frameResponseHandler);
      activeGuardedPages.delete(page);
      if (
        pageTargetId &&
        ownedTargetGuardEntry &&
        activeGuardedTargets.get(pageTargetId) === ownedTargetGuardEntry
      ) {
        activeGuardedTargets.delete(pageTargetId);
      }
      page.off("popup", popupHandler);
      page.off("framenavigated", frameNavHandler);
      if (allowSafePopups) {
        context.off("page", contextPageHandler);
      }
      if (routeAttachedOn === "context") {
        void context.unroute("**/*", ctxRouteHandler).catch(() => {});
      } else if (routeAttachedOn === "page") {
        void page.unroute("**/*", ctxRouteHandler).catch(() => {});
      }
      for (const cdp of cdpSessions) {
        void cdp.send("Fetch.disable").catch(() => {});
        void cdp.detach().catch(() => {});
      }
      cdpSessions.length = 0;
      if (browserCdp) {
        void browserCdp.detach().catch(() => {});
        browserCdp = null;
      }
    },
  };
}

export interface BinaryResourceBlockerOptions {
  /** Block images, media, and fonts (default all true). Never blocks scripts, XHR/fetch, or stylesheets needed for visibility. */
  blockImages?: boolean;
  blockMedia?: boolean;
  blockFonts?: boolean;
}

export interface BinaryResourceBlockerHandle {
  dispose: () => Promise<void>;
  stats: () => {
    blockedCount: number;
    blockedByType: Record<string, number>;
  };
}

/**
 * Opt-in / headless-read binary transfer blocker for Playwright fallback pages.
 * Aborts heavy image, media, and font binary transfers while preserving DOM `img[src]`/`alt`
 * attributes, scripts, stylesheets (needed for visibility checks), XHR/fetch, and write requests.
 * Calls `route.fallback()` for all non-blocked requests so SSRF route guards always remain active.
 */
export async function installBinaryResourceBlocker(
  target: Page | BrowserContext,
  opts: BinaryResourceBlockerOptions = {},
): Promise<BinaryResourceBlockerHandle> {
  const blockedTypes = new Set<string>();
  if (opts.blockImages !== false) blockedTypes.add("image");
  if (opts.blockMedia !== false) blockedTypes.add("media");
  if (opts.blockFonts !== false) blockedTypes.add("font");

  let blockedCount = 0;
  const blockedByType: Record<string, number> = {};
  let disposed = false;

  const handler = async (route: import("playwright").Route) => {
    if (disposed) {
      await route.fallback().catch(() => {});
      return;
    }
    const req = route.request();
    const method = req.method().toUpperCase();
    const type = req.resourceType();
    if ((method === "GET" || method === "HEAD") && blockedTypes.has(type)) {
      blockedCount++;
      blockedByType[type] = (blockedByType[type] ?? 0) + 1;
      await route.abort("blockedbyclient").catch(() => {});
      return;
    }
    await route.fallback().catch(() => {});
  };

  await target.route("**/*", handler);

  return {
    dispose: async () => {
      if (disposed) return;
      disposed = true;
      await target.unroute("**/*", handler).catch(() => {});
    },
    stats: () => ({
      blockedCount,
      blockedByType: { ...blockedByType },
    }),
  };
}
