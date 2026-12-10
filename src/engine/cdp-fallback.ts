import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium, type Browser, type BrowserContext, type CDPSession, type Page } from "playwright";
import { assertSafePublicUrl } from "./net-guard.js";
import { redactUrlForLog } from "./handoff-store.js";
import {
  isSensitiveSecretValue,
} from "../schema/blueprint.js";

function scrubUrlForAxSnapshot(rawUrl: string): string {
  if (!rawUrl || rawUrl === "about:blank") return rawUrl;
  const redacted = redactUrlForLog(rawUrl);
  return redacted === "[INVALID_URL]" ? rawUrl : redacted;
}

export interface CompactAxNode {
  ref: string;
  role: string;
  name: string;
  href?: string;
  inputType?: string;
  valuePreview?: string;
  disabled?: boolean;
  isSensitiveField?: boolean;
}

export interface CompactAxSnapshot {
  url: string;
  title: string;
  nodeCount: number;
  estimatedTokens: number;
  nodes: CompactAxNode[];
  /** Short visible main-area text snippet (~280 chars) so agents see confirmation/status banners without screenshots. */
  visibleTextSnippet?: string;
  compactText: string;
}

export interface LocalCdpConnection {
  browser: Browser;
  context: BrowserContext;
  page: Page;
  cdpUrl: string;
  /** Closes ONLY the tab opened by webrail and disconnects cleanly without killing user's Chrome. */
  release: () => Promise<void>;
}

export interface PersistentProfileConnection {
  context: BrowserContext;
  page: Page;
  profileDir: string;
  /** Closes the persistent browser context cleanly without deleting saved cookies. */
  release: () => Promise<void>;
}

const PROFILE_CHANNEL_FILE = ".webrail-channel";
const PROFILE_LOCK_FILE = ".webrail-profile.lock";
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

function acquireProfileLock(profileDir: string): () => void {
  const lockPath = path.join(profileDir, PROFILE_LOCK_FILE);
  const nonce = crypto.randomBytes(8).toString("hex");
  const payload = JSON.stringify({ pid: process.pid, nonce, at: Date.now() });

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
    let mtimeMs = Date.now();
    try {
      const st = fs.statSync(lockPath);
      mtimeMs = st.mtimeMs;
      rawText = fs.readFileSync(lockPath, "utf-8");
      const parsed = JSON.parse(rawText) as { pid?: number };
      holderPid = Number(parsed.pid ?? 0);
    } catch {
      holderPid = 0;
    }
    const isFreshCorrupt = holderPid <= 0 && Date.now() - mtimeMs < 5000;
    if ((holderPid > 0 && isPidAlive(holderPid)) || isFreshCorrupt) {
      throw new Error(
        `PROFILE_IN_USE: The webrail browser profile (${profileDir}) is already open${holderPid > 0 ? ` (pid ${holderPid})` : ""}. Close the active session or 'webrail login' window and retry.`,
      );
    }
    // Stale lock from a dead process — re-verify unchanged before removing and retrying once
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
  return () => {
    if (unlocked) return;
    unlocked = true;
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
  fs.rmSync(dir, { recursive: true, force: true });
  return { wiped: true, profileDir: dir };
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
} = {}): Promise<PersistentProfileConnection> {
  const profileDir = opts.profileDir ? path.resolve(opts.profileDir) : getDefaultChromeProfileDir();
  if (opts.requireExisting && !hasSavedChromeProfile(profileDir)) {
    throw new Error(
      `PROFILE_NOT_FOUND: No saved webrail browser profile found at ${profileDir}. Run \`npx webrail login [url]\` once in your terminal to sign in first.`,
    );
  }
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(profileDir, 0o700);
  } catch {
    // ignore on platforms without POSIX chmod
  }

  const releaseLock = acquireProfileLock(profileDir);
  const inContainer = fs.existsSync("/.dockerenv");
  const disableSandbox = inContainer || process.env.WEBRAIL_CHROMIUM_NO_SANDBOX === "true";
  const args = ["--disable-blink-features=AutomationControlled"];
  if (disableSandbox) {
    args.push("--no-sandbox");
  }
  const baseLaunchOpts = {
    headless: opts.headless ?? true,
    chromiumSandbox: !disableSandbox,
    viewport: { width: 1280, height: 860 },
    args,
  };

  // Pin the browser channel so headed `webrail login` and headless reuse always launch the exact same binary
  // (avoids Playwright's default headless-shell vs full-chromium cookie encryption mismatch!).
  const channelFile = path.join(profileDir, PROFILE_CHANNEL_FILE);
  let pinnedChannel: SupportedBrowserChannel | null = null;
  try {
    const rawCh = fs.readFileSync(channelFile, "utf-8").trim();
    if (rawCh === "chromium" || rawCh === "chrome" || rawCh === "msedge") {
      pinnedChannel = rawCh;
    }
  } catch {
    pinnedChannel = null;
  }
  const candidateChannels: SupportedBrowserChannel[] = pinnedChannel
    ? [pinnedChannel, ...(["chromium", "chrome", "msedge"] as const).filter((c) => c !== pinnedChannel)]
    : ["chromium", "chrome", "msedge"];

  let context: BrowserContext | null = null;
  let usedChannel: SupportedBrowserChannel | null = null;
  let lastErr: unknown = null;
  try {
    for (const channel of candidateChannels) {
      try {
        context = await chromium.launchPersistentContext(profileDir, {
          ...baseLaunchOpts,
          channel,
        });
        usedChannel = channel;
        break;
      } catch (chErr) {
        lastErr = chErr;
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
    if (!context) {
      const msg = lastErr instanceof Error ? lastErr.message : String(lastErr ?? "");
      throw new Error(
        `No Chromium/Chrome browser found on this machine (${msg}). Install Google Chrome or run: npx playwright install chromium`,
      );
    }
    if (usedChannel && usedChannel !== pinnedChannel) {
      try {
        fs.writeFileSync(channelFile, `${usedChannel}\n`, { encoding: "utf-8", mode: 0o600 });
      } catch {
        // non-fatal
      }
    }
  } catch (err) {
    releaseLock();
    throw err;
  }

  const page = context.pages()[0] ?? (await context.newPage());
  let released = false;
  const release = async () => {
    if (released) return;
    released = true;
    try {
      await context!.close().catch(() => {});
    } finally {
      releaseLock();
    }
  };

  return { context, page, profileDir, release };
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

/**
 * Attaches to the user's already-running local Chrome over CDP (e.g. `http://127.0.0.1:9222`),
 * reusing their logged-in browser context in a fresh dedicated tab.
 * Validates `/json/version`'s `webSocketDebuggerUrl` against `assertSafeLocalCdpUrl` so a
 * local HTTP endpoint can never redirect CDP to a non-loopback host.
 * Calling `release()` closes ONLY the tab opened by webrail and never kills the user's Chrome.
 */
export async function connectToLocalCdp(
  rawCdpUrl: string,
  opts: { timeoutMs?: number } = {},
): Promise<LocalCdpConnection> {
  const safeUrl = assertSafeLocalCdpUrl(rawCdpUrl);
  const timeoutMs = opts.timeoutMs ?? 8000;
  let connectEndpoint = safeUrl;

  const parsed = new URL(safeUrl);
  if (parsed.protocol === "http:") {
    const versionUrl = new URL("/json/version", parsed.origin).toString();
    const res = await fetch(versionUrl, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(Math.min(timeoutMs, 5000)),
    });
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`CDP_URL_UNSAFE: HTTP redirect from ${versionUrl} is blocked`);
    }
    if (!res.ok) {
      throw new Error(`CDP_CONNECT_FAILED: ${versionUrl} returned HTTP ${res.status}`);
    }
    const meta = (await res.json()) as { webSocketDebuggerUrl?: unknown };
    if (typeof meta.webSocketDebuggerUrl !== "string" || !meta.webSocketDebuggerUrl.trim()) {
      throw new Error(`CDP_CONNECT_FAILED: ${versionUrl} missing webSocketDebuggerUrl`);
    }
    const safeWsUrl = assertSafeLocalCdpUrl(meta.webSocketDebuggerUrl);
    if (!safeWsUrl.startsWith("ws://")) {
      throw new Error(`CDP_URL_UNSAFE: webSocketDebuggerUrl must use local ws:// protocol`);
    }
    connectEndpoint = safeWsUrl;
  }

  const browser = await chromium.connectOverCDP(connectEndpoint, {
    timeout: timeoutMs,
  });
  const contexts = browser.contexts();
  const context = contexts[0] ?? (await browser.newContext({ viewport: { width: 1280, height: 860 } }));
  const page = await context.newPage();

  let released = false;
  const release = async () => {
    if (released) return;
    released = true;
    await page.close().catch(() => {});
    // On connectOverCDP, Playwright's browser.close() disconnects the CDP session cleanly
    // without terminating the externally launched Chrome process.
    await browser.close().catch(() => {});
  };

  return { browser, context, page, cdpUrl: safeUrl, release };
}

/**
 * Extracts an ultra-compact interactive & semantic Accessibility-Tree snapshot from a live Page.
 * Produces ~500-2,000 tokens (instead of 50k-100k raw DOM HTML) with stable `[e1]..[eN]` refs.
 */
export async function captureCompactAxTree(
  page: Page,
  opts: { maxNodes?: number } = {},
): Promise<CompactAxSnapshot> {
  const maxNodes = Math.max(10, Math.min(opts.maxNodes ?? 80, 200));
  const rawUrl = page.url();
  const url = scrubUrlForAxSnapshot(rawUrl);
  const title = await page.title().catch(() => "");

  const rawData = await page
    .evaluate((limit: number) => {
      // Clear stale webrail ref markers before stamping fresh [e1]..[eN] refs
      document.querySelectorAll("[data-wr-ref]").forEach((node) => {
        node.removeAttribute("data-wr-ref");
      });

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
      ].join(",");

      const SENSITIVE_FIELD_RE =
        /(?:cc-number|cc-csc|cc-exp|cc[_-]?num|card[-_ ]?num|credit[-_ ]?card|debit[-_ ]?card|cardholder|cvv|cvc|(?:^|[^a-z])csc(?:$|[^a-z])|card[_-]?csc|verification[_-]?value|security[-_ ]?code|\bpan\b|expir(?:ation|y)|password|passwd|passcode|otp|totp|ssn|token|api[-_ ]?key|secret|cookie|session|auth|bearer|카드\s*번호|보안\s*코드|유효\s*기간|카드\s*비밀번호|カード番号|セキュリティコード|卡号|安全码)/i;

      const results: Array<{
        ref: string;
        role: string;
        name: string;
        href?: string;
        inputType?: string;
        valuePreview?: string;
        disabled?: boolean;
        isSensitiveField?: boolean;
      }> = [];
      const seen = new Set<string>();
      const els = document.querySelectorAll(selector);

      for (let i = 0; i < els.length && results.length < limit; i++) {
        const el = els[i] as HTMLElement;
        const style = window.getComputedStyle(el);
        if (
          style.display === "none" ||
          style.visibility === "hidden" ||
          parseFloat(style.opacity || "1") === 0
        ) {
          continue;
        }
        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) continue;

        const tag = el.tagName.toLowerCase();
        const explicitRole = el.getAttribute("role");
        let role = explicitRole || tag;
        let inputType: string | undefined;
        if (!explicitRole) {
          if (tag === "a") role = "link";
          else if (tag === "input") {
            const t = (el.getAttribute("type") || "text").toLowerCase();
            if (t === "hidden") continue;
            inputType = t;
            if (t === "submit" || t === "button") role = "button";
            else if (t === "search") role = "searchbox";
            else if (t === "checkbox") role = "checkbox";
            else if (t === "radio") role = "radio";
            else role = "textbox";
          } else if (tag === "textarea") role = "textbox";
          else if (tag === "select") role = "combobox";
          else if (/^h[1-3]$/.test(tag)) role = "heading";
        } else if (tag === "input") {
          inputType = (el.getAttribute("type") || "text").toLowerCase();
        }

        const elId = el.getAttribute("id");
        let labelText = "";
        if (elId) {
          const lbl = document.querySelector(`label[for="${CSS.escape(elId)}"]`);
          if (lbl) labelText = (lbl.textContent || "").replace(/\s+/g, " ").trim();
        }
        const ariaLabel = el.getAttribute("aria-label") || "";
        const placeholder = el.getAttribute("placeholder") || "";
        const inner = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
        const name = (ariaLabel || labelText || inner || placeholder || el.getAttribute("title") || el.getAttribute("name") || "")
          .replace(/\s+/g, " ")
          .trim()
          .slice(0, 100);
        if (!name && role !== "textbox" && role !== "searchbox" && role !== "combobox") continue;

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

        const ref = `e${results.length + 1}`;
        el.setAttribute("data-wr-ref", ref);

        results.push({
          ref,
          role,
          name: name || `[${inputType ?? role}]`,
          ...(href ? { href } : {}),
          ...(inputType ? { inputType } : {}),
          ...(valuePreview ? { valuePreview } : {}),
          ...(disabled ? { disabled } : {}),
          ...(isSensitiveField ? { isSensitiveField } : {}),
        });
      }

      const mainRoot =
        (document.querySelector("main, [role='main'], [role='status'], [role='alert']") as HTMLElement | null) ||
        document.body;
      const visibleTextSnippet = ((mainRoot?.innerText || "").replace(/\s+/g, " ").trim()).slice(0, 280);

      return { nodes: results, visibleTextSnippet };
    }, maxNodes)
    .catch(() => ({ nodes: [] as CompactAxNode[], visibleTextSnippet: "" }));

  const nodes: CompactAxNode[] = rawData.nodes.map((n) => {
    const redactedValue =
      n.valuePreview && isSensitiveSecretValue(n.valuePreview) ? undefined : n.valuePreview;
    return {
      ...n,
      ...(n.href ? { href: scrubUrlForAxSnapshot(n.href) } : {}),
      valuePreview: redactedValue,
    };
  });
  const visibleTextSnippet = rawData.visibleTextSnippet || undefined;

  const lines = [
    `# ${title || url}`,
    `url: ${url}`,
    ...(visibleTextSnippet ? [`text: ${visibleTextSnippet}`] : []),
    ...nodes.map((n) => {
      const extra = n.href
        ? ` (${n.href})`
        : n.inputType
          ? ` [${n.inputType}]`
          : "";
      const val = n.valuePreview ? ` = "${n.valuePreview}"` : "";
      const dis = n.disabled ? " [disabled]" : "";
      return `[${n.ref}] ${n.role}: ${n.name}${extra}${val}${dis}`;
    }),
  ];
  const compactText = lines.join("\n");
  const estimatedTokens = Math.max(1, Math.ceil(compactText.length / 4));

  return {
    url,
    title,
    nodeCount: nodes.length,
    estimatedTokens,
    nodes,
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
    /** True ONLY for human-interactive `webrail resume` so OAuth popups can open safely while still SSRF-guarded. */
    allowSafePopups?: boolean;
  },
): Promise<{ dispose: () => void }> {
  const allowLocal = opts.allowLocalhost;
  const allowSafePopups = opts.allowSafePopups === true;
  const context = page.context();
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
  let disposed = false;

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
            activeGuardedTargets.set(pageTargetId, {
              allowSafePopups,
              allowLocal,
              onNavigationBlock: opts.onNavigationBlock,
              browserCdp,
            });
          }
        } catch {
          // ignore if Target.getTargetInfo unavailable
        }
      }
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
        try {
          await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
          await cdp.send("Fetch.continueRequest", { requestId: ev.requestId }).catch(() => {});
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (ev.resourceType === "Document") {
            opts.onNavigationBlock?.(msg);
          }
          await cdp
            .send("Fetch.failRequest", {
              requestId: ev.requestId,
              errorReason: "BlockedByClient",
            })
            .catch(() => {});
        }
      });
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

  const cdpAttached = await attachCdpFetchGuard(page);

  // When single-tab popup blocking is active (!allowSafePopups), neutralize same-process
  // `window.open(url)` races on the agent's own `page` (NEVER user tabs) by forcing the call
  // to open `about:blank` (0 network packets) so `page.on("popup")` synchronously records POPUP_BLOCKED
  // and closes the blank popup before any packet can ever leave Chrome.
  if (!allowSafePopups) {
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
  // and popups strictly owned by an active guarded page (`openerId` in `activeGuardedTargets`) are filtered —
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
      try {
        await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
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
    if (!opts.isolatedContext && !req.isNavigationRequest()) {
      const headers = req.headers();
      const callerOrigin =
        safeOriginOf(headers["origin"]) ?? safeOriginOf(headers["referer"]);
      const reqOrigin = safeOriginOf(reqUrl);
      const isStrictlyExemptUserSw =
        Boolean(callerOrigin) &&
        (exemptUserOrigins.has(callerOrigin!) || exemptUserSWOrigins.has(callerOrigin!)) &&
        !sessionOrigins.has(callerOrigin!);
      if (isStrictlyExemptUserSw) {
        await route.continue().catch(() => {});
        return;
      }

      // First check direct destination SSRF safety
      try {
        await assertSafePublicUrl(reqUrl, { allowLocalhost: allowLocal });
      } catch {
        await route.abort("blockedbyclient").catch(() => {});
        return;
      }

      // If this SW fetch originates from (or targets) an agent session origin, inspect 3xx redirects
      // hop-by-hop with maxRedirects=0 so a public URL redirecting to loopback/metadata is blocked cleanly!
      const isAgentOriginSw =
        (callerOrigin !== null && sessionOrigins.has(callerOrigin)) ||
        (reqOrigin !== null && sessionOrigins.has(reqOrigin) && !exemptUserOrigins.has(reqOrigin) && !exemptUserSWOrigins.has(reqOrigin));
      if (!isAgentOriginSw) {
        await route.continue().catch(() => {});
        return;
      }
      try {
        let currentUrl = reqUrl;
        let currentResp = await route.fetch({ maxRedirects: 0 });
        for (let hop = 0; hop < 5; hop++) {
          const st = currentResp.status();
          const loc = currentResp.headers()["location"];
          if (st >= 300 && st < 400 && loc) {
            const nextUrl = new URL(loc, currentUrl).toString();
            await assertSafePublicUrl(nextUrl, { allowLocalhost: allowLocal });
            currentUrl = nextUrl;
            currentResp = await route.fetch({ url: nextUrl, maxRedirects: 0 });
            continue;
          }
          break;
        }
        await route.fulfill({ response: currentResp }).catch(() => {});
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
  await context.route("**/*", ctxRouteHandler).catch(async () => {
    if (!cdpAttached) {
      await page.route("**/*", ctxRouteHandler).catch(() => {});
    }
  });

  const attachWsGuard = async (target: Page | BrowserContext) => {
    if (typeof target.routeWebSocket === "function") {
      await target.routeWebSocket("**/*", async (ws) => {
        const wsUrl = ws.url();
        const httpEquiv = wsUrl.replace(/^ws:/i, "http:").replace(/^wss:/i, "https:");
        try {
          await assertSafePublicUrl(httpEquiv, { allowLocalhost: allowLocal });
          ws.connectToServer();
        } catch {
          ws.close({ code: 1008, reason: "SSRF_BLOCKED" }).catch(() => {});
        }
      });
    }
  };

  if (opts.isolatedContext) {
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
        if (!opts.isolatedContext) {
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
      activeGuardedPages.delete(page);
      if (pageTargetId) {
        activeGuardedTargets.delete(pageTargetId);
      }
      page.off("popup", popupHandler);
      page.off("framenavigated", frameNavHandler);
      if (allowSafePopups) {
        context.off("page", contextPageHandler);
      }
      void context.unroute("**/*", ctxRouteHandler).catch(() => {});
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
