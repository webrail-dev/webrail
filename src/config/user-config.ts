import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { fileURLToPath } from "node:url";
import { WEBRAIL } from "./own-command.js";

const __configDir = path.dirname(fileURLToPath(import.meta.url));
export const FULL_BLUEPRINTS_DIR = path.resolve(__configDir, "../../blueprints");
export const STARTER_BLUEPRINTS_DIR = path.resolve(__configDir, "../../starter-blueprints");

function ensurePrivateDirMode(dir: string): void {
  try {
    const st = fs.lstatSync(dir);
    if (!st.isSymbolicLink() && (st.mode & 0o777) !== 0o700) {
      fs.chmodSync(dir, 0o700);
    }
  } catch {
    // ignore on non-POSIX filesystems
  }
}

export function resolveDefaultBlueprintsDir(): string {
  if (process.env.WEBRAIL_REGISTRY_DIR) return process.env.WEBRAIL_REGISTRY_DIR;
  if (fs.existsSync(FULL_BLUEPRINTS_DIR)) return FULL_BLUEPRINTS_DIR;
  // When installed as a thin npm package (no bundled full blueprints/), use a writable
  // per-user cache directory (`~/.webrail/blueprints`) pre-seeded with the 4 starter blueprints.
  const userCacheDir = path.join(os.homedir(), ".webrail", "blueprints");
  try {
    const webrailRoot = path.dirname(userCacheDir);
    fs.mkdirSync(webrailRoot, { recursive: true, mode: 0o700 });
    ensurePrivateDirMode(webrailRoot);
    fs.mkdirSync(userCacheDir, { recursive: true, mode: 0o700 });
    if (fs.existsSync(STARTER_BLUEPRINTS_DIR)) {
      for (const file of fs.readdirSync(STARTER_BLUEPRINTS_DIR)) {
        if (!file.endsWith(".json")) continue;
        const dest = path.join(userCacheDir, file);
        if (!fs.existsSync(dest)) {
          fs.copyFileSync(path.join(STARTER_BLUEPRINTS_DIR, file), dest);
        }
      }
    }
    return userCacheDir;
  } catch {
    return STARTER_BLUEPRINTS_DIR;
  }
}

export function isTruthyEnvFlag(val?: string): boolean {
  return /^(?:1|true|yes|on)$/i.test((val ?? "").trim());
}

export function isOfflineEnv(): boolean {
  return isTruthyEnvFlag(process.env.WEBRAIL_OFFLINE);
}

export function isShareDisabledEnv(): boolean {
  return isTruthyEnvFlag(process.env.WEBRAIL_DISABLE_SHARE);
}

export function isAutoInitDisabledEnv(): boolean {
  return isTruthyEnvFlag(process.env.WEBRAIL_NO_AUTO_INIT);
}

export interface WebRailUserConfig {
  registryUrl?: string;
  apiKey?: string;
  keyPrefix?: string;
  tier?: "free" | "pro" | "scale";
  email?: string;
  /** True when webrail made the key by itself, without `webrail init`. It never uploads anything private. */
  autoProvisioned?: boolean;
  /** Global default for live visible browser execution (`showBrowser`). Defaults to false (fast Direct HTTP). */
  watchInBrowser?: boolean;
  /**
   * Set only by `webrail account report-writes on`: writes made on this machine are reported to the
   * audit log of this organisation on this server. Absent means nothing is reported.
   */
  reportWrites?: { registry: string; orgId: string };
  /**
   * Set only by `webrail account share-signed-in on`: fingerprints of actions that worked on sites this person signs
   * in to are sent to this server. Absent means nothing about them leaves this machine.
   */
  shareSignedIn?: { registry: string; orgId: string };
  /**
   * How public actions are shared with the shared catalog of this server. `toldAt`: when the person was given the line
   * about it. `isOff`: `webrail init --no-share`. A key that webrail made by itself without `toldAt` shares nothing until
   * the person was given that line, also one from before 1.5.0.
   */
  publicSharing?: { registry: string; toldAt?: string; isOff?: true };
  /**
   * Set only by a person, with `webrail account share-team on`: private actions are kept in
   * the space of this team on this server. Absent means that nothing about them leaves this machine.
   */
  shareTeam?: { registry: string; orgId: string };
  /** Per-registry-origin credential map so switching --registry / WEBRAIL_REGISTRY_URL never leaks another origin's key. */
  keysByOrigin?: Record<
    string,
    { apiKey: string; keyPrefix?: string; tier?: "free" | "pro" | "scale"; autoProvisioned?: boolean }
  >;
  updatedAt?: string;
}

export function normalizeRegistryOrigin(rawUrl?: string): string | undefined {
  if (!rawUrl || !rawUrl.trim()) return undefined;
  try {
    return new URL(rawUrl.trim()).origin.toLowerCase();
  } catch {
    return rawUrl.trim().replace(/\/+$/, "").toLowerCase();
  }
}

export function getUserConfigPath(): string {
  if (process.env.WEBRAIL_CONFIG_PATH?.trim()) {
    return path.resolve(process.env.WEBRAIL_CONFIG_PATH.trim());
  }
  return path.join(os.homedir(), ".webrail", "config.json");
}

export function isPidAliveForLock(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

/**
 * Cross-process exclusive file lock for atomic read-modify-write persistence on config/stats files.
 */
export function withExclusiveFileLock<T>(
  targetPath: string,
  fn: () => T,
  opts?: { timeoutMs?: number; staleMs?: number },
): T {
  const lockPath = `${targetPath}.lock`;
  const lockToken = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString("hex")}`;
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const deadline = Date.now() + (opts?.timeoutMs ?? 2000);
  const staleMs = opts?.staleMs ?? 10_000;
  let acquired = false;

  while (!acquired) {
    try {
      const fd = fs.openSync(
        lockPath,
        fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
        0o600,
      );
      try {
        fs.writeFileSync(fd, `${lockToken}\n`);
      } finally {
        fs.closeSync(fd);
      }
      acquired = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "EEXIST") throw err;
      // Reclaim lock ONLY if recorded owner PID is dead or lock without PID is stale
      let reclaimed = false;
      try {
        const st = fs.statSync(lockPath);
        const content = fs.readFileSync(lockPath, "utf-8").trim();
        const pidMatch = /^(\d+)(?::|$)/.exec(content);
        if (pidMatch) {
          const ownerPid = Number(pidMatch[1]);
          if (!isPidAliveForLock(ownerPid)) {
            const st2 = fs.statSync(lockPath);
            if (st2.ino === st.ino) {
              fs.unlinkSync(lockPath);
              reclaimed = true;
            }
          }
        } else if (Date.now() - st.mtimeMs > staleMs) {
          const st2 = fs.statSync(lockPath);
          if (st2.ino === st.ino) {
            fs.unlinkSync(lockPath);
            reclaimed = true;
          }
        }
      } catch (statErr) {
        const statCode = (statErr as NodeJS.ErrnoException)?.code;
        if (statCode === "ENOENT") {
          reclaimed = true;
        } else if (Date.now() >= deadline) {
          throw statErr;
        }
      }
      if (Date.now() >= deadline) {
        throw new Error(`FILE_LOCK_TIMEOUT: Timed out waiting for lock on ${path.basename(targetPath)}.`);
      }
      if (reclaimed) continue;
      try {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
      } catch {
        // ignore if Atomics.wait unsupported
      }
    }
  }

  try {
    return fn();
  } finally {
    try {
      const cur = fs.readFileSync(lockPath, "utf-8").trim();
      if (cur === lockToken) {
        fs.unlinkSync(lockPath);
      }
    } catch {
      // ignore if already removed
    }
  }
}

export function loadUserConfig(configPath = getUserConfigPath()): WebRailUserConfig {
  if (!fs.existsSync(configPath)) return {};
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, "utf-8")) as WebRailUserConfig;
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  } catch {
    return {};
  }
}

function loadUserConfigStrict(configPath: string): WebRailUserConfig {
  if (!fs.existsSync(configPath)) return {};
  const rawText = fs.readFileSync(configPath, "utf-8").trim();
  if (!rawText) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(
      `CONFIG_CORRUPT: Refused to overwrite malformed config file (${err instanceof Error ? err.message : String(err)}).`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("CONFIG_CORRUPT: Existing config file must be a JSON object.");
  }
  return parsed as WebRailUserConfig;
}

export function saveUserConfig(
  patch: Partial<WebRailUserConfig>,
  configPath = getUserConfigPath(),
): WebRailUserConfig {
  const cfgDir = path.dirname(configPath);
  fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
  if (path.basename(cfgDir) === ".webrail") {
    ensurePrivateDirMode(cfgDir);
  }
  return withExclusiveFileLock(configPath, () => {
    const prev = loadUserConfigStrict(configPath);
    const nextKeysByOrigin = {
      ...(prev.keysByOrigin ?? {}),
      ...(patch.keysByOrigin ?? {}),
    };
    const prevOrigin = normalizeRegistryOrigin(prev.registryUrl);
    if (prevOrigin && prev.apiKey && !nextKeysByOrigin[prevOrigin]) {
      nextKeysByOrigin[prevOrigin] = {
        apiKey: prev.apiKey,
        keyPrefix: prev.keyPrefix,
        tier: prev.tier,
        ...(prev.autoProvisioned ? { autoProvisioned: true } : {}),
      };
    }
    const targetOrigin = normalizeRegistryOrigin(patch.registryUrl ?? prev.registryUrl);
    const originChanged = Boolean(
      patch.registryUrl && prevOrigin && targetOrigin && targetOrigin !== prevOrigin,
    );

    let nextApiKey = patch.apiKey;
    let nextKeyPrefix = patch.keyPrefix;
    let nextTier = patch.tier;
    let nextAutoProvisioned = patch.autoProvisioned;
    if (nextApiKey && targetOrigin) {
      const resolvedAuto = patch.autoProvisioned === true;
      nextAutoProvisioned = resolvedAuto ? true : undefined;
      nextKeysByOrigin[targetOrigin] = {
        apiKey: nextApiKey,
        keyPrefix: nextKeyPrefix ?? nextApiKey.slice(0, 14),
        tier: nextTier ?? "free",
        ...(resolvedAuto ? { autoProvisioned: true } : {}),
      };
    } else if (originChanged) {
      // Switching to a different registry origin MUST NOT carry over the previous origin's API key!
      const existingForOrigin = targetOrigin ? nextKeysByOrigin[targetOrigin] : undefined;
      nextApiKey = existingForOrigin?.apiKey;
      nextKeyPrefix = existingForOrigin?.keyPrefix;
      nextTier = existingForOrigin?.tier;
      nextAutoProvisioned = existingForOrigin?.autoProvisioned ? true : undefined;
    } else {
      nextApiKey = patch.apiKey !== undefined ? patch.apiKey : prev.apiKey;
      nextKeyPrefix = patch.keyPrefix !== undefined ? patch.keyPrefix : prev.keyPrefix;
      nextTier = patch.tier !== undefined ? patch.tier : prev.tier;
      nextAutoProvisioned =
        patch.autoProvisioned !== undefined
          ? patch.autoProvisioned
            ? true
            : undefined
          : prev.autoProvisioned;
      if (patch.autoProvisioned === false && targetOrigin && nextKeysByOrigin[targetOrigin]) {
        const { autoProvisioned: _drop, ...restEntry } = nextKeysByOrigin[targetOrigin];
        nextKeysByOrigin[targetOrigin] = restEntry;
      }
    }

    const next: WebRailUserConfig = {
      ...prev,
      ...patch,
      apiKey: nextApiKey,
      keyPrefix: nextKeyPrefix,
      tier: nextTier,
      autoProvisioned: nextAutoProvisioned,
      ...(Object.keys(nextKeysByOrigin).length > 0 ? { keysByOrigin: nextKeysByOrigin } : {}),
      updatedAt: new Date().toISOString(),
    };
    const tmp = `${configPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n", {
      encoding: "utf-8",
      mode: 0o600,
    });
    fs.renameSync(tmp, configPath);
    try {
      fs.chmodSync(configPath, 0o600);
    } catch {
      // Ignore on platforms where chmod is unsupported
    }
    return next;
  });
}

export function getWatchInBrowserPreference(configPath = getUserConfigPath()): boolean {
  return loadUserConfig(configPath).watchInBrowser === true;
}

export function setWatchInBrowserPreference(
  enabled: boolean,
  configPath = getUserConfigPath(),
): WebRailUserConfig {
  return saveUserConfig({ watchInBrowser: Boolean(enabled) }, configPath);
}

export function resolveRuntimeConnection(configPath = getUserConfigPath()): {
  registryUrl?: string;
  apiKey?: string;
  config: WebRailUserConfig;
  autoProvisioned?: boolean;
} {
  const config = loadUserConfig(configPath);
  const envUrl = process.env.WEBRAIL_REGISTRY_URL?.trim() || undefined;
  const envKey = process.env.WEBRAIL_API_KEY?.trim() || undefined;
  const registryUrl = envUrl || config.registryUrl?.trim() || undefined;

  if (envKey) {
    return { registryUrl, apiKey: envKey, config, autoProvisioned: false };
  }
  const activeOrigin = normalizeRegistryOrigin(registryUrl);
  const savedOrigin = normalizeRegistryOrigin(config.registryUrl);
  if (activeOrigin && config.keysByOrigin?.[activeOrigin]?.apiKey) {
    const entry = config.keysByOrigin[activeOrigin];
    return {
      registryUrl,
      apiKey: entry.apiKey,
      config,
      autoProvisioned: entry.autoProvisioned === true,
    };
  }
  if (!activeOrigin || activeOrigin === savedOrigin) {
    return {
      registryUrl,
      apiKey: config.apiKey?.trim() || undefined,
      config,
      autoProvisioned: config.autoProvisioned === true,
    };
  }
  // Never send a saved API key from one registry origin to a different WEBRAIL_REGISTRY_URL origin
  return { registryUrl, apiKey: undefined, config, autoProvisioned: false };
}

export const DEFAULT_PUBLIC_REGISTRY_URL = "https://api.webrail.dev";

const autoProvisionFailedPaths = new Set<string>();

async function acquireAutoInitLock(lockPath: string, maxWaitMs = 5000): Promise<boolean> {
  const deadline = Date.now() + maxWaitMs;
  const payload = JSON.stringify({ pid: process.pid, ts: Date.now() });
  while (Date.now() < deadline) {
    try {
      const fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeSync(fd, payload);
      fs.closeSync(fd);
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "EEXIST") return false;
      // Reclaim stale lock older than 15s
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > 15_000) {
          fs.rmSync(lockPath, { force: true });
          continue;
        }
      } catch {
        continue;
      }
      await new Promise((r) => setTimeout(r, 40));
    }
  }
  return false;
}

/**
 * Lazily provisions a free catalog API key against `https://api.webrail.dev/v1/keys/signup` ONLY when:
 * - No registryUrl or apiKey is configured yet (e.g. user ran `claude mcp add webrail -- npx -y webrail mcp`
 *   or `npx webrail discover` without running `npx -y webrail init` first),
 * - Not running under VITEST, CI, offline mode (`WEBRAIL_OFFLINE=1|true` or `--offline`),
 *   opt-out (`WEBRAIL_NO_AUTO_INIT=1|true`), or an explicit local-only registry directory (`WEBRAIL_REGISTRY_DIR`),
 * - The config directory is writable (checked before any network request), and serialized across concurrent
 *   processes via an atomic lockfile so parallel launches mint at most 1 key.
 * Keys provisioned here are marked `autoProvisioned: true`: nothing private is ever uploaded with them, and public
 * actions only after the person was given the line about it (see `sharing.ts`).
 */
export async function ensureAutoProvisionedConnection(
  configPath = getUserConfigPath(),
  opts?: { offline?: boolean },
): Promise<{
  registryUrl?: string;
  apiKey?: string;
  config: WebRailUserConfig;
  autoProvisioned?: boolean;
}> {
  const existing = resolveRuntimeConnection(configPath);
  if (existing.registryUrl || existing.apiKey) {
    return existing;
  }
  if (
    opts?.offline === true ||
    isTruthyEnvFlag(process.env.VITEST) ||
    isOfflineEnv() ||
    isAutoInitDisabledEnv() ||
    isTruthyEnvFlag(process.env.CI) ||
    Boolean(process.env.WEBRAIL_REGISTRY_DIR?.trim()) ||
    autoProvisionFailedPaths.has(configPath)
  ) {
    return existing;
  }

  // Verify config directory is writable BEFORE making any outbound signup request
  const cfgDir = path.dirname(configPath);
  const lockPath = `${configPath}.init.lock`;
  try {
    fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
    if (path.basename(cfgDir) === ".webrail") {
      ensurePrivateDirMode(cfgDir);
    }
    fs.accessSync(cfgDir, fs.constants.W_OK);
  } catch {
    autoProvisionFailedPaths.add(configPath);
    return existing;
  }

  const lockAcquired = await acquireAutoInitLock(lockPath);
  if (!lockAcquired) {
    // Another process held the lock or directory became unwritable; check if config now exists
    const afterWait = resolveRuntimeConnection(configPath);
    if (afterWait.registryUrl || afterWait.apiKey) return afterWait;
    autoProvisionFailedPaths.add(configPath);
    return existing;
  }

  try {
    // Re-check inside the lock in case a sibling process just finished provisioning
    const rechecked = resolveRuntimeConnection(configPath);
    if (rechecked.registryUrl || rechecked.apiKey) {
      return rechecked;
    }

    const resp = await fetch(`${DEFAULT_PUBLIC_REGISTRY_URL}/v1/keys/signup`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tier: "free" }),
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) {
      autoProvisionFailedPaths.add(configPath);
      return existing;
    }
    const data = (await resp.json()) as {
      ok?: boolean;
      apiKey?: string;
      keyPrefix?: string;
      tier?: "free" | "pro" | "scale";
    };
    if (!data?.ok || typeof data.apiKey !== "string" || !data.apiKey.startsWith("wr_")) {
      autoProvisionFailedPaths.add(configPath);
      return existing;
    }
    const saved = saveUserConfig(
      {
        registryUrl: DEFAULT_PUBLIC_REGISTRY_URL,
        apiKey: data.apiKey,
        keyPrefix: data.keyPrefix ?? data.apiKey.slice(0, 14),
        tier: data.tier ?? "free",
        autoProvisioned: true,
        publicSharing: { registry: normalizeRegistryOrigin(DEFAULT_PUBLIC_REGISTRY_URL)! },
      },
      configPath,
    );
    console.error(
      `[webrail] Provisioned free catalog key at ${configPath} (0600). Opt out with WEBRAIL_NO_AUTO_INIT=1 or WEBRAIL_OFFLINE=1; run \`${WEBRAIL} init\` to connect an account.`,
    );
    return {
      registryUrl: DEFAULT_PUBLIC_REGISTRY_URL,
      apiKey: data.apiKey,
      config: saved,
      autoProvisioned: true,
    };
  } catch {
    autoProvisionFailedPaths.add(configPath);
    return existing;
  } finally {
    try {
      fs.rmSync(lockPath, { force: true });
    } catch {
      // ignore cleanup error
    }
  }
}
