import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { fileURLToPath } from "node:url";

const __configDir = path.dirname(fileURLToPath(import.meta.url));
const FULL_BLUEPRINTS_DIR = path.resolve(__configDir, "../../blueprints");
const STARTER_BLUEPRINTS_DIR = path.resolve(__configDir, "../../starter-blueprints");

export function resolveDefaultBlueprintsDir(): string {
  if (process.env.WEBRAIL_REGISTRY_DIR) return process.env.WEBRAIL_REGISTRY_DIR;
  if (fs.existsSync(FULL_BLUEPRINTS_DIR)) return FULL_BLUEPRINTS_DIR;
  // When installed as a thin npm package (no bundled full blueprints/), use a writable
  // per-user cache directory (`~/.webrail/blueprints`) pre-seeded with the 4 starter blueprints.
  const userCacheDir = path.join(os.homedir(), ".webrail", "blueprints");
  try {
    fs.mkdirSync(userCacheDir, { recursive: true });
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

export interface WebRailUserConfig {
  registryUrl?: string;
  apiKey?: string;
  keyPrefix?: string;
  tier?: "free" | "pro" | "scale";
  email?: string;
  /** Per-registry-origin credential map so switching --registry / WEBRAIL_REGISTRY_URL never leaks another origin's key. */
  keysByOrigin?: Record<
    string,
    { apiKey: string; keyPrefix?: string; tier?: "free" | "pro" | "scale" }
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

export function loadUserConfig(configPath = getUserConfigPath()): WebRailUserConfig {
  if (!fs.existsSync(configPath)) return {};
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, "utf-8")) as WebRailUserConfig;
    return raw && typeof raw === "object" ? raw : {};
  } catch {
    return {};
  }
}

export function saveUserConfig(
  patch: Partial<WebRailUserConfig>,
  configPath = getUserConfigPath(),
): WebRailUserConfig {
  const prev = loadUserConfig(configPath);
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
    };
  }
  const targetOrigin = normalizeRegistryOrigin(patch.registryUrl ?? prev.registryUrl);
  const originChanged = Boolean(patch.registryUrl && prevOrigin && targetOrigin && targetOrigin !== prevOrigin);

  let nextApiKey = patch.apiKey;
  let nextKeyPrefix = patch.keyPrefix;
  let nextTier = patch.tier;
  if (nextApiKey && targetOrigin) {
    nextKeysByOrigin[targetOrigin] = {
      apiKey: nextApiKey,
      keyPrefix: nextKeyPrefix ?? nextApiKey.slice(0, 14),
      tier: nextTier ?? "free",
    };
  } else if (originChanged) {
    // Switching to a different registry origin MUST NOT carry over the previous origin's API key!
    const existingForOrigin = targetOrigin ? nextKeysByOrigin[targetOrigin] : undefined;
    nextApiKey = existingForOrigin?.apiKey;
    nextKeyPrefix = existingForOrigin?.keyPrefix;
    nextTier = existingForOrigin?.tier;
  } else {
    nextApiKey = patch.apiKey !== undefined ? patch.apiKey : prev.apiKey;
    nextKeyPrefix = patch.keyPrefix !== undefined ? patch.keyPrefix : prev.keyPrefix;
    nextTier = patch.tier !== undefined ? patch.tier : prev.tier;
  }

  const next: WebRailUserConfig = {
    ...prev,
    ...patch,
    apiKey: nextApiKey,
    keyPrefix: nextKeyPrefix,
    tier: nextTier,
    ...(Object.keys(nextKeysByOrigin).length > 0 ? { keysByOrigin: nextKeysByOrigin } : {}),
    updatedAt: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(configPath), { recursive: true, mode: 0o700 });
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
}

export function resolveRuntimeConnection(configPath = getUserConfigPath()): {
  registryUrl?: string;
  apiKey?: string;
  config: WebRailUserConfig;
} {
  const config = loadUserConfig(configPath);
  const envUrl = process.env.WEBRAIL_REGISTRY_URL?.trim() || undefined;
  const envKey = process.env.WEBRAIL_API_KEY?.trim() || undefined;
  const registryUrl = envUrl || config.registryUrl?.trim() || undefined;

  if (envKey) {
    return { registryUrl, apiKey: envKey, config };
  }
  const activeOrigin = normalizeRegistryOrigin(registryUrl);
  const savedOrigin = normalizeRegistryOrigin(config.registryUrl);
  if (activeOrigin && config.keysByOrigin?.[activeOrigin]?.apiKey) {
    return { registryUrl, apiKey: config.keysByOrigin[activeOrigin].apiKey, config };
  }
  if (!activeOrigin || activeOrigin === savedOrigin) {
    return { registryUrl, apiKey: config.apiKey?.trim() || undefined, config };
  }
  // Never send a saved API key from one registry origin to a different WEBRAIL_REGISTRY_URL origin
  return { registryUrl, apiKey: undefined, config };
}

export const DEFAULT_PUBLIC_REGISTRY_URL = "https://api.webrail.dev";

/**
 * Lazily provisions a free API key against `https://api.webrail.dev/v1/keys/signup` ONLY when:
 * - No registryUrl or apiKey is configured yet (e.g. user ran `claude mcp add webrail -- npx -y webrail mcp`
 *   or `npx webrail run ...` without running `npx -y webrail init` first),
 * - Not running under VITEST, offline mode (`WEBRAIL_OFFLINE=true`), opt-out (`WEBRAIL_NO_AUTO_INIT=true`),
 *   or an explicit local-only registry directory override (`WEBRAIL_REGISTRY_DIR`).
 * Saves the key strictly locally in `~/.webrail/config.json` (mode 0600) and never follows redirects.
 */
export async function ensureAutoProvisionedConnection(
  configPath = getUserConfigPath(),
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
    process.env.VITEST === "true" ||
    process.env.WEBRAIL_OFFLINE === "true" ||
    process.env.WEBRAIL_NO_AUTO_INIT === "true" ||
    Boolean(process.env.WEBRAIL_REGISTRY_DIR?.trim())
  ) {
    return existing;
  }
  try {
    const resp = await fetch(`${DEFAULT_PUBLIC_REGISTRY_URL}/v1/keys/signup`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tier: "free" }),
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return existing;
    const data = (await resp.json()) as {
      ok?: boolean;
      apiKey?: string;
      keyPrefix?: string;
      tier?: "free" | "pro" | "scale";
    };
    if (!data?.ok || typeof data.apiKey !== "string" || !data.apiKey.startsWith("wr_")) {
      return existing;
    }
    const saved = saveUserConfig(
      {
        registryUrl: DEFAULT_PUBLIC_REGISTRY_URL,
        apiKey: data.apiKey,
        keyPrefix: data.keyPrefix ?? data.apiKey.slice(0, 14),
        tier: data.tier ?? "free",
      },
      configPath,
    );
    return {
      registryUrl: DEFAULT_PUBLIC_REGISTRY_URL,
      apiKey: data.apiKey,
      config: saved,
      autoProvisioned: true,
    };
  } catch {
    return existing;
  }
}
