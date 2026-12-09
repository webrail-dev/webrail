import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface WebRailUserConfig {
  registryUrl?: string;
  apiKey?: string;
  keyPrefix?: string;
  tier?: "free" | "pro" | "scale";
  email?: string;
  updatedAt?: string;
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
  const next: WebRailUserConfig = {
    ...prev,
    ...patch,
    updatedAt: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(configPath), { recursive: true, mode: 0o700 });
  const tmp = `${configPath}.${process.pid}.tmp`;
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
  const registryUrl =
    process.env.WEBRAIL_REGISTRY_URL?.trim() || config.registryUrl?.trim() || undefined;
  const apiKey =
    process.env.WEBRAIL_API_KEY?.trim() || config.apiKey?.trim() || undefined;
  return { registryUrl, apiKey, config };
}
