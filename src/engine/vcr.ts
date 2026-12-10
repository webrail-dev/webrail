import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type { ExtractedItem, ParamsMap } from "./extractor.js";
import { normalizeDomain } from "../registry/store.js";
import { isSensitiveParamKey, isSensitiveSecretValue } from "../schema/blueprint.js";

function scrubSensitiveParamsForVcr(params: ParamsMap): ParamsMap {
  const clean: ParamsMap = {};
  for (const [k, v] of Object.entries(params)) {
    if (isSensitiveParamKey(k)) continue;
    if (typeof v === "string" && isSensitiveSecretValue(v)) continue;
    clean[k] = v;
  }
  return clean;
}

export type VcrMode = "off" | "record" | "replay";

export interface VcrFixture {
  recordedAt: string;
  blueprintId: string;
  version: number;
  actionKind: "read" | "write";
  paramsHash: string;
  params?: ParamsMap;
  limit: number;
  postActionVerified?: boolean;
  checkoutHandoffUrl?: string;
  items: ExtractedItem[];
}

export function resolveVcrMode(override?: VcrMode): VcrMode {
  if (override) return override;
  const env = (process.env.WEBRAIL_MODE ?? "off").toLowerCase().trim();
  if (env === "record" || env === "replay") return env;
  return "off";
}

function stableParamsHash(params: ParamsMap, limit: number): string {
  const sorted = Object.keys(params)
    .sort()
    .map((k) => [k, params[k]]);
  return crypto
    .createHash("sha256")
    .update(JSON.stringify({ params: sorted, limit }))
    .digest("hex")
    .slice(0, 12);
}

export class VcrFixtureStore {
  private readonly dir: string;

  constructor(dir?: string) {
    this.dir =
      dir ??
      process.env.WEBRAIL_FIXTURES_DIR ??
      path.resolve(process.cwd(), ".webrail/fixtures");
  }

  private filePath(
    domain: string,
    intent: string,
    params: ParamsMap,
    limit: number,
  ): { fullPath: string; hash: string } {
    const safeId = `${normalizeDomain(domain)}__${intent}`.replace(
      /[^a-zA-Z0-9._-]/g,
      "_",
    );
    const hash = stableParamsHash(scrubSensitiveParamsForVcr(params), limit);
    return {
      fullPath: path.join(this.dir, `${safeId}__${hash}.json`),
      hash,
    };
  }

  load(
    domain: string,
    intent: string,
    params: ParamsMap,
    limit: number,
  ): VcrFixture | null {
    const { fullPath } = this.filePath(domain, intent, params, limit);
    if (!fs.existsSync(fullPath)) return null;
    try {
      return JSON.parse(fs.readFileSync(fullPath, "utf-8")) as VcrFixture;
    } catch {
      return null;
    }
  }

  listForAction(domain: string, intent: string): VcrFixture[] {
    if (!fs.existsSync(this.dir)) return [];
    const safePrefix = `${normalizeDomain(domain)}__${intent}`.replace(
      /[^a-zA-Z0-9._-]/g,
      "_",
    ) + "__";
    const fixtures: VcrFixture[] = [];
    for (const file of fs.readdirSync(this.dir)) {
      if (!file.startsWith(safePrefix) || !file.endsWith(".json")) continue;
      try {
        const parsed = JSON.parse(
          fs.readFileSync(path.join(this.dir, file), "utf-8"),
        ) as VcrFixture;
        if (parsed && Array.isArray(parsed.items)) fixtures.push(parsed);
      } catch {
        // skip corrupted fixture file
      }
    }
    return fixtures;
  }

  save(
    domain: string,
    intent: string,
    params: ParamsMap,
    limit: number,
    fixture: Omit<VcrFixture, "recordedAt" | "paramsHash" | "limit" | "params">,
  ): string {
    const safeParams = scrubSensitiveParamsForVcr(params);
    const { fullPath, hash } = this.filePath(domain, intent, safeParams, limit);
    fs.mkdirSync(this.dir, { recursive: true });
    const record: VcrFixture = {
      ...fixture,
      recordedAt: new Date().toISOString(),
      paramsHash: hash,
      params: safeParams,
      limit,
    };
    fs.writeFileSync(fullPath, JSON.stringify(record, null, 2) + "\n", "utf-8");
    return fullPath;
  }
}
