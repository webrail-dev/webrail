import * as cheerio from "cheerio";
import {
  buildSanitizedProofSampleItems,
  isSafeCssSelector,
  isSafeRegex,
  scrubBlueprintForPublicShare,
  type Blueprint,
  type InputParam,
  type PreFlightStep,
} from "../schema/blueprint.js";
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { createRemoteSyncHooks } from "../registry/remote-client.js";
import {
  isOfflineEnv,
  isShareDisabledEnv,
  resolveDefaultBlueprintsDir,
  resolveRuntimeConnection,
} from "../config/user-config.js";
import {
  executeHttp,
  selectTransientCookieHeader,
  type AgentPassportConfig,
  type TransientCookie,
} from "./http-client.js";
import { executeTier2Dom } from "./dom-runner.js";
import { resolveConfiguredCdpUrl } from "./cdp-fallback.js";
import {
  buildRequestUrl,
  detectBlock,
  extractFromHtml,
  extractFromJson,
  extractFromJsonLd,
  extractFromNextData,
  getByPath,
  interpolateBodyTemplate,
  interpolateTemplate,
  resolveParams,
  verifyOutput,
  type ExtractedItem,
  type ParamsMap,
} from "./extractor.js";
import {
  LocalBlindVault,
  redactSecrets,
} from "../vault/local-vault.js";
import { recordLocalExecutionStat } from "../config/local-stats.js";

import type { HealResult } from "../compiler/learn-types.js";

async function loadHealer(): Promise<
  | ((
      broken: Blueprint,
      params: Record<string, string | number | boolean>,
      limit?: number,
    ) => Promise<HealResult>)
  | null
> {
  try {
    const spec = "../compiler/learner.js";
    const mod = (await import(spec)) as {
      healBlueprint?: (
        broken: Blueprint,
        params: Record<string, string | number | boolean>,
        limit?: number,
      ) => Promise<HealResult>;
    };
    return mod.healBlueprint ?? null;
  } catch {
    return null;
  }
}
import {
  resolveVcrMode,
  VcrFixtureStore,
  type VcrMode,
} from "./vcr.js";
import {
  ExecutionLedger,
  globalExecutionLedger,
  type WritePolicyConfig,
} from "./write-guard.js";

const DIRECT_REPROBE_INTERVAL_MS = 6 * 60 * 60 * 1000; // 6 hours
const DEFAULT_READ_CACHE_TTL_MS = 30_000; // 30s SWR read cache
const SAFE_VAULT_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;
const SAFE_VAULT_REF_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function formatSafeVaultSetCommand(
  ref: string | undefined,
  host: string | undefined,
): string {
  const cleanRef = typeof ref === "string" ? ref.trim() : "";
  const cleanHost = typeof host === "string" ? host.trim().toLowerCase() : "";
  if (SAFE_VAULT_REF_RE.test(cleanRef) && SAFE_VAULT_HOST_RE.test(cleanHost)) {
    return `npx webrail vault set ${cleanRef} --host ${cleanHost} <secret>`;
  }
  return "npx webrail vault set <ref> --host <domain> <secret>";
}

export type ExecutionMode = "direct" | "browser" | "healed";

export interface RemoteActionSummary {
  id: string;
  domain: string;
  intent: string;
  actionKind: "read" | "write";
  version: number;
  description: string;
  inputs?: Record<string, InputParam>;
  preferredMode: "direct" | "browser";
  avgDirectMs: number;
}

export interface RemoteCatalogSummary {
  totalSites: number;
  totalActions: number;
  topDomains: Array<{ domain: string; actionCount: number; intents: string[] }>;
  categories: Array<{ name: string; siteCount: number; actionCount: number; sampleDomains: string[] }>;
}

export interface RemoteSyncHooks {
  pull?: (domain: string, intent: string) => Promise<Blueprint | null>;
  list?: (filter?: {
    domain?: string;
    intent?: string;
    query?: string;
    limit?: number;
    offset?: number;
    includeInputs?: boolean;
  }) => Promise<RemoteActionSummary[]>;
  summary?: () => Promise<RemoteCatalogSummary | null>;
  push?: (bp: Blueprint, sampleItems: ExtractedItem[]) => Promise<boolean>;
  /** Syncs a private/authenticated blueprint strictly to the caller's org-isolated Private Vault. */
  pushPrivate?: (bp: Blueprint) => Promise<boolean>;
  reportMiss?: (domain: string, intent: string, reason?: string) => Promise<void>;
}

export interface RunOptions {
  autoHeal?: boolean;
  /** When direct fails and browser succeeds, run non-blocking background self-heal. */
  shadowHeal?: boolean;
  allowBrowserFallback?: boolean;
  limit?: number;
  timeoutMs?: number;
  debug?: boolean;
  forceDirect?: boolean;
  /** Bypass 30s in-memory read cache. */
  noCache?: boolean;
  cacheTtlMs?: number;
  /** Deterministic VCR mode ("off" | "record" | "replay"). Defaults to WEBRAIL_MODE env. */
  vcrMode?: VcrMode;
  fixturesDir?: string;
  /** Preview write action without mutating remote state. */
  dryRun?: boolean;
  /** Deduplicate repeat write calls cleanly. */
  idempotencyKey?: string;
  /** Optional estimated spend (USD) for policy guardrail evaluation. */
  estimatedSpendUsd?: number;
  writePolicy?: WritePolicyConfig;
  /** Trim verbose string fields to reduce LLM/MCP token footprint. */
  compactForLlm?: boolean;
  /** Optional custom Blind Local Vault instance. */
  vault?: LocalBlindVault;
  /** Optional Webrail-Agent-Passport signing config. */
  passport?: AgentPassportConfig;
  /** Optional tenant/org scope used to namespace idempotency keys on multi-tenant servers. */
  tenantScope?: string;
  /** Optional cap on upstream HTTP response bytes (e.g., 2MB for sandbox canary). */
  maxResponseBytes?: number;
  /** Optional loopback-only Chrome DevTools Protocol URL (e.g. http://127.0.0.1:9222) for Tier 2 browser fallback. */
  cdpUrl?: string;
  /** Opt-in to reuse the local `~/.webrail/chrome-profile` created by `webrail login` (headless). */
  useProfile?: boolean;
  /** When true (local CLI / local stdio MCP), automatically try Tier 1.5 browserless HTTP discovery on blueprint misses for read intents. */
  autoTier15OnMiss?: boolean;
}

export interface SuggestedNextCall {
  domain: string;
  intent: string;
  params?: Record<string, string>;
  reason: string;
}

export interface FollowUpHint {
  intent: string;
  actionKind: "read" | "write";
  requiredParams: string[];
}

export interface RunResult {
  ok: boolean;
  blueprintId: string;
  version: number;
  actionKind: "read" | "write";
  mode: ExecutionMode;
  healed: boolean;
  postActionVerified?: boolean;
  checkoutHandoffUrl?: string;
  fromCache?: boolean;
  fromVcrReplay?: boolean;
  idempotentReplay?: boolean;
  dryRun?: boolean;
  confidence?: number;
  freshnessMs?: number;
  latencyMs: number;
  llmTokensUsed: number;
  estimatedCostUsd: number;
  items: ExtractedItem[];
  availableFollowUps?: FollowUpHint[];
  errorCode?: string;
  error?: string;
  recoveryHint?: string;
  /** False when execution failed locally before any remote HTTP/browser request was transmitted. */
  remoteRequestSent?: boolean;
  suggestedNextCall?: SuggestedNextCall;
  diagnostics?: string[];
}

interface CacheEntry {
  storedAt: number;
  items: ExtractedItem[];
  version: number;
  checkoutHandoffUrl?: string;
}

const LONG_TEXT_FIELDS = new Set([
  "content",
  "body",
  "markdown",
  "description",
  "text",
  "abstract",
  "readme",
  "summary",
  "features",
  "compensation",
  "patch",
  "diff",
  "notes",
  "bio",
]);

function compactItemsForLlm(items: ExtractedItem[]): ExtractedItem[] {
  const isSingleDetail = items.length === 1;
  return items.map((item) => {
    const out: ExtractedItem = {};
    for (const [k, v] of Object.entries(item)) {
      if (v === null || v === undefined || v === "") continue;
      const lower = k.toLowerCase();
      if (typeof v === "string" && lower !== "url" && !lower.endsWith("url")) {
        if (isSingleDetail && LONG_TEXT_FIELDS.has(lower)) {
          // Single-record detail views (e.g. get_job_details, get_product, get_readme):
          // preserve up to 12,000 chars and keep head+tail so footer fields (such as salary ranges)
          // are never lost past a naive prefix cutoff.
          const detailCap = 12_000;
          if (v.length > detailCap) {
            out[k] = `${v.slice(0, 8_500)}\n...\n${v.slice(-3_500)}`;
            continue;
          }
          out[k] = v;
          continue;
        }
        const maxLen =
          lower === "content" || lower === "body" || lower === "markdown"
            ? 1500
            : LONG_TEXT_FIELDS.has(lower)
              ? 400
              : 240;
        if (v.length > maxLen) {
          out[k] = v.slice(0, maxLen - 3) + "...";
          continue;
        }
      }
      out[k] = v;
    }
    return out;
  });
}

function computeConfidence(
  items: ExtractedItem[],
  requiredFields: string[],
  postActionVerified?: boolean,
): number {
  if (items.length === 0) return 0;
  if (requiredFields.length === 0) return postActionVerified === false ? 0.5 : 0.96;
  let filled = 0;
  for (const item of items) {
    for (const f of requiredFields) {
      const v = item[f];
      if (v !== null && v !== undefined && String(v).trim() !== "") filled++;
    }
  }
  const coverage = filled / (items.length * requiredFields.length);
  const base = Math.min(0.99, Math.max(0.5, Number(coverage.toFixed(2))));
  return postActionVerified ? Math.min(0.99, base + 0.02) : base;
}

export class WebRailRunner {
  private readonly registry: BlueprintRegistry;
  private sync?: RemoteSyncHooks;
  private readonly readCache = new Map<string, CacheEntry>();
  private readonly inFlightWrites = new Map<string, Promise<RunResult>>();
  readonly ledger: ExecutionLedger;
  private readonly defaultVault: LocalBlindVault;

  constructor(
    registry?: BlueprintRegistry,
    sync?: RemoteSyncHooks,
    opts?: { ledger?: ExecutionLedger; vault?: LocalBlindVault },
  ) {
    if (registry) {
      this.registry = registry;
      this.sync = sync;
    } else {
      this.registry = new BlueprintRegistry(resolveDefaultBlueprintsDir());
      if (sync !== undefined) {
        this.sync = sync;
      } else {
        const conn = isOfflineEnv()
          ? { registryUrl: undefined, apiKey: undefined, autoProvisioned: false }
          : resolveRuntimeConnection();
        this.sync = conn.registryUrl
          ? createRemoteSyncHooks(conn.registryUrl, conn.apiKey, undefined, {
              readOnly: Boolean(conn.autoProvisioned) || isShareDisabledEnv(),
            })
          : undefined;
      }
    }
    this.ledger = opts?.ledger ?? globalExecutionLedger;
    this.defaultVault = opts?.vault ?? new LocalBlindVault();
  }

  /** Attaches or refreshes remote catalog sync hooks after lazy free-key auto-provisioning. */
  setSyncHooks(hooks: RemoteSyncHooks): void {
    this.sync = hooks;
  }

  private getFollowUps(domain: string, currentIntent: string): FollowUpHint[] {
    return this.registry
      .list({ domain })
      .filter((bp) => bp.intent !== currentIntent)
      .slice(0, 5)
      .map((bp) => ({
        intent: bp.intent,
        actionKind: bp.actionKind,
        requiredParams: Object.entries(bp.inputs)
          .filter(([, def]) => def.required)
          .map(([k]) => k),
      }));
  }

  private cacheKey(
    domain: string,
    intent: string,
    version: number,
    params: ParamsMap,
    limit: number,
  ): string {
    const keys = Object.keys(params).sort();
    return JSON.stringify([domain, intent, version, limit, keys.map((k) => [k, params[k]])]);
  }

  async run(
    domain: string,
    intent: string,
    providedParams: ParamsMap = {},
    opts: RunOptions = {},
  ): Promise<RunResult> {
    if (opts.idempotencyKey && !opts.dryRun) {
      const scopePrefix = opts.tenantScope ? `${opts.tenantScope}::` : "";
      const inflightKey = `${scopePrefix}${domain.toLowerCase().replace(/^www\./, "")}/${intent}::${opts.idempotencyKey}`;
      const existing = this.inFlightWrites.get(inflightKey);
      if (existing) {
        const t0 = performance.now();
        const shared = await existing;
        return {
          ...shared,
          idempotentReplay: shared.ok ? true : shared.idempotentReplay,
          latencyMs: Math.round(performance.now() - t0),
        };
      }
      const p = this.executeRun(domain, intent, providedParams, opts);
      this.inFlightWrites.set(inflightKey, p);
      try {
        const res = await p;
        if (!opts.tenantScope && res.ok) {
          recordLocalExecutionStat({
            domain,
            mode: res.mode,
            latencyMs: res.latencyMs,
            vcrReplay: res.fromVcrReplay,
            postActionVerified: res.postActionVerified,
          });
        }
        return res;
      } finally {
        this.inFlightWrites.delete(inflightKey);
      }
    }
    const res = await this.executeRun(domain, intent, providedParams, opts);
    if (!opts.tenantScope && res.ok) {
      recordLocalExecutionStat({
        domain,
        mode: res.mode,
        latencyMs: res.latencyMs,
        vcrReplay: res.fromVcrReplay,
        postActionVerified: res.postActionVerified,
      });
    }
    return res;
  }

  async ensureBlueprint(domain: string, intent: string): Promise<Blueprint | null> {
    const existing = this.registry.get(domain, intent);
    if (existing) return existing;
    if (!this.sync?.pull) return null;
    try {
      const remote = await this.sync.pull(domain, intent);
      if (
        remote &&
        normalizeDomain(remote.domain) === normalizeDomain(domain) &&
        remote.intent === intent
      ) {
        return this.registry.save(remote);
      }
      return null;
    } catch {
      return null;
    }
  }

  private async executeRun(
    domain: string,
    intent: string,
    providedParams: ParamsMap = {},
    opts: RunOptions = {},
  ): Promise<RunResult> {
    const start = performance.now();
    const autoHeal = opts.autoHeal ?? true;
    const allowBrowser = opts.allowBrowserFallback ?? true;
    const debug = opts.debug ?? false;
    const vcrMode = resolveVcrMode(opts.vcrMode);
    const vcrStore = vcrMode !== "off" ? new VcrFixtureStore(opts.fixturesDir) : null;
    const diagnostics: string[] = [];

    let bp = this.registry.get(domain, intent);
    let registryPullError: string | null = null;
    if (!bp && this.sync?.pull) {
      try {
        const remote = await this.sync.pull(domain, intent);
        if (
          remote &&
          normalizeDomain(remote.domain) === normalizeDomain(domain) &&
          remote.intent === intent
        ) {
          bp = this.registry.save(remote);
          diagnostics.push(`Pulled ${bp.id} v${bp.version} from shared registry`);
        }
      } catch (err) {
        registryPullError = err instanceof Error ? err.message : String(err);
        diagnostics.push(`Registry pull error: ${registryPullError}`);
      }
    }

    if (!bp) {
      if (registryPullError) {
        const latencyMs = Math.round(performance.now() - start);
        return {
          ok: false,
          blueprintId: `${domain}/${intent}`,
          version: 0,
          actionKind: "read",
          mode: "direct",
          healed: false,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items: [],
          errorCode: "REGISTRY_UNREACHABLE",
          error: `Could not fetch blueprint "${domain}/${intent}" from registry (${registryPullError}). Retry in a moment or check network connectivity.`,
          recoveryHint: `Registry request failed (${registryPullError}). Check \`webrail whoami\` or retry the command.`,
          ...(debug ? { diagnostics } : {}),
        };
      }
      // Optional Tier 1.5 auto-discovery on miss for local CLI / stdio MCP read calls:
      // lets unseen Shopify, WooCommerce, WordPress, JSON-LD, RSS, and SSR sites work on Run #1 with 0 browser!
      const cleanDomain = normalizeDomain(domain);
      const isLikelyRead =
        !/^(?:add|create|update|delete|remove|submit|post|checkout|buy|pay|cancel|send|star|follow|login|sign)/i.test(
          intent,
        );
      if (
        opts.autoTier15OnMiss &&
        !opts.dryRun &&
        isLikelyRead &&
        cleanDomain.includes(".") &&
        SAFE_VAULT_HOST_RE.test(cleanDomain)
      ) {
        try {
          const { discoverTier15Http } = await import("../compiler/tier15-discovery.js");
          const qVal =
            typeof providedParams.query === "string"
              ? providedParams.query.trim()
              : typeof providedParams.q === "string"
                ? providedParams.q.trim()
                : undefined;
          const probeUrl = qVal
            ? `https://${cleanDomain}/search?q=${encodeURIComponent(qVal)}`
            : `https://${cleanDomain}/`;
          const missLimit = Math.max(1, Math.min(opts.limit ?? 10, 50));
          const t15 = await discoverTier15Http({
            url: probeUrl,
            intent,
            query: qVal,
            limit: missLimit,
            timeoutMs: Math.min(opts.timeoutMs ?? 6000, 6000),
          });
          if (t15.ok && t15.blueprint && t15.items.length > 0) {
            const saved = this.registry.save(t15.blueprint);
            if (
              saved.visibility !== "private" &&
              this.sync?.push &&
              !isOfflineEnv() &&
              !isShareDisabledEnv()
            ) {
              void this.sync
                .push(scrubBlueprintForPublicShare(saved), buildSanitizedProofSampleItems(saved))
                .catch(() => {});
            }
            const latencyMs = Math.round(performance.now() - start);
            const outItems = opts.compactForLlm ? compactItemsForLlm(t15.items) : t15.items;
            this.registry.recordTelemetry(saved, {
              mode: "direct",
              latencyMs,
              healed: false,
            });
            this.ledger.recordTrace({
              blueprintId: saved.id,
              domain: saved.domain,
              intent: saved.intent,
              actionKind: saved.actionKind,
              mode: "direct",
              ok: true,
              healed: false,
              latencyMs,
              itemCount: outItems.length,
              diagnostics: debug ? [`tier1.5 auto-discovered on miss (${t15.strategy})`] : undefined,
            });
            return {
              ok: true,
              blueprintId: saved.id,
              version: saved.version,
              actionKind: saved.actionKind,
              mode: "direct",
              healed: false,
              confidence: computeConfidence(outItems, saved.outputContract.requiredFields),
              freshnessMs: 0,
              latencyMs,
              llmTokensUsed: 0,
              estimatedCostUsd: 0.0002,
              items: outItems,
              availableFollowUps: this.getFollowUps(saved.domain, saved.intent),
              ...(debug ? { diagnostics: [`tier1.5 auto-discovered on miss (${t15.strategy})`] } : {}),
            };
          }
          if (t15.blocked) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: false,
              blueprintId: `${cleanDomain}/${intent}`,
              version: 0,
              actionKind: "read",
              mode: "direct",
              healed: false,
              latencyMs,
              llmTokensUsed: 0,
              estimatedCostUsd: 0,
              items: [],
              errorCode: "BLOCKED",
              error: t15.summary,
              recoveryHint:
                "Target site presented a bot/CAPTCHA challenge. webrail respects site boundaries and does not bypass challenges.",
              ...(debug ? { diagnostics } : {}),
            };
          }
          if (t15.loginRequired) {
            const latencyMs = Math.round(performance.now() - start);
            return {
              ok: false,
              blueprintId: `${cleanDomain}/${intent}`,
              version: 0,
              actionKind: "read",
              mode: "direct",
              healed: false,
              latencyMs,
              llmTokensUsed: 0,
              estimatedCostUsd: 0,
              items: [],
              errorCode: "AUTH_REQUIRED",
              error: t15.summary,
              recoveryHint:
                "Login required. Compile this page privately using your already-logged-in Chrome: npx webrail compile <url> <intent> --private --cdp http://127.0.0.1:9222",
              ...(debug ? { diagnostics } : {}),
            };
          }
        } catch {
          // Fall through cleanly to BLUEPRINT_NOT_FOUND
        }
      }

      if (this.sync?.reportMiss) {
        void this.sync.reportMiss(domain, intent, "blueprint_not_found").catch(() => {});
      }
      const latencyMs = Math.round(performance.now() - start);
      const localSiblings = this.registry.list({ domain });
      const siblingIntents = new Set<string>(localSiblings.map((s) => s.intent));
      if (this.sync?.list) {
        const remoteSiblings = await Promise.race([
          this.sync.list({ domain }).catch(() => []),
          new Promise<RemoteActionSummary[]>((r) => setTimeout(() => r([]), 2500)),
        ]);
        for (const rs of remoteSiblings) {
          if (normalizeDomain(rs.domain) === normalizeDomain(domain)) {
            siblingIntents.add(rs.intent);
          }
        }
      }
      const availableIntents = Array.from(siblingIntents).sort();
      const firstIntent = availableIntents[0];
      const recoveryHint =
        availableIntents.length > 0
          ? `Blueprint "${domain}/${intent}" not found. Available on ${domain}: ${availableIntents.slice(0, 10).join(", ")}. Or call webrail_learn to compile a new action.`
          : `No blueprint found for ${domain}/${intent}. Call webrail_discover or webrail_learn to compile this domain.`;
      this.ledger.recordTrace({
        blueprintId: `${domain}/${intent}`,
        domain,
        intent,
        actionKind: "read",
        mode: "direct",
        ok: false,
        healed: false,
        latencyMs,
        itemCount: 0,
        errorCode: "BLUEPRINT_NOT_FOUND",
        error: recoveryHint,
        diagnostics,
      });
      return {
        ok: false,
        blueprintId: `${domain}/${intent}`,
        version: 0,
        actionKind: "read",
        mode: "direct",
        healed: false,
        latencyMs,
        llmTokensUsed: 0,
        estimatedCostUsd: 0,
        items: [],
        errorCode: "BLUEPRINT_NOT_FOUND",
        error: `No blueprint found for ${domain}/${intent}. Run \`npx webrail compile <url> <intent>\` or call \`webrail_learn\` to compile this site.`,
        recoveryHint,
        ...(firstIntent
          ? {
              suggestedNextCall: {
                domain: normalizeDomain(domain),
                intent: firstIntent,
                reason: `Try available compiled intent "${firstIntent}" on ${normalizeDomain(domain)}`,
              },
            }
          : {}),
        ...(debug ? { diagnostics } : {}),
      };
    }

    // Validate required parameters with self-correcting Agent-Native recovery hints
    const missingRequired: string[] = [];
    for (const [key, def] of Object.entries(bp.inputs)) {
      const val = providedParams[key];
      if (
        def.required &&
        (val === undefined || val === "") &&
        def.default === undefined
      ) {
        missingRequired.push(key);
      }
    }
    if (missingRequired.length > 0) {
      const missingKey = missingRequired[0];
      const getProd = this.registry.get(bp.domain, "get_product");
      const searchProd = this.registry.get(bp.domain, "search_products");
      let suggestedNextCall: SuggestedNextCall | undefined;
      if (missingKey === "variantId" && getProd) {
        suggestedNextCall = {
          domain: bp.domain,
          intent: "get_product",
          reason: `Call ${bp.domain}/get_product with a product handle first to obtain a live variantId.`,
        };
      } else if (missingKey === "handle" && searchProd) {
        suggestedNextCall = {
          domain: bp.domain,
          intent: "search_products",
          reason: `Call ${bp.domain}/search_products first to obtain a product handle.`,
        };
      }
      const latencyMs = Math.round(performance.now() - start);
      const recoveryHint = suggestedNextCall
        ? `Missing required parameter "${missingKey}". ${suggestedNextCall.reason}`
        : `Missing required parameter(s): ${missingRequired.join(", ")}. Pass them in params.`;
      this.ledger.recordTrace({
        blueprintId: bp.id,
        domain: bp.domain,
        intent: bp.intent,
        actionKind: bp.actionKind,
        mode: "direct",
        ok: false,
        healed: false,
        latencyMs,
        itemCount: 0,
        errorCode: "MISSING_REQUIRED_PARAM",
        error: recoveryHint,
      });
      return {
        ok: false,
        blueprintId: bp.id,
        version: bp.version,
        actionKind: bp.actionKind,
        mode: "direct",
        healed: false,
        latencyMs,
        llmTokensUsed: 0,
        estimatedCostUsd: 0,
        items: [],
        errorCode: "MISSING_REQUIRED_PARAM",
        error: `Missing required parameter(s): ${missingRequired.join(", ")}`,
        remoteRequestSent: false,
        recoveryHint,
        ...(suggestedNextCall ? { suggestedNextCall } : {}),
        availableFollowUps: this.getFollowUps(bp.domain, bp.intent),
        ...(debug ? { diagnostics } : {}),
      };
    }

    let params: Record<string, string | number | boolean>;
    try {
      params = resolveParams(bp.inputs, providedParams);
    } catch (err) {
      const latencyMs = Math.round(performance.now() - start);
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        blueprintId: bp.id,
        version: bp.version,
        actionKind: bp.actionKind,
        mode: "direct",
        healed: false,
        latencyMs,
        llmTokensUsed: 0,
        estimatedCostUsd: 0,
        items: [],
        errorCode: "INVALID_PARAM",
        error: msg,
        remoteRequestSent: false,
        recoveryHint: "Fix parameter types/values and retry.",
        availableFollowUps: this.getFollowUps(bp.domain, bp.intent),
        ...(debug ? { diagnostics } : {}),
      };
    }
    const limit =
      opts.limit ??
      (typeof params.limit === "number"
        ? params.limit
        : params.limit
          ? Number(params.limit)
          : 10);
    const baseOrigin = `https://${bp.domain}`;
    const followUps = this.getFollowUps(bp.domain, bp.intent);

    // 0A) Deterministic VCR Replay Mode (0 network, 0 writes, <2ms)
    if (vcrMode === "replay" && vcrStore) {
      const fixture = vcrStore.load(bp.domain, bp.intent, params, limit);
      const latencyMs = Math.round(performance.now() - start);
      if (fixture) {
        const items = opts.compactForLlm
          ? compactItemsForLlm(fixture.items)
          : fixture.items;
        this.ledger.recordTrace({
          blueprintId: bp.id,
          domain: bp.domain,
          intent: bp.intent,
          actionKind: bp.actionKind,
          mode: "replay",
          ok: true,
          healed: false,
          postActionVerified: fixture.postActionVerified,
          latencyMs,
          itemCount: items.length,
        });
        return {
          ok: true,
          blueprintId: bp.id,
          version: fixture.version,
          actionKind: fixture.actionKind,
          mode: "direct",
          healed: false,
          fromVcrReplay: true,
          postActionVerified: fixture.postActionVerified,
          checkoutHandoffUrl: fixture.checkoutHandoffUrl,
          confidence: computeConfidence(items, bp.outputContract.requiredFields, fixture.postActionVerified),
          freshnessMs: Math.max(0, Date.now() - Date.parse(fixture.recordedAt)),
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items,
          availableFollowUps: followUps,
          ...(debug ? { diagnostics: ["replayed deterministically from VCR fixture"] } : {}),
        };
      }
      return {
        ok: false,
        blueprintId: bp.id,
        version: bp.version,
        actionKind: bp.actionKind,
        mode: "direct",
        healed: false,
        latencyMs,
        llmTokensUsed: 0,
        estimatedCostUsd: 0,
        items: [],
        errorCode: "VCR_FIXTURE_MISSING",
        error: `No VCR fixture found for ${bp.id} with given params.`,
        recoveryHint: "Run once with WEBRAIL_MODE=record to capture a deterministic fixture.",
      };
    }

    // 0B) Write Guardrails: Idempotency Replay, Policy Evaluation, & Dry-Run Preview
    const scopedIdempotencyKey =
      opts.idempotencyKey && opts.tenantScope
        ? `${opts.tenantScope}::${opts.idempotencyKey}`
        : opts.idempotencyKey;
    const isMutatingMethod = Boolean(
      bp.tier1_http &&
        (bp.tier1_http.method === "PUT" ||
          bp.tier1_http.method === "PATCH" ||
          bp.tier1_http.method === "DELETE"),
    );
    const hasNonGetPreFlight = Boolean(
      bp.tier1_http?.preFlight?.some((pf) => pf.method && pf.method !== "GET"),
    );
    const hasNonGetPostVerify = Boolean(
      bp.tier1_http?.postActionVerify &&
        (bp.tier1_http.postActionVerify.method as string) !== "GET",
    );
    const hasMutatingDomStep = Boolean(
      bp.tier2_dom?.steps.some(
        (s) =>
          s.action !== "goto" &&
          s.action !== "waitForSelector" &&
          s.action !== "waitMs",
      ),
    );
    const isEffectiveWrite =
      bp.actionKind === "write" ||
      isMutatingMethod ||
      hasNonGetPreFlight ||
      hasNonGetPostVerify;
    const dryRunBlocksMutation = Boolean(
      opts.dryRun &&
        (isEffectiveWrite ||
          bp.tier1_http?.method === "POST" ||
          hasNonGetPreFlight ||
          hasNonGetPostVerify ||
          hasMutatingDomStep),
    );

    let releaseWriteReservation: (() => void) | undefined;
    try {
    if (isEffectiveWrite || dryRunBlocksMutation) {
      if (isEffectiveWrite && scopedIdempotencyKey) {
        const prior = this.ledger.checkIdempotency(scopedIdempotencyKey);
        if (prior && prior.blueprintId === bp.id) {
          const latencyMs = Math.round(performance.now() - start);
          const items = opts.compactForLlm ? compactItemsForLlm(prior.items) : prior.items;
          return {
            ok: true,
            blueprintId: bp.id,
            version: bp.version,
            actionKind: "write",
            mode: "direct",
            healed: false,
            idempotentReplay: true,
            postActionVerified: prior.postActionVerified,
            checkoutHandoffUrl: prior.checkoutHandoffUrl,
            confidence: 0.99,
            freshnessMs: Math.max(0, Date.now() - Date.parse(prior.recordedAt)),
            latencyMs,
            llmTokensUsed: 0,
            estimatedCostUsd: 0,
            items,
            availableFollowUps: followUps,
          };
        }
      }

      if (isEffectiveWrite) {
        const policyCheck = await this.ledger.evaluateWritePolicy(
          {
            blueprintId: bp.id,
            domain: bp.domain,
            intent: bp.intent,
            params,
            estimatedSpendUsd: opts.estimatedSpendUsd,
            idempotencyKey: opts.idempotencyKey,
          },
          opts.writePolicy,
        );
        if (!policyCheck.allowed) {
          const latencyMs = Math.round(performance.now() - start);
          this.ledger.recordTrace({
            blueprintId: bp.id,
            domain: bp.domain,
            intent: bp.intent,
            actionKind: "write",
            mode: "direct",
            ok: false,
            healed: false,
            idempotencyKey: opts.idempotencyKey,
            latencyMs,
            itemCount: 0,
            errorCode: policyCheck.code,
            error: policyCheck.reason,
          });
          return {
            ok: false,
            blueprintId: bp.id,
            version: bp.version,
            actionKind: "write",
            mode: "direct",
            healed: false,
            latencyMs,
            llmTokensUsed: 0,
            estimatedCostUsd: 0,
            items: [],
            errorCode: policyCheck.code,
            error: policyCheck.reason,
            recoveryHint: "Adjust writePolicy limits or provide an onApprovalRequired confirmation callback.",
          };
        }
        releaseWriteReservation = policyCheck.releaseReservation;
      }

      if (opts.dryRun) {
        if (bp.tier1_http) {
          const previewUrl = buildRequestUrl(
            bp.tier1_http.urlTemplate,
            bp.tier1_http.queryParams,
            params,
          );
          const handoffUrl = bp.tier1_http.checkoutHandoffUrlTemplate
            ? interpolateTemplate(
                bp.tier1_http.checkoutHandoffUrlTemplate,
                {
                  ...params,
                  domain: bp.domain,
                },
                false,
              )
            : bp.intent === "add_to_cart"
              ? `https://${bp.domain}/cart`
              : undefined;
          const latencyMs = Math.round(performance.now() - start);
          this.ledger.recordTrace({
            blueprintId: bp.id,
            domain: bp.domain,
            intent: bp.intent,
            actionKind: "write",
            mode: "dry_run",
            ok: true,
            healed: false,
            dryRun: true,
            idempotencyKey: opts.idempotencyKey,
            latencyMs,
            itemCount: 1,
          });
          let dryVaultHost = normalizeDomain(bp.domain);
          try {
            const parsedHost = new URL(previewUrl).hostname;
            if (SAFE_VAULT_HOST_RE.test(parsedHost)) {
              dryVaultHost = parsedHost;
            }
          } catch {
            // Keep normalized domain
          }
          const safeDryHost = SAFE_VAULT_HOST_RE.test(dryVaultHost) ? dryVaultHost : null;
          const activeVault = opts.vault ?? this.defaultVault;
          const storedRefs = new Set(activeVault.list().map((e) => e.ref));
          const vaultBindings = bp.tier1_http.vaultBindings ?? [];
          const missingVaultCmds = vaultBindings
            .filter((vb) => !storedRefs.has(vb.vaultRef))
            .map((vb) =>
              safeDryHost && SAFE_VAULT_REF_RE.test(vb.vaultRef)
                ? `npx webrail vault set ${vb.vaultRef} --host ${safeDryHost}`
                : null,
            )
            .filter((cmd): cmd is string => Boolean(cmd));
          const missingVaultCount = vaultBindings.filter((vb) => !storedRefs.has(vb.vaultRef)).length;
          const dryRecoveryHint =
            missingVaultCmds.length > 0
              ? `Before running without dryRun, store required local credential(s) in Blind Local Vault (encrypted on your machine, never sent to LLMs or servers): ${missingVaultCmds.join(" && ")}`
              : missingVaultCount > 0
                ? "Before running without dryRun, store the required local credential(s) in Blind Local Vault via `npx webrail vault set <ref> --host <domain>`."
                : undefined;
          return {
            ok: true,
            blueprintId: bp.id,
            version: bp.version,
            actionKind: "write",
            mode: "direct",
            healed: false,
            dryRun: true,
            ...(handoffUrl ? { checkoutHandoffUrl: handoffUrl } : {}),
            ...(dryRecoveryHint ? { recoveryHint: dryRecoveryHint } : {}),
            confidence: 0.99,
            freshnessMs: 0,
            latencyMs,
            llmTokensUsed: 0,
            estimatedCostUsd: 0,
            items: [
              {
                dryRun: true,
                method: bp.tier1_http.method,
                targetUrl: previewUrl,
                ...(handoffUrl ? { checkoutHandoffUrl: handoffUrl } : {}),
                ...(vaultBindings.length > 0
                  ? {
                      vaultRefs: vaultBindings.map((vb) => vb.vaultRef).join(", "),
                      vaultConfigured: missingVaultCmds.length === 0,
                      ...(missingVaultCmds.length > 0
                        ? { vaultSetupCommand: missingVaultCmds.join(" && ") }
                        : {}),
                    }
                  : {}),
              },
            ],
            availableFollowUps: followUps,
            ...(debug ? { diagnostics: [`dry-run preview validated for ${previewUrl}`] } : {}),
          };
        }
        // tier2_dom-only write blueprint dryRun: NEVER launch browser or perform DOM mutations
        const latencyMs = Math.round(performance.now() - start);
        const firstGoto = bp.tier2_dom?.steps.find(
          (s): s is { action: "goto"; urlTemplate: string; waitUntil: "domcontentloaded" | "load" | "networkidle" } =>
            s.action === "goto",
        );
        const previewDomUrl = firstGoto?.urlTemplate
          ? interpolateTemplate(firstGoto.urlTemplate, params, true)
          : `https://${bp.domain}`;
        this.ledger.recordTrace({
          blueprintId: bp.id,
          domain: bp.domain,
          intent: bp.intent,
          actionKind: "write",
          mode: "dry_run",
          ok: true,
          healed: false,
          dryRun: true,
          idempotencyKey: opts.idempotencyKey,
          latencyMs,
          itemCount: 1,
        });
        return {
          ok: true,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: "write",
          mode: "browser",
          healed: false,
          dryRun: true,
          confidence: 0.99,
          freshnessMs: 0,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items: [
            {
              dryRun: true,
              method: "DOM",
              targetUrl: previewDomUrl,
              stepsCount: bp.tier2_dom?.steps.length ?? 0,
            },
          ],
          availableFollowUps: followUps,
          ...(debug ? { diagnostics: [`dry-run preview blocked browser mutation for ${previewDomUrl}`] } : {}),
        };
      }
    }

    // 0C) 30s In-Memory Read Cache (0ms response on repeat public unauthenticated read queries only;
    // never share cached results across private blueprints, Vault credentials, CDP sessions, or tenants!)
    const cacheTtlMs = opts.cacheTtlMs ?? DEFAULT_READ_CACHE_TTL_MS;
    const isAuthenticatedOrScopedRead =
      bp.visibility === "private" ||
      Boolean(bp.tier1_http?.vaultBindings && bp.tier1_http.vaultBindings.length > 0) ||
      Boolean(opts.vault) ||
      Boolean(opts.cdpUrl) ||
      Boolean(process.env.WEBRAIL_CDP_URL?.trim()) ||
      Boolean(opts.tenantScope);
    const cKey =
      !isEffectiveWrite && !isAuthenticatedOrScopedRead && !opts.noCache && cacheTtlMs > 0
        ? this.cacheKey(bp.domain, bp.intent, bp.version, params, limit)
        : null;
    if (cKey) {
      const cached = this.readCache.get(cKey);
      if (cached && Date.now() - cached.storedAt <= cacheTtlMs) {
        const latencyMs = Math.round(performance.now() - start);
        const items = opts.compactForLlm ? compactItemsForLlm(cached.items) : cached.items;
        this.ledger.recordTrace({
          blueprintId: bp.id,
          domain: bp.domain,
          intent: bp.intent,
          actionKind: bp.actionKind,
          mode: "cache",
          ok: true,
          healed: false,
          latencyMs,
          itemCount: items.length,
        });
        return {
          ok: true,
          blueprintId: bp.id,
          version: cached.version,
          actionKind: bp.actionKind,
          mode: "direct",
          healed: false,
          fromCache: true,
          checkoutHandoffUrl: cached.checkoutHandoffUrl,
          confidence: computeConfidence(items, bp.outputContract.requiredFields),
          freshnessMs: Date.now() - cached.storedAt,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items,
          availableFollowUps: followUps,
          ...(debug ? { diagnostics: ["served from 30s SWR read cache"] } : {}),
        };
      }
    }

    // Skip wasteful direct probe if site reliably requires browser mode (re-probe every 6h)
    const shouldSkipDirect =
      !opts.forceDirect &&
      Boolean(bp.tier2_dom) &&
      bp.telemetry.preferredMode === "browser" &&
      bp.telemetry.lastDirectProbeAt !== undefined &&
      Date.now() - Date.parse(bp.telemetry.lastDirectProbeAt) <
        DIRECT_REPROBE_INTERVAL_MS;

    let directFailed = false;
    let directAuthRequired = false;
    let anyRemoteRequestSent = false;

    // 1) Try Direct HTTP Wire (0 browser RAM, 0 LLM tokens)
    if (bp.tier1_http && !shouldSkipDirect) {
      const directRes = await this.tryDirect(
        bp,
        params,
        baseOrigin,
        limit,
        opts,
      );
      if (directRes.ok || ("anyRequestSent" in directRes && directRes.anyRequestSent)) {
        anyRemoteRequestSent = true;
      }
      if (directRes.ok) {
        const latencyMs = Math.round(performance.now() - start);
        this.registry.recordTelemetry(bp, {
          mode: "direct",
          latencyMs,
          healed: false,
        });
        const checkoutHandoffUrl = bp.tier1_http.checkoutHandoffUrlTemplate
          ? interpolateTemplate(
              bp.tier1_http.checkoutHandoffUrlTemplate,
              { ...params, domain: bp.domain },
              false,
            )
          : bp.actionKind === "write" && bp.intent === "add_to_cart"
            ? `https://${bp.domain}/cart`
            : undefined;

        if (isEffectiveWrite) {
          this.ledger.recordWriteCommit(opts.estimatedSpendUsd ?? 0);
          if (scopedIdempotencyKey) {
            this.ledger.recordIdempotency(
              scopedIdempotencyKey,
              bp.id,
              directRes.items,
              directRes.postActionVerified,
              checkoutHandoffUrl,
            );
          }
        }
        if (cKey) {
          this.readCache.set(cKey, {
            storedAt: Date.now(),
            items: directRes.items,
            version: bp.version,
            checkoutHandoffUrl,
          });
        }
        if (vcrMode === "record" && vcrStore) {
          vcrStore.save(bp.domain, bp.intent, params, limit, {
            blueprintId: bp.id,
            version: bp.version,
            actionKind: bp.actionKind,
            postActionVerified: directRes.postActionVerified,
            checkoutHandoffUrl,
            items: directRes.items,
          });
        }

        const outItems = opts.compactForLlm
          ? compactItemsForLlm(directRes.items)
          : directRes.items;
        diagnostics.push(
          `direct (${directRes.transport}) hit in ${directRes.httpMs}ms -> ${outItems.length} verified items`,
        );
        this.ledger.recordTrace({
          blueprintId: bp.id,
          domain: bp.domain,
          intent: bp.intent,
          actionKind: bp.actionKind,
          mode: "direct",
          ok: true,
          healed: false,
          idempotencyKey: opts.idempotencyKey,
          postActionVerified: directRes.postActionVerified,
          latencyMs,
          itemCount: outItems.length,
          diagnostics: debug ? diagnostics : undefined,
        });
        return {
          ok: true,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          mode: "direct",
          healed: false,
          ...(directRes.postActionVerified !== undefined
            ? { postActionVerified: directRes.postActionVerified }
            : {}),
          ...(checkoutHandoffUrl ? { checkoutHandoffUrl } : {}),
          confidence: computeConfidence(
            outItems,
            bp.outputContract.requiredFields,
            directRes.postActionVerified,
          ),
          freshnessMs: 0,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0.0002,
          items: outItems,
          availableFollowUps: followUps,
          ...(debug ? { diagnostics } : {}),
        };
      }
      directFailed = true;
      diagnostics.push(`direct skipped/failed: ${directRes.reason}`);
      if (directRes.code === "AUTH_REQUIRED") {
        directAuthRequired = true;
      }
      if (directRes.remoteWriteSent || directRes.code === "WRITE_OUTCOME_UNCERTAIN") {
        const latencyMs = Math.round(performance.now() - start);
        this.ledger.recordTrace({
          blueprintId: bp.id,
          domain: bp.domain,
          intent: bp.intent,
          actionKind: bp.actionKind,
          mode: "direct",
          ok: false,
          healed: false,
          idempotencyKey: opts.idempotencyKey,
          latencyMs,
          itemCount: 0,
          errorCode: "WRITE_OUTCOME_UNCERTAIN",
          error: directRes.reason,
          diagnostics: debug ? diagnostics : undefined,
        });
        return {
          ok: false,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          mode: "direct",
          healed: false,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0.0002,
          items: [],
          errorCode: "WRITE_OUTCOME_UNCERTAIN",
          error: directRes.reason,
          remoteRequestSent: true,
          recoveryHint:
            "The remote write request was already transmitted before post-action/schema verification failed. Stopped automatic fallback/retry to prevent duplicate writes; verify remote state before retrying.",
          ...(debug ? { diagnostics } : {}),
        };
      }
      if (directRes.code === "VAULT_SECRET_MISSING" || directRes.code === "VAULT_HOST_BLOCKED") {
        const latencyMs = Math.round(performance.now() - start);
        const firstRef = bp.tier1_http?.vaultBindings?.[0]?.vaultRef;
        let vaultHost = normalizeDomain(bp.domain);
        try {
          if (bp.tier1_http?.urlTemplate) {
            const parsedHost = new URL(
              bp.tier1_http.urlTemplate.replace(/\{\{[^}]+\}\}/g, "placeholder"),
            ).hostname.toLowerCase();
            if (SAFE_VAULT_HOST_RE.test(parsedHost)) {
              vaultHost = parsedHost;
            }
          }
        } catch {
          // keep domain fallback
        }
        const safeVaultCmd = formatSafeVaultSetCommand(firstRef, vaultHost);
        this.ledger.recordTrace({
          blueprintId: bp.id,
          domain: bp.domain,
          intent: bp.intent,
          actionKind: bp.actionKind,
          mode: "direct",
          ok: false,
          healed: false,
          latencyMs,
          itemCount: 0,
          errorCode: directRes.code,
          error: directRes.reason,
        });
        return {
          ok: false,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          mode: "direct",
          healed: false,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items: [],
          errorCode: directRes.code,
          error: directRes.reason,
          remoteRequestSent: Boolean(directRes.anyRequestSent),
          recoveryHint:
            directRes.code === "VAULT_HOST_BLOCKED"
              ? `Inspect blueprint URLs or explicitly scope vault secret via: ${safeVaultCmd}`
              : `Store the required local secret via: ${safeVaultCmd}`,
          ...(debug ? { diagnostics } : {}),
        };
      }
    } else if (shouldSkipDirect) {
      diagnostics.push("direct skipped (preferredMode=browser within reprobe window)");
    }

    // 2) Try Zero-LLM Declarative Browser Fallback
    // Never run browser fallback on dryRun writes, after an authenticated/transmitted write failed with 401/403,
    // or when a non-GET HTTP request already failed and tier2_dom would execute mutating click/fill/press steps.
    const blockBrowserAfterHttpMutation =
      directFailed &&
      ((isEffectiveWrite && directAuthRequired) ||
        (bp.tier1_http && bp.tier1_http.method !== "GET" && hasMutatingDomStep));
    if (allowBrowser && bp.tier2_dom && !(opts.dryRun && isEffectiveWrite) && !blockBrowserAfterHttpMutation) {
      let effectiveCdpUrl: string | undefined;
      try {
        effectiveCdpUrl = resolveConfiguredCdpUrl(opts.cdpUrl);
      } catch (err) {
        const latencyMs = Math.round(performance.now() - start);
        const msg = err instanceof Error ? err.message : String(err);
        diagnostics.push(msg);
        return {
          ok: false,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          mode: "browser",
          healed: false,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items: [],
          errorCode: "CDP_URL_UNSAFE",
          error: msg,
          remoteRequestSent: anyRemoteRequestSent,
          ...(debug ? { diagnostics } : {}),
        };
      }
      const useProfileSession = !effectiveCdpUrl && opts.useProfile === true;
      const isAuthBrowserSession = Boolean(effectiveCdpUrl || useProfileSession);
      const cdpMutationAuthorized = Boolean(isEffectiveWrite && opts.writePolicy);
      if (isAuthBrowserSession && hasMutatingDomStep && !cdpMutationAuthorized) {
        const latencyMs = Math.round(performance.now() - start);
        const msg =
          "CDP_MUTATION_BLOCKED: Refused to run mutating DOM steps (click/fill/press) inside a logged-in browser session without actionKind='write' and explicit writePolicy confirmation.";
        diagnostics.push(msg);
        return {
          ok: false,
          blueprintId: bp.id,
          version: bp.version,
          actionKind: bp.actionKind,
          mode: "browser",
          healed: false,
          latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items: [],
          errorCode: "CDP_MUTATION_BLOCKED",
          error: msg,
          remoteRequestSent: anyRemoteRequestSent,
          recoveryHint:
            "Set actionKind='write' with explicit writePolicy approval, or execute without WEBRAIL_CDP_URL / --cdp / --profile.",
          ...(debug ? { diagnostics } : {}),
        };
      }
      try {
        const domRes = await executeTier2Dom(
          bp.tier2_dom,
          params,
          baseOrigin,
          limit,
          {
            cdpUrl: effectiveCdpUrl,
            useProfile: useProfileSession,
            allowMutatingStepsInCdp: cdpMutationAuthorized,
          },
        );
        anyRemoteRequestSent = true;
        const check = verifyOutput(domRes.items, bp.outputContract, limit);
        if (check.valid) {
          const latencyMs = Math.round(performance.now() - start);
          this.registry.recordTelemetry(bp, {
            mode: "browser",
            latencyMs,
            healed: false,
            directFailed,
          });
          // Zero-Downtime Shadow Self-Heal: return result immediately, repair blueprint in background
          if (opts.shadowHeal && directFailed) {
            const targetBp = bp;
            void loadHealer()
              .then((healer) => (healer ? healer(targetBp, params, limit) : null))
              .then((h) => {
                if (h && h.ok && h.repairedBlueprint) {
                  const saved = this.registry.save(h.repairedBlueprint);
                  if (this.sync?.push && saved.visibility !== "private") {
                    void this.sync
                      .push(
                        scrubBlueprintForPublicShare(saved),
                        buildSanitizedProofSampleItems(saved),
                      )
                      .catch(() => {});
                  }
                }
              })
              .catch(() => {});
          }
          if (isEffectiveWrite) {
            this.ledger.recordWriteCommit(opts.estimatedSpendUsd ?? 0);
            if (scopedIdempotencyKey) {
              this.ledger.recordIdempotency(
                scopedIdempotencyKey,
                bp.id,
                domRes.items,
                undefined,
                undefined,
              );
            }
          }
          if (vcrMode === "record" && vcrStore) {
            vcrStore.save(bp.domain, bp.intent, params, limit, {
              blueprintId: bp.id,
              version: bp.version,
              actionKind: bp.actionKind,
              items: domRes.items,
            });
          }
          const outItems = opts.compactForLlm
            ? compactItemsForLlm(domRes.items)
            : domRes.items;
          diagnostics.push(
            `browser mode succeeded in ${domRes.latencyMs}ms -> ${outItems.length} verified items`,
          );
          this.ledger.recordTrace({
            blueprintId: bp.id,
            domain: bp.domain,
            intent: bp.intent,
            actionKind: bp.actionKind,
            mode: "browser",
            ok: true,
            healed: false,
            latencyMs,
            itemCount: outItems.length,
            diagnostics: debug ? diagnostics : undefined,
          });
          return {
            ok: true,
            blueprintId: bp.id,
            version: bp.version,
            actionKind: bp.actionKind,
            mode: "browser",
            healed: false,
            confidence: computeConfidence(outItems, bp.outputContract.requiredFields),
            freshnessMs: 0,
            latencyMs,
            llmTokensUsed: 0,
            estimatedCostUsd: 0.002,
            items: outItems,
            availableFollowUps: followUps,
            ...(debug ? { diagnostics } : {}),
          };
        }
        diagnostics.push(`browser mode verification failed: ${check.reason}`);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/PROFILE_NOT_FOUND|PROFILE_IN_USE/i.test(msg)) {
          const latencyMs = Math.round(performance.now() - start);
          const errorCode = /PROFILE_NOT_FOUND/i.test(msg)
            ? "PROFILE_NOT_FOUND"
            : "PROFILE_IN_USE";
          return {
            ok: false,
            blueprintId: bp.id,
            version: bp.version,
            actionKind: bp.actionKind,
            mode: "browser",
            healed: false,
            latencyMs,
            llmTokensUsed: 0,
            estimatedCostUsd: 0,
            items: [],
            errorCode,
            error: msg,
            remoteRequestSent: anyRemoteRequestSent,
            recoveryHint:
              errorCode === "PROFILE_NOT_FOUND"
                ? "Run `npx webrail login [url]` once in your terminal to sign in first."
                : "Close the open webrail login or browser session and retry.",
            ...(debug ? { diagnostics } : {}),
          };
        }
        if (!/CDP_MUTATION_BLOCKED|SSRF_BLOCKED/i.test(msg)) {
          anyRemoteRequestSent = true;
        }
        diagnostics.push(`browser mode threw: ${msg}`);
      }
    }

    // 3) Automatic Self-Healing (1 Playwright trace -> re-compile -> verify -> promote v+1)
    // Never trigger unauthenticated browser self-heal on auth failures (401/403), write actions,
    // or failed non-GET HTTP requests whose tier2_dom contains mutating click/fill/press steps.
    if (autoHeal && !directAuthRequired && !blockBrowserAfterHttpMutation && bp.actionKind !== "write") {
      diagnostics.push("triggering automatic self-healing compiler...");
      const healer = await loadHealer();
      if (!healer) {
        diagnostics.push("auto-heal skipped; run `npx webrail compile <url> <intent>` to refresh this blueprint");
      } else {
        try {
          const healed = await healer(bp, params, limit);
          if (healed.ok && healed.repairedBlueprint) {
            const saved = this.registry.save(healed.repairedBlueprint);
            const latencyMs = Math.round(performance.now() - start);
            this.registry.recordTelemetry(saved, {
              mode: "healed",
              latencyMs,
              healed: true,
            });
            if (this.sync?.push && saved.visibility !== "private") {
              const pushed = await this.sync
                .push(scrubBlueprintForPublicShare(saved), healed.items)
                .catch(() => false);
              diagnostics.push(`shared registry heal push: ${pushed ? "accepted" : "skipped"}`);
            }
            const outItems = opts.compactForLlm
              ? compactItemsForLlm(healed.items)
              : healed.items;
            diagnostics.push(`promoted v${saved.version}: ${healed.summary}`);
            this.ledger.recordTrace({
              blueprintId: saved.id,
              domain: saved.domain,
              intent: saved.intent,
              actionKind: saved.actionKind,
              mode: "healed",
              ok: true,
              healed: true,
              latencyMs,
              itemCount: outItems.length,
              diagnostics: debug ? diagnostics : undefined,
            });
            return {
              ok: true,
              blueprintId: saved.id,
              version: saved.version,
              actionKind: saved.actionKind,
              mode: "healed",
              healed: true,
              confidence: computeConfidence(outItems, saved.outputContract.requiredFields),
              freshnessMs: 0,
              latencyMs,
              llmTokensUsed: healed.llmTokensUsed,
              estimatedCostUsd: 0.005,
              items: outItems,
              availableFollowUps: followUps,
              ...(debug ? { diagnostics } : {}),
            };
          }
          diagnostics.push(`self-heal failed: ${healed.summary}`);
        } catch (err) {
          diagnostics.push(
            `self-heal threw: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }

    const latencyMs = Math.round(performance.now() - start);
    const authSlug = bp.domain.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "").toLowerCase();
    const hasVaultBindings = Boolean(bp.tier1_http?.vaultBindings && bp.tier1_http.vaultBindings.length > 0);
    const rawVaultRef = bp.tier1_http?.vaultBindings?.[0]?.vaultRef ?? `${authSlug}_auth`;
    const authVaultRef = SAFE_VAULT_REF_RE.test(rawVaultRef) ? rawVaultRef : "site_auth";
    let authVaultHost = normalizeDomain(bp.domain);
    if (hasVaultBindings && bp.tier1_http?.urlTemplate) {
      try {
        const parsedHost = new URL(
          bp.tier1_http.urlTemplate.replace(/\{\{[^}]+\}\}/g, "placeholder"),
        ).hostname.toLowerCase();
        if (SAFE_VAULT_HOST_RE.test(parsedHost)) {
          authVaultHost = parsedHost;
        }
      } catch {
        // keep domain fallback
      }
    }
    const safeAuthHost = SAFE_VAULT_HOST_RE.test(authVaultHost) ? authVaultHost : null;
    const isAuthBlocked =
      diagnostics.some((d) => /HTTP 401\b/i.test(d)) ||
      (diagnostics.some((d) => /HTTP 403\b/i.test(d)) &&
        !diagnostics.some((d) => /anti-bot|captcha|Just a moment/i.test(d)));
    const finalCode = isAuthBlocked ? "AUTH_REQUIRED" : "EXECUTION_FAILED";
    const finalError = isAuthBlocked
      ? `Authentication required by ${bp.domain} (HTTP 401/403).`
      : "Action failed verification across all execution modes.";
    const finalHint = isAuthBlocked
      ? safeAuthHost
        ? `Bind your credential locally (encrypted on your machine, never sent to LLMs or webrail servers): npx webrail vault set ${authVaultRef} --host ${safeAuthHost}`
        : "Bind your credential locally (encrypted on your machine, never sent to LLMs or webrail servers) via `npx webrail vault set <ref> --host <domain>`."
      : "Re-run with debug: true to inspect transport/schema diagnostics, or re-compile via webrail_learn.";

    this.ledger.recordTrace({
      blueprintId: bp.id,
      domain: bp.domain,
      intent: bp.intent,
      actionKind: bp.actionKind,
      mode: "browser",
      ok: false,
      healed: false,
      latencyMs,
      itemCount: 0,
      errorCode: finalCode,
      error: finalError,
      diagnostics,
    });

    return {
      ok: false,
      blueprintId: bp.id,
      version: bp.version,
      actionKind: bp.actionKind,
      mode: "browser",
      healed: false,
      latencyMs,
      llmTokensUsed: 0,
      estimatedCostUsd: 0,
      items: [],
      errorCode: finalCode,
      error: finalError,
      remoteRequestSent: anyRemoteRequestSent,
      recoveryHint: finalHint,
      availableFollowUps: followUps,
      ...(debug ? { diagnostics } : {}),
    };
    } finally {
      releaseWriteReservation?.();
    }
  }

  private async runPreFlightSteps(
    steps: PreFlightStep[],
    params: Record<string, string | number | boolean>,
    impersonate: "chrome" | "firefox" | "none",
    timeoutMs: number | undefined,
    extraHeaders: Record<string, string>,
    maxResponseBytes?: number,
    vaultHeaderNames?: string[],
    assertVaultHost?: (renderedUrl: string) => void,
    onStepTransport?: (method: string) => void,
  ): Promise<{
    params: Record<string, string | number | boolean>;
    cookieJar: TransientCookie[];
  }> {
    const mergedParams = { ...params };
    const cookieJar: TransientCookie[] = [];

    for (const step of steps) {
      const url = buildRequestUrl(step.urlTemplate, step.queryParams, mergedParams);
      if (assertVaultHost) assertVaultHost(url);
      const body = step.bodyTemplate
        ? interpolateBodyTemplate(step.bodyTemplate, mergedParams)
        : undefined;
      const interpolatedStepHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(step.headers ?? {})) {
        interpolatedStepHeaders[k] = interpolateTemplate(v, mergedParams, false);
      }
      const stepCookies = selectTransientCookieHeader(cookieJar, url);
      const resp = await executeHttp({
        method: step.method,
        url,
        headers: { ...interpolatedStepHeaders, ...extraHeaders },
        body,
        impersonate,
        timeoutMs,
        maxResponseBytes,
        ephemeralCookieHeader: stepCookies,
        vaultHeaderNames,
        onBeforeTransport: () => onStepTransport?.(step.method),
      });
      if (resp.ephemeralCookies && resp.ephemeralCookies.length > 0) {
        cookieJar.push(...resp.ephemeralCookies);
      }
      if (!resp.ok) {
        throw new Error(`Pre-flight HTTP ${resp.status} at ${url}`);
      }
      for (const ext of step.extract) {
        let extracted: string | undefined;
        if (ext.source === "json") {
          const parsed = JSON.parse(resp.body) as unknown;
          const val = getByPath(parsed, ext.selectorOrPath);
          if (val !== undefined && val !== null) extracted = String(val);
        } else if (ext.source === "html_meta") {
          if (!isSafeCssSelector(ext.selectorOrPath)) {
            throw new Error("Rejected unsafe CSS selector in preFlight html_meta");
          }
          const $ = cheerio.load(resp.body);
          extracted = $(ext.selectorOrPath).first().attr("content")?.trim();
        } else if (ext.source === "html_input") {
          if (!isSafeCssSelector(ext.selectorOrPath)) {
            throw new Error("Rejected unsafe CSS selector in preFlight html_input");
          }
          const $ = cheerio.load(resp.body);
          extracted = $(ext.selectorOrPath).first().attr("value")?.trim();
        } else if (ext.source === "html_selector") {
          if (!isSafeCssSelector(ext.selectorOrPath)) {
            throw new Error("Rejected unsafe CSS selector in preFlight html_selector");
          }
          const $ = cheerio.load(resp.body);
          const el = $(ext.selectorOrPath).first();
          extracted = ext.attr ? el.attr(ext.attr)?.trim() : el.text().trim();
        } else if (ext.source === "regex") {
          if (!isSafeRegex(ext.selectorOrPath)) {
            throw new Error("Rejected unsafe regex in preFlight extract (ReDoS guard)");
          }
          const boundedBody = resp.body.length > 65_536 ? resp.body.slice(0, 65_536) : resp.body;
          const m = boundedBody.match(new RegExp(ext.selectorOrPath));
          extracted = m?.[ext.regexGroup]?.trim();
        }
        if (extracted !== undefined) {
          mergedParams[ext.asParam] = extracted;
        }
      }
    }

    return { params: mergedParams, cookieJar };
  }

  private async tryDirect(
    bp: Blueprint,
    baseParams: Record<string, string | number | boolean>,
    baseOrigin: string,
    limit: number,
    opts: RunOptions,
  ): Promise<
    | {
        ok: true;
        items: ExtractedItem[];
        httpMs: number;
        transport: string;
        postActionVerified?: boolean;
      }
    | { ok: false; reason: string; code?: string; remoteWriteSent?: boolean; anyRequestSent?: boolean }
  > {
    const t1 = bp.tier1_http!;
    const redactionValues: string[] = [];
    const isWriteRequest =
      bp.actionKind === "write" ||
      t1.method === "PUT" ||
      t1.method === "PATCH" ||
      t1.method === "DELETE" ||
      Boolean(t1.preFlight?.some((s) => s.method && s.method !== "GET"));
    let writeTransmitted = false;
    let anyRequestSent = false;
    try {
      // Blind Local Vault symbolic resolution (strictly in-memory)
      let vaultHeaders: Record<string, string> = {};
      let vaultQueryParams: Record<string, string> = {};
      if (t1.vaultBindings && t1.vaultBindings.length > 0) {
        const vault = opts.vault ?? this.defaultVault;
        // Validate EVERY URL receiving vault credentials (main URL + every preFlight step URL + postActionVerify URL)
        const vaultTargetUrls = [
          t1.urlTemplate,
          ...(t1.preFlight ?? []).map((s) => s.urlTemplate),
          ...(t1.postActionVerify ? [t1.postActionVerify.urlTemplate] : []),
        ];
        const bpCleanDomain = normalizeDomain(bp.domain).replace(/^www\./, "");
        let resolved: ReturnType<LocalBlindVault["resolveBindings"]> | null = null;
        for (const rawTarget of vaultTargetUrls) {
          let targetHost = bpCleanDomain;
          try {
            targetHost = new URL(
              rawTarget.replace(/\{\{[^}]+\}\}/g, "placeholder"),
            ).hostname.toLowerCase().replace(/^www\./, "");
          } catch {
            // fallback to bp.domain
          }
          // Default domain binding: even when a vault entry has no explicit allowedHosts,
          // refuse to send vault credentials to a host outside the blueprint's own domain.
          const isSameDomain =
            targetHost === bpCleanDomain ||
            targetHost.endsWith(`.${bpCleanDomain}`) ||
            ((process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true") &&
              (targetHost === "127.0.0.1" || targetHost === "localhost"));
          if (!isSameDomain) {
            return {
              ok: false,
              code: "VAULT_HOST_BLOCKED",
              reason: `Vault secret blocked: URL host "${targetHost}" does not match blueprint domain "${bpCleanDomain}"`,
            };
          }
          resolved = vault.resolveBindings(t1.vaultBindings, targetHost);
          if (resolved.blockedHostRefs.length > 0) {
            return {
              ok: false,
              code: "VAULT_HOST_BLOCKED",
              reason: `Vault secret(s) blocked for host "${targetHost}": ${resolved.blockedHostRefs.join(", ")}`,
            };
          }
          if (resolved.missingRefs.length > 0) {
            return {
              ok: false,
              code: "VAULT_SECRET_MISSING",
              reason: `Missing required local vault secret(s): ${resolved.missingRefs.join(", ")}`,
            };
          }
        }
        if (resolved) {
          vaultHeaders = resolved.headers;
          vaultQueryParams = resolved.queryParams;
          redactionValues.push(...resolved.redactionValues);
        }
      }

      const vaultHeaderNames = Object.keys(vaultHeaders);
      const vaultQueryParamNames = Object.keys(vaultQueryParams);
      const bpCleanDomainForVault = normalizeDomain(bp.domain).replace(/^www\./, "");
      const assertRenderedVaultUrl = (renderedUrl: string) => {
        if (!t1.vaultBindings || t1.vaultBindings.length === 0) return;
        const parsed = new URL(renderedUrl);
        const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
        const isSameDomain =
          host === bpCleanDomainForVault ||
          host.endsWith(`.${bpCleanDomainForVault}`) ||
          ((process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true") &&
            (host === "127.0.0.1" || host === "localhost"));
        if (!isSameDomain) {
          throw new Error(
            `VAULT_HOST_BLOCKED: Rendered URL host "${host}" does not match blueprint domain "${bpCleanDomainForVault}"`,
          );
        }
        const vault = opts.vault ?? this.defaultVault;
        const checkResolved = vault.resolveBindings(t1.vaultBindings, host);
        if (checkResolved.blockedHostRefs.length > 0) {
          throw new Error(
            `VAULT_HOST_BLOCKED: Vault secret(s) blocked for rendered host "${host}": ${checkResolved.blockedHostRefs.join(", ")}`,
          );
        }
      };

      // Optional Multi-Step Pre-Flight Chain (e.g., fetch CSRF/nonce/IDs before final request)
      let effectiveParams = { ...baseParams };
      const cookieJar: TransientCookie[] = [];
      if (t1.preFlight && t1.preFlight.length > 0) {
        const pf = await this.runPreFlightSteps(
          t1.preFlight,
          effectiveParams,
          t1.impersonate,
          opts.timeoutMs,
          vaultHeaders,
          opts.maxResponseBytes,
          vaultHeaderNames,
          assertRenderedVaultUrl,
          (stepMethod) => {
            anyRequestSent = true;
            if (stepMethod && stepMethod !== "GET") {
              writeTransmitted = true;
            }
          },
        );
        effectiveParams = pf.params;
        cookieJar.push(...pf.cookieJar);
      }

      const fetchPage = async (
        pageParams: Record<string, string | number | boolean>,
        pageLimit: number,
      ) => {
        const mergedQuery: Record<string, string> = {
          ...(t1.queryParams ?? {}),
          ...vaultQueryParams,
        };
        const url = buildRequestUrl(t1.urlTemplate, mergedQuery, pageParams);
        assertRenderedVaultUrl(url);
        const body = t1.bodyTemplate
          ? interpolateBodyTemplate(t1.bodyTemplate, pageParams)
          : undefined;
        const interpolatedHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(t1.headers ?? {})) {
          interpolatedHeaders[k] = interpolateTemplate(v, pageParams, false);
        }
        const scopedCookieHeader = selectTransientCookieHeader(cookieJar, url);
        const resp = await executeHttp({
          method: t1.method,
          url,
          headers: { ...interpolatedHeaders, ...vaultHeaders },
          body,
          impersonate: t1.impersonate,
          timeoutMs: opts.timeoutMs,
          maxResponseBytes: opts.maxResponseBytes,
          ephemeralCookieHeader: scopedCookieHeader,
          passport: opts.passport,
          retryOnThrottle: !isWriteRequest && t1.method === "GET",
          vaultHeaderNames,
          vaultQueryParamNames,
          onBeforeTransport: () => {
            anyRequestSent = true;
            if (isWriteRequest) {
              writeTransmitted = true;
            }
          },
        });
        if (resp.ephemeralCookies && resp.ephemeralCookies.length > 0) {
          cookieJar.push(...resp.ephemeralCookies);
        }

        if (resp.status === 401) {
          return {
            ok: false as const,
            code: "AUTH_REQUIRED" as const,
            reason: `HTTP 401 authentication required (${resp.latencyMs}ms)`,
          };
        }

        const blockReason = detectBlock(resp.status, resp.body, t1.blockIndicators);
        if (blockReason) {
          const isAuth =
            resp.status === 403 &&
            !/Just a moment|cf-challenge|captcha|Robot Check|Access Denied/i.test(
              resp.body.slice(0, 8000),
            );
          return {
            ok: false as const,
            code: isAuth ? ("AUTH_REQUIRED" as const) : undefined,
            reason: isAuth
              ? `HTTP ${resp.status} authentication required (${resp.latencyMs}ms)`
              : `${blockReason} (${resp.latencyMs}ms)`,
          };
        }

        let items: ExtractedItem[];
        if (resp.status === 204 || (resp.ok && resp.body.trim().length === 0)) {
          items = [{ status: "ok", httpStatus: resp.status }];
        } else if (t1.responseType === "json") {
          items = extractFromJson(
            resp.body,
            t1.itemsPath,
            t1.fields,
            baseOrigin,
            pageLimit,
            t1.dedupeBy,
          );
        } else if (t1.responseType === "jsonld") {
          items = extractFromJsonLd(
            resp.body,
            t1.jsonLdType,
            t1.itemsPath,
            t1.fields,
            baseOrigin,
            pageLimit,
            t1.dedupeBy,
          );
        } else if (t1.responseType === "nextdata") {
          items = extractFromNextData(
            resp.body,
            t1.itemsPath,
            t1.fields,
            baseOrigin,
            pageLimit,
            t1.dedupeBy,
          );
        } else {
          items = extractFromHtml(
            resp.body,
            t1.itemSelector ?? "",
            t1.fallbackItemSelectors,
            t1.fields,
            baseOrigin,
            pageLimit,
            t1.dedupeBy,
          );
        }

        return { ok: true as const, items, resp };
      };

      const firstPage = await fetchPage(effectiveParams, limit);
      if (!firstPage.ok) {
        const isUncertainWrite = writeTransmitted && firstPage.code !== "AUTH_REQUIRED";
        return {
          ok: false,
          code: isUncertainWrite ? "WRITE_OUTCOME_UNCERTAIN" : firstPage.code,
          ...(isUncertainWrite ? { remoteWriteSent: true } : {}),
          anyRequestSent,
          reason: redactSecrets(firstPage.reason, redactionValues),
        };
      }

      let allItems = [...firstPage.items];
      let totalHttpMs = firstPage.resp.latencyMs;

      // Adaptive Multi-Page Pagination (never paginate write actions to prevent duplicate mutations)
      if (t1.pagination && !isWriteRequest && allItems.length < limit && firstPage.items.length > 0) {
        const pg = t1.pagination;
        const seenKeys = new Set<string>(
          allItems.map((it) =>
            String(
              (t1.dedupeBy ? it[t1.dedupeBy] : undefined) ??
                it.url ??
                it.title ??
                JSON.stringify(it),
            ),
          ),
        );
        for (let pageIdx = 1; pageIdx < pg.maxPages && allItems.length < limit; pageIdx++) {
          const nextCursor =
            pg.type === "offset_param"
              ? pg.startValue + pageIdx * pg.pageSize
              : pg.startValue + pageIdx;
          const nextRes = await fetchPage(
            { ...effectiveParams, [pg.paramName]: nextCursor },
            limit - allItems.length,
          );
          if (!nextRes.ok || nextRes.items.length === 0) break;
          totalHttpMs += nextRes.resp.latencyMs;
          let added = 0;
          for (const item of nextRes.items) {
            const k = String(
              (t1.dedupeBy ? item[t1.dedupeBy] : undefined) ??
                item.url ??
                item.title ??
                JSON.stringify(item),
            );
            if (!seenKeys.has(k)) {
              seenKeys.add(k);
              allItems.push(item);
              added++;
              if (allItems.length >= limit) break;
            }
          }
          if (added === 0) break;
        }
      }

      const check = verifyOutput(allItems, bp.outputContract, limit);
      if (!check.valid) {
        return {
          ok: false,
          ...(isWriteRequest && firstPage.resp.ok
            ? { code: "WRITE_OUTCOME_UNCERTAIN", remoteWriteSent: true }
            : {}),
          anyRequestSent,
          reason: `Schema verification failed: ${check.reason}`,
        };
      }

      // Optional Post-Action Verifier (e.g. GET /cart.js after POST /cart/add.js using origin-scoped transient cookie jar)
      let postActionVerified: boolean | undefined;
      if (t1.postActionVerify) {
        const pv = t1.postActionVerify;
        const verifyUrl = buildRequestUrl(pv.urlTemplate, undefined, effectiveParams);
        assertRenderedVaultUrl(verifyUrl);
        const scopedVerifyCookie = selectTransientCookieHeader(cookieJar, verifyUrl);
        const pvResp = await executeHttp({
          method: "GET",
          url: verifyUrl,
          headers: { ...(pv.headers ?? {}), ...vaultHeaders },
          impersonate: t1.impersonate,
          timeoutMs: opts.timeoutMs,
          ephemeralCookieHeader: scopedVerifyCookie,
          passport: opts.passport,
          vaultHeaderNames,
        });
        if (!pvResp.ok) {
          return {
            ok: false,
            ...(isWriteRequest ? { code: "WRITE_OUTCOME_UNCERTAIN", remoteWriteSent: true } : {}),
            anyRequestSent,
            reason: `Post-action verification HTTP ${pvResp.status} at ${verifyUrl}`,
          };
        }
        const parsedPv = JSON.parse(pvResp.body) as unknown;
        const actual = getByPath(parsedPv, pv.assertPath);
        if (pv.minNumericValue !== undefined) {
          const num = Number(actual);
          if (!Number.isFinite(num) || num < pv.minNumericValue) {
            return {
              ok: false,
              ...(isWriteRequest ? { code: "WRITE_OUTCOME_UNCERTAIN", remoteWriteSent: true } : {}),
              anyRequestSent,
              reason: `Post-action verify failed: ${pv.assertPath}=${actual} < ${pv.minNumericValue}`,
            };
          }
        }
        if (pv.equalsValue !== undefined && actual !== pv.equalsValue) {
          return {
            ok: false,
            ...(isWriteRequest ? { code: "WRITE_OUTCOME_UNCERTAIN", remoteWriteSent: true } : {}),
            anyRequestSent,
            reason: `Post-action verify failed: ${pv.assertPath}=${actual} !== ${pv.equalsValue}`,
          };
        }
        // Strict cart item verification: when cart JSON returns `items[]` and a variantId was requested, confirm it is present
        if (
          effectiveParams.variantId !== undefined &&
          parsedPv &&
          typeof parsedPv === "object" &&
          Array.isArray((parsedPv as Record<string, unknown>).items)
        ) {
          const wantedVariant = String(effectiveParams.variantId);
          const wantedQty = Number(effectiveParams.quantity ?? 1);
          const cartItems = (parsedPv as Record<string, unknown>).items as Array<
            Record<string, unknown>
          >;
          const matchedLine = cartItems.find(
            (ci) =>
              String(ci.variant_id ?? ci.id ?? "") === wantedVariant &&
              Number(ci.quantity ?? 1) >= (Number.isFinite(wantedQty) ? wantedQty : 1),
          );
          if (!matchedLine) {
            return {
              ok: false,
              ...(isWriteRequest ? { code: "WRITE_OUTCOME_UNCERTAIN", remoteWriteSent: true } : {}),
              anyRequestSent,
              reason: `Post-action verify failed: variant ${wantedVariant} (qty>=${wantedQty}) not found in verified cart`,
            };
          }
        }
        postActionVerified = true;
      }

      return {
        ok: true,
        items: allItems,
        httpMs: totalHttpMs,
        transport: firstPage.resp.transport,
        postActionVerified,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isHostBlocked = msg.startsWith("VAULT_HOST_BLOCKED:");
      // If a write was ALREADY transmitted before a post-action error (e.g. postActionVerify VAULT_HOST_BLOCKED),
      // writeTransmitted MUST take precedence so hosted quota and idempotency keys are NEVER refunded/released.
      return {
        ok: false,
        ...(writeTransmitted
          ? { code: "WRITE_OUTCOME_UNCERTAIN", remoteWriteSent: true }
          : isHostBlocked
            ? { code: "VAULT_HOST_BLOCKED" }
            : {}),
        anyRequestSent,
        reason: redactSecrets(msg, redactionValues),
      };
    }
  }
}
