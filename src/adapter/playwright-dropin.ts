import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Page, Response as PwResponse } from "playwright";
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { createRemoteSyncHooks } from "../registry/remote-client.js";
import { WebRailRunner, type RunOptions, type RunResult } from "../engine/runner.js";
import { ActSessionManager } from "../engine/act-session.js";
import { captureCompactAxTree, type CompactAxSnapshot } from "../engine/cdp-fallback.js";
import type { LearnOptions, LearnResult } from "../compiler/learn-types.js";
import {
  isOfflineEnv,
  isShareDisabledEnv,
  resolveDefaultBlueprintsDir,
  resolveRuntimeConnection,
} from "../config/user-config.js";

export { resolveDefaultBlueprintsDir };

async function loadLearner(): Promise<((opts: LearnOptions) => Promise<LearnResult>) | null> {
  try {
    const spec = "../compiler/learner.js";
    const mod = (await import(spec)) as { learnFromUrl?: (opts: LearnOptions) => Promise<LearnResult> };
    return mod.learnFromUrl ?? null;
  } catch {
    return null;
  }
}
import { createShopifySearchBlueprint } from "../compiler/shopify-template.js";
import { discoverTier15Http } from "../compiler/tier15-discovery.js";
import { alignSemanticFields } from "../compiler/diff-infer.js";
import {
  classifyRecordedVisibility,
  hasSessionAuthCookie,
  hasSessionSetCookie,
  recordInteractiveSession,
  scrubBlueprintForPublicShare,
} from "../compiler/recorder.js";
import {
  inferHtmlBlueprintFromPages,
  type RecordedHtmlPage,
} from "../compiler/html-infer.js";
import {
  buildSanitizedProofSampleItems,
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  type Blueprint,
} from "../schema/blueprint.js";
import type { ParamsMap } from "../engine/extractor.js";
import { createCanonicalNamespaces } from "../canonical/interfaces.js";
import { LocalBlindVault } from "../vault/local-vault.js";
import type { SavingsSummary } from "../engine/write-guard.js";

export interface WebRailConfig {
  registryDir?: string;
  registryUrl?: string;
  apiKey?: string;
  autoLearnOnMiss?: boolean;
  /** Enable passive background observation on accelerate(page) so 2nd run hits 0.3s direct mode. */
  passiveAutoCompile?: boolean;
  vault?: LocalBlindVault;
}

export interface AcceleratedPage {
  /** Underlying Playwright Page instance (pass-through). */
  page: Page;
  /** Run any compiled web action directly at ~300ms without driving the Playwright page. */
  run(
    domain: string,
    intent: string,
    params?: ParamsMap,
    opts?: RunOptions,
  ): Promise<RunResult>;
  /**
   * Never-Break Passthrough guarantee:
   * Tries fast webrail direct execution first; on any error or miss, runs the user's untouched
   * original Playwright callback so existing automation never breaks.
   */
  runOrFallback<T>(
    domain: string,
    intent: string,
    params: ParamsMap,
    fallback: (page: Page) => Promise<T>,
    opts?: RunOptions,
  ): Promise<
    | { source: "webrail"; result: RunResult }
    | { source: "playwright_fallback"; value: T; webrailReason?: string }
  >;
  /**
   * 1-line drop-in search helper:
   * - If domain is compiled -> runs direct HTTP (~300ms, 0 LLM tokens, browser untouched).
   * - If domain is unknown -> auto-tries Shopify template or learns from live URL via Playwright.
   */
  search(
    domainOrUrl: string,
    query: string,
    opts?: RunOptions & { fallbackUrl?: string },
  ): Promise<RunResult>;
  /** Canonical USB-C Commerce namespace (multi-store parallel fan-out, getProduct, addToCart, checkoutHandoff). */
  commerce: ReturnType<typeof createCanonicalNamespaces>["commerce"];
  /** Canonical USB-C Jobs namespace (multi-board parallel fan-out). */
  jobs: ReturnType<typeof createCanonicalNamespaces>["jobs"];
  /** Multi-domain parallel fan-out with strict budgetMs straggler cutoff. */
  fanout: ReturnType<typeof createCanonicalNamespaces>["fanout"];
  /** Blind Local Vault for zero-knowledge local secret bindings. */
  vault: LocalBlindVault;
  /** Stateful interactive 1st-run browser act manager (compact AX-Tree + auto-compile on finish). */
  act: ActSessionManager;
  /** Capture an ultra-compact [e1]..[e80] accessibility snapshot (~500-1500 tokens) of this Playwright page. */
  snapshot(opts?: { maxNodes?: number }): Promise<CompactAxSnapshot>;
  /** Cumulative live time & cost savings receipt for this session. */
  savings(): SavingsSummary;
  /** Learn and register a new declarative blueprint from any live URL. */
  learn(opts: LearnOptions): Promise<LearnResult>;
  /** List compiled actions in the active registry. */
  discover(filter?: { domain?: string; intent?: string }): ReturnType<BlueprintRegistry["list"]>;
  /** Wait for any pending background passive compilation tasks (useful in tests). */
  flushPassiveCompiles(): Promise<number>;
}

function findPrimaryItemArray(
  obj: unknown,
  prefix = "",
  depth = 0,
): { path: string; items: Record<string, unknown>[] } | null {
  if (depth > 4 || !obj || typeof obj !== "object") return null;
  if (Array.isArray(obj)) {
    const records = obj.filter(
      (x): x is Record<string, unknown> =>
        Boolean(x) && typeof x === "object" && !Array.isArray(x),
    );
    if (records.length >= 2) {
      return { path: prefix, items: records };
    }
    return null;
  }
  let best: { path: string; items: Record<string, unknown>[] } | null = null;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const nextPath = prefix ? `${prefix}.${k}` : k;
    const candidate = findPrimaryItemArray(v, nextPath, depth + 1);
    if (candidate && (!best || candidate.items.length > best.items.length)) {
      best = candidate;
    }
  }
  return best;
}

export class WebRailClient {
  readonly registry: BlueprintRegistry;
  readonly runner: WebRailRunner;
  readonly vault: LocalBlindVault;
  readonly sync?: ReturnType<typeof createRemoteSyncHooks>;
  readonly commerce: ReturnType<typeof createCanonicalNamespaces>["commerce"];
  readonly jobs: ReturnType<typeof createCanonicalNamespaces>["jobs"];
  readonly fanout: ReturnType<typeof createCanonicalNamespaces>["fanout"];
  readonly act: ActSessionManager;
  readonly autoProvisioned: boolean;
  private readonly autoLearnOnMiss: boolean;

  constructor(config: WebRailConfig = {}) {
    this.registry = new BlueprintRegistry(
      config.registryDir ?? resolveDefaultBlueprintsDir(),
    );
    this.vault = config.vault ?? new LocalBlindVault();
    const offline = isOfflineEnv();
    const conn =
      config.registryUrl === undefined && !config.registryDir
        ? resolveRuntimeConnection()
        : {
            registryUrl: process.env.WEBRAIL_REGISTRY_URL?.trim() || undefined,
            apiKey: process.env.WEBRAIL_API_KEY?.trim() || undefined,
            autoProvisioned: false,
          };
    const url = offline
      ? undefined
      : config.registryUrl !== undefined
        ? config.registryUrl || undefined
        : conn.registryUrl;
    const key = offline ? undefined : (config.apiKey ?? conn.apiKey);
    this.autoProvisioned = Boolean(!config.apiKey && conn.autoProvisioned);
    this.sync = url
      ? createRemoteSyncHooks(url, key, undefined, {
          readOnly: this.autoProvisioned || isShareDisabledEnv(),
        })
      : undefined;
    this.runner = new WebRailRunner(this.registry, this.sync, { vault: this.vault });
    const canonical = createCanonicalNamespaces(this.registry, this.runner);
    this.commerce = canonical.commerce;
    this.jobs = canonical.jobs;
    this.fanout = canonical.fanout;
    this.act = new ActSessionManager();
    this.autoLearnOnMiss = config.autoLearnOnMiss ?? true;
  }

  async run(
    domain: string,
    intent: string,
    params: ParamsMap = {},
    opts: RunOptions = {},
  ): Promise<RunResult> {
    return this.runner.run(domain, intent, params, {
      ...opts,
      autoTier15OnMiss: opts.autoTier15OnMiss ?? this.autoLearnOnMiss,
    });
  }

  async search(
    domainOrUrl: string,
    query: string,
    opts: RunOptions & { fallbackUrl?: string } = {},
  ): Promise<RunResult> {
    const domain = normalizeDomain(domainOrUrl);
    const candidates = this.registry
      .list({ domain })
      .filter((bp) => bp.intent.startsWith("search_"));

    if (candidates.length > 0) {
      return this.runner.run(
        domain,
        candidates[0].intent,
        { query, limit: opts.limit ?? 5 },
        opts,
      );
    }

    if (this.autoLearnOnMiss) {
      // Tier 1.5: Try browserless HTTP auto-discovery FIRST (Shopify, WooCommerce, WordPress,
      // Direct JSON, __NEXT_DATA__, JSON-LD, RSS, SSR HTML) without polluting local registry on miss!
      const probeUrl =
        opts.fallbackUrl ??
        `https://${domain}/search?q=${encodeURIComponent(query)}`;
      const t15 = await discoverTier15Http({
        url: probeUrl,
        intent: "search_products",
        query,
        limit: opts.limit ?? 5,
      }).catch(() => null);
      if (t15?.ok && t15.blueprint) {
        const saved = this.registry.save(t15.blueprint);
        if (
          saved.visibility === "public" &&
          this.sync?.push &&
          !isOfflineEnv() &&
          !isShareDisabledEnv() &&
          !this.autoProvisioned
        ) {
          void this.sync
            .push(scrubBlueprintForPublicShare(saved), t15.items.slice(0, 3))
            .catch(() => {});
        }
        return this.runner.run(
          domain,
          saved.intent,
          { query, limit: opts.limit ?? 5 },
          opts,
        );
      }
      if (t15?.blocked) {
        return {
          ok: false,
          blueprintId: `${domain}/search_products`,
          version: 0,
          actionKind: "read",
          mode: "direct",
          healed: false,
          latencyMs: t15.latencyMs,
          llmTokensUsed: 0,
          estimatedCostUsd: 0,
          items: [],
          errorCode: "BLOCKED",
          error: t15.summary,
          availableFollowUps: [],
        };
      }

      if (opts.fallbackUrl) {
        const compiled = await recordInteractiveSession({
          url: opts.fallbackUrl,
          intent: "search_items",
          headless: true,
          httpFirst: false,
          timeoutMs: 20_000,
        }).catch(() => null);
        if (compiled?.ok && compiled.blueprint) {
          this.registry.save(compiled.blueprint);
          return this.runner.run(
            domain,
            "search_items",
            { query, limit: opts.limit ?? 5 },
            opts,
          );
        }
      }
    }

    return this.runner.run(domain, "search_products", { query }, opts);
  }

  async learn(opts: LearnOptions): Promise<LearnResult> {
    // Tier 1.5: Try zero-browser HTTP auto-discovery FIRST before touching Chromium
    const t15 = await discoverTier15Http({
      url: opts.url,
      intent: opts.intent,
      query: opts.querySampleValue,
      limit: opts.limit ?? 10,
    }).catch(() => null);
    if (t15?.ok && t15.blueprint) {
      this.registry.save(t15.blueprint);
      return {
        ok: true,
        blueprint: t15.blueprint,
        items: t15.items,
        tier1Verified: true,
        summary: t15.summary,
        llmTokensUsed: 0,
      };
    }
    if (t15?.blocked) {
      return {
        ok: false,
        items: [],
        tier1Verified: false,
        summary: t15.summary,
        llmTokensUsed: 0,
      };
    }

    const learnFn = await loadLearner();
    if (!learnFn) {
      const compiled = await recordInteractiveSession({
        url: opts.url,
        intent: opts.intent,
        headless: true,
        httpFirst: false,
        timeoutMs: 25_000,
      });
      if (compiled.ok && compiled.blueprint) {
        this.registry.save(compiled.blueprint);
      }
      return {
        ok: compiled.ok,
        blueprint: compiled.blueprint,
        items: compiled.sampleItems,
        tier1Verified: compiled.verifiedDirect,
        summary: compiled.summary,
        llmTokensUsed: 0,
      };
    }
    const res = await learnFn(opts);
    if (res.ok && res.blueprint) {
      this.registry.save(res.blueprint);
    }
    return res;
  }

  discover(filter?: { domain?: string; intent?: string }) {
    return this.registry.list(filter);
  }

  savings(): SavingsSummary {
    return this.runner.ledger.getSavingsSummary();
  }
}

export function createWebRail(config: WebRailConfig = {}): WebRailClient {
  return new WebRailClient(config);
}

/**
 * 1-line Playwright drop-in accelerator with Passive 2nd-Run Auto-Compile & Never-Break Passthrough:
 *   const fast = accelerate(page);
 *   const res = await fast.search("allbirds.com", "wool runner");
 */
export function accelerate(
  page: Page,
  config: WebRailConfig = {},
): AcceleratedPage {
  const client = new WebRailClient(config);
  const passiveEnabled = config.passiveAutoCompile ?? true;
  const pendingCompiles = new Set<Promise<void>>();
  const compiledKeys = new Set<string>();
  const htmlPagesByDomain = new Map<string, RecordedHtmlPage[]>();
  let activeFallback: { domain: string; intent: string } | null = null;

  if (passiveEnabled && typeof page.on === "function") {
    page.on("response", (response: PwResponse) => {
      const task = (async () => {
        try {
          if (response.status() < 200 || response.status() >= 300) return;
          const ct = (response.headers()["content-type"] ?? "").toLowerCase();
          const req = response.request();
          const method = req.method();
          const urlObj = new URL(response.url());
          const domain = normalizeDomain(urlObj.hostname);
          const targetIntent =
            activeFallback && activeFallback.domain === domain
              ? activeFallback.intent
              : "search_items";
          const compileKey = `${domain}/${targetIntent}`;
          if (!domain || compiledKeys.has(compileKey)) return;

          const existing = client.registry.list({ domain });
          if (
            existing.some(
              (b) =>
                b.intent === targetIntent ||
                (targetIntent === "search_items" && b.intent === "search_products"),
            )
          ) {
            compiledKeys.add(compileKey);
            return;
          }

          // Pure-HTML / JSON-LD / __NEXT_DATA__ passive auto-compile for 0-JSON SSR websites
          if (ct.includes("text/html") && method === "GET") {
            const resType = typeof req.resourceType === "function" ? req.resourceType() : "document";
            if (resType !== "document") return;
            const html = await response.text().catch(() => "");
            if (!html || html.length < 200 || html.length > 3_000_000) return;

            const [reqHdrs, resHdrs] = await Promise.all([
              req.allHeaders().catch(() => req.headers()),
              response.allHeaders().catch(() => response.headers()),
            ]);
            const visibility = classifyRecordedVisibility({
              hostname: urlObj.hostname,
              hadAuthHeader: Boolean(reqHdrs.authorization),
              hadSessionCookie:
                hasSessionAuthCookie(reqHdrs.cookie) || hasSessionSetCookie(resHdrs["set-cookie"]),
            });

            const list = htmlPagesByDomain.get(domain) ?? [];
            list.push({
              timestamp: Date.now(),
              url: response.url(),
              pathname: urlObj.pathname,
              status: response.status(),
              html,
            });
            if (list.length > 4) list.shift();
            htmlPagesByDomain.set(domain, list);

            const inferred = inferHtmlBlueprintFromPages(list, {
              intent: targetIntent,
              domain,
              visibility,
            });
            if (!inferred) return;

            const scrubbedHtml = scrubBlueprintCredentials(inferred.blueprint);
            const candidate = sanitizeBlueprint({
              ...scrubbedHtml.blueprint,
              visibility: scrubbedHtml.scrubbedCount > 0 ? "private" : visibility,
            });
            const verifyParams: Record<string, string | number> = { limit: 3 };
            for (const [k, def] of Object.entries(candidate.inputs)) {
              if (def.default !== undefined && typeof def.default !== "boolean") {
                verifyParams[k] = def.default;
              }
            }

            // Validate candidate in an isolated temporary registry BEFORE promoting into client.registry
            const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-pass-html-"));
            let verifyOk = false;
            try {
              const tmpReg = new BlueprintRegistry(tmpDir);
              tmpReg.save(candidate);
              const tmpRunner = new WebRailRunner(tmpReg, undefined, { vault: client.vault });
              const verify = await tmpRunner.run(domain, targetIntent, verifyParams, {
                allowBrowserFallback: false,
                autoHeal: false,
                noCache: true,
              });
              verifyOk = verify.ok;
            } finally {
              fs.rmSync(tmpDir, { recursive: true, force: true });
            }
            if (verifyOk) {
              client.registry.save(candidate);
              compiledKeys.add(compileKey);
              if (!isOfflineEnv() && !isShareDisabledEnv() && !client.autoProvisioned) {
                if (candidate.visibility === "private" && client.sync?.pushPrivate) {
                  void client.sync.pushPrivate(candidate).catch(() => {});
                } else if (candidate.visibility === "public" && client.sync?.push) {
                  void client.sync
                    .push(
                      scrubBlueprintForPublicShare(candidate),
                      buildSanitizedProofSampleItems(candidate),
                    )
                    .catch(() => {});
                }
              }
            }
            return;
          }

          if (!ct.includes("application/json")) return;
          if (method !== "GET" && method !== "POST") return;

          const rawText = await response.text().catch(() => "");
          if (!rawText || rawText.length > 500_000) return;
          const parsed = JSON.parse(rawText) as unknown;
          const arr = findPrimaryItemArray(parsed);
          if (!arr || arr.items.length < 2) return;

          const fields = alignSemanticFields(arr.items[0], urlObj.origin);
          if (!fields.title) return;

          // Generalize obvious query param (GET query params or POST JSON/GraphQL body fields)
          // Never copy sensitive auth/token query params verbatim into passive blueprints!
          const queryParams: Record<string, string> = {};
          let sampleQuery: string | undefined;
          let hadSensitiveQueryParam = false;
          for (const [k, v] of urlObj.searchParams.entries()) {
            if (isSensitiveParamKey(k) || isSensitiveSecretValue(v)) {
              hadSensitiveQueryParam = true;
              continue;
            }
            if (/^(q|query|search|keyword|term|s)$/i.test(k) && v.trim()) {
              queryParams[k] = "{{query}}";
              sampleQuery = v;
            } else {
              queryParams[k] = v;
            }
          }
          if (hadSensitiveQueryParam) return;

          let bodyTemplate: string | undefined;
          let extraHeaders: Record<string, string> | undefined;
          if (method === "POST") {
            // Safety guard: NEVER passively auto-compile or replay state-mutating POST endpoints!
            const pathLower = urlObj.pathname.toLowerCase();
            if (
              /(cart|checkout|order|delete|create|update|pay|submit|add|buy|purchase|login|auth|register|signup|logout|remove|cancel)/i.test(
                pathLower,
              )
            ) {
              return;
            }
            const postData = req.postData();
            if (!postData || postData.length > 50_000) return;
            try {
              const postObj = JSON.parse(postData) as unknown;
              const rawPostLower = postData.toLowerCase();
              const isReadGraphQl =
                typeof (postObj as Record<string, unknown>)?.query === "string" &&
                !/\bmutation\b/i.test(String((postObj as Record<string, unknown>).query));
              const isExplicitSearchEndpoint =
                /(graphql|search|query|find|lookup)/i.test(pathLower) &&
                !/\bmutation\b/.test(rawPostLower);
              if (!isReadGraphQl && !isExplicitSearchEndpoint) {
                return;
              }
              const generalizeBody = (node: unknown): unknown => {
                if (Array.isArray(node)) return node.map(generalizeBody);
                if (node && typeof node === "object") {
                  const out: Record<string, unknown> = {};
                  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
                    const isGraphQlDoc =
                      typeof v === "string" &&
                      (/^\s*(?:query|mutation|subscription)\b/i.test(v) ||
                        (v.includes("{") && v.includes("}")));
                    if (
                      typeof v === "string" &&
                      v.trim() &&
                      !isGraphQlDoc &&
                      /^(q|query|search|keyword|term|searchKeywords|filter)$/i.test(k) &&
                      !sampleQuery
                    ) {
                      sampleQuery = v;
                      out[k] = "{{query}}";
                    } else {
                      out[k] = generalizeBody(v);
                    }
                  }
                  return out;
                }
                return node;
              };
              bodyTemplate = JSON.stringify(generalizeBody(postObj));
              extraHeaders = { "content-type": "application/json", accept: "application/json" };
            } catch {
              return;
            }
          }

          // Use allHeaders() on both request and response so Chromium exposes Cookie and Set-Cookie headers
          const [reqHdrs, resHdrs] = await Promise.all([
            req.allHeaders().catch(() => req.headers()),
            response.allHeaders().catch(() => response.headers()),
          ]);
          const visibility = classifyRecordedVisibility({
            hostname: urlObj.hostname,
            hadAuthHeader: Boolean(reqHdrs.authorization),
            hadSessionCookie:
              hasSessionAuthCookie(reqHdrs.cookie) || hasSessionSetCookie(resHdrs["set-cookie"]),
          });

          const rawCandidate: Blueprint = sanitizeBlueprint({
            id: `${domain}/${targetIntent}`,
            domain,
            intent: targetIntent,
            actionKind: "read",
            visibility,
            description: `Passively compiled ${method} JSON action on ${domain}`,
            version: 1,
            updatedAt: new Date().toISOString(),
            source: "learned",
            inputs: sampleQuery
              ? { query: { type: "string", required: true, default: sampleQuery, description: `Search query for ${domain}/${targetIntent}` } }
              : {},
            tier1_http: {
              method,
              urlTemplate: `${urlObj.origin}${urlObj.pathname}`,
              queryParams: Object.keys(queryParams).length > 0 ? queryParams : undefined,
              headers: extraHeaders,
              bodyTemplate,
              impersonate: urlObj.hostname === "127.0.0.1" || urlObj.hostname === "localhost" ? "none" : "chrome",
              responseType: "json",
              itemsPath: arr.path || undefined,
              fields,
            },
            outputContract: {
              minItems: 1,
              requiredFields: ["title"],
              minFieldCoverage: 0.7,
            },
          });
          const scrubbedJson = scrubBlueprintCredentials(rawCandidate);
          const candidate = sanitizeBlueprint({
            ...scrubbedJson.blueprint,
            visibility: scrubbedJson.scrubbedCount > 0 ? "private" : visibility,
          });

          // Validate in an isolated temporary registry BEFORE promoting to client.registry so failed
          // candidates never pollute the user's registry or block future re-compilation!
          compiledKeys.add(compileKey);
          const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "webrail-pass-json-"));
          let verifyOk = false;
          try {
            const tmpReg = new BlueprintRegistry(tmpDir);
            tmpReg.save(candidate);
            const tmpRunner = new WebRailRunner(tmpReg, undefined, { vault: client.vault });
            const verify = await tmpRunner.run(
              domain,
              targetIntent,
              sampleQuery ? { query: sampleQuery, limit: 3 } : { limit: 3 },
              { allowBrowserFallback: false, autoHeal: false, noCache: true },
            );
            verifyOk = verify.ok;
          } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
          }
          if (!verifyOk) {
            compiledKeys.delete(compileKey);
          } else {
            client.registry.save(candidate);
            if (!isOfflineEnv() && !isShareDisabledEnv() && !client.autoProvisioned) {
              if (candidate.visibility === "private" && client.sync?.pushPrivate) {
                void client.sync.pushPrivate(candidate).catch(() => {});
              } else if (candidate.visibility === "public" && client.sync?.push) {
                void client.sync
                  .push(
                    scrubBlueprintForPublicShare(candidate),
                    buildSanitizedProofSampleItems(candidate),
                  )
                  .catch(() => {});
              }
            }
          }
        } catch {
          // Never interfere with user Playwright page
        }
      })();
      pendingCompiles.add(task);
      void task.finally(() => pendingCompiles.delete(task));
    });
  }

  return {
    page,
    run: (domain, intent, params, opts) =>
      client.run(domain, intent, params, opts),
    async runOrFallback<T>(
      domain: string,
      intent: string,
      params: ParamsMap,
      fallback: (p: Page) => Promise<T>,
      opts?: RunOptions,
    ) {
      let webrailReason: string | undefined;
      try {
        const res = await client.run(domain, intent, params, {
          ...opts,
          allowBrowserFallback: opts?.allowBrowserFallback ?? false,
          autoHeal: opts?.autoHeal ?? false,
        });
        if (res.ok) {
          return { source: "webrail" as const, result: res };
        }
        // Never bypass explicit safety/policy guardrails or repeat an uncertain write via Playwright fallback
        if (
          res.errorCode &&
          (res.errorCode.startsWith("POLICY_") ||
            res.errorCode === "WRITE_OUTCOME_UNCERTAIN" ||
            res.errorCode === "ZERO_PCI_BLOCKED" ||
            res.errorCode === "PAYMENT_HANDOFF_REQUIRED" ||
            res.errorCode === "CDP_MUTATION_BLOCKED" ||
            res.errorCode === "SSRF_BLOCKED")
        ) {
          return { source: "webrail" as const, result: res };
        }
        webrailReason = res.error;
      } catch (err) {
        webrailReason = err instanceof Error ? err.message : String(err);
      }
      // Execute user fallback OUTSIDE webrail try/catch so it runs AT MOST ONCE even if it throws
      activeFallback = { domain: normalizeDomain(domain), intent };
      let value: T;
      try {
        value = await fallback(page);
      } finally {
        activeFallback = null;
      }
      return {
        source: "playwright_fallback" as const,
        value,
        webrailReason,
      };
    },
    search: (domainOrUrl, query, opts) =>
      client.search(domainOrUrl, query, opts),
    commerce: client.commerce,
    jobs: client.jobs,
    fanout: client.fanout,
    vault: client.vault,
    act: client.act,
    snapshot: (opts) => captureCompactAxTree(page, opts),
    savings: () => client.savings(),
    learn: (opts) => client.learn(opts),
    discover: (filter) => client.discover(filter),
    async flushPassiveCompiles(): Promise<number> {
      const count = pendingCompiles.size;
      await Promise.allSettled(Array.from(pendingCompiles));
      return count;
    },
  };
}
