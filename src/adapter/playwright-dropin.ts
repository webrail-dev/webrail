import { FastPages, type FastPagesOptions } from "./fast-pages.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Page, Response as PwResponse } from "playwright";
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { assessDiscoveryQuality } from "../compiler/discovery-quality.js";
import type { ExtractedItem } from "../engine/extractor.js";
import { syncHooksFor } from "../registry/remote-client.js";
import {
  WebRailRunner,
  type BrowserFileAttachment,
  type BrowserTargetFrame,
  type RunOptions,
  type RunResult,
  type ShowBrowserRunOptions,
} from "../engine/runner.js";
import { ActSessionManager } from "../engine/act-session.js";
import { assertNetworkAllowed, isOfflineMode, isWriteIntentName } from "../engine/safety-policy.js";
import { captureCompactAxTree, type CompactAxSnapshot } from "../engine/cdp-fallback.js";
import {
  clampMaxDownloadBytes,
  detectBinaryContent,
  validateBinaryPayload,
  writeBinaryFileSafely,
  type BinaryDownloadOptions,
  type DownloadedFile,
} from "../engine/binary-download.js";
import { downloadFromPlaywrightPage } from "../engine/dom-runner.js";
import { executeHttp } from "../engine/http-client.js";
import { checkRobotsAllowed, fetchPinnedPublicHttp } from "../engine/public-fetch.js";
import { classifyHttpResponseFailure } from "../engine/extractor.js";
import { SessionManager, type SessionMetadata } from "../engine/session-manager.js";
import { observeAuthHeaders } from "../engine/session-storage.js";
import type { FrontDoorKind } from "../engine/flight-recorder.js";
import {
  readPage,
  scanSite,
  type ReadPageOptions,
  type ReadPageResult,
  type ScanSiteOptions,
  type ScanSiteResult,
} from "../engine/recorded-read.js";
import { recordDownload, recordingRunner, recordRun, type TraceTarget } from "../engine/recorded-run.js";
import { RuntimeHook } from "../engine/runtime-hook.js";
import {
  composePolicyUrlCheckers,
  createPolicyUrlChecker,
  loadActivePolicy,
} from "../policy/policy-engine.js";
import type { LearnOptions, LearnResult } from "../compiler/learn-types.js";
import {
  isOfflineEnv,
  isShareDisabledEnv,
  resolveDefaultBlueprintsDir,
  resolveRuntimeConnection,
} from "../config/user-config.js";

export { resolveDefaultBlueprintsDir };
export type {
  BinaryDownloadOptions,
  BrowserFileAttachment,
  BrowserTargetFrame,
  DownloadedFile,
  ReadPageOptions,
  ReadPageResult,
  ScanSiteOptions,
  ScanSiteResult,
  ShowBrowserRunOptions,
};
export type AcceleratedRunOptions = RunOptions & ShowBrowserRunOptions;

export interface DirectDownloadOptions extends BinaryDownloadOptions {
  timeoutMs?: number;
  expectedContentTypes?: string[];
  /** Respect robots.txt before fetching (default: false for explicit direct asset URLs; true on CLI `webrail download`). */
  respectRobots?: boolean;
  allowLocalhost?: boolean;
  offline?: boolean;
  cwd?: string;
  policyPath?: string;
  skipPolicy?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** Opt-in to bind encrypted portal session cookies and automatic Layer 3/4 session recovery. */
  useSession?: boolean;
  /** Optional named session profile (defaults to "default"; implies useSession: true). */
  sessionProfile?: string;
  /** Enable automatic Layer 3/4 session recovery on AUTH_REQUIRED (default: true when session is active). */
  autoRecoverSession?: boolean;
}

export interface PageDownloadOptions extends BinaryDownloadOptions {
  /** Click a DOM selector to trigger a download (supports both native waitForEvent('download')/saveAs and inline PDF/image fallback). */
  selector?: string;
  /** Direct URL to fetch using the authenticated Playwright BrowserContext (inherits cookies/session, handles inline PDFs & images). */
  url?: string;
  expectedContentTypes?: string[];
  timeoutMs?: number;
  allowLocalhost?: boolean;
  offline?: boolean;
  cwd?: string;
  policyPath?: string;
  skipPolicy?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
  /** Optional Playwright Frame / FrameLocator target when clicking inside an iframe. */
  targetFrame?: BrowserTargetFrame;
  /** Opt-in to bind encrypted portal session cookies and automatic Layer 3/4 session recovery. */
  useSession?: boolean;
  /** Optional named session profile (defaults to "default"; implies useSession: true). */
  sessionProfile?: string;
  /** Enable automatic Layer 3/4 session recovery on AUTH_REQUIRED (default: true when session is active). */
  autoRecoverSession?: boolean;
}

export interface DownloadActionResult {
  ok: boolean;
  mode: "direct" | "browser";
  latencyMs: number;
  download?: DownloadedFile;
  /** True when an expired portal session was automatically recovered and transparently retried. */
  sessionRecovered?: boolean;
  /** Human handoff ID (`ho_...`) created when Layer 4 MFA/human verification is required. */
  handoffId?: string;
  /** One-command local CLI command to complete human verification and resume (`npx webrail resume ho_...`). */
  resumeCommand?: string;
  /** True when a zero-secret MFA alert webhook was delivered during Layer 4 handoff. */
  webhookDelivered?: boolean;
  errorCode?: string;
  error?: string;
  /** Trace of this download on disk, for `webrail replay <id>`. */
  traceId?: string;
}

function buildEffectivePolicyChecker(opts: {
  cwd?: string;
  policyPath?: string;
  skipPolicy?: boolean;
  policyCheck?: (url: string, actionKind: "read" | "write") => void;
}): ((url: string, actionKind: "read" | "write") => void) | undefined {
  if (opts.skipPolicy) return opts.policyCheck;
  const cwd = opts.cwd ?? process.cwd();
  const loaded = loadActivePolicy({ cwd, policyPath: opts.policyPath });
  if (!loaded) return opts.policyCheck;
  const fileChecker = createPolicyUrlChecker(loaded);
  return opts.policyCheck
    ? composePolicyUrlCheckers(opts.policyCheck, fileChecker, loaded)
    : fileChecker;
}

function mapDownloadErrorCode(msg: string): string {
  const prefixMatch = msg.match(
    /^(INVALID_ARGS|INVALID_DOWNLOAD_PATH|INVALID_DOWNLOAD_LIMIT|DOWNLOAD_TOO_LARGE|UNEXPECTED_CONTENT_TYPE|DOWNLOAD_FAILED|AUTH_REQUIRED|BOT_BLOCKED|OFFLINE_BLOCKED|SSRF_BLOCKED|ZERO_PCI_BLOCKED|INVALID_SELECTOR|POLICY_[A-Z0-9_]+):/,
  );
  if (prefixMatch?.[1]) return prefixMatch[1];
  if (/^BODY_TOO_LARGE:|Response body exceeds \d+ byte safety limit/i.test(msg)) {
    return "DOWNLOAD_TOO_LARGE";
  }
  if (/Blocked (?:cloud metadata|private|unsafe URL protocol|DNS resolution)|SSRF/i.test(msg)) {
    return "SSRF_BLOCKED";
  }
  if (/ROBOTS_DISALLOWED/i.test(msg)) return "ROBOTS_DISALLOWED";
  if (/HTTP_TIMEOUT|timed?\s*out/i.test(msg)) return "HTTP_TIMEOUT";
  return "DOWNLOAD_FAILED";
}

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
import { isLocalhostAllowedByEnv } from "../engine/net-guard.js";
import { alignSemanticFields } from "../compiler/diff-infer.js";
import {
  classifyRecordedVisibility,
  hasSessionAuthCookie,
  hasSessionSetCookie,
  recordInteractiveSession,
} from "../compiler/recorder.js";
import {
  inferHtmlBlueprintFromPages,
  type RecordedHtmlPage,
} from "../compiler/html-infer.js";
import {
  isSensitiveParamKey,
  isSensitiveSecretValue,
  sanitizeBlueprint,
  scrubBlueprintCredentials,
  type Blueprint,
} from "../schema/blueprint.js";
import type { ParamsMap } from "../engine/extractor.js";
import { createCanonicalNamespaces } from "../canonical/interfaces.js";
import { LocalBlindVault, redactSecrets } from "../vault/local-vault.js";
import type { SavingsSummary } from "../engine/write-guard.js";
import { estimateRunSavings } from "../config/local-stats.js";

export interface WebRailConfig {
  registryDir?: string;
  registryUrl?: string;
  apiKey?: string;
  autoLearnOnMiss?: boolean;
  /** Enable passive background observation on accelerate(page) so 2nd run hits 0.3s direct mode. */
  passiveAutoCompile?: boolean;
  vault?: LocalBlindVault;
  /** Optional custom directory for encrypted per-portal session files (`~/.webrail/sessions` by default). */
  sessionsDir?: string;
  /** Optional shared SessionManager instance. */
  sessionManager?: SessionManager;
  /**
   * Every run leaves a local trace for `webrail replay` and `webrail promote`. `false` turns that
   * off; `webrail.policy.json` applies either way. `dir` stores the traces in another folder.
   */
  traces?: boolean | { dir?: string; frontDoor?: FrontDoorKind };
}

export interface AccelerationStats {
  directCalls: number;
  browserCalls: number;
  totalCalls: number;
  compiledBlueprints: string[];
  accelerationRatePct: number;
  totalDirectLatencyMs: number;
  estimatedMsSaved: number;
  /** Pages of your own code that were loaded without scripts and pictures. */
  fastPages: number;
}

export type AccelerationEvent =
  | {
      type: "passive_compiled";
      domain: string;
      intent: string;
      blueprintId: string;
      message: string;
      stats: AccelerationStats;
    }
  | {
      type: "direct_call";
      domain: string;
      intent: string;
      blueprintId: string;
      latencyMs: number;
      estimatedMsSaved: number;
      message: string;
      stats: AccelerationStats;
    }
  | {
      type: "browser_call";
      domain: string;
      intent: string;
      source: "browser" | "playwright_fallback";
      ok?: boolean;
      latencyMs: number;
      stats: AccelerationStats;
    }
  | {
      /** A page that your own code opened, loaded without its scripts and pictures. */
      type: "fast_page";
      url: string;
      latencyMs: number;
      /** How long the same page took in full. */
      fullMs: number;
      stats: AccelerationStats;
    }
  | {
      type: "replay_call";
      domain: string;
      intent: string;
      blueprintId: string;
      source: "cache" | "idempotent_replay" | "vcr_replay";
      latencyMs: number;
      stats: AccelerationStats;
    };

export interface AccelerateOptions extends WebRailConfig {
  /**
   * Your own code on this page gets faster from its second run: pages whose values already stand in what the server
   * sends are loaded without scripts and pictures. On by default; `false` leaves every page as it is.
   */
  fastPages?: boolean | FastPagesOptions;
  /** Suppress live 1-line stderr acceleration feedback (also honors WEBRAIL_QUIET=1). */
  quiet?: boolean;
  /** Optional structured callback invoked on passive compilation, direct HTTPS hits, replays, and browser fallbacks. */
  onAccelerationEvent?: (ev: AccelerationEvent) => unknown;
}

/**
 * A page of whichever Playwright the project has. webrail brings one version of its own, and to TypeScript the page of another
 * version is another thing, although it does the same.
 */
export interface PlaywrightPage {
  goto(url: string, options?: object): Promise<unknown>;
  url(): string;
  context(): object;
  isClosed(): boolean;
}

export interface AcceleratedPage<P extends PlaywrightPage = Page> {
  /** Underlying Playwright Page instance (pass-through). */
  page: P;
  /**
   * Run any compiled web action:
   * - Default (`showBrowser: false` / omitted): direct HTTP (~300ms, browser untouched).
   * - `showBrowser: true`: executes compiled `tier2_dom.steps` live inside this single Playwright tab
   *   with 0 new tabs, 0 LLM tokens, and 0 outbound screenshots (stops before submit unless `autoSubmit: true`).
   */
  run(
    domain: string,
    intent: string,
    params?: ParamsMap,
    opts?: AcceleratedRunOptions,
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
    fallback: (page: P) => Promise<T>,
    opts?: AcceleratedRunOptions,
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
  /**
   * Download any binary file (PDF, PNG, CSV, ZIP, etc.) using this live Playwright page/context.
   * - Pass a URL (`fast.download(url, { saveTo })`): fetches directly through the authenticated
   *   browser context (inherits portal cookies, handles inline PDFs & images with per-hop SSRF/policy checks).
   * - Pass a selector (`fast.download({ selector: "#export-pdf", saveTo })`): wraps Playwright's
   *   `waitForEvent("download")` + `saveAs()` with inline binary response fallback.
   */
  download(
    urlOrOpts: string | PageDownloadOptions,
    opts?: PageDownloadOptions,
  ): Promise<DownloadActionResult>;
  /** Canonical USB-C Commerce namespace (multi-store parallel fan-out, getProduct, addToCart, checkoutHandoff). */
  commerce: ReturnType<typeof createCanonicalNamespaces>["commerce"];
  /** Canonical USB-C Jobs namespace (multi-board parallel fan-out). */
  jobs: ReturnType<typeof createCanonicalNamespaces>["jobs"];
  /** Multi-domain parallel fan-out with strict budgetMs straggler cutoff. */
  fanout: ReturnType<typeof createCanonicalNamespaces>["fanout"];
  /** Local encrypted credential vault for zero-knowledge local secret bindings. */
  vault: LocalBlindVault;
  /** 4-Layer encrypted session persistence manager shared across direct HTTP and Playwright. */
  readonly sessions: SessionManager;
  /** Captures live cookies for `domain` from this Playwright page's context into the encrypted session store. */
  syncSession(
    domain: string,
    opts?: {
      profile?: string;
      includeSubdomains?: boolean;
      extraDomains?: string[];
      reconcileDeletions?: boolean;
      baselineCookieKeys?: string[];
    },
  ): Promise<{ metadata: SessionMetadata; capturedCount: number; deletedCount: number; liveCookieCount: number }>;
  /**
   * Puts the saved sign-in of `domain` into the browser of this page: its cookies and what its pages had stored, in the place of
   * older values of the same name. The site need not be opened for it, and the browser may be left right afterwards.
   */
  restoreSession(
    domain: string,
    opts?: { profile?: string },
  ): Promise<{ injectedCount: number; injectedCookieKeys: string[]; revision: number; notCopied?: string }>;
  /** Stateful interactive first-run browser act manager (interactive browser elements + auto-compile on finish). */
  act: ActSessionManager;
  /** Capture an ultra-compact [e1]..[e80] accessibility snapshot (~500-1500 tokens) of this Playwright page. */
  snapshot(opts?: { maxNodes?: number }): Promise<CompactAxSnapshot>;
  /** Cumulative live time & cost savings receipt for this session. */
  savings(): SavingsSummary;
  /** Session-level acceleration telemetry snapshot for this accelerated page. */
  getStats(): AccelerationStats;
  /** Read a public page as compact JSON over HTTP, like `webrail page-state`. The tab is not used. */
  read(url: string, opts?: ReadPageOptions): Promise<ReadPageResult>;
  /** List the forms, feeds and possible actions of a public page over HTTP, like `webrail scan`. */
  scan(url: string, opts?: ScanSiteOptions): Promise<ScanSiteResult>;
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

function traceDownload(
  traces: TraceTarget | null,
  url: string,
  opts: PageDownloadOptions,
  mode: DownloadActionResult["mode"],
  run: () => Promise<DownloadActionResult>,
): Promise<DownloadActionResult> {
  if (!traces) return run();
  const usesLogin = Boolean(opts.useSession || opts.sessionProfile);
  // A browser tab can hold a login that webrail does not know about.
  const authenticated = usesLogin || (mode === "browser" ? undefined : false);
  return recordDownload(traces, url, { ...opts, mode, authenticated }, run);
}

export class WebRailClient {
  readonly registry: BlueprintRegistry;
  readonly runner: WebRailRunner;
  readonly vault: LocalBlindVault;
  readonly sessions: SessionManager;
  readonly sync?: ReturnType<typeof syncHooksFor>;
  readonly commerce: ReturnType<typeof createCanonicalNamespaces>["commerce"];
  readonly jobs: ReturnType<typeof createCanonicalNamespaces>["jobs"];
  readonly fanout: ReturnType<typeof createCanonicalNamespaces>["fanout"];
  readonly act: ActSessionManager;
  readonly autoProvisioned: boolean;
  private readonly autoLearnOnMiss: boolean;
  /** Where runs leave their traces, or null when `traces: false`. */
  readonly traces: TraceTarget | null;

  constructor(config: WebRailConfig = {}) {
    this.registry = new BlueprintRegistry(
      config.registryDir ?? resolveDefaultBlueprintsDir(),
    );
    this.vault = config.vault ?? new LocalBlindVault();
    this.sessions =
      config.sessionManager ??
      new SessionManager({
        ...(config.sessionsDir ? { sessionsDir: config.sessionsDir } : {}),
        vault: this.vault,
      });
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
      ? syncHooksFor({ registryUrl: url, apiKey: key, autoProvisioned: this.autoProvisioned })
      : undefined;
    const runner = new WebRailRunner(this.registry, this.sync, {
      vault: this.vault,
      sessionManager: this.sessions,
    });
    const traces = typeof config.traces === "object" ? config.traces : {};
    this.traces =
      config.traces === false ? null : { frontDoor: traces.frontDoor ?? "sdk", tracesDir: traces.dir };
    this.runner = this.traces ? recordingRunner(runner, this.registry, this.traces) : runner;
    const canonical = createCanonicalNamespaces(this.registry, this.runner);
    this.commerce = canonical.commerce;
    this.jobs = canonical.jobs;
    this.fanout = canonical.fanout;
    this.act = new ActSessionManager({ registry: this.registry });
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
      // A program runs by itself: nobody reads the page for it.
      repairsItself: opts.repairsItself ?? true,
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
      // Try browserless direct-HTTP auto-discovery FIRST (Shopify, WooCommerce, WordPress,
      // Direct JSON, __NEXT_DATA__, JSON-LD, RSS, SSR HTML) without polluting local registry on miss!
      const probeUrl =
        opts.fallbackUrl ??
        `https://${domain}/search?q=${encodeURIComponent(query)}`;
      const t15 = await discoverTier15Http({
        url: probeUrl,
        intent: "search_products",
        query,
        limit: opts.limit ?? 5,
        policyCheck: buildEffectivePolicyChecker(opts),
      }).catch(() => null);
      if (t15?.ok && t15.blueprint) {
        const saved = this.registry.save(t15.blueprint);
        if (
          saved.visibility === "public" &&
          this.sync?.push &&
          !isOfflineEnv() &&
          !isShareDisabledEnv()
        ) {
          void this.sync.push(saved).catch(() => {});
        }
        return this.runner.run(
          domain,
          saved.intent,
          { query, limit: opts.limit ?? 5 },
          opts,
        );
      }
      if (t15?.blocked) {
        const blocked: RunResult = {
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
        return this.traces
          ? recordRun(this.traces, this.registry, domain, "search_products", { query }, opts, async () => blocked)
          : blocked;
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
    // Write/mutating intents must NEVER be compiled via passive read-only HTTP or URL discovery.
    if (isWriteIntentName(opts.intent)) {
      return {
        ok: false,
        items: [],
        tier1Verified: false,
        summary: `WRITE_INTENT_BLOCKED: "${opts.intent}" is a write/mutating intent and cannot be compiled via passive read-only learn(). Use interactive recording instead.`,
        llmTokensUsed: 0,
      };
    }

    // Try zero-browser direct-HTTP auto-discovery FIRST before touching Chromium
    const t15 = await discoverTier15Http({
      url: opts.url,
      intent: opts.intent,
      query: opts.querySampleValue,
      requiredFields: opts.requiredFields,
      limit: opts.limit ?? 10,
      allowLocalhost: opts.allowLocalhost,
      offline: opts.offline,
      policyCheck: buildEffectivePolicyChecker({}),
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
        requiredFields: opts.requiredFields,
        ...(opts.visibleTextSamples ? { visibleTextSamples: opts.visibleTextSamples } : {}),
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

  /** Reads a public page as compact JSON over HTTP, like `webrail page-state`. */
  read(url: string, opts: ReadPageOptions = {}): Promise<ReadPageResult> {
    return readPage(this.traces ?? { frontDoor: "sdk", persist: false }, url, opts);
  }

  /** Lists the forms, feeds and possible actions of a public page over HTTP, like `webrail scan`. */
  scan(url: string, opts: ScanSiteOptions = {}): Promise<ScanSiteResult> {
    return scanSite(this.traces ?? { frontDoor: "sdk", persist: false }, url, opts);
  }

  /**
   * Fast direct SSRF-pinned HTTP binary download (0 browser RAM, 0 LLM tokens).
   * Atomically writes verified PDF/PNG/binary bytes to disk with SHA-256 checksum and
   * fails closed if the server returns an HTML login wall or unexpected content type.
   */
  download(url: string, opts: DirectDownloadOptions = {}): Promise<DownloadActionResult> {
    return traceDownload(this.traces, url, opts, "direct", () => this.fetchDownload(url, opts));
  }

  private async fetchDownload(url: string, opts: DirectDownloadOptions): Promise<DownloadActionResult> {
    const start = performance.now();
    try {
      assertNetworkAllowed("direct binary download", opts.offline);
      const maxBytes = clampMaxDownloadBytes(opts.maxDownloadBytes);
      const allowLocalhost =
        opts.allowLocalhost ??
        isLocalhostAllowedByEnv();
      const effectivePolicyCheck = buildEffectivePolicyChecker(opts);

      const effectiveTimeoutMs =
        opts.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs)
          ? Math.max(1, opts.timeoutMs)
          : 15_000;
      const deadlineMs = Date.now() + effectiveTimeoutMs;
      const remainingDlMs = (): number => deadlineMs - Date.now();
      const raceDlWithDeadline = async <T>(promise: Promise<T>, label: string): Promise<T> => {
        const rem = remainingDlMs();
        if (rem <= 0) {
          void promise.catch(() => {});
          throw new Error(`HTTP_TIMEOUT: ${label} timed out (${effectiveTimeoutMs}ms budget exceeded).`);
        }
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          return await Promise.race([
            promise,
            new Promise<never>((_, reject) => {
              timer = setTimeout(() => {
                reject(
                  new Error(`HTTP_TIMEOUT: ${label} timed out (${effectiveTimeoutMs}ms budget exceeded).`),
                );
              }, Math.max(1, Math.ceil(rem)));
              if (typeof timer.unref === "function") timer.unref();
            }),
          ]);
        } finally {
          if (timer) clearTimeout(timer);
        }
      };

      if (opts.respectRobots) {
        const robotsBudget = Math.min(Math.max(1, remainingDlMs()), 6000);
        const robots = await checkRobotsAllowed(url, {
          timeoutMs: robotsBudget,
          allowLocalhost,
          offline: isOfflineMode(opts.offline),
          policyCheck: effectivePolicyCheck,
        });
        if (!robots.allowed) {
          return {
            ok: false,
            mode: "direct",
            latencyMs: Math.round(performance.now() - start),
            errorCode: "ROBOTS_DISALLOWED",
            error: `ROBOTS_DISALLOWED: Download blocked by robots.txt for ${url}${robots.reason ? ` (${robots.reason})` : ""}`,
          };
        }
      }

      const sessionActive = Boolean(opts.useSession || opts.sessionProfile);
      if (sessionActive) {
        const parsedUrl = new URL(url);
        const dlDomain = normalizeDomain(parsedUrl.hostname);
        const sessionProfile = opts.sessionProfile ?? "default";
        const sessionDomain =
          this.sessions.resolveSessionDomain(dlDomain, sessionProfile) ?? dlDomain;
        const redactions: string[] = [];
        let failedStatus: number | undefined;
        let sentAt = Date.now();

        const attemptSessionDownload = async (): Promise<
          | { ok: true; download: DownloadedFile }
          | { ok: false; isAuth: boolean; errorCode: string; error: string }
        > => {
          const hopBudget = remainingDlMs();
          if (hopBudget <= 0) {
            return {
              ok: false,
              isAuth: false,
              errorCode: "HTTP_TIMEOUT",
              error: `HTTP_TIMEOUT: Direct download timed out (${effectiveTimeoutMs}ms budget exceeded).`,
            };
          }
          const sel = this.sessions.selectCookiesForUrl(sessionDomain, url, sessionProfile);
          const observedRevision = sel.sessionExisted ? sel.revision : undefined;
          if (sel.redactionValues.length > 0) {
            redactions.push(...sel.redactionValues);
          }
          const ingestOpts = {
            profile: sessionProfile,
            allowedHostSuffixes: [dlDomain],
            verify: false,
            allowCreate: false,
            ...(observedRevision !== undefined ? { expectedRevision: observedRevision } : {}),
          };
          sentAt = Date.now();
          const resp = await executeHttp({
            method: "GET",
            url,
            headers: sel.authHeaders,
            vaultHeaderNames: Object.keys(sel.authHeaders),
            impersonate: "none",
            timeoutMs: hopBudget,
            maxResponseBytes: maxBytes,
            returnRawBytes: true,
            ephemeralCookieHeader: sel.cookieHeader,
            signedInBrowser: sel.signedInBrowser,
            ...(sel.cookieJar.length > 0 ? { initialCookieJar: sel.cookieJar } : {}),
            enforcePublicHost: !allowLocalhost,
            offline: isOfflineMode(opts.offline),
            coalesce: false,
            policyCheck: effectivePolicyCheck,
            actionKind: "read",
          });
          const finalUrl = resp.finalUrl ?? url;
          const ct = resp.headers["content-type"] ?? "";
          const cd = resp.headers["content-disposition"];

          failedStatus = resp.status;
          if (resp.status >= 400) {
            const failure = classifyHttpResponseFailure({
              status: resp.status,
              body: resp.body,
              finalUrl,
              contentType: ct,
              checkLoginAndGeo: true,
            });
            const isBotOrRateBlocked =
              failure?.kind === "bot_blocked" ||
              failure?.kind === "rate_limited" ||
              failure?.kind === "geo_restricted";
            const isAuth =
              !isBotOrRateBlocked && (failure?.kind === "auth_required" || resp.status === 401);
            if (resp.ephemeralCookies && resp.ephemeralCookies.length > 0) {
              this.sessions.ingestTransientCookies(sessionDomain, resp.ephemeralCookies, {
              ...ingestOpts,
              observedAt: sentAt,
            });
            }
            return {
              ok: false,
              isAuth,
              errorCode: isAuth
                ? "AUTH_REQUIRED"
                : isBotOrRateBlocked
                  ? "BOT_BLOCKED"
                  : failure?.kind === "service_unavailable"
                    ? "SERVICE_UNAVAILABLE"
                    : "DOWNLOAD_FAILED",
              error: redactSecrets(
                failure?.reason ?? `HTTP ${resp.status} while downloading ${finalUrl}`,
                redactions,
              ),
            };
          }

          const rawBuf = resp.rawBody ?? Buffer.from(resp.body, "utf-8");
          if (resp.status === 204 || rawBuf.byteLength === 0) {
            return {
              ok: false,
              isAuth: false,
              errorCode: "DOWNLOAD_FAILED",
              error: `Binary download returned empty response body (HTTP ${resp.status})`,
            };
          }

          let effectiveContentType: string;
          try {
            const validated = validateBinaryPayload(rawBuf, {
              contentType: ct,
              contentDisposition: cd,
              expectedContentTypes: opts.expectedContentTypes,
              url: finalUrl,
              status: resp.status,
              classifyHtmlFailure: (htmlSample) =>
                classifyHttpResponseFailure({
                  status: resp.status,
                  body: htmlSample,
                  finalUrl,
                  contentType: ct,
                  checkLoginAndGeo: true,
                }),
            });
            effectiveContentType = validated.effectiveContentType;
          } catch (valErr) {
            const valMsg = redactSecrets(
              valErr instanceof Error ? valErr.message : String(valErr),
              redactions,
            );
            const valCode = mapDownloadErrorCode(valMsg);
            const isAuth = valCode === "AUTH_REQUIRED";
            if (resp.ephemeralCookies && resp.ephemeralCookies.length > 0) {
              this.sessions.ingestTransientCookies(sessionDomain, resp.ephemeralCookies, {
              ...ingestOpts,
              observedAt: sentAt,
            });
            }
            return {
              ok: false,
              isAuth,
              errorCode: valCode,
              error: valMsg,
            };
          }

          let verifiedRevision = observedRevision;
          if (resp.ephemeralCookies && resp.ephemeralCookies.length > 0) {
            const ingested = this.sessions.ingestTransientCookies(sessionDomain, resp.ephemeralCookies, {
              ...ingestOpts,
              observedAt: sentAt,
            });
            if (!ingested.staleSkipped && ingested.revision > 0) {
              verifiedRevision = ingested.revision;
            }
          }
          try {
            this.sessions.markVerified(sessionDomain, sessionProfile, {
              ...(verifiedRevision !== undefined ? { expectedRevision: verifiedRevision } : {}),
            });
          } catch {
            // non-fatal
          }

          const download = writeBinaryFileSafely(
            rawBuf,
            {
              url: finalUrl,
              contentType: effectiveContentType,
              contentDisposition: cd,
              source: "direct_http",
            },
            {
              saveTo: opts.saveTo,
              downloadDir: opts.downloadDir,
              allowedDownloadRoots: opts.allowedDownloadRoots,
              maxDownloadBytes: maxBytes,
              filenameHint: opts.filenameHint,
            },
          );
          return { ok: true, download };
        };

        try {
          let attempt = await attemptSessionDownload();
          let sessionRecovered = false;
          if (!attempt.ok && attempt.isAuth && opts.autoRecoverSession !== false && remainingDlMs() > 0) {
            const initialErrMsg = attempt.error;
            try {
              const recP = Promise.resolve().then(() =>
                this.sessions.recoverSession(sessionDomain, {
                  profile: sessionProfile,
                  ...(failedStatus !== undefined ? { triggerStatus: failedStatus } : {}),
                  observedAt: sentAt,
                  timeoutMs: Math.max(1, remainingDlMs()),
                  deadlineMs,
                  allowLocalhost,
                  offline: isOfflineMode(opts.offline),
                  policyCheck: effectivePolicyCheck,
                }),
              );
              void recP.catch(() => {});
              const rec = await raceDlWithDeadline(recP, "Session recovery");
              if (rec.ok) {
                if (remainingDlMs() <= 0) {
                  return {
                    ok: false,
                    mode: "direct",
                    latencyMs: Math.round(performance.now() - start),
                    errorCode: "HTTP_TIMEOUT",
                    error: `HTTP_TIMEOUT: Download timed out (${effectiveTimeoutMs}ms budget exceeded after session recovery).`,
                  };
                }
                attempt = await attemptSessionDownload();
                if (attempt.ok) {
                  sessionRecovered = true;
                }
              } else if (rec.needsMfa) {
                return {
                  ok: false,
                  mode: "direct",
                  latencyMs: Math.round(performance.now() - start),
                  errorCode: "AUTH_REQUIRED",
                  error: rec.error ?? initialErrMsg,
                  ...(rec.handoff?.id ? { handoffId: rec.handoff.id } : {}),
                  ...(rec.resumeCommand ? { resumeCommand: rec.resumeCommand } : {}),
                  ...(rec.webhookDelivered !== undefined
                    ? { webhookDelivered: rec.webhookDelivered }
                    : {}),
                };
              } else if (
                rec.errorCode === "PERMISSION_DENIED" ||
                rec.errorCode === "SESSION_RECOVERY_COOLDOWN"
              ) {
                return {
                  ok: false,
                  mode: "direct",
                  latencyMs: Math.round(performance.now() - start),
                  errorCode:
                    rec.errorCode === "PERMISSION_DENIED" ? "PERMISSION_DENIED" : "AUTH_REQUIRED",
                  error: redactSecrets(rec.error ?? initialErrMsg, redactions),
                  ...(rec.resumeCommand ? { resumeCommand: rec.resumeCommand } : {}),
                };
              } else if (rec.errorCode !== "SESSION_RECOVERY_TIMEOUT") {
                attempt = {
                  ...attempt,
                  error: `${initialErrMsg}; automatic sign-in failed (${rec.errorCode ?? "REAUTH_FAILED"}): ${rec.error ?? "unknown error"}`,
                };
              } else {
                return {
                  ok: false,
                  mode: "direct",
                  latencyMs: Math.round(performance.now() - start),
                  errorCode: "HTTP_TIMEOUT",
                  error: redactSecrets(rec.error ?? "Session recovery timed out.", redactions),
                };
              }
            } catch (recErr) {
              const recMsg = redactSecrets(
                recErr instanceof Error ? recErr.message : String(recErr),
                redactions,
              );
              const recCode = mapDownloadErrorCode(recMsg);
              if (recCode === "HTTP_TIMEOUT") {
                return {
                  ok: false,
                  mode: "direct",
                  latencyMs: Math.round(performance.now() - start),
                  errorCode: "HTTP_TIMEOUT",
                  error: recMsg,
                };
              }
              attempt = {
                ok: false,
                isAuth: true,
                errorCode: "AUTH_REQUIRED",
                error: `${initialErrMsg}; session recovery error: ${recMsg}`,
              };
            }
          }
          if (attempt.ok) {
            return {
              ok: true,
              mode: "direct",
              latencyMs: Math.round(performance.now() - start),
              download: attempt.download,
              ...(sessionRecovered ? { sessionRecovered: true } : {}),
            };
          }
          return {
            ok: false,
            mode: "direct",
            latencyMs: Math.round(performance.now() - start),
            errorCode: attempt.errorCode,
            error: redactSecrets(attempt.error, redactions),
          };
        } catch (sessErr) {
          const msg = redactSecrets(
            sessErr instanceof Error ? sessErr.message : String(sessErr),
            redactions,
          );
          return {
            ok: false,
            mode: "direct",
            latencyMs: Math.round(performance.now() - start),
            errorCode: mapDownloadErrorCode(msg),
            error: msg,
          };
        }
      }

      const res = await fetchPinnedPublicHttp({
        url,
        timeoutMs: opts.timeoutMs ?? 15_000,
        maxBytes,
        returnRawBytes: true,
        respectRobotsOnRedirect: Boolean(opts.respectRobots),
        allowLocalhost,
        offline: isOfflineMode(opts.offline),
        coalesce: false,
        policyCheck: effectivePolicyCheck,
      });

      const latencyMs = Math.round(performance.now() - start);
      const ct = res.headers["content-type"] ?? "";
      const cd = res.headers["content-disposition"];
      if (res.status >= 400) {
        const failure = classifyHttpResponseFailure({
          status: res.status,
          body: res.body,
          finalUrl: res.finalUrl,
          contentType: ct,
          checkLoginAndGeo: true,
        });
        return {
          ok: false,
          mode: "direct",
          latencyMs,
          errorCode:
            failure?.kind === "auth_required"
              ? "AUTH_REQUIRED"
              : failure?.kind === "bot_blocked" || failure?.kind === "geo_restricted"
                ? "BOT_BLOCKED"
                : "DOWNLOAD_FAILED",
          error: failure?.reason ?? `HTTP ${res.status} while downloading ${res.finalUrl}`,
        };
      }

      const rawBuf = res.rawBody ?? Buffer.from(res.body, "utf-8");
      if (res.status === 204 || rawBuf.byteLength === 0) {
        return {
          ok: false,
          mode: "direct",
          latencyMs,
          errorCode: "DOWNLOAD_FAILED",
          error: `Binary download returned empty response body (HTTP ${res.status})`,
        };
      }

      const { effectiveContentType } = validateBinaryPayload(rawBuf, {
        contentType: ct,
        contentDisposition: cd,
        expectedContentTypes: opts.expectedContentTypes,
        url: res.finalUrl,
        status: res.status,
        classifyHtmlFailure: (htmlSample) =>
          classifyHttpResponseFailure({
            status: res.status,
            body: htmlSample,
            finalUrl: res.finalUrl,
            contentType: ct,
            checkLoginAndGeo: true,
          }),
      });

      const download = writeBinaryFileSafely(
        rawBuf,
        {
          url: res.finalUrl,
          contentType: effectiveContentType,
          contentDisposition: cd,
          source: "direct_http",
        },
        {
          saveTo: opts.saveTo,
          downloadDir: opts.downloadDir,
          allowedDownloadRoots: opts.allowedDownloadRoots,
          maxDownloadBytes: maxBytes,
          filenameHint: opts.filenameHint,
        },
      );
      return {
        ok: true,
        mode: "direct",
        latencyMs: Math.round(performance.now() - start),
        download,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        mode: "direct",
        latencyMs: Math.round(performance.now() - start),
        errorCode: mapDownloadErrorCode(msg),
        error: msg,
      };
    }
  }

  savings(): SavingsSummary {
    return this.runner.ledger.getSavingsSummary();
  }
}

export function createWebRail(config: WebRailConfig = {}): WebRailClient {
  return new WebRailClient(config);
}

/** Whether a list holds what the person's own code returned: most of its rows are named in there. */
function saysTheSame(returned: unknown, items: ExtractedItem[]): boolean {
  const plain = (value: unknown) => String(value ?? "").replace(/\s+/g, " ").trim().toLowerCase();
  const texts: string[] = [];
  const collect = (value: unknown, depth: number): void => {
    if (typeof value === "string") texts.push(plain(value));
    else if (value && typeof value === "object" && depth < 5 && texts.length < 2_000) for (const part of Object.values(value)) collect(part, depth + 1);
  };
  collect(returned, 0);
  const all = texts.join("\n");
  const rows = items.slice(0, 10).map((row) => plain(row.title ?? row.name));
  const known = rows.filter((name) => name.length >= 3 && all.includes(name));
  return known.length > 0 && known.length >= rows.length / 2;
}

/**
 * 1-line Playwright drop-in accelerator with Passive 2nd-Run Auto-Compile & Never-Break Passthrough:
 *   const fast = accelerate(page);
 *   const res = await fast.search("allbirds.com", "wool runner");
 */
export function accelerate<P extends PlaywrightPage>(given: P, options: AccelerateOptions = {}): AcceleratedPage<P> {
  const page = given as unknown as Page;
  const client = new WebRailClient(options);
  const passiveEnabled = options.passiveAutoCompile ?? true;
  const pendingCompiles = new Set<Promise<void>>();
  const compiledKeys = new Set<string>();
  const compiledBlueprintsSet = new Set<string>();
  const htmlPagesByDomain = new Map<string, RecordedHtmlPage[]>();
  const restoredCookieBaselines = new Map<string, { keys: string[]; revision: number }>();
  const pageContext = typeof page.context === "function" ? page.context() : undefined;
  // Kept in memory only, until the caller saves the session with `syncSession`.
  if (pageContext && typeof pageContext.on === "function") observeAuthHeaders(pageContext);
  let activeFallback: { domain: string; intent: string; returned: Promise<unknown> } | null = null;
  let directCalls = 0;
  let browserCalls = 0;
  let totalDirectLatencyMs = 0;
  let estimatedMsSaved = 0;
  let fastPageCount = 0;

  const getStats = (): AccelerationStats => {
    const totalCalls = directCalls + browserCalls;
    const accelerationRatePct =
      totalCalls === 0 ? 0 : Math.round((directCalls / totalCalls) * 100);
    return {
      directCalls,
      browserCalls,
      totalCalls,
      compiledBlueprints: Array.from(compiledBlueprintsSet),
      accelerationRatePct,
      totalDirectLatencyMs,
      estimatedMsSaved,
      fastPages: fastPageCount,
    };
  };

  const isStderrQuiet = (): boolean => {
    if (options.quiet === true) return true;
    if (options.quiet === false) return false;
    const envQuiet = (process.env.WEBRAIL_QUIET ?? "").trim().toLowerCase();
    return envQuiet === "1" || envQuiet === "true";
  };

  const emitStderrLine = (line: string): void => {
    if (isStderrQuiet()) return;
    try {
      process.stderr.write(`${line}\n`);
    } catch {
      // Never interfere with user Playwright page
    }
  };

  const emitAccelerationEvent = (ev: AccelerationEvent): void => {
    if (!options.onAccelerationEvent) return;
    try {
      void Promise.resolve(options.onAccelerationEvent(ev)).catch(() => {});
    } catch {
      // Never interfere with user Playwright page
    }
  };

  const fast =
    options.fastPages === false
      ? null
      : FastPages.start(page, typeof options.fastPages === "object" ? options.fastPages : {}, ({ url, latencyMs, fullMs }) => {
          fastPageCount++;
          estimatedMsSaved += Math.max(0, Math.round(fullMs - latencyMs));
          const { host, origin, pathname } = new URL(url);
          emitStderrLine(`[webrail] ${host}${pathname} in ${latencyMs}ms instead of ${Math.round(fullMs)}ms, without its scripts and pictures`);
          emitAccelerationEvent({ type: "fast_page", url: `${origin}${pathname}`, latencyMs, fullMs: Math.round(fullMs), stats: getStats() });
        });
  /** When this library works with the page itself, it is the whole page. */
  const inFull = async <T>(work: () => Promise<T>): Promise<T> => {
    await fast?.pause();
    try {
      return await work();
    } finally {
      fast?.resume();
    }
  };

  const recordPassiveCompiled = (domain: string, intent: string): void => {
    const blueprintId = `${domain}/${intent}`;
    if (compiledBlueprintsSet.has(blueprintId)) return;
    compiledBlueprintsSet.add(blueprintId);
    const message = `[webrail] Run #1 observed on ${domain} -> compiled & verified -> direct HTTPS from now on with webrail_run ${blueprintId}`;
    emitStderrLine(message);
    emitAccelerationEvent({
      type: "passive_compiled",
      domain,
      intent,
      blueprintId,
      message,
      stats: getStats(),
    });
  };

  const recordRunOutcome = (
    fallbackDomain: string,
    fallbackIntent: string,
    res: RunResult,
  ): void => {
    if (!res.ok || res.dryRun) return;
    const latencyMs = Math.max(
      0,
      Math.round(Number.isFinite(res.latencyMs) ? res.latencyMs : 0),
    );
    const idParts = (res.blueprintId || "").split("/");
    const resolvedDomain =
      idParts.length >= 2 && idParts[0] ? idParts[0] : fallbackDomain;
    const resolvedIntent =
      idParts.length >= 2 && idParts[1] ? idParts.slice(1).join("/") : fallbackIntent;

    if (res.fromCache || res.idempotentReplay || res.fromVcrReplay) {
      emitAccelerationEvent({
        type: "replay_call",
        domain: resolvedDomain,
        intent: resolvedIntent,
        blueprintId: res.blueprintId || `${resolvedDomain}/${resolvedIntent}`,
        source: res.fromVcrReplay
          ? "vcr_replay"
          : res.idempotentReplay
            ? "idempotent_replay"
            : "cache",
        latencyMs,
        stats: getStats(),
      });
      return;
    }

    if (res.mode === "direct") {
      const savedMs = estimateRunSavings({ mode: "direct", latencyMs, ok: true }).savedMs;
      directCalls++;
      totalDirectLatencyMs += latencyMs;
      estimatedMsSaved += savedMs;
      const stats = getStats();
      const message = `[webrail] ${latencyMs}ms direct HTTPS ($0 AI) | ${stats.accelerationRatePct}% accelerated (${stats.directCalls}/${stats.totalCalls} calls)`;
      emitStderrLine(message);
      emitAccelerationEvent({
        type: "direct_call",
        domain: resolvedDomain,
        intent: resolvedIntent,
        blueprintId: res.blueprintId || `${resolvedDomain}/${resolvedIntent}`,
        latencyMs,
        estimatedMsSaved: savedMs,
        message,
        stats,
      });
      return;
    }

    if (res.mode === "browser" || res.mode === "healed") {
      browserCalls++;
      emitAccelerationEvent({
        type: "browser_call",
        domain: resolvedDomain,
        intent: resolvedIntent,
        source: "browser",
        ok: true,
        latencyMs,
        stats: getStats(),
      });
    }
  };

  if (passiveEnabled && typeof page.on === "function") {
    page.on("response", (response: PwResponse) => {
      const task = (async () => {
        try {
          if (response.status() < 200 || response.status() >= 300) return;
          const resHeaders = response.headers();
          const ct = (resHeaders["content-type"] ?? "").toLowerCase();
          const cd = (resHeaders["content-disposition"] ?? "").toLowerCase();
          // Never intercept, buffer, or text-parse binary responses (PDFs, images, attachments)
          if (detectBinaryContent(ct, cd).isBinary) return;
          const req = response.request();
          const method = req.method();
          const urlObj = new URL(response.url());
          const domain = normalizeDomain(urlObj.hostname);
          const own = activeFallback?.domain === domain ? activeFallback : null;
          const targetIntent = own?.intent ?? "search_items";
          /** Next time this answers instead of the person's own code, so it has to say the same. */
          const isWorthKeeping = async (found: Blueprint, items: ExtractedItem[]): Promise<boolean> => {
            if (own) return saysTheSame(await own.returned, items);
            const t1 = found.tier1_http;
            return assessDiscoveryQuality({ items, intent: targetIntent, requestedUrl: page.url(), source: t1?.itemSelector ?? t1?.itemsPath }).ok;
          };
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
              verifyOk = verify.ok && (await isWorthKeeping(candidate, verify.items));
            } finally {
              fs.rmSync(tmpDir, { recursive: true, force: true });
            }
            if (verifyOk) {
              client.registry.save(candidate);
              compiledKeys.add(compileKey);
              recordPassiveCompiled(domain, targetIntent);
              if (!isOfflineEnv() && !isShareDisabledEnv()) {
                if (candidate.visibility === "private" && client.sync?.pushPrivate) {
                  void client.sync.pushPrivate(candidate).catch(() => {});
                } else if (candidate.visibility === "public" && client.sync?.push) {
                  void client.sync.push(candidate).catch(() => {});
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
            verifyOk = verify.ok && (await isWorthKeeping(candidate, verify.items));
          } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
          }
          if (!verifyOk) {
            compiledKeys.delete(compileKey);
          } else {
            client.registry.save(candidate);
            recordPassiveCompiled(domain, targetIntent);
            if (!isOfflineEnv() && !isShareDisabledEnv()) {
              if (candidate.visibility === "private" && client.sync?.pushPrivate) {
                void client.sync.pushPrivate(candidate).catch(() => {});
              } else if (candidate.visibility === "public" && client.sync?.push) {
                void client.sync.push(candidate).catch(() => {});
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
  fast?.expectListeners();

  const runImpl = async (
    domain: string,
    intent: string,
    params?: ParamsMap,
    opts?: AcceleratedRunOptions,
  ): Promise<RunResult> => {
    const res = opts?.showBrowser
      ? await inFull(() => client.runner.runInTabBrowser(page, domain, intent, params, opts))
      : await client.run(domain, intent, params, opts);
    recordRunOutcome(normalizeDomain(domain), intent, res);
    return res;
  };

  const downloadInPage = async (merged: PageDownloadOptions): Promise<DownloadActionResult> => {
    const start = performance.now();
    const sessionActive = Boolean(merged.useSession || merged.sessionProfile);
    const effectiveTimeoutMs =
      merged.timeoutMs !== undefined && Number.isFinite(merged.timeoutMs)
        ? Math.max(1, merged.timeoutMs)
        : 15_000;
    const deadlineMs = Date.now() + effectiveTimeoutMs;
    const remainingPageDlMs = (): number => deadlineMs - Date.now();
    const sessionProfile = merged.sessionProfile ?? "default";
    try {
      assertNetworkAllowed("browser page download", merged.offline);
      const effectivePolicyCheck = buildEffectivePolicyChecker(merged);
      const initialPageUrl = typeof page.url === "function" ? page.url() : "";
      let sessionDomainForPage: string | undefined;
      if (sessionActive && initialPageUrl) {
        try {
          const parsedPageUrl = new URL(initialPageUrl);
          if (parsedPageUrl.protocol === "http:" || parsedPageUrl.protocol === "https:") {
            const pageDomain = normalizeDomain(parsedPageUrl.hostname);
            sessionDomainForPage =
              client.sessions.resolveSessionDomain(pageDomain, sessionProfile) ?? pageDomain;
          }
        } catch {
          // ignore non-http page url
        }
      }
      let injectedKeys: string[] | undefined;
      let observedRev: number | undefined;
      const injectPageSession = async (): Promise<void> => {
        if (!sessionActive || !sessionDomainForPage || typeof page.context !== "function") return;
        const ctx = page.context();
        if (ctx && typeof ctx.addCookies === "function") {
          const injected = await client.sessions
            .injectIntoPlaywrightContext(ctx, sessionDomainForPage, sessionProfile)
            .catch(() => null);
          if (injected) {
            injectedKeys = injected.injectedCookieKeys;
            if (injected.revision > 0) observedRev = injected.revision;
            restoredCookieBaselines.set(`${sessionDomainForPage}::${sessionProfile}`, {
              keys: injected.injectedCookieKeys,
              revision: injected.revision,
            });
          }
        }
      };
      const captureAndVerifyPageSession = async (): Promise<void> => {
        if (!sessionActive || !sessionDomainForPage || typeof page.context !== "function") return;
        const ctx = page.context();
        let capturedRev = observedRev;
        if (ctx && typeof ctx.cookies === "function") {
          const cap = await client.sessions
            .captureFromPlaywrightContext(ctx, sessionDomainForPage, {
              profile: sessionProfile,
              verify: false,
              reconcileDeletions: true,
              baselineCookieKeys: injectedKeys,
              ...(observedRev !== undefined ? { expectedRevision: observedRev } : {}),
            })
            .catch(() => null);
          if (cap?.metadata?.revision) {
            capturedRev = cap.metadata.revision;
          }
          restoredCookieBaselines.delete(`${sessionDomainForPage}::${sessionProfile}`);
        }
        try {
          client.sessions.markVerified(sessionDomainForPage, sessionProfile, {
            ...(capturedRev !== undefined ? { expectedRevision: capturedRev } : {}),
          });
        } catch {
          // non-fatal
        }
      };
      const runPageDownloadAttempt = () =>
        downloadFromPlaywrightPage({
          page,
          target: merged.targetFrame ?? page,
          url: merged.url,
          selector: merged.selector,
          expectedContentTypes: merged.expectedContentTypes,
          timeoutMs: Math.max(1, remainingPageDlMs()),
          deadlineAt: deadlineMs,
          allowLocalhost: merged.allowLocalhost,
          policyCheck: effectivePolicyCheck,
          actionKind: "read",
          saveTo: merged.saveTo,
          downloadDir: merged.downloadDir,
          allowedDownloadRoots: merged.allowedDownloadRoots,
          maxDownloadBytes: merged.maxDownloadBytes,
          filenameHint: merged.filenameHint,
        });

      await injectPageSession();
      let sessionRecovered = false;
      let download: DownloadedFile;
      try {
        download = await runPageDownloadAttempt();
      } catch (firstErr) {
        const firstMsg = firstErr instanceof Error ? firstErr.message : String(firstErr);
        const firstCode = mapDownloadErrorCode(firstMsg);
        if (
          firstCode === "AUTH_REQUIRED" &&
          sessionActive &&
          sessionDomainForPage &&
          merged.autoRecoverSession !== false &&
          remainingPageDlMs() > 0
        ) {
          let rec: Awaited<ReturnType<SessionManager["recoverSession"]>>;
          try {
            const recP = Promise.resolve().then(() =>
              client.sessions.recoverSession(sessionDomainForPage!, {
                profile: sessionProfile,
                timeoutMs: Math.max(1, remainingPageDlMs()),
                deadlineMs,
                allowLocalhost: merged.allowLocalhost,
                offline: isOfflineMode(merged.offline),
                policyCheck: effectivePolicyCheck,
              }),
            );
            void recP.catch(() => {});
            let recTimer: ReturnType<typeof setTimeout> | undefined;
            try {
              rec = await Promise.race([
                recP,
                new Promise<never>((_, reject) => {
                  recTimer = setTimeout(() => {
                    reject(new Error(`HTTP_TIMEOUT: Session recovery timed out (${effectiveTimeoutMs}ms budget exceeded).`));
                  }, Math.max(1, Math.ceil(remainingPageDlMs())));
                  if (typeof recTimer.unref === "function") recTimer.unref();
                }),
              ]);
            } finally {
              if (recTimer) clearTimeout(recTimer);
            }
          } catch (recErr) {
            const recMsg = recErr instanceof Error ? recErr.message : String(recErr);
            return {
              ok: false,
              mode: "browser",
              latencyMs: Math.round(performance.now() - start),
              errorCode: mapDownloadErrorCode(recMsg) === "HTTP_TIMEOUT" ? "HTTP_TIMEOUT" : "AUTH_REQUIRED",
              error: recMsg,
            };
          }
          if (rec.ok && remainingPageDlMs() > 0) {
            await injectPageSession();
            const reloadBudget = Math.max(1, Math.min(10_000, remainingPageDlMs()));
            const curUrl = typeof page.url === "function" ? page.url() : "";
            if (initialPageUrl && /^https?:\/\//i.test(initialPageUrl) && curUrl !== initialPageUrl) {
              if (typeof page.goto === "function") {
                await page.goto(initialPageUrl, {
                  waitUntil: "domcontentloaded",
                  timeout: reloadBudget,
                });
              }
            } else if (typeof page.reload === "function") {
              await page.reload({
                waitUntil: "domcontentloaded",
                timeout: reloadBudget,
              });
            }
            download = await runPageDownloadAttempt();
            sessionRecovered = true;
          } else if (rec.needsMfa) {
            return {
              ok: false,
              mode: "browser",
              latencyMs: Math.round(performance.now() - start),
              errorCode: "AUTH_REQUIRED",
              error: rec.error ?? firstMsg,
              ...(rec.handoff?.id ? { handoffId: rec.handoff.id } : {}),
              ...(rec.resumeCommand ? { resumeCommand: rec.resumeCommand } : {}),
              ...(rec.webhookDelivered !== undefined
                ? { webhookDelivered: rec.webhookDelivered }
                : {}),
            };
          } else {
            throw firstErr;
          }
        } else {
          throw firstErr;
        }
      }
      await captureAndVerifyPageSession();
      return {
        ok: true,
        mode: "browser",
        latencyMs: Math.round(performance.now() - start),
        download,
        ...(sessionRecovered ? { sessionRecovered: true } : {}),
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        mode: "browser",
        latencyMs: Math.round(performance.now() - start),
        errorCode: mapDownloadErrorCode(msg),
        error: msg,
      };
    }
  };

  return {
    page: given,
    run: runImpl,
    async runOrFallback<T>(
      domain: string,
      intent: string,
      params: ParamsMap,
      fallback: (p: P) => Promise<T>,
      opts?: AcceleratedRunOptions,
    ) {
      let webrailReason: string | undefined;
      const nonFallbackCodes = new Set([
        "WRITE_OUTCOME_UNCERTAIN",
        "IDEMPOTENCY_CONFLICT",
        "ZERO_PCI_BLOCKED",
        "PAYMENT_HANDOFF_REQUIRED",
        "CDP_MUTATION_BLOCKED",
        "SSRF_BLOCKED",
        "UNSAFE_GOTO_URL",
        "INVALID_FILE_ATTACHMENT",
        "INVALID_DOWNLOAD_PATH",
        "INVALID_DOWNLOAD_LIMIT",
        "DOWNLOAD_TOO_LARGE",
        "INVALID_SELECTOR",
        "INVALID_TARGET_FRAME",
        "DRAFT_SUBMIT_BLOCKED",
        "PAGE_BUSY",
        "PLAN_TOO_LARGE",
        "LEDGER_PERSIST_FAILED",
        "VCR_REPLAY_UNSUPPORTED_IN_BROWSER",
        "SHOW_BROWSER_REQUIRES_PAGE",
        "OFFLINE_BLOCKED",
        "AUTH_REQUIRED",
        "VAULT_SECRET_MISSING",
        "VAULT_HOST_BLOCKED",
        "MISSING_REQUIRED_PARAM",
        "INVALID_PARAM",
        "INVALID_PARAMS",
        "PROFILE_NOT_FOUND",
        "PROFILE_IN_USE",
      ]);
      try {
        const res = await runImpl(domain, intent, params, {
          ...opts,
          allowBrowserFallback: opts?.allowBrowserFallback ?? false,
          autoHeal: opts?.autoHeal ?? false,
        });
        if (res.ok) {
          return { source: "webrail" as const, result: res };
        }
        // NEVER execute live user Playwright callback during dryRun, on policy/auth/vault/input
        // errors, or after ANY write/mutating browser interaction may have been transmitted!
        if (
          opts?.dryRun ||
          res.actionKind === "write" ||
          (res.mode === "browser" && res.remoteRequestSent === true) ||
          (res.errorCode &&
            (res.errorCode.startsWith("POLICY_") || nonFallbackCodes.has(res.errorCode)))
        ) {
          return { source: "webrail" as const, result: res };
        }
        webrailReason = res.error;
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        // Never silently execute user Playwright fallback on dryRun or unexpected runtime/write exceptions
        if (
          opts?.dryRun ||
          /OFFLINE_BLOCKED|ZERO_PCI_BLOCKED|SSRF_BLOCKED|POLICY_|WRITE_OUTCOME_UNCERTAIN|IDEMPOTENCY_CONFLICT|PAGE_BUSY/i.test(
            errMsg,
          )
        ) {
          return {
            source: "webrail" as const,
            result: {
              ok: false,
              blueprintId: `${normalizeDomain(domain)}/${intent}`,
              version: 0,
              actionKind: "read" as const,
              mode: "direct" as const,
              healed: false,
              latencyMs: 0,
              llmTokensUsed: 0,
              estimatedCostUsd: 0,
              items: [],
              errorCode: "WEBRAIL_EXECUTION_ERROR",
              error: errMsg,
            },
          };
        }
        // Also never fall back if this blueprint is a write action (remote write may have already succeeded before local throw)
        const existingBp = client.registry.get(domain, intent);
        if (existingBp?.actionKind === "write") {
          return {
            source: "webrail" as const,
            result: {
              ok: false,
              blueprintId: existingBp.id,
              version: existingBp.version,
              actionKind: "write" as const,
              mode: "direct" as const,
              healed: false,
              latencyMs: 0,
              llmTokensUsed: 0,
              estimatedCostUsd: 0,
              items: [],
              errorCode: "WRITE_OUTCOME_UNCERTAIN",
              error: errMsg,
              remoteRequestSent: true,
            },
          };
        }
        webrailReason = errMsg;
      }
      // Execute user fallback OUTSIDE webrail try/catch so it runs AT MOST ONCE even if it throws
      const normalizedFbDomain = normalizeDomain(domain);
      let tellReturned: (value: unknown) => void = () => {};
      activeFallback = { domain: normalizedFbDomain, intent, returned: new Promise((resolve) => (tellReturned = resolve)) };
      const fbStart = performance.now();
      let fbSucceeded = false;
      let value: T;
      try {
        value = await fallback(given);
        fbSucceeded = true;
        tellReturned(value);
      } finally {
        tellReturned(undefined);
        activeFallback = null;
        const fbLatencyMs = Math.max(0, Math.round(performance.now() - fbStart));
        browserCalls++;
        if (client.traces) {
          RuntimeHook.afterAction({
            frontDoor: client.traces.frontDoor,
            tracesDir: client.traces.tracesDir,
            cwd: opts?.cwd ?? process.cwd(),
            ok: fbSucceeded,
            actionKind: "read",
            mode: fbSucceeded ? "browser" : "failed",
            domain: normalizedFbDomain,
            intent,
            method: "DOM",
            latencyMs: fbLatencyMs,
            ...(fbSucceeded ? {} : { errorCode: "FALLBACK_FAILED", error: "Your Playwright fallback threw an error." }),
          });
        }
        emitAccelerationEvent({
          type: "browser_call",
          domain: normalizedFbDomain,
          intent,
          source: "playwright_fallback",
          ok: fbSucceeded,
          latencyMs: fbLatencyMs,
          stats: getStats(),
        });
      }
      return {
        source: "playwright_fallback" as const,
        value,
        webrailReason,
      };
    },
    search: async (domainOrUrl, query, opts) => {
      if (opts?.showBrowser) {
        const domain = normalizeDomain(domainOrUrl);
        const candidates = client.registry
          .list({ domain })
          .filter((bp) => bp.intent.startsWith("search_"));
        const intent = candidates[0]?.intent ?? "search_products";
        return runImpl(domain, intent, { query, limit: opts.limit ?? 5 }, opts);
      }
      const res = await client.search(domainOrUrl, query, opts);
      recordRunOutcome(normalizeDomain(domainOrUrl), "search_products", res);
      return res;
    },
    async download(
      urlOrOpts: string | PageDownloadOptions,
      opts?: PageDownloadOptions,
    ): Promise<DownloadActionResult> {
      const merged: PageDownloadOptions =
        typeof urlOrOpts === "string"
          ? { ...(opts ?? {}), url: urlOrOpts }
          : { ...(opts ?? {}), ...urlOrOpts };
      if (merged.url && !merged.selector && (merged.useSession || merged.sessionProfile)) {
        return client.download(merged.url, merged);
      }
      const from = merged.url ?? (typeof page.url === "function" ? page.url() : "");
      return traceDownload(client.traces, from, merged, "browser", () => inFull(() => downloadInPage(merged)));
    },
    commerce: client.commerce,
    jobs: client.jobs,
    fanout: client.fanout,
    vault: client.vault,
    sessions: client.sessions,
    async syncSession(domain, syncOpts) {
      const profile = syncOpts?.profile ?? "default";
      const key = `${normalizeDomain(domain)}::${profile}`;
      const baseline = restoredCookieBaselines.get(key);
      const res = await client.sessions.captureFromPlaywrightContext(page.context(), domain, {
        ...syncOpts,
        reconcileDeletions: syncOpts?.reconcileDeletions ?? true,
        ...(syncOpts?.baselineCookieKeys
          ? { baselineCookieKeys: syncOpts.baselineCookieKeys }
          : baseline
            ? { baselineCookieKeys: baseline.keys }
            : {}),
      });
      restoredCookieBaselines.delete(key);
      return res;
    },
    async restoreSession(domain, restoreOpts) {
      const profile = restoreOpts?.profile ?? "default";
      const res = await client.sessions.injectIntoPlaywrightContext(
        page.context(),
        domain,
        profile,
        { inPlace: true },
      );
      restoredCookieBaselines.set(`${normalizeDomain(domain)}::${profile}`, {
        keys: res.injectedCookieKeys,
        revision: res.revision,
      });
      return res;
    },
    act: client.act,
    snapshot: (opts) => inFull(() => captureCompactAxTree(page, opts)),
    savings: () => client.savings(),
    getStats,
    read: (url, opts) => client.read(url, opts),
    scan: (url, opts) => client.scan(url, opts),
    learn: (opts) => client.learn(opts),
    discover: (filter) => client.discover(filter),
    async flushPassiveCompiles(): Promise<number> {
      const count = pendingCompiles.size;
      await Promise.allSettled(Array.from(pendingCompiles));
      return count;
    },
  };
}
