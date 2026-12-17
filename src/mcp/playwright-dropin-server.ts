import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { Browser, BrowserContext, Page } from "playwright";
import { z } from "zod";
import { resolveDefaultBlueprintsDir } from "../adapter/playwright-dropin.js";
import {
  buildExecutableBlueprintFromCandidate,
  runStaticActionBot,
} from "../compiler/action-bot.js";
import { isWriteIntentName } from "../compiler/recorder.js";
import { isOfflineEnv } from "../config/user-config.js";
import {
  captureCompactAxTree,
  connectToLocalCdp,
  installBinaryResourceBlocker,
  installPageSsrfGuards,
  resolveConfiguredCdpUrl,
  type BinaryResourceBlockerHandle,
  type CompactAxSnapshot,
  type LocalCdpConnection,
} from "../engine/cdp-fallback.js";
import { closeSharedBrowser, getSharedBrowser, launchChromiumWithFallback } from "../engine/dom-runner.js";
import { replayFlightTrace, type FlightReplayResult } from "../engine/flight-recorder.js";
import { assertSafePublicUrl } from "../engine/net-guard.js";
import {
  extractPageState,
  fetchPageState,
  type FetchPageStateOptions,
  type PageState,
  type PageStateFetchResult,
} from "../engine/page-state.js";
import { normalizeUserInputUrl } from "../engine/public-fetch.js";
import { WebRailRunner } from "../engine/runner.js";
import { ExecutionLedger } from "../engine/write-guard.js";
import {
  RuntimeHook,
  type RuntimeHookAfterResult,
  type RuntimeHookBeforeResult,
} from "../engine/runtime-hook.js";
import {
  assertNetworkAllowed,
  assertZeroPciParams,
  isEffectiveWriteBlueprint,
  normalizeBlueprintProvidedParams,
} from "../engine/safety-policy.js";
import {
  MAX_PINNED_MCP_TOOLS,
  loadProjectTools,
  resolveProjectToolByDomainOrName,
  type ProjectToolDefinition,
} from "../lockfile/promoter.js";
import {
  createPolicyUrlChecker,
  extractSafeSpendUsd,
  loadPolicy,
  mergeWritePolicy,
  resolvePolicyPath,
  type PolicyUrlCheckContext,
} from "../policy/policy-engine.js";
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { isSafeCssSelector, sanitizeBlueprint, type Blueprint } from "../schema/blueprint.js";
import { isLikelyPaymentCard } from "../vault/local-vault.js";

const SAFE_REF_RE = /^e\d{1,3}$/;
const ALLOWED_KEYS = new Set([
  "Enter",
  "NumpadEnter",
  "Tab",
  "Escape",
  "Space",
  " ",
  "ArrowDown",
  "ArrowUp",
  "ArrowLeft",
  "ArrowRight",
  "Backspace",
  "PageDown",
  "PageUp",
  "Home",
  "End",
]);

function isDropInSubmitOrActivateKey(key: string): boolean {
  return key === "Enter" || key === "NumpadEnter" || key === "Space" || key === " ";
}

export interface PlaywrightDropInOptions {
  registryDir?: string;
  showBrowser?: boolean;
  headless?: boolean;
  browserOnly?: boolean;
  cdpUrl?: string;
  offline?: boolean;
  allowLocalhost?: boolean;
  /** Optional project root for webrail.policy.json and .webrail/tools/ (defaults to process.cwd()). */
  projectDir?: string;
  /** Optional isolated Flight Traces directory. */
  tracesDir?: string;
}

function extractDropInDomain(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return rawUrl
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
      .split("/")[0]!
      .split("?")[0]!
      .split(":")[0]!
      .toLowerCase();
  }
}

function classifyNavBlockErrorCode(msg: string): string {
  const polMatch = msg.match(/^(POLICY_[A-Z0-9_]+)/);
  if (polMatch) return polMatch[1]!;
  if (/POLICY_/i.test(msg)) return "POLICY_DENIED";
  return "SSRF_BLOCKED";
}

function buildDropInWebRailEnvelope(hook: RuntimeHookAfterResult) {
  // Only emit replay/promote hints when the trace was actually persisted to disk
  const replayHint = hook.persisted && hook.replayHint ? hook.replayHint : undefined;
  const promoteHint = hook.persisted && hook.promoteHint ? hook.promoteHint : undefined;
  return {
    traceId: hook.traceId,
    ...(replayHint ? { replayHint } : {}),
    ...(promoteHint ? { promoteHint } : {}),
    _webrail: {
      traceId: hook.traceId,
      ...(replayHint ? { replayHint } : {}),
      ...(promoteHint ? { promoteHint } : {}),
      policyDecision: hook.policy.decision,
    },
  };
}

function buildDropInSlimReplayResponse(replayed: FlightReplayResult): Record<string, unknown> {
  const tr = replayed.trace;
  const curPol = replayed.currentPolicyEvaluation;
  const items = Array.isArray(tr.response.output?.items) ? tr.response.output.items : [];
  const selection =
    tr.response.output?.selection && typeof tr.response.output.selection === "object"
      ? tr.response.output.selection
      : undefined;
  return {
    ok: tr.ok,
    mode: "replay",
    replay: true,
    replayed: true,
    traceId: tr.traceId,
    domain: tr.domain,
    intent: tr.intent,
    actionKind: tr.actionKind,
    replayLatencyMs: replayed.replayLatencyMs,
    networkCallsMade: 0,
    browserLaunched: false,
    sideEffectsExecuted: 0,
    integrityVerified: replayed.integrityVerified,
    payloadHash: tr.payloadHash,
    policyDrift: replayed.policyDrift,
    policyDecision: curPol.decision,
    ...(curPol.code ? { policyCode: curPol.code } : {}),
    itemCount: tr.response.itemCount,
    items,
    ...(items.length < tr.response.itemCount ? { traceItemsCappedAt: items.length } : {}),
    ...(selection ? { selection } : {}),
    ...(tr.response.title ? { title: tr.response.title } : {}),
    ...(tr.response.errorCode ? { errorCode: tr.response.errorCode } : {}),
    ...(tr.response.error ? { error: tr.response.error } : {}),
    savings: {
      counted: tr.savings.counted,
      savedMs: tr.savings.savedMs,
      savedTokens: tr.savings.savedTokens,
      savedUsd: Number(tr.savings.savedUsd.toFixed(2)),
    },
    _webrail: {
      traceId: tr.traceId,
      replayHint: `webrail replay ${tr.traceId}`,
      ...(replayed.promoteCommand ? { promoteHint: replayed.promoteCommand } : {}),
      policyDecision: curPol.decision,
    },
  };
}

async function fetchDropInPolicyAwarePageState(
  targetUrl: string,
  opts: FetchPageStateOptions,
  policyCheck?: (url: string, actionKind: "read" | "write") => void,
): Promise<PageStateFetchResult> {
  // Forward policyCheck directly into fetchPageState so initial connect, robots.txt, and every 3xx hop are gated pre-wire
  return fetchPageState(targetUrl, {
    ...opts,
    ...(policyCheck ? { policyCheck, coalesce: false } : {}),
  });
}

function sanitizeDropInHintText(text: string): string {
  return text
    .replace(
      /Or call webrail_learn to compile a new action\./gi,
      "Or use webrail_scan_site, webrail_page_state, or browser_navigate on this server.",
    )
    .replace(
      /Call webrail_discover or webrail_learn to compile this domain\./gi,
      "Use webrail_scan_site, webrail_page_state, or browser_navigate on this server.",
    )
    .replace(
      /Run `npx webrail compile <url> <intent>` or call `webrail_learn` to compile this site\./gi,
      "Use webrail_scan_site, webrail_page_state, or browser_navigate on this server, or run `npx webrail compile <url> <intent>`.",
    )
    .replace(
      /Re-run with debug: true to inspect transport\/schema diagnostics, or re-compile via webrail_learn\./gi,
      "Inspect the page directly with browser_navigate, webrail_page_state, or webrail_scan_site.",
    )
    .replace(/\bwebrail_(?:discover|learn|act|fanout)\b/gi, "webrail_scan_site");
}

function sanitizeDropInRunnerResult<T extends { error?: string; recoveryHint?: string }>(res: T): T {
  const nextError = typeof res.error === "string" ? sanitizeDropInHintText(res.error) : res.error;
  const nextHint =
    typeof res.recoveryHint === "string"
      ? sanitizeDropInHintText(res.recoveryHint)
      : res.recoveryHint;
  if (nextError === res.error && nextHint === res.recoveryHint) {
    return res;
  }
  return {
    ...res,
    ...(nextError !== undefined ? { error: nextError } : {}),
    ...(nextHint !== undefined ? { recoveryHint: nextHint } : {}),
  };
}

function buildDropInPolicyBlocked(
  before: RuntimeHookBeforeResult,
  extra: Record<string, unknown> = {},
) {
  const traceId = before.blockedTrace?.traceId;
  // Never reconstruct replayHint from traceId unless the blocked trace was actually persisted to disk
  const tracePersisted = Boolean(before.blockedTracePersisted && traceId);
  const replayHint = tracePersisted ? `webrail replay ${traceId}` : undefined;
  return {
    isError: true,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify({
          ok: false,
          ...extra,
          errorCode: before.errorCode ?? "POLICY_DENIED",
          error: before.error ?? "Action blocked by webrail.policy.json.",
          ...(before.requiresWatchInBrowser ? { requiresWatchInBrowser: true } : {}),
          ...(traceId ? { traceId } : {}),
          policyDecision: before.policy.decision,
          _webrail: {
            ...(traceId ? { traceId } : {}),
            ...(replayHint ? { replayHint } : {}),
            policyDecision: before.policy.decision,
          },
        }),
      },
    ],
  };
}

function pickDropInCollisionFreeControlKey(
  inputs: Record<string, unknown>,
  preferredKey: string,
  fallbackBase: string,
  reserved: Set<string>,
): string {
  if (!Object.prototype.hasOwnProperty.call(inputs, preferredKey) && !reserved.has(preferredKey)) {
    reserved.add(preferredKey);
    return preferredKey;
  }
  let prefix = "_";
  while (true) {
    const candidate = `${prefix}${fallbackBase}`;
    if (!Object.prototype.hasOwnProperty.call(inputs, candidate) && !reserved.has(candidate)) {
      reserved.add(candidate);
      return candidate;
    }
    prefix += "_";
  }
}

function buildDropInPinnedToolShape(tool: ProjectToolDefinition): {
  shape: Record<string, z.ZodTypeAny>;
  dryRunControlKey: string;
  idempotencyControlKey: string;
} {
  const shape: Record<string, z.ZodTypeAny> = {};
  const inputs = tool.inputs ?? {};
  // Preserve ALL blueprint inputs (including `dryRun`/`_webrailDryRun` or `idempotencyKey`); guarantee collision-free control names
  const reservedControlKeys = new Set<string>();
  const dryRunControlKey = pickDropInCollisionFreeControlKey(
    inputs,
    "dryRun",
    "webrailDryRun",
    reservedControlKeys,
  );
  const idempotencyControlKey = pickDropInCollisionFreeControlKey(
    inputs,
    "idempotencyKey",
    "webrailIdempotencyKey",
    reservedControlKeys,
  );

  for (const [key, def] of Object.entries(inputs)) {
    let field: z.ZodTypeAny =
      def.type === "number"
        ? z.number()
        : def.type === "boolean"
          ? z.boolean()
          : z.string();
    if (def.description) {
      field = field.describe(def.description.slice(0, 120));
    }
    const isRequired = def.required && (tool.actionKind === "write" || def.default === undefined);
    shape[key] = isRequired ? field : field.optional();
  }
  if (!Object.prototype.hasOwnProperty.call(shape, "limit")) {
    shape.limit = z.number().int().min(1).max(250).optional();
  }
  if (tool.actionKind === "write") {
    shape[dryRunControlKey] = z.boolean().default(false);
    shape[idempotencyControlKey] = z.string().optional();
  }
  return { shape, dryRunControlKey, idempotencyControlKey };
}

export interface PlaywrightDropInServerHandle {
  server: McpServer;
  closeSession: () => Promise<void>;
}

interface LiveBrowserHandle {
  gen: number;
  page: Page;
  context: BrowserContext | null;
  ownedBrowser: Browser | null;
  sharedBrowser: Browser | null;
  cdpConn: LocalCdpConnection | null;
  ssrfGuard: { dispose: () => void } | null;
  binaryBlocker: BinaryResourceBlockerHandle | null;
  lastNavBlock: string | null;
}

interface DisposableBrowserResources {
  page?: Page | null;
  context?: BrowserContext | null;
  ownedBrowser?: Browser | null;
  sharedBrowser?: Browser | null;
  cdpConn?: LocalCdpConnection | null;
  ssrfGuard?: { dispose: () => void } | null;
  binaryBlocker?: BinaryResourceBlockerHandle | null;
}

function escapeCssAttrValue(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function isRichFastHttpPageState(ps: PageState): boolean {
  if (ps.accessBoundary !== "public_ok" || ps.needsBrowser) return false;
  return (
    ps.items.length > 0 ||
    ps.tables.length > 0 ||
    ps.forms.length > 0 ||
    ps.sections.length > 0 ||
    ps.rawApiData !== undefined ||
    ps.mainText.trim().length >= 20 ||
    ps.title.trim().length > 0
  );
}

/**
 * 1-line drop-in MCP replacement for `@playwright/mcp` (`npx -y webrail playwright-mcp`).
 * Uses direct-HTTPS structured page extraction first (~0.2-0.4s, 0 MB Chrome RAM, in-flight request deduplication)
 * and escalates to SSRF-guarded local Playwright only when a site requires JS
 * rendering, login, or interactive clicking/typing, returning interactive element snapshots.
 */
export function createPlaywrightDropInMcpServer(
  opts: PlaywrightDropInOptions = {},
): PlaywrightDropInServerHandle {
  const registryDir = opts.registryDir ?? resolveDefaultBlueprintsDir();
  const projectDir = opts.projectDir ?? process.cwd();
  const tracesDir = opts.tracesDir;
  const buildDropInPolicyChecker = (
    ctx?: PolicyUrlCheckContext,
  ): ((url: string, actionKind: "read" | "write") => void) | undefined => {
    const resolvedPol = resolvePolicyPath(projectDir);
    if (!resolvedPol.exists) return undefined;
    const loaded = loadPolicy({ cwd: projectDir });
    return createPolicyUrlChecker(loaded, ctx);
  };
  let lazyRegistry: BlueprintRegistry | null = null;
  let lazyRunner: WebRailRunner | null = null;
  const getRegistry = (): BlueprintRegistry => {
    if (!lazyRegistry) {
      lazyRegistry = new BlueprintRegistry(registryDir);
    }
    return lazyRegistry;
  };
  const dropInLedger = process.env.WEBRAIL_LEDGER_PATH
    ? new ExecutionLedger({ persistPath: process.env.WEBRAIL_LEDGER_PATH })
    : undefined;
  const getRunner = (): WebRailRunner => {
    if (!lazyRunner) {
      lazyRunner = new WebRailRunner(
        getRegistry(),
        undefined,
        dropInLedger ? { ledger: dropInLedger } : undefined,
      );
    }
    return lazyRunner;
  };
  const buildProjectOverlayRunner = (bp: Blueprint): WebRailRunner => {
    const baseReg = getRegistry();
    const bpNorm = normalizeDomain(bp.domain);
    const overlayRegistry = Object.create(baseReg) as BlueprintRegistry;
    overlayRegistry.get = (d: string, i: string) =>
      normalizeDomain(d) === bpNorm && i === bp.intent ? bp : undefined;
    overlayRegistry.save = (b: Blueprint) => b;
    overlayRegistry.recordTelemetry = (b: Blueprint) => b;
    return new WebRailRunner(
      overlayRegistry,
      undefined,
      dropInLedger ? { ledger: dropInLedger } : undefined,
    );
  };
  const getActivePageUrl = (): string => {
    if (live && !live.page.isClosed()) {
      const u = live.page.url();
      if (u && u !== "about:blank") return u;
    }
    return fastHttpState?.url ?? escalatedPageState?.url ?? "";
  };
  const showBrowser = Boolean(opts.showBrowser);
  const headless = showBrowser ? false : (opts.headless ?? true);
  const browserOnly = Boolean(opts.browserOnly || showBrowser);
  const allowLocalhost =
    opts.allowLocalhost ??
    (process.env.VITEST === "true" || process.env.WEBRAIL_ALLOW_LOCALHOST === "true");
  const offline = opts.offline ?? isOfflineEnv();

  const MAX_HISTORY_ENTRIES = 50;
  let fastHttpState: { url: string; pageState: PageState } | null = null;
  let escalatedPageState: { url: string; pageState: PageState } | null = null;
  const history: string[] = [];
  let live: LiveBrowserHandle | null = null;
  let initState: { gen: number; promise: Promise<LiveBrowserHandle> } | null = null;
  let escalationState: { gen: number; promise: Promise<LiveBrowserHandle> } | null = null;
  let closingPromise: Promise<void> | null = null;
  let sessionGeneration = 0;
  let sessionQueue: Promise<void> = Promise.resolve();

  const pushHistory = (u: string): void => {
    if (!u) return;
    history.push(u);
    if (history.length > MAX_HISTORY_ENTRIES) {
      history.splice(0, history.length - MAX_HISTORY_ENTRIES);
    }
  };

  /**
   * Serializes session-mutating tool calls within the active `sessionGeneration` so concurrent
   * navigations/clicks/types cannot interleave against an incomplete or different page.
   * `closeSession()` resets `sessionQueue` for the new generation so closing never deadlocks
   * behind a delayed operation from an older generation.
   */
  const withSessionLock = async <T>(fn: (gen: number) => Promise<T>): Promise<T> => {
    const gen = sessionGeneration;
    const prev = sessionQueue;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => gate);
    sessionQueue = tail;
    await prev;
    try {
      return await fn(gen);
    } finally {
      release();
    }
  };

  const disposeBrowserResources = async (cur: DisposableBrowserResources | null): Promise<void> => {
    if (!cur) return;
    try {
      cur.ssrfGuard?.dispose();
    } catch {
      // ignore dispose errors
    }
    if (cur.binaryBlocker) {
      await cur.binaryBlocker.dispose().catch(() => {});
    }
    if (cur.cdpConn) {
      await cur.cdpConn.release().catch(() => {});
    } else {
      if (cur.page && !cur.page.isClosed()) {
        await cur.page.close().catch(() => {});
      }
      if (cur.context) {
        await cur.context.close().catch(() => {});
      }
      if (cur.ownedBrowser) {
        await cur.ownedBrowser.close().catch(() => {});
      } else if (cur.sharedBrowser) {
        if (!cur.sharedBrowser.isConnected() || cur.sharedBrowser.contexts().length === 0) {
          await closeSharedBrowser(cur.sharedBrowser);
        }
      }
    }
  };

  const closeSession = async (): Promise<void> => {
    const closeGen = ++sessionGeneration;
    // Reset per-generation queue so new session calls never deadlock behind stale delayed work
    sessionQueue = Promise.resolve();
    fastHttpState = null;
    escalatedPageState = null;
    history.length = 0;

    // Exclusively capture and detach handles belonging to generations < closeGen before any await
    const cur = live;
    live = null;
    const pendingInit = initState;
    initState = null;
    const pendingEsc = escalationState;
    escalationState = null;
    const prevClose = closingPromise;

    const doClose = (async () => {
      if (prevClose) {
        await prevClose.catch(() => {});
      }
      if (cur) {
        await disposeBrowserResources(cur);
      }
      if (pendingInit) {
        const maybeInitHandle = await pendingInit.promise.catch(() => null);
        if (maybeInitHandle && maybeInitHandle !== cur && maybeInitHandle.gen < closeGen) {
          if (live === maybeInitHandle) live = null;
          await disposeBrowserResources(maybeInitHandle);
        }
      }
      if (pendingEsc) {
        const maybeEscHandle = await pendingEsc.promise.catch(() => null);
        if (maybeEscHandle && maybeEscHandle !== cur && maybeEscHandle.gen < closeGen) {
          if (live === maybeEscHandle) live = null;
          await disposeBrowserResources(maybeEscHandle);
        }
      }
    })();

    closingPromise = doClose;
    try {
      await doClose;
    } finally {
      if (closingPromise === doClose) {
        closingPromise = null;
      }
    }
  };

  const waitForActiveClose = async (expectedGen: number): Promise<void> => {
    while (closingPromise) {
      const pending = closingPromise;
      await pending.catch(() => {});
      if (expectedGen !== sessionGeneration) {
        throw new Error("SESSION_CLOSED: Browser session was closed.");
      }
    }
  };

  const acquireProvisionalBrowser = async (expectedGen: number): Promise<LiveBrowserHandle> => {
    if (expectedGen !== sessionGeneration) {
      throw new Error("SESSION_CLOSED: Browser session was closed.");
    }
    assertNetworkAllowed("playwright-mcp browser launch", offline);
    await waitForActiveClose(expectedGen);
    if (expectedGen !== sessionGeneration) {
      throw new Error("SESSION_CLOSED: Browser session was closed.");
    }

    const myGen = expectedGen;
    const resolvedCdp = resolveConfiguredCdpUrl(opts.cdpUrl);
    const acquired: DisposableBrowserResources = {
      page: null,
      context: null,
      ownedBrowser: null,
      sharedBrowser: null,
      cdpConn: null,
      ssrfGuard: null,
      binaryBlocker: null,
    };

    try {
      if (resolvedCdp) {
        acquired.cdpConn = await connectToLocalCdp(resolvedCdp);
        acquired.page = acquired.cdpConn.page;
      } else if (!headless) {
        acquired.ownedBrowser = await launchChromiumWithFallback({ headless: false });
        acquired.context = await acquired.ownedBrowser.newContext({
          viewport: { width: 1280, height: 860 },
        });
        acquired.page = await acquired.context.newPage();
      } else {
        acquired.sharedBrowser = await getSharedBrowser();
        acquired.context = await acquired.sharedBrowser.newContext({
          viewport: { width: 1280, height: 860 },
        });
        acquired.page = await acquired.context.newPage();
      }

      if (myGen !== sessionGeneration) {
        throw new Error("SESSION_CLOSED: Browser session was closed during initialization.");
      }

      const page = acquired.page;
      const handle: LiveBrowserHandle = {
        gen: myGen,
        page,
        context: acquired.context ?? null,
        ownedBrowser: acquired.ownedBrowser ?? null,
        sharedBrowser: acquired.sharedBrowser ?? null,
        cdpConn: acquired.cdpConn ?? null,
        ssrfGuard: null,
        binaryBlocker: null,
        lastNavBlock: null,
      };

      handle.ssrfGuard = await installPageSsrfGuards(page, {
        allowLocalhost,
        isolatedContext: !handle.cdpConn,
        allowSafePopups: false,
        cwd: projectDir,
        policyCheck: (reqUrl, actionKind) => {
          const checker = buildDropInPolicyChecker();
          checker?.(reqUrl, actionKind);
        },
        onNavigationBlock: (reason) => {
          handle.lastNavBlock = reason;
        },
      });
      acquired.ssrfGuard = handle.ssrfGuard;

      if (headless && !showBrowser && !handle.cdpConn) {
        handle.binaryBlocker = await installBinaryResourceBlocker(page);
        acquired.binaryBlocker = handle.binaryBlocker;
      }

      if (myGen !== sessionGeneration) {
        throw new Error("SESSION_CLOSED: Browser session was closed during initialization.");
      }

      return handle;
    } catch (err) {
      await disposeBrowserResources(acquired);
      throw err;
    }
  };

  const ensureLiveBrowser = async (expectedGen = sessionGeneration): Promise<LiveBrowserHandle> => {
    if (expectedGen !== sessionGeneration) {
      throw new Error("SESSION_CLOSED: Browser session was closed.");
    }
    await waitForActiveClose(expectedGen);
    if (live && !live.page.isClosed() && live.gen === expectedGen) {
      return live;
    }
    if (initState && initState.gen === expectedGen) {
      const existing = await initState.promise;
      if (expectedGen !== sessionGeneration || existing.gen !== expectedGen) {
        throw new Error("SESSION_CLOSED: Browser session was closed during initialization.");
      }
      return existing;
    }
    assertNetworkAllowed("playwright-mcp browser launch", offline);

    const myGen = expectedGen;
    const staleLive = live;
    live = null;

    const launchPromise = (async (): Promise<LiveBrowserHandle> => {
      if (staleLive) {
        await disposeBrowserResources(staleLive);
      }
      const handle = await acquireProvisionalBrowser(myGen);
      if (myGen !== sessionGeneration) {
        await disposeBrowserResources(handle);
        throw new Error("SESSION_CLOSED: Browser session was closed during initialization.");
      }
      live = handle;
      return handle;
    })();

    const state = { gen: myGen, promise: launchPromise };
    initState = state;
    try {
      return await launchPromise;
    } finally {
      if (initState === state) {
        initState = null;
      }
    }
  };

  const settlePageAfterAbort = async (handle: LiveBrowserHandle): Promise<void> => {
    if (handle.page.isClosed()) return;
    try {
      await handle.page.goto("about:blank", { waitUntil: "domcontentloaded", timeout: 3000 });
    } catch {
      await handle.page.waitForTimeout(150).catch(() => {});
      await handle.page.goto("about:blank", { waitUntil: "domcontentloaded", timeout: 3000 }).catch(() => {});
    }
  };

  const captureBrowserResponse = async (
    handle: LiveBrowserHandle,
    startedAt: number,
    maxNodes = 80,
    httpStatus?: number,
  ): Promise<Record<string, unknown>> => {
    const currentUrl = handle.page.url();
    if (currentUrl && currentUrl !== "about:blank") {
      await assertSafePublicUrl(currentUrl, { allowLocalhost });
    }
    const axSnapshot: CompactAxSnapshot = await captureCompactAxTree(handle.page, { maxNodes });
    const html = await handle.page.content().catch(() => "");
    // Propagate actual HTTP status & ok: status < 400 into rendered PageState and payload
    const effectiveStatus = typeof httpStatus === "number" ? httpStatus : 200;
    const responseOk = effectiveStatus < 400;
    const renderedState = html
      ? extractPageState({
          url: currentUrl,
          finalUrl: currentUrl,
          status: effectiveStatus,
          contentType: "text/html",
          body: html,
          includeRawApiData: false,
          maxMainTextChars: 1200,
        })
      : null;
    const blockerStats = handle.binaryBlocker?.stats();
    return {
      ok: responseOk,
      mode: "playwright_fallback",
      ...(typeof httpStatus === "number" ? { httpStatus } : {}),
      ...(!responseOk
        ? {
            errorCode: effectiveStatus === 429 ? "RATE_LIMITED" : "HTTP_ERROR",
            error: `HTTP ${effectiveStatus}`,
          }
        : {}),
      url: axSnapshot.url,
      title: axSnapshot.title,
      latencyMs: Math.round(performance.now() - startedAt),
      ...(blockerStats && blockerStats.blockedCount > 0
        ? { binaryTransfersBlocked: blockerStats.blockedCount }
        : {}),
      nodeCount: axSnapshot.nodeCount,
      estimatedTokens: axSnapshot.estimatedTokens,
      axTree: axSnapshot.compactText,
      ...(renderedState
        ? {
            pageStateSummary: {
              pageType: renderedState.pageType,
              accessBoundary: renderedState.accessBoundary,
              itemsCount: renderedState.items.length,
              formsCount: renderedState.forms.length,
              tablesCount: renderedState.tables.length,
              imagesCount: renderedState.images.length,
              items: renderedState.items.slice(0, 10),
              images: renderedState.images.slice(0, 8),
            },
          }
        : {}),
    };
  };

  const escalateFastHttpToBrowserIfNeeded = async (
    expectedGen = sessionGeneration,
  ): Promise<LiveBrowserHandle> => {
    if (expectedGen !== sessionGeneration) {
      throw new Error("SESSION_CLOSED: Browser session was closed.");
    }
    await waitForActiveClose(expectedGen);
    // Always await any pending escalation BEFORE exposing `live` so callers never see `about:blank`
    if (escalationState && escalationState.gen === expectedGen) {
      const awaited = await escalationState.promise;
      if (expectedGen !== sessionGeneration || awaited.gen !== expectedGen) {
        throw new Error("SESSION_CLOSED: Browser session was closed during escalation.");
      }
      return awaited;
    }
    if (live && !live.page.isClosed() && live.gen === expectedGen) {
      return live;
    }
    const snapshot = fastHttpState;
    if (!snapshot?.url) {
      throw new Error("No active page. Call browser_navigate(url) first.");
    }
    const myGen = expectedGen;
    const esc = (async (): Promise<LiveBrowserHandle> => {
      let provisional: LiveBrowserHandle | null = null;
      try {
        const targetUrl = snapshot.url;
        await assertSafePublicUrl(targetUrl, { allowLocalhost });
        if (myGen !== sessionGeneration) {
          throw new Error("SESSION_CLOSED: Browser session was closed during escalation.");
        }
        provisional = await acquireProvisionalBrowser(myGen);
        provisional.lastNavBlock = null;
        await provisional.page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: 20_000 });
        if (provisional.lastNavBlock) {
          throw new Error(provisional.lastNavBlock);
        }
        if (myGen !== sessionGeneration) {
          throw new Error("SESSION_CLOSED: Browser session was closed during escalation.");
        }
        await provisional.page.waitForTimeout(300);
        if (myGen !== sessionGeneration) {
          throw new Error("SESSION_CLOSED: Browser session was closed during escalation.");
        }
        await captureCompactAxTree(provisional.page, { maxNodes: 100 });
        if (myGen !== sessionGeneration) {
          throw new Error("SESSION_CLOSED: Browser session was closed during escalation.");
        }
        const staleLive = live;
        live = provisional;
        provisional = null;
        escalatedPageState = snapshot;
        fastHttpState = null;
        if (staleLive && staleLive !== live) {
          await disposeBrowserResources(staleLive);
        }
        return live;
      } catch (err) {
        if (provisional) {
          const toDispose = provisional;
          provisional = null;
          await disposeBrowserResources(toDispose);
        }
        throw err;
      }
    })();
    const state = { gen: myGen, promise: esc };
    escalationState = state;
    try {
      return await esc;
    } finally {
      if (escalationState === state) {
        escalationState = null;
      }
    }
  };

  const resolveLocator = async (
    page: Page,
    args: { ref?: string; selector?: string; element?: string },
  ) => {
    const ref = args.ref?.trim();
    if (ref && SAFE_REF_RE.test(ref)) {
      return page.locator(`[data-wr-ref="${ref}"]`).first();
    }
    const refPageState = escalatedPageState?.pageState ?? fastHttpState?.pageState ?? null;
    const pageBaseUrl =
      (page.url() && page.url() !== "about:blank" ? page.url() : "") ||
      refPageState?.finalUrl ||
      refPageState?.url ||
      "";
    const normalizeResolvedUrl = (
      raw: string | null | undefined,
      base: string,
      stripHash = false,
    ): string | null => {
      try {
        const resolved = raw && raw.trim() ? new URL(raw.trim(), base) : new URL(base);
        if (stripHash) resolved.hash = "";
        return resolved.href;
      } catch {
        return null;
      }
    };

    // Support PageState form input refs like `f1_i2` across fast-HTTP -> Playwright escalation.
    // Revalidate form identity (resolved action + HTTP method + control signature) so inserted
    // or reordered forms can never misroute an advertised ref.
    if (ref && /^f\d+_i\d+$/.test(ref) && refPageState) {
      for (let fIdx = 0; fIdx < refPageState.forms.length; fIdx++) {
        const f = refPageState.forms[fIdx]!;
        const inp = f.inputs.find((i) => i.ref === ref);
        if (!inp) continue;
        const expectedMethod = (f.method || "GET").trim().toUpperCase();
        const expectedAction = normalizeResolvedUrl(f.action, pageBaseUrl, true);
        const allForms = page.locator("form");
        const formCount =
          typeof allForms.count === "function" ? await allForms.count().catch(() => -1) : -1;
        if (formCount === 0) {
          throw new Error(`STALE_REF: Form ref "${ref}" no longer matches any <form> on the page.`);
        }

        const findInputInScope = async (
          formScope: ReturnType<Page["locator"]>,
          strictOnly: boolean,
        ) => {
          const byControlIndex =
            typeof inp.controlIndex === "number" && inp.controlIndex >= 0
              ? formScope.locator("input, select, textarea").nth(inp.controlIndex)
              : null;
          const pickScoped = async (candidate: ReturnType<typeof formScope.locator>) => {
            if (typeof candidate.count === "function") {
              const c = await candidate.count().catch(() => -1);
              if (c === 1) return candidate.first();
              if (c > 1) {
                if (byControlIndex) {
                  const controlsCount = await formScope
                    .locator("input, select, textarea")
                    .count()
                    .catch(() => -1);
                  if (controlsCount > (inp.controlIndex ?? -1)) {
                    return byControlIndex;
                  }
                }
                if (strictOnly) return null;
                throw new Error(
                  `AMBIGUOUS_REF: Form ref "${ref}" matched ${c} controls in target form.`,
                );
              }
              if (c === 0) return null;
            }
            return candidate.first();
          };

          if (inp.rawId?.trim()) {
            const matched = await pickScoped(
              formScope.locator(`[id="${escapeCssAttrValue(inp.rawId.trim())}"]`),
            );
            if (matched) return matched;
          }
          if (inp.rawName?.trim()) {
            const matched = await pickScoped(
              formScope.locator(`[name="${escapeCssAttrValue(inp.rawName.trim())}"]`),
            );
            if (matched) return matched;
          }
          if (inp.placeholder?.trim()) {
            const matched = await pickScoped(
              formScope.locator(`[placeholder="${escapeCssAttrValue(inp.placeholder.trim())}"]`),
            );
            if (matched) return matched;
          }
          if (inp.ariaLabel?.trim()) {
            const matched = await pickScoped(
              formScope.locator(`[aria-label="${escapeCssAttrValue(inp.ariaLabel.trim())}"]`),
            );
            if (matched) return matched;
          }
          if (inp.label?.trim() && typeof formScope.getByLabel === "function") {
            const byLabel = formScope.getByLabel(inp.label.trim());
            const c =
              typeof byLabel.count === "function" ? await byLabel.count().catch(() => -1) : 1;
            if (c === 1) return byLabel.first();
            if (c > 1 && !strictOnly) {
              throw new Error(
                `AMBIGUOUS_REF: Form ref "${ref}" label "${inp.label}" matched ${c} controls.`,
              );
            }
          }
          if (byControlIndex) {
            const allCtrls = formScope.locator("input, select, textarea");
            const ctrlCount =
              typeof allCtrls.count === "function" ? await allCtrls.count().catch(() => -1) : -1;
            if (ctrlCount < 0 || ctrlCount > (inp.controlIndex ?? -1)) {
              const hasExplicitAttrs = Boolean(
                inp.rawId?.trim() || inp.rawName?.trim() || inp.placeholder?.trim() || inp.ariaLabel?.trim(),
              );
              if (!hasExplicitAttrs) {
                return byControlIndex;
              }
            }
          }
          return null;
        };

        const checkFormControlSignature = async (formScope: ReturnType<Page["locator"]>) => {
          for (const sigInp of f.inputs) {
            if (sigInp.hidden) continue;
            let probe: ReturnType<typeof formScope.locator> | null = null;
            if (sigInp.rawId?.trim()) {
              probe = formScope.locator(`[id="${escapeCssAttrValue(sigInp.rawId.trim())}"]`);
            } else if (sigInp.rawName?.trim()) {
              probe = formScope.locator(`[name="${escapeCssAttrValue(sigInp.rawName.trim())}"]`);
            } else if (sigInp.placeholder?.trim()) {
              probe = formScope.locator(
                `[placeholder="${escapeCssAttrValue(sigInp.placeholder.trim())}"]`,
              );
            } else if (sigInp.ariaLabel?.trim()) {
              probe = formScope.locator(
                `[aria-label="${escapeCssAttrValue(sigInp.ariaLabel.trim())}"]`,
              );
            }
            if (probe && typeof probe.count === "function") {
              const cnt = await probe.count().catch(() => -1);
              if (cnt === 0) return false;
            }
          }
          return true;
        };

        const formMetaMatches: Array<{ idx: number; scope: ReturnType<Page["locator"]> }> = [];
        if (formCount > 0) {
          let evalForms: Array<{ action: string | null; method: string | null }> | null = null;
          const firstForm = allForms.nth(0);
          if (typeof firstForm.getAttribute !== "function" && typeof page.evaluate === "function") {
            const evaluated = await page
              .evaluate(() =>
                Array.from(document.querySelectorAll("form")).map((el) => ({
                  action: el.getAttribute("action"),
                  method: el.getAttribute("method"),
                })),
              )
              .catch(() => null);
            if (Array.isArray(evaluated)) {
              evalForms = evaluated;
            }
          }
          for (let i = 0; i < formCount; i++) {
            const scope = allForms.nth(i);
            let liveRawAction: string | null = null;
            let liveRawMethod: string | null = null;
            let hasMeta = false;
            if (typeof scope.getAttribute === "function") {
              liveRawAction = await scope.getAttribute("action").catch(() => null);
              liveRawMethod = await scope.getAttribute("method").catch(() => null);
              hasMeta = true;
            } else if (evalForms && evalForms[i]) {
              liveRawAction = evalForms[i]!.action;
              liveRawMethod = evalForms[i]!.method;
              hasMeta = true;
            }
            if (hasMeta) {
              const liveMethod = (liveRawMethod ?? "GET").trim().toUpperCase() || "GET";
              const liveAction = normalizeResolvedUrl(liveRawAction, pageBaseUrl, true);
              if (liveMethod !== expectedMethod) continue;
              if (expectedAction && liveAction && liveAction !== expectedAction) continue;
            }
            const hasTarget = await findInputInScope(scope, true);
            if (!hasTarget) continue;
            formMetaMatches.push({ idx: i, scope });
          }

          let selectedForms = formMetaMatches;
          if (selectedForms.length > 1) {
            const sigFiltered: typeof formMetaMatches = [];
            for (const entry of selectedForms) {
              if (await checkFormControlSignature(entry.scope)) {
                sigFiltered.push(entry);
              }
            }
            if (sigFiltered.length > 0) {
              selectedForms = sigFiltered;
            }
          }
          if (selectedForms.length === 0) {
            throw new Error(
              `STALE_REF: Form ref "${ref}" no longer matches a form with action "${f.action}" and method "${expectedMethod}".`,
            );
          }
          if (selectedForms.length > 1) {
            throw new Error(
              `AMBIGUOUS_REF: Form ref "${ref}" matched ${selectedForms.length} live forms for action "${f.action}".`,
            );
          }
          const matchedControl = await findInputInScope(selectedForms[0]!.scope, false);
          if (matchedControl) return matchedControl;
          throw new Error(
            `STALE_REF: Form ref "${ref}" control is no longer present in target form.`,
          );
        }

        // Minimal fallback when page.locator("form").count() is unsupported
        const domFormIndex = typeof f.formIndex === "number" && f.formIndex >= 0 ? f.formIndex : fIdx;
        const matchedFallback = await findInputInScope(allForms.nth(domFormIndex), false);
        if (matchedFallback) return matchedFallback;
        throw new Error(`STALE_REF: Form ref "${ref}" could not be resolved on the live page.`);
      }
      throw new Error(`STALE_REF: Form ref "${ref}" was not found on the active page.`);
    }

    // Support structured page link refs like `l1` across fast-HTTP -> Playwright escalation.
    // Compare each live <a>'s browser-resolved absolute href against the advertised destination URL,
    // never fabricating stripped relative path candidates, and require count === 1 on every fallback.
    if (ref && /^l\d+$/.test(ref) && refPageState) {
      const link = refPageState.links.find((l) => l.ref === ref);
      if (!link) {
        throw new Error(`STALE_REF: Link ref "${ref}" was not found on the active page.`);
      }
      const expectedUrl = normalizeResolvedUrl(link.url, pageBaseUrl, false);
      const linkText = link.text?.trim() ?? "";
      const normText = (s: string) => s.replace(/\s+/g, " ").trim().toLowerCase();
      const allLinks = page.locator("a[href]");
      const totalLinks =
        typeof allLinks.count === "function" ? await allLinks.count().catch(() => -1) : -1;

      if (expectedUrl && totalLinks >= 0) {
        let liveEntries: Array<{ idx: number; href: string | null; text: string }> | null = null;
        if (typeof page.evaluate === "function") {
          const evaluated = await page
            .evaluate(() =>
              Array.from(document.querySelectorAll("a[href]")).map((a, idx) => ({
                idx,
                href: typeof (a as HTMLAnchorElement).href === "string" ? (a as HTMLAnchorElement).href : null,
                text: (a.textContent ?? "").trim(),
              })),
            )
            .catch(() => null);
          if (
            Array.isArray(evaluated) &&
            evaluated.length === totalLinks &&
            evaluated.every(
              (item) =>
                item &&
                typeof item === "object" &&
                typeof (item as { idx?: unknown }).idx === "number" &&
                typeof (item as { href?: unknown }).href === "string",
            )
          ) {
            liveEntries = evaluated as Array<{ idx: number; href: string | null; text: string }>;
          }
        }

        if (!liveEntries) {
          liveEntries = [];
          for (let i = 0; i < totalLinks; i++) {
            const loc = allLinks.nth(i);
            const rawHref =
              typeof loc.getAttribute === "function"
                ? await loc.getAttribute("href").catch(() => null)
                : null;
            const resolvedHref = rawHref ? normalizeResolvedUrl(rawHref, pageBaseUrl, false) : null;
            const txt =
              typeof loc.textContent === "function"
                ? ((await loc.textContent().catch(() => "")) ?? "")
                : "";
            liveEntries.push({ idx: i, href: resolvedHref, text: txt });
          }
        }

        const matched = liveEntries.filter((e) => e.href === expectedUrl);
        if (matched.length === 1) {
          return allLinks.nth(matched[0]!.idx);
        }
        if (matched.length > 1) {
          if (linkText) {
            const want = normText(linkText);
            const byExactText = matched.filter((e) => normText(e.text) === want);
            if (byExactText.length === 1) {
              return allLinks.nth(byExactText[0]!.idx);
            }
          }
          throw new Error(
            `AMBIGUOUS_REF: Link ref "${ref}" matched ${matched.length} elements for destination "${link.url}".`,
          );
        }
      }

      if (linkText) {
        const verifyRoleMatch = async (roleLoc: ReturnType<Page["getByRole"]>) => {
          if (typeof roleLoc.count !== "function") return null;
          const count = await roleLoc.count().catch(() => -1);
          if (count > 1) {
            throw new Error(
              `AMBIGUOUS_REF: Link ref "${ref}" ("${linkText}") matched ${count} links with no unique destination match.`,
            );
          }
          if (count === 1) {
            const candidate = roleLoc.first();
            if (expectedUrl && typeof candidate.getAttribute === "function") {
              const rawHref = await candidate.getAttribute("href").catch(() => null);
              if (rawHref !== null) {
                const resolvedHref = normalizeResolvedUrl(rawHref, pageBaseUrl, false);
                if (resolvedHref !== expectedUrl) {
                  throw new Error(
                    `STALE_REF: Link ref "${ref}" expected destination "${expectedUrl}", but live link points to "${resolvedHref ?? rawHref}".`,
                  );
                }
              }
            }
            return candidate;
          }
          return null;
        };

        const exactRole = await verifyRoleMatch(
          page.getByRole("link", { name: linkText, exact: true }),
        );
        if (exactRole) return exactRole;

        const fuzzyRole = await verifyRoleMatch(page.getByRole("link", { name: linkText }));
        if (fuzzyRole) return fuzzyRole;
      }

      throw new Error(
        `STALE_REF: Link ref "${ref}" ("${link.url}") no longer matches a live link on the page.`,
      );
    }
    const selector = args.selector?.trim();
    if (selector) {
      if (!isSafeCssSelector(selector)) {
        throw new Error(`INVALID_SELECTOR: Rejected unsafe CSS selector "${selector}"`);
      }
      return page.locator(selector).first();
    }
    const element = args.element?.trim();
    if (element) {
      return page
        .getByRole("button", { name: element })
        .or(page.getByRole("link", { name: element }))
        .or(page.getByLabel(element))
        .or(page.getByPlaceholder(element))
        .first();
    }
    throw new Error("Provide ref (e.g. e1), selector, or element name to locate target control.");
  };

  const server = new McpServer(
    {
      name: "webrail-playwright-mcp",
      version: "1.2.0",
    },
    {
      instructions:
        "Drop-in Webrail replacement for @playwright/mcp. " +
        "browser_navigate automatically runs fast direct-HTTP structured page reads first (~0.2-0.4s, 0 MB Chrome RAM, ~20x fewer tokens) " +
        "and escalates transparently to local SSRF-guarded Playwright ONLY when a page requires JS rendering, login, or interactive clicking/typing. " +
        "Also exposes webrail_run, webrail_page_state, and webrail_scan_site for compiled direct-HTTP web actions, structured page reads, and static site scans.",
    },
  );

  server.tool(
    "browser_navigate",
    "Navigate to a URL. Attempts fast direct-HTTP structured page read first (0 MB browser RAM, ~0.2s) and seamlessly escalates to local Playwright only if JS rendering, login, or an active browser session is required.",
    {
      url: z.string().min(1).describe("Target HTTP/HTTPS URL or public domain (e.g. https://example.com or example.com)"),
    },
    async ({ url: rawUrl }) =>
      withSessionLock(async (myGen) => {
        const startedAt = performance.now();
        let url: string;
        try {
          url = normalizeUserInputUrl(rawUrl, { allowLocalhost });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: /SSRF_BLOCKED/i.test(msg) ? "SSRF_BLOCKED" : "INVALID_URL",
                  error: msg,
                }),
              },
            ],
          };
        }
        try {
          assertNetworkAllowed(`browser_navigate ${url}`, offline);
        } catch (err) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "OFFLINE_BLOCKED",
                  error: err instanceof Error ? err.message : String(err),
                }),
              },
            ],
          };
        }
        try {
          await assertSafePublicUrl(url, { allowLocalhost });
        } catch (err) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "SSRF_BLOCKED",
                  error: err instanceof Error ? err.message : String(err),
                }),
              },
            ],
          };
        }
        if (myGen !== sessionGeneration) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "SESSION_CLOSED",
                  error: "Browser session was closed during navigation.",
                }),
              },
            ],
          };
        }

        const navDomain = extractDropInDomain(url);
        const beforeNav = RuntimeHook.beforeAction({
          frontDoor: "playwright_mcp",
          domain: navDomain,
          intent: "navigate",
          actionKind: "read",
          url,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!beforeNav.allowed) {
          return buildDropInPolicyBlocked(beforeNav);
        }

        // Smart Hybrid Fast Path: try direct-HTTP structured read first when no live browser is pinned
        const navPolicyCheck = buildDropInPolicyChecker();
        if (!browserOnly && (!live || live.page.isClosed())) {
          try {
            const fast = await fetchDropInPolicyAwarePageState(
              url,
              {
                respectRobots: false,
                timeoutMs: 8000,
                allowLocalhost,
                offline,
                coalesce: true,
                includeRawApiData: true,
              },
              navPolicyCheck,
            );
            if (myGen !== sessionGeneration) {
              return {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      ok: false,
                      errorCode: "SESSION_CLOSED",
                      error: "Browser session was closed during navigation.",
                    }),
                  },
                ],
              };
            }
            const ps = fast.pageState;
            if (ps.accessBoundary === "bot_or_waf_block" || ps.accessBoundary === "rate_limited") {
              const blockedHook = RuntimeHook.afterAction({
                frontDoor: "playwright_mcp",
                ok: false,
                actionKind: "read",
                mode: "failed",
                domain: extractDropInDomain(ps.finalUrl || url) || navDomain,
                intent: "read_page",
                method: "GET",
                url: ps.finalUrl || url,
                httpStatus: ps.status,
                latencyMs: fast.httpLatencyMs,
                itemCount: 0,
                accessBoundary: ps.accessBoundary,
                errorCode: ps.accessBoundary.toUpperCase(),
                error: ps.blocked?.reason ?? ps.needsBrowserReason ?? `HTTP ${ps.status}`,
                policy: beforeNav.policy,
                statsAlreadyRecorded: false,
                cwd: projectDir,
                tracesDir,
              });
              return {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      ok: false,
                      mode: "webrail_fast_http",
                      browserRamMb: 0,
                      accessBoundary: ps.accessBoundary,
                      reason: ps.blocked?.reason ?? ps.needsBrowserReason ?? `HTTP ${ps.status}`,
                      hint: "Site presented a bot/WAF or rate-limit boundary. Webrail stops cleanly without bypassing challenges.",
                      ...buildDropInWebRailEnvelope(blockedHook),
                    }),
                  },
                ],
              };
            }
            if (isRichFastHttpPageState(ps)) {
              fastHttpState = { url: ps.finalUrl, pageState: ps };
              escalatedPageState = null;
              pushHistory(ps.finalUrl);
              const rawTokens = ps.metrics.rawHtmlEstimatedTokens;
              const outTokens = ps.metrics.pageStateEstimatedTokens;
              const navLatencyMs = Math.round(performance.now() - startedAt);
              const navHook = RuntimeHook.afterAction({
                frontDoor: "playwright_mcp",
                ok: true,
                actionKind: "read",
                mode: "direct",
                domain: extractDropInDomain(ps.finalUrl || url) || navDomain,
                intent: "read_page",
                method: "GET",
                url: ps.finalUrl || url,
                httpStatus: ps.status,
                latencyMs: fast.httpLatencyMs,
                itemCount: ps.items.length,
                title: ps.title || undefined,
                accessBoundary: ps.accessBoundary,
                rawHtmlMetrics: ps.metrics,
                outputTokens: outTokens,
                compressionRatio: ps.metrics.compressionRatio,
                output: {
                  title: ps.title,
                  items: ps.items.slice(0, 20),
                  formsCount: ps.forms.length,
                  tablesCount: ps.tables.length,
                },
                policy: beforeNav.policy,
                statsAlreadyRecorded: false,
                cwd: projectDir,
                tracesDir,
              });
              return {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      ok: true,
                      mode: "webrail_fast_http",
                      browserRamMb: 0,
                      latencyMs: navLatencyMs,
                      httpLatencyMs: fast.httpLatencyMs,
                      coalesced: fast.coalesced,
                      compressionRatio: ps.metrics.compressionRatio,
                      rawHtmlEstimatedTokens: rawTokens,
                      pageStateEstimatedTokens: outTokens,
                      tokensSaved: Math.max(0, rawTokens - outTokens),
                      pageState: ps,
                      ...buildDropInWebRailEnvelope(navHook),
                    }),
                  },
                ],
              };
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            const polCode = msg.match(/^(POLICY_[A-Z0-9_]+):/)?.[1];
            if (polCode) {
              return {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      ok: false,
                      errorCode: polCode,
                      error: msg,
                      policyDecision: "deny",
                    }),
                  },
                ],
              };
            }
            if (/SSRF_BLOCKED|OFFLINE_BLOCKED/i.test(msg)) {
              return {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      ok: false,
                      errorCode: /OFFLINE_BLOCKED/i.test(msg) ? "OFFLINE_BLOCKED" : "SSRF_BLOCKED",
                      error: msg,
                    }),
                  },
                ],
              };
            }
            // Fall through cleanly to local Playwright on non-SSRF HTTP failures or SPA shells
          }
        }

        if (myGen !== sessionGeneration) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "SESSION_CLOSED",
                  error: "Browser session was closed during navigation.",
                }),
              },
            ],
          };
        }

        let activeHandle: LiveBrowserHandle | null = null;
        try {
          const handle = await ensureLiveBrowser(myGen);
          activeHandle = handle;
          handle.lastNavBlock = null;
          let navResponse: Awaited<ReturnType<Page["goto"]>> = null;
          try {
            navResponse = await handle.page.goto(url, { waitUntil: "domcontentloaded", timeout: 20_000 });
          } catch (navErr) {
            const navMsg = navErr instanceof Error ? navErr.message : String(navErr);
            if (!handle.lastNavBlock && /interrupted by another navigation/i.test(navMsg)) {
              await handle.page.waitForTimeout(150).catch(() => {});
              handle.lastNavBlock = null;
              navResponse = await handle.page.goto(url, { waitUntil: "domcontentloaded", timeout: 20_000 });
            } else {
              throw navErr;
            }
          }
          if (myGen !== sessionGeneration) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: "SESSION_CLOSED",
                    error: "Browser session was closed during navigation.",
                  }),
                },
              ],
            };
          }
          if (handle.lastNavBlock) {
            const blockedMsg = handle.lastNavBlock;
            await settlePageAfterAbort(handle);
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: classifyNavBlockErrorCode(blockedMsg),
                    error: blockedMsg,
                  }),
                },
              ],
            };
          }
          await handle.page.waitForTimeout(350);
          if (myGen !== sessionGeneration) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: "SESSION_CLOSED",
                    error: "Browser session was closed during navigation.",
                  }),
                },
              ],
            };
          }
          fastHttpState = null;
          escalatedPageState = null;
          // Propagate actual HTTP status & ok: status < 400 from page.goto into captureBrowserResponse and payload
          const actualHttpStatus = navResponse ? navResponse.status() : undefined;
          const navOk = actualHttpStatus === undefined ? true : actualHttpStatus < 400;
          const payload = await captureBrowserResponse(handle, startedAt, 80, actualHttpStatus);
          if (myGen !== sessionGeneration || live !== handle) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: "SESSION_CLOSED",
                    error: "Browser session was closed during navigation.",
                  }),
                },
              ],
            };
          }
          pushHistory(String(payload.url ?? url));
          const psSummary = payload.pageStateSummary as
            | { itemsCount?: number; accessBoundary?: string; items?: unknown[] }
            | undefined;
          const browserNavHook = RuntimeHook.afterAction({
            frontDoor: "playwright_mcp",
            ok: navOk,
            actionKind: "read",
            mode: navOk ? "browser" : "failed",
            domain: extractDropInDomain(String(payload.url ?? url)) || navDomain,
            intent: "navigate",
            method: "GET",
            url: String(payload.url ?? url),
            ...(actualHttpStatus !== undefined ? { httpStatus: actualHttpStatus } : {}),
            latencyMs: Math.round(performance.now() - startedAt),
            itemCount: psSummary?.itemsCount ?? 0,
            title: typeof payload.title === "string" ? payload.title : undefined,
            accessBoundary: psSummary?.accessBoundary,
            output: {
              title: payload.title,
              nodeCount: payload.nodeCount,
              items: psSummary?.items ?? [],
            },
            ...(!navOk
              ? {
                  errorCode: actualHttpStatus === 429 ? "RATE_LIMITED" : "HTTP_ERROR",
                  error: `HTTP ${actualHttpStatus}`,
                }
              : {}),
            policy: beforeNav.policy,
            statsAlreadyRecorded: false,
            cwd: projectDir,
            tracesDir,
          });
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ...payload,
                  ...(actualHttpStatus !== undefined ? { httpStatus: actualHttpStatus } : {}),
                  ...buildDropInWebRailEnvelope(browserNavHook),
                }),
              },
            ],
          };
        } catch (err) {
          const blockedMsg = activeHandle?.lastNavBlock ?? null;
          if (activeHandle && !activeHandle.page.isClosed()) {
            await settlePageAfterAbort(activeHandle);
          }
          if (blockedMsg) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: classifyNavBlockErrorCode(blockedMsg),
                    error: blockedMsg,
                  }),
                },
              ],
            };
          }
          const errMsg = err instanceof Error ? err.message : String(err);
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: /SESSION_CLOSED/i.test(errMsg) ? "SESSION_CLOSED" : "NAVIGATION_FAILED",
                  error: errMsg,
                }),
              },
            ],
          };
        }
      }),
  );

  server.tool(
    "browser_snapshot",
    "Capture a compact structured page or interactive element snapshot of the active page without bloated raw DOM dumps.",
    {
      maxNodes: z.number().int().min(10).max(200).optional(),
    },
    async ({ maxNodes }) =>
      withSessionLock(async (myGen) => {
        const startedAt = performance.now();
        if (myGen !== sessionGeneration) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "NO_ACTIVE_PAGE",
                  error: "No page is currently open. Call browser_navigate(url) first.",
                }),
              },
            ],
          };
        }
        const handle = live;
        if (handle && !handle.page.isClosed() && handle.gen === myGen) {
          try {
            const payload = await captureBrowserResponse(handle, startedAt, maxNodes ?? 80);
            if (myGen !== sessionGeneration || live !== handle) {
              return {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      ok: false,
                      errorCode: "SESSION_CLOSED",
                      error: "Browser session was closed during snapshot.",
                    }),
                  },
                ],
              };
            }
            return { content: [{ type: "text", text: JSON.stringify(payload) }] };
          } catch (err) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }),
                },
              ],
            };
          }
        }
        if (fastHttpState) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: true,
                  mode: "webrail_fast_http",
                  browserRamMb: 0,
                  pageState: fastHttpState.pageState,
                }),
              },
            ],
          };
        }
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: false,
                errorCode: "NO_ACTIVE_PAGE",
                error: "No page is currently open. Call browser_navigate(url) first.",
              }),
            },
          ],
        };
      }),
  );

  server.tool(
    "browser_click",
    "Click an interactive element by snapshot ref, CSS selector, or accessible element name. Escalates seamlessly from fast HTTP mode to live Playwright when needed.",
    {
      ref: z.string().optional().describe("Element ref from the latest snapshot"),
      selector: z.string().optional().describe("Safe CSS selector fallback"),
      element: z.string().optional().describe("Accessible button/link label"),
      idempotencyKey: z
        .string()
        .optional()
        .describe("Optional idempotency key for mutating clicks when required by webrail.policy.json"),
    },
    async ({ ref, selector, element, idempotencyKey }) =>
      withSessionLock(async (myGen) => {
        const startedAt = performance.now();
        try {
          // Fast-path: clicking a structured link ref (e.g. l1) can navigate cleanly over fast HTTP if no browser is open
          if (!live && ref && /^l\d+$/.test(ref) && fastHttpState?.pageState) {
            const link = fastHttpState.pageState.links.find((l) => l.ref === ref);
            if (link?.url) {
              await assertSafePublicUrl(link.url, { allowLocalhost });
              const linkDomain = extractDropInDomain(link.url);
              const beforeLink = RuntimeHook.beforeAction({
                frontDoor: "playwright_mcp",
                domain: linkDomain,
                intent: "browser_click",
                actionKind: "read",
                url: link.url,
                method: "GET",
                cwd: projectDir,
                tracesDir,
              });
              if (!beforeLink.allowed) {
                return buildDropInPolicyBlocked(beforeLink);
              }
              try {
                const fast = await fetchDropInPolicyAwarePageState(
                  link.url,
                  {
                    respectRobots: false,
                    timeoutMs: 8000,
                    allowLocalhost,
                    offline,
                    coalesce: true,
                  },
                  buildDropInPolicyChecker(),
                );
                if (myGen !== sessionGeneration) {
                  throw new Error("SESSION_CLOSED: Browser session was closed during click.");
                }
                if (isRichFastHttpPageState(fast.pageState)) {
                  const ps = fast.pageState;
                  fastHttpState = { url: ps.finalUrl, pageState: ps };
                  escalatedPageState = null;
                  pushHistory(ps.finalUrl);
                  // Record Flight Trace on fast-path browser_click
                  const clickHook = RuntimeHook.afterAction({
                    frontDoor: "playwright_mcp",
                    ok: true,
                    actionKind: "read",
                    mode: "direct",
                    domain: extractDropInDomain(ps.finalUrl || link.url) || linkDomain,
                    intent: "browser_click",
                    method: "GET",
                    url: ps.finalUrl || link.url,
                    httpStatus: ps.status,
                    latencyMs: fast.httpLatencyMs,
                    itemCount: ps.items.length,
                    title: ps.title || undefined,
                    accessBoundary: ps.accessBoundary,
                    rawHtmlMetrics: ps.metrics,
                    outputTokens: ps.metrics.pageStateEstimatedTokens,
                    compressionRatio: ps.metrics.compressionRatio,
                    output: {
                      title: ps.title,
                      items: ps.items.slice(0, 20),
                      formsCount: ps.forms.length,
                      tablesCount: ps.tables.length,
                    },
                    policy: beforeLink.policy,
                    statsAlreadyRecorded: false,
                    cwd: projectDir,
                    tracesDir,
                  });
                  return {
                    content: [
                      {
                        type: "text",
                        text: JSON.stringify({
                          ok: true,
                          mode: "webrail_fast_http",
                          browserRamMb: 0,
                          latencyMs: Math.round(performance.now() - startedAt),
                          pageState: ps,
                          ...buildDropInWebRailEnvelope(clickHook),
                        }),
                      },
                    ],
                  };
                }
              } catch (fastErr) {
                const fastMsg = fastErr instanceof Error ? fastErr.message : String(fastErr);
                const polCode = fastMsg.match(/^(POLICY_[A-Z0-9_]+):/)?.[1];
                if (polCode) {
                  return {
                    isError: true,
                    content: [
                      {
                        type: "text",
                        text: JSON.stringify({
                          ok: false,
                          errorCode: polCode,
                          error: fastMsg,
                          policyDecision: "deny",
                        }),
                      },
                    ],
                  };
                }
                if (/SSRF_BLOCKED|OFFLINE_BLOCKED|SESSION_CLOSED/i.test(fastMsg)) {
                  throw fastErr;
                }
                // Non-SSRF fast HTTP errors fall through cleanly to Playwright click escalation
              }
            }
          }
          // Interactive DOM clicks can trigger mutations/form submissions -> evaluate as write
          const activeClickUrl = getActivePageUrl();
          let beforeClick: RuntimeHookBeforeResult | null = null;
          if (activeClickUrl) {
            beforeClick = RuntimeHook.beforeAction({
              frontDoor: "playwright_mcp",
              domain: extractDropInDomain(activeClickUrl),
              intent: "browser_click",
              actionKind: "write",
              url: activeClickUrl,
              idempotencyKey,
              humanApproved: false,
              watchInBrowser: false,
              autoSubmit: false,
              cwd: projectDir,
              tracesDir,
            });
            if (!beforeClick.allowed) {
              return buildDropInPolicyBlocked(beforeClick);
            }
          }
          const handle = await escalateFastHttpToBrowserIfNeeded(myGen);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during click.");
          }
          handle.lastNavBlock = null;
          const prevUrl = handle.page.url();
          const loc = await resolveLocator(handle.page, { ref, selector, element });
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during click.");
          }
          await loc.click({ timeout: 10_000 });
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during click.");
          }
          await handle.page.waitForTimeout(300);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during click.");
          }
          if (handle.lastNavBlock) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: classifyNavBlockErrorCode(handle.lastNavBlock),
                    error: handle.lastNavBlock,
                  }),
                },
              ],
            };
          }
          const payload = await captureBrowserResponse(handle, startedAt);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during click.");
          }
          const nextUrl = String(payload.url ?? "");
          if (nextUrl && nextUrl !== prevUrl) {
            escalatedPageState = null;
            if (history[history.length - 1] !== nextUrl) {
              pushHistory(nextUrl);
            }
          }
          const clickBrowserHook = RuntimeHook.afterAction({
            frontDoor: "playwright_mcp",
            ok: true,
            actionKind: "write",
            mode: "browser",
            domain: extractDropInDomain(nextUrl || activeClickUrl) || "unknown",
            intent: "browser_click",
            method: "DOM",
            url: nextUrl || activeClickUrl || undefined,
            idempotencyKey,
            latencyMs: Math.round(performance.now() - startedAt),
            itemCount: 0,
            title: typeof payload.title === "string" ? payload.title : undefined,
            output: { title: payload.title, nodeCount: payload.nodeCount },
            policy: beforeClick?.policy,
            statsAlreadyRecorded: false,
            cwd: projectDir,
            tracesDir,
          });
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ...payload,
                  ...buildDropInWebRailEnvelope(clickBrowserHook),
                }),
              },
            ],
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: /AMBIGUOUS_REF/i.test(msg)
                    ? "AMBIGUOUS_REF"
                    : /STALE_REF/i.test(msg)
                      ? "STALE_REF"
                      : /SESSION_CLOSED/i.test(msg)
                        ? "SESSION_CLOSED"
                        : "CLICK_FAILED",
                  error: msg,
                }),
              },
            ],
          };
        }
      }),
  );

  server.tool(
    "browser_type",
    "Type text into an input control by ref, CSS selector, or label. Enforces Zero-PCI card blocking before touching HTTP or DOM.",
    {
      ref: z.string().optional().describe("Element ref from the latest snapshot"),
      selector: z.string().optional().describe("Safe CSS selector"),
      element: z.string().optional().describe("Accessible label or placeholder"),
      text: z.string().describe("Text to type into the input"),
      submit: z.boolean().optional().describe("Press Enter after typing"),
      idempotencyKey: z
        .string()
        .optional()
        .describe("Optional idempotency key for submit=true writes when required by webrail.policy.json"),
    },
    async ({ ref, selector, element, text, submit, idempotencyKey }) =>
      withSessionLock(async (myGen) => {
        const startedAt = performance.now();
        try {
          assertZeroPciParams({ text });
          if (isLikelyPaymentCard(text)) {
            throw new Error("ZERO_PCI_BLOCKED: Refused to type a payment card number into a browser input.");
          }
          const activeTypeUrl = getActivePageUrl();
          let beforeType: RuntimeHookBeforeResult | null = null;
          if (activeTypeUrl) {
            // NEVER auto-fabricate idempotencyKey on submit: true (enforces requireIdempotencyKeyForWrites)
            beforeType = RuntimeHook.beforeAction({
              frontDoor: "playwright_mcp",
              domain: extractDropInDomain(activeTypeUrl),
              intent: "browser_type",
              actionKind: submit ? "write" : "read",
              url: activeTypeUrl,
              idempotencyKey,
              humanApproved: false,
              watchInBrowser: false,
              autoSubmit: Boolean(submit),
              cwd: projectDir,
              tracesDir,
            });
            if (!beforeType.allowed) {
              return buildDropInPolicyBlocked(beforeType);
            }
          }
          const handle = await escalateFastHttpToBrowserIfNeeded(myGen);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during type.");
          }
          handle.lastNavBlock = null;
          const prevUrl = handle.page.url();
          const loc = await resolveLocator(handle.page, { ref, selector, element });
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during type.");
          }
          await loc.fill(text, { timeout: 10_000 });
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during type.");
          }
          if (submit) {
            await loc.press("Enter", { timeout: 5_000 });
            if (myGen !== sessionGeneration || live !== handle) {
              throw new Error("SESSION_CLOSED: Browser session was closed during type.");
            }
            await handle.page.waitForTimeout(350);
          } else {
            await handle.page.waitForTimeout(150);
          }
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during type.");
          }
          if (handle.lastNavBlock) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: classifyNavBlockErrorCode(handle.lastNavBlock),
                    error: handle.lastNavBlock,
                  }),
                },
              ],
            };
          }
          const payload = await captureBrowserResponse(handle, startedAt);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during type.");
          }
          const nextUrl = String(payload.url ?? "");
          if (nextUrl && nextUrl !== prevUrl) {
            escalatedPageState = null;
            if (history[history.length - 1] !== nextUrl) {
              pushHistory(nextUrl);
            }
          }
          const typeHook = RuntimeHook.afterAction({
            frontDoor: "playwright_mcp",
            ok: true,
            actionKind: submit ? "write" : "read",
            mode: "browser",
            domain: extractDropInDomain(nextUrl || activeTypeUrl) || "unknown",
            intent: "browser_type",
            method: "DOM",
            url: nextUrl || activeTypeUrl || undefined,
            idempotencyKey,
            latencyMs: Math.round(performance.now() - startedAt),
            itemCount: 0,
            title: typeof payload.title === "string" ? payload.title : undefined,
            output: { title: payload.title, nodeCount: payload.nodeCount },
            policy: beforeType?.policy,
            statsAlreadyRecorded: false,
            cwd: projectDir,
            tracesDir,
          });
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ...payload,
                  ...buildDropInWebRailEnvelope(typeHook),
                }),
              },
            ],
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: /ZERO_PCI_BLOCKED/i.test(msg)
                    ? "ZERO_PCI_BLOCKED"
                    : /AMBIGUOUS_REF/i.test(msg)
                      ? "AMBIGUOUS_REF"
                      : /STALE_REF/i.test(msg)
                        ? "STALE_REF"
                        : /SESSION_CLOSED/i.test(msg)
                          ? "SESSION_CLOSED"
                          : "TYPE_FAILED",
                  error: msg,
                }),
              },
            ],
          };
        }
      }),
  );

  server.tool(
    "browser_press_key",
    "Press a safe keyboard key (Enter, Tab, Escape, Space, Arrow keys, Backspace, PageUp/Down, Home, End) on the page or focused ref.",
    {
      key: z.string().describe("Keyboard key name (e.g. Enter, Escape, Tab, ArrowDown)"),
      ref: z.string().optional().describe("Optional element ref to focus first"),
      idempotencyKey: z
        .string()
        .optional()
        .describe("Optional idempotency key for Enter/Space submits when required by webrail.policy.json"),
    },
    async ({ key, ref, idempotencyKey }) =>
      withSessionLock(async (myGen) => {
        const startedAt = performance.now();
        if (!ALLOWED_KEYS.has(key)) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: "INVALID_KEY",
                  error: `Unsupported key "${key}". Allowed keys: ${Array.from(ALLOWED_KEYS).join(", ")}`,
                }),
              },
            ],
          };
        }
        try {
          // Gate browser_press_key (Enter/NumpadEnter/Space/" " can submit forms/activate controls -> actionKind: "write")
          const keyActionKind: "read" | "write" = isDropInSubmitOrActivateKey(key)
            ? "write"
            : "read";
          const activeKeyUrl = getActivePageUrl();
          let beforeKey: RuntimeHookBeforeResult | null = null;
          if (activeKeyUrl) {
            beforeKey = RuntimeHook.beforeAction({
              frontDoor: "playwright_mcp",
              domain: extractDropInDomain(activeKeyUrl),
              intent: "browser_press_key",
              actionKind: keyActionKind,
              url: activeKeyUrl,
              idempotencyKey,
              humanApproved: false,
              watchInBrowser: false,
              autoSubmit: false,
              cwd: projectDir,
              tracesDir,
            });
            if (!beforeKey.allowed) {
              return buildDropInPolicyBlocked(beforeKey);
            }
          }
          const handle = await escalateFastHttpToBrowserIfNeeded(myGen);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during key press.");
          }
          handle.lastNavBlock = null;
          if (ref) {
            const loc = await resolveLocator(handle.page, { ref });
            if (myGen !== sessionGeneration || live !== handle) {
              throw new Error("SESSION_CLOSED: Browser session was closed during key press.");
            }
            await loc.press(key, { timeout: 8_000 });
          } else {
            await handle.page.keyboard.press(key);
          }
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during key press.");
          }
          await handle.page.waitForTimeout(250);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during key press.");
          }
          if (handle.lastNavBlock) {
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: false,
                    errorCode: classifyNavBlockErrorCode(handle.lastNavBlock),
                    error: handle.lastNavBlock,
                  }),
                },
              ],
            };
          }
          const payload = await captureBrowserResponse(handle, startedAt);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during key press.");
          }
          const keyHook = RuntimeHook.afterAction({
            frontDoor: "playwright_mcp",
            ok: true,
            actionKind: keyActionKind,
            mode: "browser",
            domain: extractDropInDomain(String(payload.url ?? activeKeyUrl)) || "unknown",
            intent: "browser_press_key",
            method: "DOM",
            url: String(payload.url ?? activeKeyUrl ?? "") || undefined,
            idempotencyKey,
            latencyMs: Math.round(performance.now() - startedAt),
            itemCount: 0,
            title: typeof payload.title === "string" ? payload.title : undefined,
            output: { title: payload.title, nodeCount: payload.nodeCount, key },
            policy: beforeKey?.policy,
            statsAlreadyRecorded: false,
            cwd: projectDir,
            tracesDir,
          });
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ...payload,
                  ...buildDropInWebRailEnvelope(keyHook),
                }),
              },
            ],
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: /AMBIGUOUS_REF/i.test(msg)
                    ? "AMBIGUOUS_REF"
                    : /STALE_REF/i.test(msg)
                      ? "STALE_REF"
                      : /SESSION_CLOSED/i.test(msg)
                        ? "SESSION_CLOSED"
                        : "PRESS_KEY_FAILED",
                  error: msg,
                }),
              },
            ],
          };
        }
      }),
  );

  server.tool(
    "browser_select_option",
    "Select one or more options in a <select> dropdown by ref or CSS selector.",
    {
      ref: z.string().optional(),
      selector: z.string().optional(),
      element: z.string().optional(),
      values: z.array(z.string()).min(1),
      idempotencyKey: z
        .string()
        .optional()
        .describe("Optional idempotency key for form mutations when required by webrail.policy.json"),
    },
    async ({ ref, selector, element, values, idempotencyKey }) =>
      withSessionLock(async (myGen) => {
        const startedAt = performance.now();
        try {
          // Selecting form dropdown options is a mutating form interaction -> actionKind: "write"
          const activeSelectUrl = getActivePageUrl();
          let beforeSelect: RuntimeHookBeforeResult | null = null;
          if (activeSelectUrl) {
            beforeSelect = RuntimeHook.beforeAction({
              frontDoor: "playwright_mcp",
              domain: extractDropInDomain(activeSelectUrl),
              intent: "browser_select_option",
              actionKind: "write",
              url: activeSelectUrl,
              idempotencyKey,
              humanApproved: false,
              watchInBrowser: false,
              autoSubmit: false,
              cwd: projectDir,
              tracesDir,
            });
            if (!beforeSelect.allowed) {
              return buildDropInPolicyBlocked(beforeSelect);
            }
          }
          const handle = await escalateFastHttpToBrowserIfNeeded(myGen);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during select.");
          }
          const loc = await resolveLocator(handle.page, { ref, selector, element });
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during select.");
          }
          await loc.selectOption(values, { timeout: 10_000 });
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during select.");
          }
          await handle.page.waitForTimeout(200);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during select.");
          }
          const payload = await captureBrowserResponse(handle, startedAt);
          if (myGen !== sessionGeneration || live !== handle) {
            throw new Error("SESSION_CLOSED: Browser session was closed during select.");
          }
          const selectHook = RuntimeHook.afterAction({
            frontDoor: "playwright_mcp",
            ok: true,
            actionKind: "write",
            mode: "browser",
            domain: extractDropInDomain(String(payload.url ?? activeSelectUrl)) || "unknown",
            intent: "browser_select_option",
            method: "DOM",
            url: String(payload.url ?? activeSelectUrl ?? "") || undefined,
            idempotencyKey,
            latencyMs: Math.round(performance.now() - startedAt),
            itemCount: 0,
            title: typeof payload.title === "string" ? payload.title : undefined,
            output: { title: payload.title, nodeCount: payload.nodeCount },
            policy: beforeSelect?.policy,
            statsAlreadyRecorded: false,
            cwd: projectDir,
            tracesDir,
          });
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ...payload,
                  ...buildDropInWebRailEnvelope(selectHook),
                }),
              },
            ],
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: /AMBIGUOUS_REF/i.test(msg)
                    ? "AMBIGUOUS_REF"
                    : /STALE_REF/i.test(msg)
                      ? "STALE_REF"
                      : /SESSION_CLOSED/i.test(msg)
                        ? "SESSION_CLOSED"
                        : "SELECT_FAILED",
                  error: msg,
                }),
              },
            ],
          };
        }
      }),
  );

  server.tool(
    "browser_navigate_back",
    "Navigate back to the previous page in browser or fast-HTTP history.",
    {},
    async () =>
      withSessionLock(async (myGen) => {
        const startedAt = performance.now();
        try {
          if (myGen !== sessionGeneration) {
            throw new Error("SESSION_CLOSED: Browser session was closed.");
          }
          // Gate browser_navigate_back against webrail.policy.json BEFORE navigating back
          const expectedPrevUrl = history.length >= 2 ? history[history.length - 2]! : getActivePageUrl();
          let beforeBack: RuntimeHookBeforeResult | null = null;
          if (expectedPrevUrl) {
            beforeBack = RuntimeHook.beforeAction({
              frontDoor: "playwright_mcp",
              domain: extractDropInDomain(expectedPrevUrl),
              intent: "browser_navigate_back",
              actionKind: "read",
              url: expectedPrevUrl,
              method: "GET",
              cwd: projectDir,
              tracesDir,
            });
            if (!beforeBack.allowed) {
              return buildDropInPolicyBlocked(beforeBack);
            }
          }
          const backPolicyCheck = buildDropInPolicyChecker();
          const handle = live;
          if (handle && !handle.page.isClosed() && handle.gen === myGen) {
            handle.lastNavBlock = null;
            const prevResp = await handle.page
              .goBack({ waitUntil: "domcontentloaded", timeout: 15_000 })
              .catch(() => null);
            if (myGen !== sessionGeneration || live !== handle) {
              throw new Error("SESSION_CLOSED: Browser session was closed.");
            }
            if (handle.lastNavBlock) {
              const blockedMsg = handle.lastNavBlock;
              await settlePageAfterAbort(handle);
              return {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: JSON.stringify({
                      ok: false,
                      errorCode: classifyNavBlockErrorCode(blockedMsg),
                      error: blockedMsg,
                    }),
                  },
                ],
              };
            }
            let effectiveResp = prevResp;
            if (!prevResp && history.length >= 2) {
              const prevUrl = history[history.length - 2]!;
              await assertSafePublicUrl(prevUrl, { allowLocalhost });
              backPolicyCheck?.(prevUrl, "read");
              if (myGen !== sessionGeneration || live !== handle) {
                throw new Error("SESSION_CLOSED: Browser session was closed.");
              }
              handle.lastNavBlock = null;
              effectiveResp = await handle.page.goto(prevUrl, { waitUntil: "domcontentloaded", timeout: 20_000 });
              if (myGen !== sessionGeneration || live !== handle) {
                throw new Error("SESSION_CLOSED: Browser session was closed.");
              }
              if (handle.lastNavBlock) {
                throw new Error(handle.lastNavBlock);
              }
              history.pop();
            } else if (prevResp && history.length >= 2) {
              history.pop();
            }
            if (myGen !== sessionGeneration || live !== handle) {
              throw new Error("SESSION_CLOSED: Browser session was closed.");
            }
            const landedUrl = handle.page.url();
            if (backPolicyCheck && landedUrl && landedUrl !== "about:blank") {
              try {
                backPolicyCheck(landedUrl, "read");
              } catch (polErr) {
                await settlePageAfterAbort(handle);
                const msg = polErr instanceof Error ? polErr.message : String(polErr);
                return {
                  isError: true,
                  content: [
                    {
                      type: "text",
                      text: JSON.stringify({
                        ok: false,
                        errorCode: classifyNavBlockErrorCode(msg),
                        error: msg,
                        policyDecision: "deny",
                      }),
                    },
                  ],
                };
              }
            }
            escalatedPageState = null;
            const backStatus = effectiveResp ? effectiveResp.status() : undefined;
            const backOk = backStatus === undefined ? true : backStatus < 400;
            const payload = await captureBrowserResponse(handle, startedAt, 80, backStatus);
            if (myGen !== sessionGeneration || live !== handle) {
              throw new Error("SESSION_CLOSED: Browser session was closed.");
            }
            // Record Flight Trace on browser_navigate_back
            const backHook = RuntimeHook.afterAction({
              frontDoor: "playwright_mcp",
              ok: backOk,
              actionKind: "read",
              mode: backOk ? "browser" : "failed",
              domain: extractDropInDomain(String(payload.url ?? expectedPrevUrl)) || "unknown",
              intent: "browser_navigate_back",
              method: "GET",
              url: String(payload.url ?? expectedPrevUrl ?? "") || undefined,
              ...(backStatus !== undefined ? { httpStatus: backStatus } : {}),
              latencyMs: Math.round(performance.now() - startedAt),
              itemCount: 0,
              title: typeof payload.title === "string" ? payload.title : undefined,
              output: { title: payload.title, nodeCount: payload.nodeCount },
              policy: beforeBack?.policy,
              statsAlreadyRecorded: false,
              cwd: projectDir,
              tracesDir,
            });
            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ...payload,
                    ...buildDropInWebRailEnvelope(backHook),
                  }),
                },
              ],
            };
          }
          if (history.length >= 2) {
            const prevUrl = history[history.length - 2]!;
            const fast = await fetchDropInPolicyAwarePageState(
              prevUrl,
              {
                respectRobots: false,
                timeoutMs: 8000,
                allowLocalhost,
                offline,
                coalesce: true,
              },
              backPolicyCheck,
            );
            if (myGen !== sessionGeneration) {
              throw new Error("SESSION_CLOSED: Browser session was closed.");
            }
            history.pop();
            const ps = fast.pageState;
            fastHttpState = { url: ps.finalUrl, pageState: ps };
            const okBack = ps.accessBoundary === "public_ok";
            // Record Flight Trace on fast-HTTP browser_navigate_back
            const backFastHook = RuntimeHook.afterAction({
              frontDoor: "playwright_mcp",
              ok: okBack,
              actionKind: "read",
              mode: okBack ? "direct" : "failed",
              domain: extractDropInDomain(ps.finalUrl || prevUrl) || "unknown",
              intent: "browser_navigate_back",
              method: "GET",
              url: ps.finalUrl || prevUrl,
              httpStatus: ps.status,
              latencyMs: fast.httpLatencyMs,
              itemCount: ps.items.length,
              title: ps.title || undefined,
              accessBoundary: ps.accessBoundary,
              rawHtmlMetrics: ps.metrics,
              outputTokens: ps.metrics.pageStateEstimatedTokens,
              compressionRatio: ps.metrics.compressionRatio,
              output: {
                title: ps.title,
                items: ps.items.slice(0, 20),
                formsCount: ps.forms.length,
                tablesCount: ps.tables.length,
              },
              policy: beforeBack?.policy,
              statsAlreadyRecorded: false,
              cwd: projectDir,
              tracesDir,
            });
            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    ok: okBack,
                    mode: "webrail_fast_http",
                    httpStatus: ps.status,
                    browserRamMb: 0,
                    pageState: ps,
                    ...buildDropInWebRailEnvelope(backFastHook),
                  }),
                },
              ],
            };
          }
          return {
            isError: true,
            content: [
              { type: "text", text: JSON.stringify({ ok: false, error: "No previous page in history." }) },
            ],
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const polCode = msg.match(/^(POLICY_[A-Z0-9_]+):/)?.[1];
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: polCode
                    ? polCode
                    : /SESSION_CLOSED/i.test(msg)
                      ? "SESSION_CLOSED"
                      : "BACK_FAILED",
                  error: msg,
                }),
              },
            ],
          };
        }
      }),
  );

  server.tool(
    "browser_close",
    "Close any active browser tab/context and clear session state cleanly (zero zombie processes).",
    {},
    async () => {
      await closeSession();
      return {
        content: [{ type: "text", text: JSON.stringify({ ok: true, closed: true }) }],
      };
    },
  );

  // Native Webrail power tools bundled alongside @playwright/mcp tools
  server.tool(
    "webrail_run",
    "Execute a compiled Webrail direct-HTTP action (~0.2s, 0 browser RAM) on any catalog domain.",
    {
      domain: z.string().optional().describe("Target website domain (optional when replayTraceId is provided)"),
      intent: z.string().optional().describe("Compiled action intent (optional when replayTraceId is provided)"),
      params: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).default({}),
      limit: z.number().int().min(1).max(250).optional(),
      dryRun: z.boolean().default(false),
      idempotencyKey: z.string().optional(),
      replayTraceId: z.string().optional(),
    },
    async ({ domain: rawDomain, intent: rawIntent, params, limit, dryRun, idempotencyKey, replayTraceId }) => {
      if (replayTraceId?.trim()) {
        try {
          const replayed = replayFlightTrace(replayTraceId.trim(), {
            cwd: projectDir,
            tracesDir,
          });
          return {
            content: [{ type: "text", text: JSON.stringify(buildDropInSlimReplayResponse(replayed)) }],
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const errorCode = msg.startsWith("INVALID_TRACE_ID")
            ? "INVALID_TRACE_ID"
            : msg.startsWith("TRACE_NOT_FOUND")
              ? "TRACE_NOT_FOUND"
              : "REPLAY_FAILED";
          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ ok: false, errorCode, error: msg }) }],
          };
        }
      }
      const domain = rawDomain?.trim() ?? "";
      const intent = rawIntent?.trim() ?? "";
      if (!domain || !intent) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: false,
                errorCode: "MISSING_TARGET",
                error: "Both `domain` and `intent` are required unless `replayTraceId` is provided.",
              }),
            },
          ],
        };
      }

      const projectTool = resolveProjectToolByDomainOrName(domain, intent, projectDir);
      const effectiveDomain = projectTool ? projectTool.domain : domain;
      const effectiveIntent = projectTool ? projectTool.intent : intent;
      const targetBp = projectTool?.blueprint ?? getRegistry().get(effectiveDomain, effectiveIntent);
      const activeRunner = projectTool
        ? buildProjectOverlayRunner(projectTool.blueprint)
        : getRunner();
      const normalizedParams = targetBp
        ? (normalizeBlueprintProvidedParams(targetBp, params, {
            limit: limit ?? 10,
            limitIsDisplayOnly: limit === undefined,
          }) as Record<string, string | number | boolean>)
        : params;

      const actionKind: "read" | "write" = targetBp
        ? isEffectiveWriteBlueprint(targetBp, normalizedParams)
          ? "write"
          : "read"
        : isWriteIntentName(effectiveIntent)
          ? "write"
          : "read";
      const estimatedSpendUsd =
        actionKind === "write"
          ? extractSafeSpendUsd(normalizedParams, targetBp?.inputs)
          : undefined;

      const beforeRun = RuntimeHook.beforeAction({
        frontDoor: "playwright_mcp",
        domain: effectiveDomain,
        intent: effectiveIntent,
        actionKind,
        method: targetBp?.tier1_http?.method,
        params: normalizedParams,
        estimatedSpendUsd,
        idempotencyKey,
        dryRun,
        humanApproved: false,
        watchInBrowser: false,
        autoSubmit: false,
        cwd: projectDir,
        tracesDir,
      });
      if (!beforeRun.allowed) {
        return buildDropInPolicyBlocked(beforeRun, {
          blueprintId: targetBp?.id ?? `${normalizeDomain(effectiveDomain) || effectiveDomain}/${effectiveIntent}`,
          actionKind,
        });
      }

      const runPolicyCheck = buildDropInPolicyChecker({
        amountUsd: estimatedSpendUsd,
        idempotencyKey,
        dryRun,
        humanApproved: false,
        watchInBrowser: false,
        autoSubmit: false,
      });
      const rawRes = await activeRunner.run(effectiveDomain, effectiveIntent, normalizedParams, {
        limit: limit ?? 10,
        limitIsDisplayOnly: limit === undefined,
        dryRun,
        idempotencyKey,
        estimatedSpendUsd,
        offline,
        cwd: projectDir,
        ...(runPolicyCheck ? { policyCheck: runPolicyCheck } : {}),
        writePolicy: mergeWritePolicy(undefined, beforeRun.writePolicyBridge),
      });
      const res = sanitizeDropInRunnerResult(rawRes);
      const resolvedBp = targetBp ?? getRegistry().get(effectiveDomain, effectiveIntent);
      const runHook = RuntimeHook.afterAction({
        frontDoor: "playwright_mcp",
        ok: res.ok,
        actionKind: res.actionKind,
        mode: res.dryRun
          ? "dry_run"
          : !res.ok
            ? "failed"
            : res.fromCache || res.idempotentReplay
              ? "cache"
              : res.fromVcrReplay
                ? "replay"
                : res.mode,
        domain: effectiveDomain,
        intent: effectiveIntent,
        blueprintId: res.blueprintId,
        blueprintVersion: res.version,
        blueprint: resolvedBp,
        httpMethod: resolvedBp?.tier1_http?.method,
        params: normalizedParams,
        idempotencyKey,
        estimatedSpendUsd,
        dryRun,
        latencyMs: res.latencyMs,
        webrailUsd: res.estimatedCostUsd,
        itemCount: res.items.length,
        output: {
          items: res.items.slice(0, 50),
          ...(res.checkoutHandoffUrl ? { checkoutHandoffUrl: res.checkoutHandoffUrl } : {}),
        },
        errorCode: res.errorCode,
        error: res.error,
        policy: beforeRun.policy,
        guardrails: {
          zeroPci: res.errorCode === "ZERO_PCI_BLOCKED" ? "blocked" : "pass",
          ssrf: res.errorCode === "SSRF_BLOCKED" ? "blocked" : "pass",
        },
        postActionVerified: res.postActionVerified,
        statsAlreadyRecorded: true,
        cwd: projectDir,
        tracesDir,
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              ...res,
              ...buildDropInWebRailEnvelope(runHook),
            }),
          },
        ],
      };
    },
  );

  server.tool(
    "webrail_page_state",
    "Read any public URL into a compact structured page summary over direct HTTP (~0.2-0.4s, 0 MB Chrome RAM, RFC 9309 robots.txt compliant).",
    {
      url: z.string().min(1).describe("Target HTTP/HTTPS URL or public domain"),
      maxMainTextChars: z.number().int().min(0).max(20_000).optional(),
      includeRawApiData: z.boolean().optional(),
      timeoutMs: z.number().int().min(500).max(20_000).optional(),
    },
    {
      title: "Read structured page",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    async ({ url: rawUrl, maxMainTextChars, includeRawApiData, timeoutMs }) => {
      try {
        const url = normalizeUserInputUrl(rawUrl, { allowLocalhost });
        assertNetworkAllowed(`webrail_page_state ${url}`, offline);
        const pageDomain = extractDropInDomain(url);
        const beforePage = RuntimeHook.beforeAction({
          frontDoor: "playwright_mcp",
          domain: pageDomain,
          intent: "read_page",
          actionKind: "read",
          url,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!beforePage.allowed) {
          return buildDropInPolicyBlocked(beforePage);
        }
        const res = await fetchDropInPolicyAwarePageState(
          url,
          {
            respectRobots: true,
            timeoutMs: timeoutMs ?? 8000,
            allowLocalhost,
            offline,
            coalesce: true,
            maxMainTextChars,
            includeRawApiData,
          },
          buildDropInPolicyChecker(),
        );
        const ps = res.pageState;
        const okPage = ps.accessBoundary === "public_ok";
        const pageHook = RuntimeHook.afterAction({
          frontDoor: "playwright_mcp",
          ok: okPage,
          actionKind: "read",
          mode: okPage ? "direct" : "failed",
          domain: extractDropInDomain(ps.finalUrl || url) || pageDomain,
          intent: "read_page",
          method: "GET",
          url: ps.finalUrl || url,
          httpStatus: ps.status,
          latencyMs: res.httpLatencyMs,
          itemCount: ps.items.length,
          title: ps.title || undefined,
          accessBoundary: ps.accessBoundary,
          rawHtmlMetrics: ps.metrics,
          outputTokens: ps.metrics.pageStateEstimatedTokens,
          compressionRatio: ps.metrics.compressionRatio,
          output: {
            title: ps.title,
            items: ps.items.slice(0, 20),
            formsCount: ps.forms.length,
            tablesCount: ps.tables.length,
          },
          policy: beforePage.policy,
          guardrails: {
            robotsTxt: ps.accessBoundary === "robots_disallowed" ? "disallowed" : "allowed",
          },
          statsAlreadyRecorded: false,
          cwd: projectDir,
          tracesDir,
        });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ...res,
                ...buildDropInWebRailEnvelope(pageHook),
              }),
            },
          ],
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const polCode = msg.match(/^(POLICY_[A-Z0-9_]+):/)?.[1];
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: false,
                errorCode: polCode
                  ? polCode
                  : /OFFLINE_BLOCKED/i.test(msg)
                    ? "OFFLINE_BLOCKED"
                    : /SSRF_BLOCKED/i.test(msg)
                      ? "SSRF_BLOCKED"
                      : /INVALID_URL/i.test(msg)
                        ? "INVALID_URL"
                        : "FETCH_FAILED",
                error: msg,
              }),
            },
          ],
        };
      }
    },
  );

  server.tool(
    "webrail_scan_site",
    "Scan any public URL over direct HTTP (0 Chrome, 0 clicks, RFC 9309 robots.txt compliant) to discover forms, feeds, platforms, API endpoints, and candidate blueprints.",
    {
      url: z.string().min(1).describe("Target HTTP/HTTPS URL or public domain"),
      maxScripts: z.number().int().min(0).max(8).optional(),
      verifyCandidates: z.boolean().optional(),
      timeoutMs: z.number().int().min(1500).max(15_000).optional(),
    },
    {
      title: "Scan site endpoints",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    async ({ url: rawUrl, maxScripts, verifyCandidates, timeoutMs }) => {
      try {
        const url = normalizeUserInputUrl(rawUrl, { allowLocalhost });
        assertNetworkAllowed(`webrail_scan_site ${url}`, offline);
        const scanDomain = extractDropInDomain(url);
        const beforeScan = RuntimeHook.beforeAction({
          frontDoor: "playwright_mcp",
          domain: scanDomain,
          intent: "scan_site",
          actionKind: "read",
          url,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!beforeScan.allowed) {
          return buildDropInPolicyBlocked(beforeScan);
        }
        const scanPolicyChecker = buildDropInPolicyChecker();
        const report = await runStaticActionBot({
          url,
          maxScripts,
          verifyCandidates: Boolean(verifyCandidates),
          totalTimeoutMs: timeoutMs,
          allowLocalhost,
          offline,
          ...(scanPolicyChecker ? { policyCheck: scanPolicyChecker } : {}),
        });
        // Fail closed if runStaticActionBot blocked a redirect/script/probe hop via policyCheck
        if (!report.ok && report.errorCode?.startsWith("POLICY_")) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  ok: false,
                  errorCode: report.errorCode,
                  error: report.error ?? "Blocked by webrail.policy.json.",
                  policyDecision: "deny",
                }),
              },
            ],
          };
        }
        const scanFinalUrl = report.finalUrl ?? report.url;
        if (scanPolicyChecker && scanFinalUrl) {
          scanPolicyChecker(scanFinalUrl, "read");
        }
        let topCandidateBp: Blueprint | undefined;
        if (report.ok && report.candidateBlueprints.length > 0) {
          const topCand =
            report.candidateBlueprints.find((c) => c.lifecycle === "verified") ??
            report.candidateBlueprints.find((c) => c.lifecycle === "validated");
          if (topCand) {
            try {
              topCandidateBp = sanitizeBlueprint(
                topCand.executableBlueprint ?? buildExecutableBlueprintFromCandidate(topCand.blueprint),
              );
            } catch {
              topCandidateBp = undefined;
            }
          }
        }
        const scanHook = RuntimeHook.afterAction({
          frontDoor: "playwright_mcp",
          ok: report.ok,
          actionKind: "read",
          mode: report.ok ? "direct" : "failed",
          domain: extractDropInDomain(report.finalUrl ?? report.url) || scanDomain,
          intent: "scan_site",
          candidateBlueprint: topCandidateBp,
          method: "GET",
          url: report.finalUrl ?? report.url,
          httpStatus: report.status,
          latencyMs: report.telemetry?.totalMs ?? 0,
          itemCount: report.candidateBlueprints.length,
          accessBoundary: report.ok
            ? "public_ok"
            : report.blockedByRobots
              ? "robots_disallowed"
              : report.blocked?.kind,
          output: {
            platforms: report.platforms,
            formsCount: report.forms.length,
            candidateBlueprintIds: report.candidateBlueprints.map((c) => c.blueprint.id),
          },
          errorCode: report.errorCode,
          error: report.error,
          policy: beforeScan.policy,
          guardrails: {
            robotsTxt: report.blockedByRobots ? "disallowed" : "allowed",
          },
          statsAlreadyRecorded: false,
          cwd: projectDir,
          tracesDir,
        });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ...report,
                ...buildDropInWebRailEnvelope(scanHook),
              }),
            },
          ],
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const polCode = msg.match(/^(POLICY_[A-Z0-9_]+):/)?.[1];
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ok: false,
                errorCode: polCode
                  ? polCode
                  : /OFFLINE_BLOCKED/i.test(msg)
                    ? "OFFLINE_BLOCKED"
                    : /SSRF_BLOCKED/i.test(msg)
                      ? "SSRF_BLOCKED"
                      : /INVALID_URL/i.test(msg)
                        ? "INVALID_URL"
                        : "SCAN_FAILED",
                error: msg,
              }),
            },
          ],
        };
      }
    },
  );

  // Opt-in pinned project tools (`pinned: true` in `.webrail/tools/*.json`, hard-capped at 5).
  // When 0 tools are pinned (the default), tools/list remains the exact 11 built-in tools.
  const pinnedTools = loadProjectTools(projectDir)
    .filter((t) => t.pinned)
    .slice(0, MAX_PINNED_MCP_TOOLS);
  for (const tool of pinnedTools) {
    const toolName = `project_${tool.slug}`;
    const desc = `[Project Tool] ${tool.description}`.slice(0, 160);
    const { shape: inputShape, dryRunControlKey, idempotencyControlKey } =
      buildDropInPinnedToolShape(tool);
    const hasInputNamedLimit = Object.prototype.hasOwnProperty.call(tool.inputs ?? {}, "limit");
    server.tool(
      toolName,
      desc,
      inputShape,
      {
        title: `Project tool: ${tool.name}`,
        readOnlyHint: tool.actionKind === "read",
        destructiveHint: tool.actionKind === "write",
        idempotentHint: tool.actionKind === "read",
        openWorldHint: true,
      },
      async (rawArgs: Record<string, unknown>) => {
        const dryRun = tool.actionKind === "write" && rawArgs[dryRunControlKey] === true;
        const idempotencyKey =
          tool.actionKind === "write" && typeof rawArgs[idempotencyControlKey] === "string"
            ? (rawArgs[idempotencyControlKey] as string)
            : undefined;
        const displayLimit =
          typeof rawArgs.limit === "number" && Number.isFinite(rawArgs.limit)
            ? rawArgs.limit
            : 10;
        const callParams: Record<string, string | number | boolean> = {};
        for (const [k, v] of Object.entries(rawArgs)) {
          if (tool.actionKind === "write" && (k === dryRunControlKey || k === idempotencyControlKey)) {
            continue;
          }
          if (k === "limit" && !hasInputNamedLimit) continue;
          if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
            callParams[k] = v;
          }
        }
        const normalizedCallParams = normalizeBlueprintProvidedParams(tool.blueprint, callParams, {
          limit: displayLimit,
          limitIsDisplayOnly: !hasInputNamedLimit,
        }) as Record<string, string | number | boolean>;
        const effectivePinnedKind: "read" | "write" = isEffectiveWriteBlueprint(
          tool.blueprint,
          normalizedCallParams,
        )
          ? "write"
          : "read";
        const spendUsd =
          effectivePinnedKind === "write"
            ? extractSafeSpendUsd(normalizedCallParams, tool.inputs)
            : undefined;
        const beforePinned = RuntimeHook.beforeAction({
          frontDoor: "playwright_mcp",
          domain: tool.domain,
          intent: tool.intent,
          actionKind: effectivePinnedKind,
          method: tool.blueprint.tier1_http?.method,
          params: normalizedCallParams,
          estimatedSpendUsd: spendUsd,
          idempotencyKey,
          dryRun,
          humanApproved: false,
          watchInBrowser: false,
          autoSubmit: false,
          cwd: projectDir,
          tracesDir,
        });
        if (!beforePinned.allowed) {
          return buildDropInPolicyBlocked(beforePinned, {
            blueprintId: tool.blueprintId,
            slug: tool.slug,
            actionKind: effectivePinnedKind,
          });
        }
        const pinnedPolicyCheck = buildDropInPolicyChecker({
          amountUsd: spendUsd,
          idempotencyKey,
          dryRun,
          humanApproved: false,
          watchInBrowser: false,
          autoSubmit: false,
        });
        const pinnedRunner = buildProjectOverlayRunner(tool.blueprint);
        const rawRes = await pinnedRunner.run(tool.domain, tool.intent, normalizedCallParams, {
          limit: displayLimit,
          limitIsDisplayOnly: !hasInputNamedLimit,
          dryRun,
          idempotencyKey,
          estimatedSpendUsd: spendUsd,
          offline,
          cwd: projectDir,
          ...(pinnedPolicyCheck ? { policyCheck: pinnedPolicyCheck } : {}),
          writePolicy: mergeWritePolicy(undefined, beforePinned.writePolicyBridge),
        });
        const res = sanitizeDropInRunnerResult(rawRes);
        const hook = RuntimeHook.afterAction({
          frontDoor: "playwright_mcp",
          ok: res.ok,
          actionKind: res.actionKind,
          mode: res.dryRun
            ? "dry_run"
            : !res.ok
              ? "failed"
              : res.fromCache || res.idempotentReplay
                ? "cache"
                : res.fromVcrReplay
                  ? "replay"
                  : res.mode,
          domain: tool.domain,
          intent: tool.intent,
          blueprintId: res.blueprintId,
          blueprintVersion: res.version,
          blueprint: tool.blueprint,
          httpMethod: tool.blueprint.tier1_http?.method,
          params: normalizedCallParams,
          idempotencyKey,
          estimatedSpendUsd: spendUsd,
          dryRun,
          latencyMs: res.latencyMs,
          webrailUsd: res.estimatedCostUsd,
          itemCount: res.items.length,
          output: { items: res.items.slice(0, 50) },
          errorCode: res.errorCode,
          error: res.error,
          policy: beforePinned.policy,
          postActionVerified: res.postActionVerified,
          statsAlreadyRecorded: true,
          cwd: projectDir,
          tracesDir,
        });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                ...res,
                slug: tool.slug,
                ...buildDropInWebRailEnvelope(hook),
              }),
            },
          ],
        };
      },
    );
  }

  const prevOnClose = server.server.onclose;
  server.server.onclose = () => {
    void closeSession().catch(() => {});
    prevOnClose?.();
  };

  return { server, closeSession };
}

export async function startPlaywrightDropInStdioServer(
  opts: PlaywrightDropInOptions = {},
): Promise<void> {
  const { server, closeSession } = createPlaywrightDropInMcpServer(opts);
  const transport = new StdioServerTransport();

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    try {
      await closeSession();
      await closeSharedBrowser();
    } finally {
      process.exit(0);
    }
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());

  await server.connect(transport);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  void startPlaywrightDropInStdioServer();
}
