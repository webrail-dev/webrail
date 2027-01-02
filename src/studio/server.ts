import http from "node:http";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Browser, BrowserContext, Page } from "playwright";
import { BlueprintRegistry, normalizeDomain } from "../registry/store.js";
import { SessionManager } from "../engine/session-manager.js";
import { buildHome } from "../sites/home.js";
import { checkMySites, takeSiteNotices } from "../sites/my-sites.js";
import { BlueprintSchema, type Blueprint } from "../schema/blueprint.js";
import { WebRailRunner } from "../engine/runner.js";
import { closeSharedBrowser, getSharedBrowser, launchChromiumWithFallback } from "../engine/dom-runner.js";
import { buildRequestUrl, resolveParams } from "../engine/extractor.js";
import { assertSafePublicUrl } from "../engine/net-guard.js";
import {
  checkRobotsAllowed,
  estimateTokens,
  fetchPinnedPublicHttp,
  normalizeUserInputUrl,
} from "../engine/public-fetch.js";
import { isEffectiveWriteBlueprint, isOfflineMode, isWriteIntentName } from "../engine/safety-policy.js";
import {
  extractPageState,
  fetchPageState,
  type PageStateFetchResult,
} from "../engine/page-state.js";
import {
  buildExecutableBlueprintFromCandidate,
  runStaticActionBot,
  type ActionBotReport,
} from "../compiler/action-bot.js";
import {
  captureCompactAxTree,
  installBinaryResourceBlocker,
  installPageSsrfGuards,
  type BinaryResourceBlockerHandle,
  type CompactAxSnapshot,
} from "../engine/cdp-fallback.js";
import { createCanonicalNamespaces, fanoutRun } from "../canonical/interfaces.js";
import {
  getWatchInBrowserPreference,
  setWatchInBrowserPreference,
  withExclusiveFileLock,
} from "../config/user-config.js";
import {
  DEFAULT_BROWSER_RAM_MB,
  SAVINGS_MODEL,
  estimateRunSavings,
  formatDurationCompact,
  loadLocalStats,
  normalizeRawHtmlTokens,
  reviseLocalSavings,
  toRunSavingsPayload,
  type RunSavingsEstimate,
  type RunSavingsPayload,
} from "../config/local-stats.js";
import { RuntimeHook } from "../engine/runtime-hook.js";
import {
  SAFE_TRACE_ID_RE,
  computeFlightTraceSha256,
  listFlightTraces,
  loadFlightTrace,
  replayFlightTrace,
  type FrontDoorKind,
} from "../engine/flight-recorder.js";
import {
  computeAgentReadinessGrade,
  computeSavingsReceiptMetrics,
  exportVerifiedPublicReplay,
  inspectSerializedForSecrets,
  isPrivateOrInternalReplayTarget,
  sanitizePublicShareUrlCanonical,
  shellQuoteSafe,
} from "../share/report-card.js";
import {
  DEFAULT_POLICY,
  assertPolicyHasNoSecrets,
  createPolicyUrlChecker,
  evaluatePolicy,
  extractSafeSpendUsd,
  initProjectPolicy,
  loadPolicy,
  parsePolicyObject,
  resolvePolicyPath,
  saveProjectPolicy,
  type LoadedPolicy,
  type PolicyUrlCheckContext,
} from "../policy/policy-engine.js";
import { actionOfFolder } from "../lockfile/agreed-files.js";
import {
  SAFE_TOOL_SLUG_RE,
  getProjectAssetStatus,
  listProjectTools,
  promoteToProject,
} from "../lockfile/promoter.js";
import { STUDIO_HTML } from "./studio-ui.js";
import {
  AP402_FORM_FIELDS,
  AP402_PORTAL_CSP,
  AP402_PORTAL_PATH,
  Ap402SandboxStore,
  StudioInspectValidationError,
  buildCliCommands,
  buildInspectRecovery,
  extractAp402CsrfFromHtml,
  isLocalOrTestHost,
  normalizeAp402RunToken,
  parseUrlEncodedForm,
  renderAp402PortalForm,
  renderAp402PortalOutcome,
  summarizeActionBotReport,
  validateStudioInspectUrl,
  type StudioActionBotSummary,
} from "./inspect-helpers.js";
import { loadSiteOwnerFile } from "../compiler/site-owner-file.js";
import { describeActionChange, summarizeActionChange } from "../schema/action-change.js";
import { HealDemo } from "./heal-demo.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_BLUEPRINTS_DIR = path.resolve(__dirname, "../../blueprints");
const ASSETS_DIR = path.resolve(__dirname, "../../assets");

const HARD_NOAPI_CATALOG_IDS = new Set([
  "anilist.co/search_anime",
  "annarbor.craigslist.org/search_listings",
  "arxiv.org/recent_ai_papers",
  "bbc.com/tech_news",
  "countries.trevorblades.com/list_countries",
  "github.com/trending_repositories",
  "huggingface.co/daily_papers",
  "leetcode.com/search_problems",
  "lite.cnn.com/top_news",
  "news.mit.edu/ai_news",
  "news.ycombinator.com/ask_hn",
  "news.ycombinator.com/show_hn",
  "npr.org/tech_news",
  "pkg.go.dev/search_packages",
  "python.org/list_jobs",
  "slashdot.org/frontpage_stories",
  "techmeme.com/frontpage_news",
  "text.npr.org/top_news",
  "weworkremotely.com/search_jobs",
]);

function classifyWebsiteGroup(bp: {
  id: string;
  actionKind: string;
  domain: string;
  intent: string;
}): string {
  if (bp.actionKind === "write") return "Cart writes";
  if (HARD_NOAPI_CATALOG_IDS.has(bp.id)) return "Hard no-API";
  if (bp.intent === "list_jobs" || bp.intent === "search_jobs") return "Jobs";
  if (bp.intent === "get_product" && bp.domain !== "amazon.com") return "Product detail";
  if (bp.intent === "search_products" || bp.domain === "amazon.com") return "Commerce search";
  if (
    bp.intent.includes("package") ||
    bp.intent.includes("crate") ||
    bp.intent.includes("repo") ||
    bp.intent.includes("image") ||
    bp.intent.includes("question") ||
    bp.intent.includes("model") ||
    bp.intent.includes("space") ||
    bp.intent.includes("dataset") ||
    bp.domain === "dev.to" ||
    bp.domain === "lobste.rs" ||
    bp.domain === "news.ycombinator.com" ||
    bp.domain === "pypi.org" ||
    bp.domain === "npmjs.com" ||
    bp.domain === "crates.io" ||
    bp.domain === "hub.docker.com" ||
    bp.domain === "api.github.com" ||
    bp.domain === "github.com" ||
    bp.domain === "stackoverflow.com" ||
    bp.domain === "rubygems.org" ||
    bp.domain === "packagist.org" ||
    bp.domain === "hex.pm" ||
    bp.domain === "pub.dev" ||
    bp.domain === "huggingface.co" ||
    bp.domain === "registry.npmjs.org" ||
    bp.domain === "registry.terraform.io" ||
    bp.domain === "brew.sh" ||
    bp.domain === "formulae.brew.sh"
  ) {
    return "Dev & packages";
  }
  return "Research, news & markets";
}

function classifyBlueprintCategory(bp: {
  actionKind: string;
  domain: string;
  intent: string;
  tier1_http?: { responseType?: string; method?: string };
}): string {
  if (bp.actionKind === "write") return "Write POST";
  if (bp.intent === "list_jobs" || bp.intent === "search_jobs") return "Careers";
  if (
    bp.tier1_http?.responseType === "html" ||
    bp.tier1_http?.responseType === "nextdata" ||
    bp.tier1_http?.method === "POST" ||
    bp.domain === "amazon.com"
  ) {
    return "Hard No-API";
  }
  if (bp.intent === "search_products" || bp.intent === "get_product") {
    return "Commerce";
  }
  return "Dev & Research";
}

function buildSafeStudioShareTarget(
  rawUrl: string,
  domain: string,
): { shareUrl: string; shareCliCommand: string } {
  const cleanDomain =
    normalizeDomain(domain) || domain.trim().replace(/^www\./i, "").replace(/\.+$/, "");
  const fallback = cleanDomain ? `https://${cleanDomain}/` : "";
  let shareUrl = sanitizePublicShareUrlCanonical(rawUrl, cleanDomain) || fallback;
  if (shareUrl && inspectSerializedForSecrets(shareUrl)) {
    shareUrl = fallback;
  }
  const shareCliCommand = `npx -y webrail report ${shellQuoteSafe(shareUrl)}`;
  return { shareUrl, shareCliCommand };
}

const MAX_STUDIO_BODY_BYTES = 256 * 1024;

class StudioBodyError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function readBody(
  req: http.IncomingMessage,
  opts?: { requireJsonContentType?: boolean; maxBytes?: number },
): Promise<Record<string, unknown>> {
  if (opts?.requireJsonContentType) {
    const ct = typeof req.headers["content-type"] === "string"
      ? req.headers["content-type"].split(";")[0]!.trim().toLowerCase()
      : "";
    if (ct !== "application/json") {
      throw new StudioBodyError(415, "Content-Type must be application/json");
    }
  }
  const limit = opts?.maxBytes ?? MAX_STUDIO_BODY_BYTES;
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const c of req) {
    const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
    total += buf.byteLength;
    if (total > limit) {
      throw new StudioBodyError(413, "Request body too large");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf-8").trim();
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new StudioBodyError(400, "Malformed JSON request body");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new StudioBodyError(400, "Request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

export interface StudioServerOptions {
  /** Optional test hook overriding live fetchPageState (sync SSRF checks remain enforced). */
  inspectPageState?: typeof fetchPageState;
  /** Optional test hook overriding live runStaticActionBot. */
  inspectActionBot?: typeof runStaticActionBot;
  inspectSiteOwnerFile?: typeof loadSiteOwnerFile;
  /** Explicit offline mode override (also honors WEBRAIL_OFFLINE=1|true). */
  offline?: boolean;
  /** Project root for webrail.lock / .webrail/tools / webrail.policy.json (defaults to process.cwd()). */
  projectDir?: string;
  /** Optional isolated Flight Recorder traces directory (critical for Studio tests). */
  tracesDir?: string;
}

const sha256 = (value: string): Buffer => crypto.createHash("sha256").update(value, "utf-8").digest();

/** The page is a static string, so its own inline script is allowed by hash and nothing else runs. */
const STUDIO_SCRIPT_HASHES = [...STUDIO_HTML.matchAll(/<script>([\s\S]*?)<\/script>/g)]
  .map((m) => `'sha256-${sha256(m[1]!).toString("base64")}'`)
  .join(" ");

const STUDIO_HTML_CSP =
  `default-src 'self'; script-src ${STUDIO_SCRIPT_HASHES}; ` +
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'";

function sendStudioTokenRequired(res: http.ServerResponse): void {
  const message = "This Studio page was not opened from its launch link, so it is read-only.";
  const hint = "Open the full link that `webrail studio` printed in the terminal.";
  sendJson(res, 401, {
    ok: false,
    errorCode: "STUDIO_TOKEN_REQUIRED",
    error: `${message} ${hint}`,
    recovery: {
      kind: "token_required",
      title: "Open Studio from its launch link",
      message,
      hint,
      canEscalateBrowser: false,
    },
  });
}

function sendStudioOfflineBlocked(res: http.ServerResponse, url?: string): void {
  sendJson(res, 503, {
    ok: false,
    errorCode: "OFFLINE_BLOCKED",
    error: "OFFLINE_BLOCKED: Outbound network requests and live browser inspection are blocked in offline mode (--offline / WEBRAIL_OFFLINE=1).",
    url: url ?? "",
    browserRamMb: 0,
    recovery: {
      kind: "network_error",
      title: "Offline mode active",
      message: "Outbound network, DNS, and live browser requests are blocked in offline mode.",
      hint: "Restart Studio without --offline (or unset WEBRAIL_OFFLINE) to inspect live URLs.",
      canEscalateBrowser: false,
    },
  });
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
): void {
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(JSON.stringify(payload));
}

function sendInspectRuntimeError(
  res: http.ServerResponse,
  targetUrl: string,
  err: unknown,
  opts: {
    mode: "inspect" | "page_state" | "action_bot";
    scanStart?: number;
  },
): void {
  const rawErr =
    err instanceof Error ? err.message : String(err ?? "Upstream fetch failed");
  const policyMatch = /^(POLICY_[A-Z0-9_]+):\s*/.exec(rawErr);
  if (policyMatch) {
    sendJson(res, 403, {
      ok: false,
      errorCode: "POLICY_BLOCKED",
      policyCode: policyMatch[1],
      error: rawErr,
      url: targetUrl,
      browserRamMb: 0,
      recovery: {
        kind: "policy_blocked",
        title: "Blocked by webrail.policy.json",
        message: rawErr,
        hint: "Update webrail.policy.json in Traces & Project to allow this domain.",
        canEscalateBrowser: false,
      },
    });
    return;
  }
  const isSsrf = /ssrf_blocked|ssrf|blocked|private|loopback|metadata|reserved|credentials/i.test(rawErr);
  if (isSsrf) {
    sendJson(res, 400, {
      ok: false,
      errorCode: "SSRF_BLOCKED",
      error: "Private/loopback addresses are blocked by Webrail SSRF protection",
      url: targetUrl,
      browserRamMb: 0,
      recovery: {
        kind: "ssrf_blocked",
        title: "Blocked by SSRF Protection",
        message: "Redirect or target address resolved to a private or reserved network.",
        hint: "Only publicly routable URLs can be inspected.",
        canEscalateBrowser: false,
      },
    });
    return;
  }

  const isInvalidUrl = /invalid url|err_invalid_url|malformed url/i.test(rawErr);
  if (isInvalidUrl) {
    sendJson(res, 400, {
      ok: false,
      errorCode: "INVALID_URL",
      error: rawErr,
      url: targetUrl,
      browserRamMb: 0,
      recovery: {
        kind: "invalid_url",
        title: "Invalid URL",
        message: "Could not parse the requested URL.",
        hint: "Enter a valid public https:// URL such as https://en.wikipedia.org/wiki/HTTP.",
        canEscalateBrowser: false,
      },
    });
    return;
  }

  const isTooLarge = /BODY_TOO_LARGE/i.test(rawErr);
  const recovery = {
    kind: isTooLarge ? "body_too_large" : "network_error",
    title: isTooLarge
      ? "Response exceeded 2 MB direct-HTTP safety limit"
      : "Live HTTP fetch failed",
    message: rawErr,
    hint: isTooLarge
      ? "Try a more specific product/article URL or escalate to Accelerated Local Browser."
      : "Check that the URL is reachable publicly or try one of the quick-try presets.",
    canEscalateBrowser: isTooLarge,
  };

  if (opts.mode === "inspect") {
    sendJson(res, 200, {
      ok: false,
      url: targetUrl,
      finalUrl: targetUrl,
      httpLatencyMs: opts.scanStart ? Math.round(performance.now() - opts.scanStart) : 0,
      scanLatencyMs: 0,
      coalesced: false,
      browserRamMb: 0,
      pageState: null,
      actionBot: null,
      cliCommands: buildCliCommands(targetUrl),
      recovery,
    });
    return;
  }

  sendJson(res, 400, {
    ok: false,
    errorCode: isTooLarge ? "BODY_TOO_LARGE" : "FETCH_FAILED",
    error: rawErr,
    url: targetUrl,
    browserRamMb: 0,
    recovery,
  });
}

export function createStudioServer(
  registryDir = DEFAULT_BLUEPRINTS_DIR,
  port = 8788,
  opts: StudioServerOptions = {},
) {
  const registry = new BlueprintRegistry(registryDir);
  const runner = new WebRailRunner(registry);
  const homeSessions = new SessionManager();
  const ap402Store = new Ap402SandboxStore();
  const healDemo = new HealDemo();
  const inspectFetcher = opts.inspectPageState ?? fetchPageState;
  const inspectScanner = opts.inspectActionBot ?? runStaticActionBot;
  const hasMockInspectors = Boolean(opts.inspectPageState || opts.inspectActionBot);
  // Pages supplied by the caller have no site behind them to ask.
  const readSiteOwnerFile: typeof loadSiteOwnerFile =
    opts.inspectSiteOwnerFile ??
    (hasMockInspectors
      ? async (url) => ({ url, found: false, actions: [], rejected: [] })
      : loadSiteOwnerFile);
  const isStudioOffline = () => isOfflineMode(opts.offline);
  const projectDir = path.resolve(opts.projectDir ?? process.cwd());
  const tracesDir = opts.tracesDir ? path.resolve(opts.tracesDir) : undefined;
  let boundPort = port;

  // Host and Origin checks stop web pages, not other local processes. Anything that changes state
  // must also present this per-launch secret, which only the printed launch link carries.
  const launchToken = crypto.randomBytes(32).toString("base64url");
  const launchTokenDigest = sha256(launchToken);
  const isLaunchToken = (candidate: string | null | undefined): boolean =>
    Boolean(candidate) && crypto.timingSafeEqual(launchTokenDigest, sha256(candidate!));
  // Cookies ignore the port, so the name carries it: two Studios must not log each other out.
  const launchCookieName = (): string => `webrail_studio_${boundPort}`;
  const hasLaunchToken = (req: http.IncomingMessage): boolean => {
    const header = req.headers["x-webrail-studio-token"];
    if (typeof header === "string" && isLaunchToken(header.trim())) return true;
    const prefix = `${launchCookieName()}=`;
    return (req.headers.cookie ?? "")
      .split(";")
      .map((c) => c.trim())
      .some((c) => c.startsWith(prefix) && isLaunchToken(c.slice(prefix.length)));
  };

  const extractPrefixedCode = (err: unknown, fallback: string): { errorCode: string; error: string } => {
    const msg = err instanceof Error ? err.message : String(err ?? fallback);
    const m = /^([A-Z][A-Z0-9_]{2,}):\s*/.exec(msg);
    return {
      errorCode: m ? m[1]! : fallback,
      error: msg,
    };
  };

  const mapPolicyApiSource = (
    src: "env" | "project" | "default",
  ): "env" | "file" | "default" => (src === "project" ? "file" : src);

  const computePolicyRevision = (policyPath: string | null, exists: boolean): string => {
    if (!exists || !policyPath) return "default";
    try {
      const raw = fs.readFileSync(policyPath);
      return crypto.createHash("sha256").update(raw).digest("hex");
    } catch {
      return "default";
    }
  };

  const getPolicyState = (): {
    loaded: LoadedPolicy;
    source: "env" | "file" | "default";
    revision: string;
    writable: boolean;
    policyError: { errorCode: string; error: string } | null;
  } => {
    const resolved = resolvePolicyPath(projectDir);
    const hasEnvOverride = Boolean(process.env.WEBRAIL_POLICY_PATH?.trim());
    try {
      const loaded = loadPolicy({ cwd: projectDir });
      const source = hasEnvOverride && loaded.source === "env"
        ? "env"
        : mapPolicyApiSource(loaded.source);
      const revision = computePolicyRevision(loaded.policyPath, loaded.exists);
      return {
        loaded,
        source,
        revision,
        writable: source !== "env",
        policyError: null,
      };
    } catch (err) {
      const source: "env" | "file" | "default" =
        resolved.source === "env" ? "env" : resolved.exists ? "file" : "default";
      const policyPath = resolved.policyPath ?? path.join(projectDir, "webrail.policy.json");
      const revision = computePolicyRevision(policyPath, resolved.exists);
      return {
        loaded: {
          policy: DEFAULT_POLICY,
          source: resolved.source === "env" ? "env" : "project",
          policyPath,
          exists: resolved.exists,
        },
        source,
        revision,
        writable: false,
        policyError: extractPrefixedCode(err, "POLICY_INVALID"),
      };
    }
  };

  const loadPolicySafe = (): {
    loaded: LoadedPolicy;
    source: "env" | "file" | "default";
    revision: string;
    writable: boolean;
    error?: { errorCode: string; error: string };
  } => {
    const state = getPolicyState();
    return {
      loaded: state.loaded,
      source: state.source,
      revision: state.revision,
      writable: state.writable,
      ...(state.policyError ? { error: state.policyError } : {}),
    };
  };

  const buildPolicyChecker = (
    ctx?: PolicyUrlCheckContext,
  ): ((url: string, actionKind: "read" | "write") => void) => {
    try {
      const loaded = loadPolicy({ cwd: projectDir });
      return createPolicyUrlChecker(loaded, ctx);
    } catch (err) {
      const { errorCode, error } = extractPrefixedCode(err, "POLICY_INVALID");
      return () => {
        throw new Error(`${errorCode}: ${error}`);
      };
    }
  };

  const extractDomainFromUrl = (rawUrl: string): string => {
    try {
      return normalizeDomain(new URL(rawUrl).hostname || "unknown");
    } catch {
      return "unknown";
    }
  };

  const normalizeComparableUrl = (rawUrl: string): string => {
    try {
      const u = new URL(rawUrl);
      u.hash = "";
      return u.toString();
    } catch {
      return rawUrl.trim();
    }
  };

  const sendPolicyBlocked = (
    res: http.ServerResponse,
    policyBefore: {
      errorCode?: string;
      error?: string;
      blockedTrace?: { traceId?: string };
      blockedTracePersisted?: boolean;
      policy: unknown;
    },
    extra: Record<string, unknown> = {},
  ): void => {
    sendJson(res, 403, {
      ok: false,
      errorCode: "POLICY_BLOCKED",
      policyCode: policyBefore.errorCode ?? "POLICY_DENIED",
      error: policyBefore.error ?? "Blocked by webrail.policy.json.",
      traceId: policyBefore.blockedTrace?.traceId,
      ...(policyBefore.blockedTracePersisted !== undefined
        ? {
            persisted: policyBefore.blockedTracePersisted,
            tracePersisted: policyBefore.blockedTracePersisted,
          }
        : {}),
      policy: policyBefore.policy,
      policyDecision: policyBefore.policy,
      ...extra,
    });
  };

  // Resolve effective blueprint with exact same project-overlay precedence as WebRailRunner
  // BEFORE write-blocking, baseline URL derivation, execution, or tracing!
  const resolveEffectiveBlueprint = (
    domain: string,
    intent: string,
  ): { blueprint: Blueprint | null; fromProjectOverlay: boolean } => {
    const projTool = actionOfFolder(registry, domain, intent, projectDir);
    if (projTool?.blueprint) {
      return { blueprint: projTool.blueprint, fromProjectOverlay: true };
    }
    return { blueprint: registry.get(domain, intent) ?? null, fromProjectOverlay: false };
  };

  const getAp402PolicySummary = () => {
    const { loaded, error } = loadPolicySafe();
    if (error) {
      return {
        exists: loaded.exists,
        source: loaded.source,
        mode: loaded.policy.mode,
        policyPath: loaded.policyPath,
        effectiveLimits: {
          allowRead: false,
          allowWrite: false,
          requireIdempotencyKey: true,
        },
        errorCode: error.errorCode,
        error: error.error,
      };
    }
    const evalBaseline = evaluatePolicy(loaded, {
      domain: "ap402.local",
      actionKind: "write",
      amountUsd: 0,
      dryRun: true,
    });
    return {
      exists: loaded.exists,
      source: loaded.source,
      mode: loaded.policy.mode,
      policyPath: loaded.policyPath,
      effectiveLimits: evalBaseline.effectiveLimits,
    };
  };

  // Runs whose browser side was really measured keep that estimate, so run history
  // shows the same figure the run itself reported.
  const measuredTraceSavings = new Map<string, RunSavingsEstimate>();
  const rememberTraceSavings = (traceId: string, est: RunSavingsEstimate): void => {
    measuredTraceSavings.set(traceId, est);
    if (measuredTraceSavings.size > 300) {
      const oldest = measuredTraceSavings.keys().next().value;
      if (oldest !== undefined) measuredTraceSavings.delete(oldest);
    }
  };
  const savingsForTrace = (t: {
    traceId: string;
    mode: string;
    ok: boolean;
    latencyMs: number;
  }): RunSavingsEstimate => measuredTraceSavings.get(t.traceId) ?? estimateTraceSavings(t);

  // Last inspected traces keyed strictly by traceId so post-race savings revisions never mix runs.
  const inspectMemoByTraceId = new Map<
    string,
    {
      traceId: string;
      url: string;
      finalUrl: string;
      latencyMs: number;
      rawTokens: number;
      outputTokens: number;
      estimate: RunSavingsEstimate;
    }
  >();
  const latestInspectTraceByUrl = new Map<string, string>();

  // In-flight Form AP-402 runs that go through the sandbox portal page.
  const ap402Runs = new Map<
    string,
    { runMode: string; outcome: { status: number; payload: Record<string, unknown> } | null }
  >();

  const isLocalHostHeader = (host?: string): boolean => {
    if (!host || typeof host !== "string") return false;
    const h = host.trim().toLowerCase();
    if (
      h === `127.0.0.1:${boundPort}` ||
      h === `localhost:${boundPort}` ||
      h === `[::1]:${boundPort}`
    ) {
      return true;
    }
    return (
      boundPort === 80 &&
      (h === "127.0.0.1" || h === "localhost" || h === "[::1]")
    );
  };
  const isExactSameOrigin = (origin: string | undefined, host: string | undefined): boolean => {
    if (!origin || !host) return false;
    try {
      const parsed = new URL(origin.trim());
      if (parsed.protocol !== "http:") return false;
      return parsed.host.toLowerCase() === host.trim().toLowerCase();
    } catch {
      return false;
    }
  };

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url ?? "/", "http://127.0.0.1");

      // Strict framing & MIME-sniffing defenses across ALL Studio routes
      res.setHeader("x-frame-options", "DENY");
      res.setHeader("content-security-policy", "frame-ancestors 'none'");
      res.setHeader("x-content-type-options", "nosniff");

      // DNS rebinding & cross-site localhost protection:
      // 1) Host MUST strictly match loopback + bound port
      // 2) If Origin is present, it MUST match exact http://<Host> (never treat localhost & 127.0.0.1 as interchangeable!)
      // 3) Reject browser Sec-Fetch-Site: cross-site
      const reqHost = typeof req.headers.host === "string" ? req.headers.host : undefined;
      const hasOriginHeader = req.headers.origin !== undefined;
      const reqOrigin = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
      const fetchSite =
        typeof req.headers["sec-fetch-site"] === "string"
          ? req.headers["sec-fetch-site"].trim().toLowerCase()
          : "";
      if (
        !isLocalHostHeader(reqHost) ||
        (hasOriginHeader && !isExactSameOrigin(reqOrigin, reqHost)) ||
        fetchSite === "cross-site"
      ) {
        sendJson(res, 403, {
          ok: false,
          errorCode: "FORBIDDEN_ORIGIN_OR_HOST",
          error: "Forbidden cross-origin/host request to local Studio",
        });
        return;
      }

      // Studio /api/* is strictly same-origin (no cross-origin CORS reflection)
      if (urlObj.pathname.startsWith("/api/")) {
        res.setHeader("cache-control", "no-store");
        if (req.method === "OPTIONS") {
          res.writeHead(405, { allow: "GET, POST" });
          res.end();
          return;
        }
        // Every non-GET route records traces, writes files, or starts a browser or live request.
        if (req.method !== "GET" && !hasLaunchToken(req)) {
          sendStudioTokenRequired(res);
          return;
        }
      }

      if (req.method === "GET" && urlObj.pathname === "/") {
        const queryToken = urlObj.searchParams.get("token");
        if (queryToken !== null) {
          // Trade the token for a cookie and drop it from the address bar and history.
          res.writeHead(302, {
            location: "/",
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
            ...(isLaunchToken(queryToken)
              ? { "set-cookie": `${launchCookieName()}=${launchToken}; HttpOnly; SameSite=Strict; Path=/` }
              : {}),
          });
          res.end();
          return;
        }
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": STUDIO_HTML_CSP,
        });
        res.end(STUDIO_HTML);
        return;
      }

      if (req.method === "GET" && urlObj.pathname === "/favicon.ico") {
        res.writeHead(204, { "cache-control": "public, max-age=86400" });
        res.end();
        return;
      }

      if (req.method === "GET" && urlObj.pathname === "/landing") {
        res.writeHead(302, { location: "/" });
        res.end();
        return;
      }

      if (req.method === "GET" && urlObj.pathname === "/api/preferences") {
        sendJson(res, 200, {
          ok: true,
          watchInBrowser: getWatchInBrowserPreference(),
        });
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/preferences") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        if (typeof body.watchInBrowser !== "boolean") {
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_PARAMS",
            error: "watchInBrowser must be a boolean.",
          });
          return;
        }
        const saved = setWatchInBrowserPreference(body.watchInBrowser);
        sendJson(res, 200, {
          ok: true,
          watchInBrowser: saved.watchInBrowser === true,
        });
        return;
      }

      if (req.method === "GET" && urlObj.pathname === "/api/home") {
        sendJson(res, 200, { ok: true, ...buildHome(registry, { sessionManager: homeSessions, cwd: projectDir }) });
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/home/check") {
        const body = await readBody(req, { requireJsonContentType: true, maxBytes: 4 * 1024 });
        const domain = typeof body.domain === "string" ? body.domain.trim() : "";
        const intent = typeof body.intent === "string" ? body.intent.trim() : "";
        if (!domain || !intent) {
          sendJson(res, 400, { ok: false, error: "Name the site to check." });
          return;
        }
        const checked = await checkMySites(
          { registry, sync: runner.getSyncHooks(), sessionManager: homeSessions },
          { domain, intent, force: true },
        );
        takeSiteNotices(); // the page shows it
        sendJson(res, checked ? 200 : 409, {
          ok: Boolean(checked),
          ...(checked ? { site: checked[0] ?? null } : { error: "webrail is already checking your sites. Try again in a minute." }),
        });
        return;
      }

      if (req.method === "GET" && urlObj.pathname === "/api/perception") {
        const stats = loadLocalStats();
        const allBlueprints = registry.list();
        const compiledPortals = new Set(allBlueprints.map((b) => b.domain)).size;
        const compiledActions = allBlueprints.length;
        const blueprintHeals = allBlueprints.reduce(
          (sum, b) => sum + (b.telemetry?.heals ?? 0),
          0,
        );
        const autoHealedCount = Math.max(stats.healedCalls ?? 0, blueprintHeals);
        const speedupMultiplier =
          stats.totalCalls > 0 && stats.totalLatencyMs > 0
            ? Number(
                ((stats.totalLatencyMs + stats.estimatedMsSaved) / stats.totalLatencyMs).toFixed(1),
              )
            : null;
        const speedupLabel =
          speedupMultiplier !== null ? `${speedupMultiplier}x faster` : "Ready";
        const recentRuns = runner.ledger
          .listTraces(80)
          .filter((t) => !isLocalOrTestHost(t.domain))
          .slice(0, 8)
          .map((t) => {
            const est = savingsForTrace(t);
            return {
              blueprintId: t.blueprintId,
              mode: t.mode,
              ok: t.ok,
              latencyMs: t.latencyMs,
              estimatedSavedMs: est.savedMs,
              estimatedSavedUsd: est.savedUsd,
              itemCount: t.itemCount,
              timestamp: t.timestamp,
            };
          });
        sendJson(res, 200, {
          ok: true,
          unlocked: hasLaunchToken(req),
          watchInBrowser: getWatchInBrowserPreference(),
          speedupMultiplier,
          speedupLabel,
          estimatedUsdSaved: Number(stats.estimatedUsdSaved.toFixed(2)),
          estimatedUsdSavedExact: Number(stats.estimatedUsdSaved.toFixed(4)),
          estimatedTokensSaved: stats.estimatedTokensSaved,
          estimatedMsSaved: stats.estimatedMsSaved,
          estimatedTimeSavedLabel: formatDurationCompact(stats.estimatedMsSaved),
          savingsModel: SAVINGS_MODEL,
          receipt: computeSavingsReceiptMetrics(stats),
          browserEstimate: {
            ramMb: lastChromiumRssMb ?? TYPICAL_CHROMIUM_RSS_MB,
            measured: lastChromiumRssMb !== null,
          },
          directRuns: stats.directCalls,
          totalRuns: stats.totalCalls,
          compiledPortals,
          compiledActions,
          autoHealedCount,
          recentRuns,
        });
        return;
      }

      // v1.2.0 Endpoint: Any-URL Live Inspector (structured page extraction + static site-action scanner)
      if (req.method === "POST" && urlObj.pathname === "/api/inspect") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res, typeof body.url === "string" ? body.url.trim() : "");
          return;
        }
        let targetUrl: string;
        try {
          // 1) Sync URL + SSRF validation first (0 DNS/network calls)
          targetUrl = await validateStudioInspectUrl(body.url, { skipDnsLookup: true });
        } catch (err) {
          if (err instanceof StudioInspectValidationError) {
            sendJson(res, err.status, {
              ok: false,
              errorCode: err.errorCode,
              error: err.message,
              url: typeof body.url === "string" ? body.url.trim() : "",
              browserRamMb: 0,
              recovery: err.recovery,
            });
            return;
          }
          throw err;
        }

        const inspectDomain = extractDomainFromUrl(targetUrl);
        const policyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_inspect",
          domain: inspectDomain,
          intent: "read_page",
          actionKind: "read",
          url: targetUrl,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!policyBefore.allowed) {
          sendPolicyBlocked(res, policyBefore, {
            url: targetUrl,
            browserRamMb: 0,
            recovery: {
              kind: "policy_blocked",
              title: "Blocked by webrail.policy.json",
              message: policyBefore.error ?? "This domain is blocked by your project policy.",
              hint: "Update webrail.policy.json in Traces & Project to allow this domain.",
              canEscalateBrowser: false,
            },
          });
          return;
        }

        if (!hasMockInspectors) {
          try {
            targetUrl = await validateStudioInspectUrl(targetUrl, { skipDnsLookup: false });
          } catch (err) {
            if (err instanceof StudioInspectValidationError) {
              sendJson(res, err.status, {
                ok: false,
                errorCode: err.errorCode,
                error: err.message,
                url: typeof body.url === "string" ? body.url.trim() : "",
                browserRamMb: 0,
                recovery: err.recovery,
              });
              return;
            }
            throw err;
          }
        }

        const includeActionBot = body.includeActionBot !== false;
        const maxItemsRaw = Number(body.maxItems);
        const maxItems =
          Number.isFinite(maxItemsRaw) && maxItemsRaw >= 1
            ? Math.min(100, Math.floor(maxItemsRaw))
            : undefined;
        const maxScriptsRaw = Number(body.maxScripts);
        const maxScripts =
          Number.isFinite(maxScriptsRaw) && maxScriptsRaw >= 0
            ? Math.min(8, Math.floor(maxScriptsRaw))
            : 6;

        const scanStart = performance.now();
        const inspectPolicyCheck = buildPolicyChecker();
        // Raw markup for the side-by-side view. Never fetched when test inspectors are injected.
        const rawPreviewPromise: Promise<StudioRawPreview | null> = hasMockInspectors
          ? Promise.resolve(null)
          : fetchRawHtmlPreview(targetUrl, inspectPolicyCheck).catch(() => null);
        const pageStatePromise = inspectFetcher(targetUrl, {
          allowLocalhost: false,
          respectRobots: true,
          timeoutMs: 10_000,
          coalesce: true,
          policyCheck: inspectPolicyCheck,
          ...(maxItems ? { limits: { maxItems } } : {}),
        });
        const actionBotPromise: Promise<ActionBotReport | null> = includeActionBot
          ? inspectScanner({
              url: targetUrl,
              verifyCandidates: false,
              maxScripts,
              totalTimeoutMs: 12_000,
              allowLocalhost: false,
              policyCheck: inspectPolicyCheck,
            })
          : Promise.resolve(null);

        const [psSettled, abSettled] = await Promise.allSettled([
          pageStatePromise,
          actionBotPromise,
        ]);

        if (psSettled.status === "rejected") {
          sendInspectRuntimeError(res, targetUrl, psSettled.reason, {
            mode: "inspect",
            scanStart,
          });
          return;
        }

        const psResult: PageStateFetchResult = psSettled.value;
        const ps = psResult.pageState;
        const finalUrl = ps.finalUrl || targetUrl;

        // Enforce active webrail.policy.json on redirected finalUrl before returning any data
        let finalHost = inspectDomain;
        try {
          finalHost = normalizeDomain(new URL(finalUrl).hostname || inspectDomain);
        } catch {
          // keep inspectDomain
        }
        try {
          inspectPolicyCheck(finalUrl, "read");
        } catch {
          const redirectPolicy = RuntimeHook.beforeAction({
            frontDoor: "studio_inspect",
            domain: finalHost,
            intent: "read_page",
            actionKind: "read",
            url: finalUrl,
            method: "GET",
            cwd: projectDir,
            tracesDir,
          });
          sendPolicyBlocked(res, redirectPolicy, {
            url: finalUrl,
            browserRamMb: 0,
            recovery: {
              kind: "policy_blocked",
              title: "Blocked by webrail.policy.json",
              message: redirectPolicy.error ?? "Redirect target is blocked by your project policy.",
              hint: "Update webrail.policy.json in Traces & Project to allow this domain.",
              canEscalateBrowser: false,
            },
          });
          return;
        }

        let actionBotSummary: StudioActionBotSummary | null = null;
        let scanLatencyMs = 0;
        if (includeActionBot) {
          if (abSettled.status === "fulfilled" && abSettled.value) {
            let abPolicyAllowed = true;
            const abVal = abSettled.value as ActionBotReport & { errorCode?: string };
            if (
              (typeof abVal.errorCode === "string" && /^POLICY_[A-Z0-9_]+$/.test(abVal.errorCode)) ||
              (typeof abVal.error === "string" && /^POLICY_[A-Z0-9_]+:/.test(abVal.error))
            ) {
              abPolicyAllowed = false;
            }
            if (abPolicyAllowed && abSettled.value.finalUrl) {
              try {
                inspectPolicyCheck(abSettled.value.finalUrl, "read");
              } catch {
                abPolicyAllowed = false;
              }
            }
            if (abPolicyAllowed) {
              actionBotSummary = summarizeActionBotReport(abSettled.value);
              scanLatencyMs =
                abSettled.value.telemetry?.totalMs ?? Math.round(performance.now() - scanStart);
            }
          } else if (abSettled.status === "rejected") {
            const rawAbErr =
              abSettled.reason instanceof Error
                ? abSettled.reason.message
                : String(abSettled.reason ?? "Action discovery scan timed out");
            const abErr = rawAbErr.replace(/Action\s?Bot/gi, "Action discovery");
            scanLatencyMs = Math.round(performance.now() - scanStart);
            actionBotSummary = {
              ok: false,
              platform: null,
              platforms: [],
              formsCount: ps.forms.length,
              scriptsDiscovered: 0,
              scriptsScanned: 0,
              endpointsDiscovered: 0,
              jsEndpoints: [],
              feedsAndSpecs: [],
              jsonLdActions: [],
              candidates: [],
              rejectedCandidates: [],
              robotsAllowed: ps.accessBoundary !== "robots_disallowed",
              blockedByRobots: ps.accessBoundary === "robots_disallowed",
              error: abErr,
            };
          }
        }

        const rawPreview = await Promise.race([
          rawPreviewPromise,
          new Promise<null>((resolve) => {
            const timer = setTimeout(() => resolve(null), 3_000);
            timer.unref?.();
          }),
        ]);
        const rawTokens = normalizeRawHtmlTokens(
          ps.metrics as { rawHtmlEstimatedTokens?: unknown; rawHtmlTokensEst?: unknown },
        );
        const outputTokens = Number(ps.metrics?.pageStateEstimatedTokens ?? 0);
        const isPublicOk = ps.accessBoundary === "public_ok";
        // Only attach a candidateBlueprint to a page-read trace when it is
        // genuinely verified AND targets the same read endpoint as the inspected page: NEVER
        // attach unverified guesses or mismatched endpoints whose offline fixture would inherit
        // unrelated page-read items!
        const normTargetUrl = normalizeComparableUrl(targetUrl);
        const normFinalUrl = normalizeComparableUrl(finalUrl);
        const topCand = actionBotSummary?.candidates?.find((c) => {
          const isVerified = c.verified === true || c.lifecycle === "verified";
          if (!isVerified) return false;
          const rawBp = c.executableBlueprint ?? c.blueprint;
          if (!rawBp || rawBp.actionKind !== "read") return false;
          const candUrl = rawBp.tier1_http?.urlTemplate;
          if (!candUrl || candUrl.includes("{{")) return false;
          const rawQp = rawBp.tier1_http?.queryParams;
          if (rawQp && Object.values(rawQp).some((v) => String(v).includes("{{"))) return false;
          let fullCandUrl = candUrl;
          if (rawQp && Object.keys(rawQp).length > 0) {
            try {
              const u = new URL(candUrl);
              for (const [k, v] of Object.entries(rawQp)) {
                u.searchParams.set(k, String(v));
              }
              fullCandUrl = u.toString();
            } catch {
              return false;
            }
          }
          const normCandUrl = normalizeComparableUrl(fullCandUrl);
          return normCandUrl === normFinalUrl || normCandUrl === normTargetUrl;
        });
        let topValidatedCandidate: Blueprint | undefined;
        if (topCand) {
          try {
            const materialized =
              topCand.executableBlueprint ??
              (topCand.blueprint ? buildExecutableBlueprintFromCandidate(topCand.blueprint) : undefined);
            if (materialized) {
              const parsedCandidate = BlueprintSchema.safeParse(materialized);
              if (parsedCandidate.success && !isEffectiveWriteBlueprint(parsedCandidate.data)) {
                topValidatedCandidate = parsedCandidate.data;
              }
            }
          } catch {
            // Fall back cleanly if candidate cannot be materialized
          }
        }

        const scanActionsCount = actionBotSummary
          ? actionBotSummary.jsEndpoints.length + actionBotSummary.candidates.length
          : 0;
        const scanStructuredCount = actionBotSummary
          ? actionBotSummary.feedsAndSpecs.length + actionBotSummary.jsonLdActions.length
          : 0;
        const siteOwnerFile = isPublicOk
          ? await readSiteOwnerFile(finalUrl, { policyCheck: inspectPolicyCheck })
          : undefined;
        const hasWellKnownManifest = Boolean(siteOwnerFile && siteOwnerFile.actions.length > 0);
        const structuredSignalsCount =
          (ps.rawApiData ? 1 : 0) + (ps.tables.length > 0 ? 1 : 0) + scanStructuredCount;
        const discoveredActionsCount = ps.actions.length + ps.forms.length + scanActionsCount;
        const inspectMode = isPublicOk ? "direct" : "failed";

        const hookAfter = RuntimeHook.afterAction({
          frontDoor: "studio_inspect",
          ok: isPublicOk,
          actionKind: "read",
          mode: inspectMode,
          domain: finalHost,
          // Plain HTTP without cookies or stored credentials.
          authenticated: false,
          intent: "read_page",
          candidateBlueprint: topValidatedCandidate,
          method: "GET",
          url: finalUrl,
          httpStatus: ps.status,
          latencyMs: psResult.httpLatencyMs,
          itemCount: ps.items.length,
          title: ps.title,
          accessBoundary: ps.accessBoundary,
          rawHtmlMetrics: ps.metrics as {
            rawHtmlEstimatedTokens?: unknown;
            rawHtmlTokensEst?: unknown;
          },
          outputTokens,
          compressionRatio: ps.metrics?.compressionRatio,
          output: {
            title: ps.title,
            pageType: ps.pageType,
            items: ps.items.slice(0, 20),
            headings: ps.headings.slice(0, 12),
            formsCount: ps.forms.length,
            tablesCount: ps.tables.length,
            discoveredActionsCount,
            structuredSignalsCount,
            hasWellKnownManifest,
            needsBrowser: Boolean(ps.needsBrowser),
          },
          policy: policyBefore.policy,
          guardrails: {
            zeroPci: "pass",
            ssrf: "pass",
            robotsTxt: ps.accessBoundary === "robots_disallowed" ? "disallowed" : "allowed",
          },
          statsAlreadyRecorded: false,
          skipLocalStats: !isPublicOk || rawTokens <= 0,
          cwd: projectDir,
          tracesDir,
        });

        const inspectSavings: StudioSavingsPayload | null =
          isPublicOk && rawTokens > 0 ? hookAfter.savings : null;
        if (isPublicOk && rawTokens > 0 && hookAfter.persisted && hookAfter.traceId) {
          inspectMemoByTraceId.delete(hookAfter.traceId);
          inspectMemoByTraceId.set(hookAfter.traceId, {
            traceId: hookAfter.traceId,
            url: targetUrl,
            finalUrl,
            latencyMs: psResult.httpLatencyMs,
            rawTokens,
            outputTokens,
            estimate: hookAfter.savings,
          });
          if (inspectMemoByTraceId.size > 50) {
            const oldest = inspectMemoByTraceId.keys().next().value;
            if (oldest !== undefined) inspectMemoByTraceId.delete(oldest);
          }
          const normReq = normalizeComparableUrl(targetUrl);
          const normFinal = normalizeComparableUrl(finalUrl);
          latestInspectTraceByUrl.delete(normReq);
          latestInspectTraceByUrl.set(normReq, hookAfter.traceId);
          if (normFinal !== normReq) {
            latestInspectTraceByUrl.delete(normFinal);
            latestInspectTraceByUrl.set(normFinal, hookAfter.traceId);
          }
          if (latestInspectTraceByUrl.size > 100) {
            const oldestUrl = latestInspectTraceByUrl.keys().next().value;
            if (oldestUrl !== undefined) latestInspectTraceByUrl.delete(oldestUrl);
          }
        }

        const recovery = buildInspectRecovery(ps);
        const pageStateWithBoundaryMetric = {
          ...ps,
          metrics: {
            ...ps.metrics,
            accessBoundary: ps.accessBoundary,
          },
        };
        const projectCiActive = getProjectAssetStatus(projectDir).ciWorkflow.exists;
        const { shareUrl, shareCliCommand } = buildSafeStudioShareTarget(finalUrl, finalHost);
        const agentGrade = computeAgentReadinessGrade({
          domain: finalHost,
          url: shareUrl,
          title: ps.title || undefined,
          httpStatus: ps.status,
          accessBoundary: ps.accessBoundary,
          needsBrowser: ps.needsBrowser,
          rawHtmlTokens: rawTokens,
          outputTokens,
          compressionRatio: ps.metrics?.compressionRatio,
          directLatencyMs: psResult.httpLatencyMs,
          browserLatencyMs: inspectSavings?.browserMs ?? SAVINGS_MODEL.defaultBrowserStepMs,
          browserRamMb: DEFAULT_BROWSER_RAM_MB,
          structuredSignalsCount,
          discoveredActionsCount,
          extractedItemsCount: ps.items.length,
          hasStructuredData: structuredSignalsCount > 0,
          hasWellKnownManifest,
          wellKnownProblem: siteOwnerFile?.problem,
          blockedReason: ps.blocked?.reason,
        });
        const shareEligible =
          !isPrivateOrInternalReplayTarget(finalHost, finalUrl) &&
          ps.accessBoundary !== "login_wall";
        const cliCommands = {
          ...buildCliCommands(finalUrl),
          report: shareCliCommand,
        };

        sendJson(res, 200, {
          ok: isPublicOk,
          mode: inspectMode,
          url: targetUrl,
          finalUrl,
          shareUrl,
          shareCliCommand,
          httpLatencyMs: psResult.httpLatencyMs,
          scanLatencyMs,
          coalesced: psResult.coalesced,
          browserRamMb: 0,
          pageState: pageStateWithBoundaryMetric,
          actionBot: actionBotSummary,
          cliCommands,
          recovery,
          rawPreview,
          savings: inspectSavings,
          agentGrade,
          shareEligible,
          traceId: hookAfter.traceId,
          persisted: hookAfter.persisted,
          tracePersisted: hookAfter.persisted,
          replayCommand: hookAfter.replayCommand,
          promote: hookAfter.promote,
          policy: hookAfter.policy,
          policyDecision: policyBefore.policy,
          projectCiActive,
        });
        return;
      }

      // Real local Chromium timing for a page that was just inspected (only when explicitly clicked)
      if (req.method === "POST" && urlObj.pathname === "/api/inspect-race") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res, typeof body.url === "string" ? body.url.trim() : "");
          return;
        }
        let targetUrl: string;
        try {
          targetUrl = await validateStudioInspectUrl(body.url, { skipDnsLookup: true });
        } catch (err) {
          if (err instanceof StudioInspectValidationError) {
            sendJson(res, err.status, {
              ok: false,
              errorCode: err.errorCode,
              error: err.message,
              recovery: err.recovery,
            });
            return;
          }
          throw err;
        }
        const raceDomain = extractDomainFromUrl(targetUrl);
        const racePolicyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_inspect",
          domain: raceDomain,
          intent: "read_page",
          actionKind: "read",
          url: targetUrl,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!racePolicyBefore.allowed) {
          sendPolicyBlocked(res, racePolicyBefore, {
            url: targetUrl,
            recovery: {
              kind: "policy_blocked",
              title: "Blocked by webrail.policy.json",
              message: racePolicyBefore.error ?? "This domain is blocked by your project policy.",
              hint: "Update webrail.policy.json in Traces & Project to allow this domain.",
              canEscalateBrowser: false,
            },
          });
          return;
        }
        try {
          targetUrl = await validateStudioInspectUrl(targetUrl, { skipDnsLookup: false });
        } catch (err) {
          if (err instanceof StudioInspectValidationError) {
            sendJson(res, err.status, {
              ok: false,
              errorCode: err.errorCode,
              error: err.message,
              recovery: err.recovery,
            });
            return;
          }
          throw err;
        }
        const racePolicyCheck = buildPolicyChecker();
        const measured = await measureBrowserBaseline(targetUrl, {
          policyCheck: racePolicyCheck,
          cwd: projectDir,
        });
        if (measured.policyBlockedReason) {
          const policyCode = /^POLICY_[A-Z0-9_]+/.exec(measured.policyBlockedReason)?.[0] ?? "POLICY_DENIED";
          sendJson(res, 403, {
            ok: false,
            errorCode: "POLICY_BLOCKED",
            policyCode,
            error: measured.policyBlockedReason,
            url: targetUrl,
          });
          return;
        }
        if (measured.navBlockedReason) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "SSRF_BLOCKED",
            error: "Private/loopback addresses are blocked by Webrail SSRF protection",
          });
          return;
        }
        if (!measured.ok) {
          sendJson(res, 200, {
            ok: false,
            errorCode: "BROWSER_RACE_FAILED",
            error: measured.error ?? "Chromium could not load the page.",
            url: targetUrl,
          });
          return;
        }
        const rawBodyTraceId = typeof body.traceId === "string" ? body.traceId.trim() : "";
        const hasExplicitBodyTraceId = rawBodyTraceId.length > 0;
        const bodyTraceId =
          hasExplicitBodyTraceId && SAFE_TRACE_ID_RE.test(rawBodyTraceId)
            ? rawBodyTraceId
            : undefined;
        const normTarget = normalizeComparableUrl(targetUrl);
        // Never fall back to latestInspectTraceByUrl when caller explicitly passed a traceId
        const targetTraceId = hasExplicitBodyTraceId
          ? bodyTraceId
          : latestInspectTraceByUrl.get(normTarget);
        const memo = targetTraceId ? inspectMemoByTraceId.get(targetTraceId) : undefined;
        let raceSavings: StudioSavingsPayload | null = null;
        let webrailMs: number | null = null;
        let matchedTraceId: string | undefined;

        if (targetTraceId) {
          const existingTrace = loadFlightTrace(targetTraceId, { cwd: projectDir, tracesDir });
          // Require exact normalized URL match (never loose same-domain match!)
          const traceExactUrlMatch = Boolean(
            existingTrace?.request.url &&
              normalizeComparableUrl(existingTrace.request.url) === normTarget,
          );
          const memoRedirectPairMatch = Boolean(
            memo &&
              memo.traceId === targetTraceId &&
              existingTrace?.request.url &&
              normalizeComparableUrl(existingTrace.request.url) ===
                normalizeComparableUrl(memo.finalUrl) &&
              (normalizeComparableUrl(memo.url) === normTarget ||
                normalizeComparableUrl(memo.finalUrl) === normTarget),
          );
          const traceMatchesUrl = traceExactUrlMatch || memoRedirectPairMatch;
          if (existingTrace && existingTrace.ok && existingTrace.savings.counted && traceMatchesUrl) {
            matchedTraceId = targetTraceId;
            const traceLatencyMs = memo ? memo.latencyMs : existingTrace.response.latencyMs;
            webrailMs = traceLatencyMs;
            const prevEstimate: RunSavingsEstimate = memo
              ? memo.estimate
              : {
                  counted: existingTrace.savings.counted,
                  browserMs: existingTrace.savings.browserMs,
                  browserMsMeasured: false,
                  browserTokens: existingTrace.savings.browserTokens,
                  browserTokensMeasured: existingTrace.savings.browserTokens > 0,
                  browserUsd: existingTrace.savings.browserUsd,
                  webrailMs: existingTrace.savings.webrailMs,
                  savedMs: existingTrace.savings.savedMs,
                  savedTokens: existingTrace.savings.savedTokens,
                  savedUsd: existingTrace.savings.savedUsd,
                };
            const next = estimateRunSavings({
              mode: "direct",
              latencyMs: traceLatencyMs,
              measuredBrowserTokens:
                measured.agentInputTokens ?? memo?.rawTokens ?? existingTrace.response.rawHtmlTokens,
              outputTokens: memo?.outputTokens ?? existingTrace.response.outputTokens,
              measuredBrowserMs: measured.latencyMs,
            });
            // Update the persisted trace FIRST; only revise local stats if updateTraceSavings succeeded!
            const updated = RuntimeHook.updateTraceSavings(targetTraceId, next, {
              cwd: projectDir,
              tracesDir,
            });
            if (updated) {
              reviseLocalSavings(prevEstimate, next);
              if (memo) memo.estimate = next;
              raceSavings = toSavingsPayload(next);
            }
          }
        }
        sendJson(res, 200, {
          ok: true,
          url: targetUrl,
          browser: publicBaseline(measured, targetUrl),
          webrailMs,
          savings: raceSavings,
          ...(matchedTraceId ? { traceId: matchedTraceId } : {}),
        });
        return;
      }

      // Spec alias: POST /api/page-state (SSRF-guarded + policy-gated)
      if (req.method === "POST" && urlObj.pathname === "/api/page-state") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res, typeof body.url === "string" ? body.url.trim() : "");
          return;
        }
        let targetUrl: string;
        try {
          targetUrl = await validateStudioInspectUrl(body.url, { skipDnsLookup: true });
        } catch (err) {
          if (err instanceof StudioInspectValidationError) {
            const status = err.status >= 400 ? err.status : 400;
            sendJson(res, status, {
              ok: false,
              errorCode: err.errorCode,
              error: err.message,
              url: typeof body.url === "string" ? body.url.trim() : "",
              browserRamMb: 0,
              recovery: err.recovery,
            });
            return;
          }
          throw err;
        }
        const psDomain = extractDomainFromUrl(targetUrl);
        const psPolicyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_inspect",
          domain: psDomain,
          intent: "read_page",
          actionKind: "read",
          url: targetUrl,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!psPolicyBefore.allowed) {
          sendPolicyBlocked(res, psPolicyBefore, {
            url: targetUrl,
            browserRamMb: 0,
          });
          return;
        }
        if (!hasMockInspectors) {
          try {
            targetUrl = await validateStudioInspectUrl(targetUrl, { skipDnsLookup: false });
          } catch (err) {
            if (err instanceof StudioInspectValidationError) {
              const status = err.status >= 400 ? err.status : 400;
              sendJson(res, status, {
                ok: false,
                errorCode: err.errorCode,
                error: err.message,
                url: typeof body.url === "string" ? body.url.trim() : "",
                browserRamMb: 0,
                recovery: err.recovery,
              });
              return;
            }
            throw err;
          }
        }
        const psPolicyCheck = buildPolicyChecker();
        const maxTextRaw = Number(body.maxMainTextChars);
        try {
          const psResult = await inspectFetcher(targetUrl, {
            allowLocalhost: false,
            respectRobots: true,
            timeoutMs: 10_000,
            coalesce: true,
            policyCheck: psPolicyCheck,
            includeRawApiData: body.includeRawApiData !== false,
            ...(Number.isFinite(maxTextRaw) && maxTextRaw >= 0
              ? { maxMainTextChars: Math.min(20_000, Math.floor(maxTextRaw)) }
              : {}),
          });
          const psFinalUrl = psResult.pageState.finalUrl || targetUrl;
          psPolicyCheck(psFinalUrl, "read");
          sendJson(res, 200, {
            ok: psResult.pageState.accessBoundary === "public_ok",
            ...psResult,
          });
        } catch (err) {
          sendInspectRuntimeError(res, targetUrl, err, { mode: "page_state" });
        }
        return;
      }

      // Spec alias: POST /api/action-bot (SSRF-guarded + policy-gated)
      if (req.method === "POST" && urlObj.pathname === "/api/action-bot") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res, typeof body.url === "string" ? body.url.trim() : "");
          return;
        }
        let targetUrl: string;
        try {
          targetUrl = await validateStudioInspectUrl(body.url, { skipDnsLookup: true });
        } catch (err) {
          if (err instanceof StudioInspectValidationError) {
            const status = err.status >= 400 ? err.status : 400;
            sendJson(res, status, {
              ok: false,
              errorCode: err.errorCode,
              error: err.message,
              url: typeof body.url === "string" ? body.url.trim() : "",
              browserRamMb: 0,
              recovery: err.recovery,
            });
            return;
          }
          throw err;
        }
        const abDomain = extractDomainFromUrl(targetUrl);
        const abPolicyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_inspect",
          domain: abDomain,
          intent: "scan_site",
          actionKind: "read",
          url: targetUrl,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!abPolicyBefore.allowed) {
          sendPolicyBlocked(res, abPolicyBefore, {
            url: targetUrl,
            browserRamMb: 0,
          });
          return;
        }
        if (!hasMockInspectors) {
          try {
            targetUrl = await validateStudioInspectUrl(targetUrl, { skipDnsLookup: false });
          } catch (err) {
            if (err instanceof StudioInspectValidationError) {
              const status = err.status >= 400 ? err.status : 400;
              sendJson(res, status, {
                ok: false,
                errorCode: err.errorCode,
                error: err.message,
                url: typeof body.url === "string" ? body.url.trim() : "",
                browserRamMb: 0,
                recovery: err.recovery,
              });
              return;
            }
            throw err;
          }
        }
        const abPolicyCheck = buildPolicyChecker();
        try {
          const report = await inspectScanner({
            url: targetUrl,
            verifyCandidates: Boolean(body.verifyCandidates),
            maxScripts: 6,
            totalTimeoutMs: 12_000,
            allowLocalhost: false,
            policyCheck: abPolicyCheck,
          });
          const reportWithCode = report as ActionBotReport & { errorCode?: string };
          const reportPolicyCode =
            (typeof reportWithCode.errorCode === "string" &&
            /^POLICY_[A-Z0-9_]+$/.test(reportWithCode.errorCode)
              ? reportWithCode.errorCode
              : undefined) ??
            (typeof report.error === "string"
              ? /^(POLICY_[A-Z0-9_]+):/.exec(report.error)?.[1]
              : undefined);
          if (!report.ok && reportPolicyCode) {
            sendInspectRuntimeError(
              res,
              report.finalUrl || targetUrl,
              new Error(report.error || `${reportPolicyCode}: Blocked by webrail.policy.json.`),
              { mode: "action_bot" },
            );
            return;
          }
          abPolicyCheck(report.finalUrl || targetUrl, "read");
          sendJson(res, 200, {
            ok: report.ok,
            report,
            summary: summarizeActionBotReport(report),
          });
        } catch (err) {
          sendInspectRuntimeError(res, targetUrl, err, { mode: "action_bot" });
        }
        return;
      }

      // v1.2.0 Accelerated Local Browser Escalation Endpoint (ONLY when explicitly clicked)
      if (req.method === "POST" && urlObj.pathname === "/api/inspect-browser") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res, typeof body.url === "string" ? body.url.trim() : "");
          return;
        }
        let targetUrl: string;
        try {
          targetUrl = await validateStudioInspectUrl(body.url, { skipDnsLookup: true });
        } catch (err) {
          if (err instanceof StudioInspectValidationError) {
            sendJson(res, err.status, {
              ok: false,
              errorCode: err.errorCode,
              error: err.message,
              recovery: err.recovery,
            });
            return;
          }
          throw err;
        }

        const browserDomain = extractDomainFromUrl(targetUrl);
        const browserPolicyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_inspect",
          domain: browserDomain,
          intent: "read_page",
          actionKind: "read",
          url: targetUrl,
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!browserPolicyBefore.allowed) {
          sendPolicyBlocked(res, browserPolicyBefore, {
            url: targetUrl,
            recovery: {
              kind: "policy_blocked",
              title: "Blocked by webrail.policy.json",
              message: browserPolicyBefore.error ?? "This domain is blocked by your project policy.",
              hint: "Update webrail.policy.json in Traces & Project to allow this domain.",
              canEscalateBrowser: false,
            },
          });
          return;
        }
        try {
          targetUrl = await validateStudioInspectUrl(targetUrl, { skipDnsLookup: false });
        } catch (err) {
          if (err instanceof StudioInspectValidationError) {
            sendJson(res, err.status, {
              ok: false,
              errorCode: err.errorCode,
              error: err.message,
              recovery: err.recovery,
            });
            return;
          }
          throw err;
        }
        const browserPolicyCheck = buildPolicyChecker();

        const showBrowser =
          typeof body.showBrowser === "boolean"
            ? body.showBrowser
            : getWatchInBrowserPreference();
        const t0 = performance.now();

        let ownedBrowser: Browser | null = null;
        let ctx: BrowserContext | null = null;
        let page: Page | null = null;
        let ssrfGuard: { dispose: () => void } | null = null;
        let binaryBlocker: BinaryResourceBlockerHandle | null = null;
        let navBlockedReason: string | null = null;
        let policyBlockedReason: string | null = null;

        try {
          if (showBrowser) {
            ownedBrowser = await launchChromiumWithFallback({ headless: false });
            ctx = await ownedBrowser.newContext({ viewport: { width: 1280, height: 860 } });
          } else {
            const shared = await getSharedBrowser();
            ctx = await shared.newContext({ viewport: { width: 1280, height: 860 } });
          }
          page = await ctx.newPage();

          ssrfGuard = await installPageSsrfGuards(page, {
            allowLocalhost: false,
            isolatedContext: true,
            allowSafePopups: false,
            policyCheck: browserPolicyCheck,
            cwd: projectDir,
            onNavigationBlock: (reason) => {
              if (/POLICY_[A-Z0-9_]+/i.test(reason)) {
                policyBlockedReason = reason;
              } else {
                navBlockedReason = reason;
              }
            },
          });

          if (!showBrowser) {
            binaryBlocker = await installBinaryResourceBlocker(page);
          }

          const navRes = await page.goto(targetUrl, {
            waitUntil: "domcontentloaded",
            timeout: 15_000,
          });
          await page.waitForLoadState("networkidle", { timeout: 2_500 }).catch(() => {});
          await page.waitForTimeout(showBrowser ? 900 : 250);

          if (policyBlockedReason) {
            const policyCode = /^POLICY_[A-Z0-9_]+/.exec(policyBlockedReason)?.[0] ?? "POLICY_DENIED";
            sendJson(res, 403, {
              ok: false,
              errorCode: "POLICY_BLOCKED",
              policyCode,
              error: policyBlockedReason,
            });
            return;
          }

          if (navBlockedReason) {
            sendJson(res, 400, {
              ok: false,
              errorCode: "SSRF_BLOCKED",
              error: "Private/loopback addresses are blocked by Webrail SSRF protection",
            });
            return;
          }

          const finalUrl = page.url();
          if (finalUrl && finalUrl !== "about:blank") {
            try {
              browserPolicyCheck(finalUrl, "read");
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              const policyCode = /^POLICY_[A-Z0-9_]+/.exec(msg)?.[0] ?? "POLICY_DENIED";
              sendJson(res, 403, {
                ok: false,
                errorCode: "POLICY_BLOCKED",
                policyCode,
                error: msg,
              });
              return;
            }
            try {
              await assertSafePublicUrl(finalUrl, { allowLocalhost: false });
            } catch {
              sendJson(res, 400, {
                ok: false,
                errorCode: "SSRF_BLOCKED",
                error: "Private/loopback addresses are blocked by Webrail SSRF protection",
              });
              return;
            }
          }

          const axSnapshot: CompactAxSnapshot = await captureCompactAxTree(page, { maxNodes: 80 });
          const html = await page.content().catch(() => "");
          const renderedState = extractPageState({
            url: targetUrl,
            finalUrl: finalUrl || targetUrl,
            status: navRes?.status() ?? 200,
            contentType: "text/html",
            body: html,
            includeRawApiData: false,
          });
          const latencyMs = Math.round(performance.now() - t0);
          const blockedCount = binaryBlocker?.stats().blockedCount ?? 0;
          const resolvedFinalUrl = finalUrl || targetUrl;
          const resolvedDomain = extractDomainFromUrl(resolvedFinalUrl);
          const renderedRawTokens = normalizeRawHtmlTokens(
            renderedState.metrics as {
              rawHtmlEstimatedTokens?: unknown;
              rawHtmlTokensEst?: unknown;
            },
          );
          const browserHasWellKnownManifest =
            (await readSiteOwnerFile(resolvedFinalUrl)).actions.length > 0;
          const browserStructuredSignalsCount =
            (renderedState.rawApiData ? 1 : 0) + (renderedState.tables.length > 0 ? 1 : 0);
          const browserDiscoveredActionsCount =
            renderedState.actions.length + renderedState.forms.length;
          const {
            shareUrl: browserShareUrl,
            shareCliCommand: browserShareCliCommand,
          } = buildSafeStudioShareTarget(resolvedFinalUrl, resolvedDomain);
          const browserCliCommands = {
            ...buildCliCommands(resolvedFinalUrl),
            report: browserShareCliCommand,
          };
          const browserAgentGrade = computeAgentReadinessGrade({
            domain: resolvedDomain,
            url: browserShareUrl,
            title: renderedState.title || undefined,
            httpStatus: renderedState.status,
            accessBoundary: renderedState.accessBoundary,
            needsBrowser: true,
            rawHtmlTokens: renderedRawTokens,
            outputTokens: Number(renderedState.metrics?.pageStateEstimatedTokens ?? 0),
            compressionRatio: renderedState.metrics?.compressionRatio,
            directLatencyMs: latencyMs,
            browserRamMb: DEFAULT_BROWSER_RAM_MB,
            structuredSignalsCount: browserStructuredSignalsCount,
            discoveredActionsCount: browserDiscoveredActionsCount,
            extractedItemsCount: renderedState.items.length,
            hasStructuredData: browserStructuredSignalsCount > 0,
            hasWellKnownManifest: browserHasWellKnownManifest,
          });
          const browserShareEligible =
            !isPrivateOrInternalReplayTarget(resolvedDomain, resolvedFinalUrl) &&
            renderedState.accessBoundary !== "login_wall";

          sendJson(res, 200, {
            ok: true,
            mode: "accelerated_browser_fallback",
            url: targetUrl,
            finalUrl: resolvedFinalUrl,
            shareUrl: browserShareUrl,
            shareCliCommand: browserShareCliCommand,
            cliCommands: browserCliCommands,
            latencyMs,
            showBrowser,
            binaryTransfersBlocked: blockedCount,
            agentGrade: browserAgentGrade,
            shareEligible: browserShareEligible,
            pageState: {
              ...renderedState,
              metrics: {
                ...renderedState.metrics,
                accessBoundary: renderedState.accessBoundary,
              },
            },
            axSnapshot: {
              url: axSnapshot.url,
              title: axSnapshot.title,
              nodeCount: axSnapshot.nodeCount,
              nodesCount: axSnapshot.nodeCount,
              estimatedTokens: axSnapshot.estimatedTokens,
              visibleTextSnippet: axSnapshot.visibleTextSnippet ?? "",
              compactText: axSnapshot.compactText,
              nodes: axSnapshot.nodes,
            },
          });
          return;
        } catch (err) {
          if (policyBlockedReason) {
            const policyCode = /^POLICY_[A-Z0-9_]+/.exec(policyBlockedReason)?.[0] ?? "POLICY_DENIED";
            sendJson(res, 403, {
              ok: false,
              errorCode: "POLICY_BLOCKED",
              policyCode,
              error: policyBlockedReason,
            });
            return;
          }
          const msg = err instanceof Error ? err.message : String(err);
          const polMatch = /^(POLICY_[A-Z0-9_]+):\s*/.exec(msg);
          if (polMatch) {
            sendJson(res, 403, {
              ok: false,
              errorCode: "POLICY_BLOCKED",
              policyCode: polMatch[1],
              error: msg,
            });
            return;
          }
          const isSsrf = !msg.startsWith("BROWSER_LAUNCH_FAILED:") && /ssrf|blocked|private|loopback|metadata/i.test(msg);
          sendJson(res, isSsrf ? 400 : 502, {
            ok: false,
            errorCode: isSsrf ? "SSRF_BLOCKED" : "BROWSER_ESCALATION_FAILED",
            error: isSsrf
              ? "Private/loopback addresses are blocked by Webrail SSRF protection"
              : msg,
          });
          return;
        } finally {
          try {
            ssrfGuard?.dispose();
          } catch {
            // ignore dispose errors
          }
          if (binaryBlocker) {
            await binaryBlocker.dispose().catch(() => {});
          }
          await ctx?.close().catch(() => {});
          if (ownedBrowser) {
            await ownedBrowser.close().catch(() => {});
          }
        }
      }

      // The same portal with its list of recent invoices, which changes its design during the self-heal demo
      const healDemoPage =
        req.method === "GET" ? healDemo.respond(urlObj.pathname, ap402Store.currentCsrfToken()) : null;
      if (healDemoPage) {
        if ("redirect" in healDemoPage) {
          res.writeHead(302, { location: healDemoPage.redirect, "cache-control": "no-store" });
          res.end();
          return;
        }
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": AP402_PORTAL_CSP,
          "cache-control": "no-store",
        });
        res.end(healDemoPage.html);
        return;
      }

      // Form AP-402 sandbox portal page: a plain server-rendered HTML form that a real
      // browser tab can open and submit, and that a direct HTTP client can post to.
      if (urlObj.pathname === AP402_PORTAL_PATH && req.method === "GET") {
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": AP402_PORTAL_CSP,
          "cache-control": "no-store",
        });
        res.end(
          renderAp402PortalForm({
            csrfToken: ap402Store.currentCsrfToken(),
            runToken: normalizeAp402RunToken(urlObj.searchParams.get("run")),
          }),
        );
        return;
      }

      if (urlObj.pathname === AP402_PORTAL_PATH && req.method === "POST") {
        const ct =
          typeof req.headers["content-type"] === "string"
            ? req.headers["content-type"].split(";")[0]!.trim().toLowerCase()
            : "";
        if (ct !== "application/x-www-form-urlencoded") {
          sendJson(res, 415, {
            ok: false,
            error: "Content-Type must be application/x-www-form-urlencoded",
          });
          return;
        }
        const form = parseUrlEncodedForm(await readRawBody(req, 16 * 1024));
        const runToken = normalizeAp402RunToken(form.run);
        const pendingRun = runToken ? ap402Runs.get(runToken) : undefined;
        const out = ap402Store.verifyCsrf(form.csrf)
          ? ap402Store.submit(
              {
                vendor: form.vendor,
                invoiceNumber: form.invoiceNumber,
                amountUsd: form.amountUsd,
                costCenter: form.costCenter,
                idempotencyKey: form.idempotencyKey,
                notes: form.notes,
                runMode: pendingRun?.runMode,
              },
              false,
            )
          : {
              status: 403,
              payload: {
                ok: false,
                errorCode: "CSRF_TOKEN_INVALID",
                error: "Form token is missing or stale. Reload the form and try again.",
              } as Record<string, unknown>,
            };
        if (pendingRun) pendingRun.outcome = out;
        res.writeHead(out.status, {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": AP402_PORTAL_CSP,
          "cache-control": "no-store",
        });
        res.end(renderAp402PortalOutcome(out));
        return;
      }

      // Form AP-402 Local Write Sandbox Demo (CSRF + Zero-PCI + Idempotency + Policy + Watch Toggle)
      if (req.method === "GET" && urlObj.pathname === "/api/demo-ap402") {
        sendJson(res, 200, {
          ...ap402Store.snapshot(getWatchInBrowserPreference()),
          policy: getAp402PolicySummary(),
        });
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/demo-ap402") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        const watch = getWatchInBrowserPreference();
        if (body.action === "reset") {
          sendJson(res, 200, {
            ...ap402Store.reset(watch),
            policy: getAp402PolicySummary(),
          });
          return;
        }

        const vendor = String(body.vendor ?? "").trim().slice(0, 120);
        const invoiceNumber = String(body.invoiceNumber ?? "").trim().slice(0, 64);
        const amountUsd = Number(body.amountUsd ?? 0);
        const safeSpendUsd = extractSafeSpendUsd({ amountUsd: body.amountUsd });
        const costCenter = String(body.costCenter ?? "").trim().slice(0, 64);
        const rawIdemKey = String(body.idempotencyKey ?? "").trim().slice(0, 120);
        const notes = String(body.notes ?? "").trim().slice(0, 400);
        const dryRun = body.dryRun === true;
        const autoSubmit = body.autoSubmit === true;
        const portalUrl = `http://ap402.local${AP402_PORTAL_PATH}`;

        // 1. Zero-PCI and required field validation run FIRST (preserving 400 ZERO_PCI_BLOCKED / INVALID_PARAMS)
        const fieldErr = ap402Store.validateFields(body);
        if (fieldErr) {
          const isPci = fieldErr.payload.errorCode === "ZERO_PCI_BLOCKED";
          const blockedHook = RuntimeHook.afterAction({
            frontDoor: "studio_ap402",
            ok: false,
            actionKind: "write",
            mode: isPci ? "blocked" : "failed",
            domain: "ap402.local",
            intent: "submit_invoice",
            method: "POST",
            url: portalUrl,
            params: { vendor, invoiceNumber, amountUsd, costCenter, notes },
            idempotencyKey: rawIdemKey || undefined,
            estimatedSpendUsd:
              Number.isFinite(amountUsd) && amountUsd > 0 && amountUsd <= 100_000_000
                ? amountUsd
                : undefined,
            dryRun,
            httpStatus: fieldErr.status,
            latencyMs: 1,
            itemCount: 0,
            output: {
              blocked: true,
              errorCode: fieldErr.payload.errorCode,
            },
            errorCode: String(fieldErr.payload.errorCode ?? "INVALID_PARAMS"),
            error: String(fieldErr.payload.error ?? "Rejected"),
            guardrails: {
              zeroPci: isPci ? "blocked" : "pass",
              ssrf: "pass",
              csrfVerified: true,
              idempotency: "na",
            },
            statsAlreadyRecorded: false,
            skipLocalStats: true,
            cwd: projectDir,
            tracesDir,
          });
          sendJson(res, fieldErr.status, {
            ...fieldErr.payload,
            traceId: blockedHook.traceId,
            persisted: blockedHook.persisted,
            tracePersisted: blockedHook.persisted,
            policy: blockedHook.policy,
          });
          return;
        }

        // 2. Live Policy-as-Code enforcement via RuntimeHook.beforeAction (never bypass watch threshold headless)
        const policyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_ap402",
          domain: "ap402.local",
          intent: "submit_invoice",
          actionKind: "write",
          url: portalUrl,
          method: "POST",
          params: { vendor, invoiceNumber, amountUsd, costCenter, notes },
          estimatedSpendUsd: safeSpendUsd,
          idempotencyKey: rawIdemKey || undefined,
          dryRun,
          watchInBrowser: watch,
          autoSubmit,
          humanApproved: false,
          cwd: projectDir,
          tracesDir,
        });
        if (!policyBefore.allowed) {
          if (policyBefore.requiresWatchInBrowser && !autoSubmit && !dryRun) {
            sendJson(res, 200, {
              ok: true,
              dryRun: false,
              pausedBeforeSubmit: true,
              pausedByPolicy: true,
              deduplicated: false,
              csrfVerified: true,
              receiptId: "PAUSED-BY-POLICY",
              latencyMs: 1,
              watchInBrowser: watch,
              errorCode: policyBefore.errorCode ?? "POLICY_WATCH_REQUIRED",
              reason: policyBefore.error,
              policy: policyBefore.policy,
              policyDecision: policyBefore.policy,
              traceId: policyBefore.blockedTrace?.traceId,
              ...(policyBefore.blockedTracePersisted !== undefined
                ? {
                    persisted: policyBefore.blockedTracePersisted,
                    tracePersisted: policyBefore.blockedTracePersisted,
                  }
                : {}),
              submissions: ap402Store.listSubmissions(),
            });
            return;
          }
          sendJson(res, 403, {
            ok: false,
            errorCode: policyBefore.errorCode ?? "POLICY_BLOCKED",
            policyCode: policyBefore.errorCode,
            error: policyBefore.error ?? "Blocked by webrail.policy.json.",
            policy: policyBefore.policy,
            policyDecision: policyBefore.policy,
            traceId: policyBefore.blockedTrace?.traceId,
            ...(policyBefore.blockedTracePersisted !== undefined
              ? {
                  persisted: policyBefore.blockedTracePersisted,
                  tracePersisted: policyBefore.blockedTracePersisted,
                }
              : {}),
            submissions: ap402Store.listSubmissions(),
          });
          return;
        }

        const recordAndSendAp402 = (
          out: { status: number; payload: Record<string, unknown> },
          extra: Record<string, unknown>,
          traceMode: "direct" | "browser" | "dry_run" | "blocked" | "failed",
          latencyMsOverride?: number,
        ): void => {
          const latencyMs =
            typeof latencyMsOverride === "number" && Number.isFinite(latencyMsOverride)
              ? latencyMsOverride
              : Number(out.payload.latencyMs ?? 1);
          const isOk = out.payload.ok === true;
          const isDry = out.payload.dryRun === true;
          const isPaused = out.payload.pausedBeforeSubmit === true;
          const isDup = out.payload.deduplicated === true;
          const isConflict = out.payload.errorCode === "IDEMPOTENCY_KEY_CONFLICT";
          const hookRes = RuntimeHook.afterAction({
            frontDoor: "studio_ap402",
            ok: isOk,
            actionKind: "write",
            mode: isDry ? "dry_run" : isPaused ? "blocked" : isOk ? traceMode : "failed",
            domain: "ap402.local",
            intent: "submit_invoice",
            method: "POST",
            url: portalUrl,
            params: { vendor, invoiceNumber, amountUsd, costCenter, notes },
            idempotencyKey: rawIdemKey || undefined,
            estimatedSpendUsd: Number.isFinite(amountUsd) && amountUsd > 0 ? amountUsd : undefined,
            dryRun: isDry,
            httpStatus: out.status,
            latencyMs,
            itemCount: isOk && !isDry && !isPaused ? 1 : 0,
            title: `Form AP-402 ${invoiceNumber}`,
            output: {
              receiptId: out.payload.receiptId,
              vendor,
              invoiceNumber,
              amountUsd,
              costCenter: costCenter || "GENERAL",
              deduplicated: isDup,
              dryRun: isDry,
              pausedBeforeSubmit: isPaused,
            },
            errorCode: typeof out.payload.errorCode === "string" ? out.payload.errorCode : undefined,
            error: typeof out.payload.error === "string" ? out.payload.error : undefined,
            policy: policyBefore.policy,
            guardrails: {
              zeroPci: "pass",
              ssrf: "pass",
              csrfVerified: out.payload.csrfVerified === true,
              idempotency: isDry
                ? "dry_run"
                : isConflict
                  ? "conflict"
                  : isDup
                    ? "deduplicated"
                    : isOk && !isPaused
                      ? "new"
                      : "na",
            },
            postActionVerified: isOk && !isDry && !isPaused && !isDup,
            statsAlreadyRecorded: false,
            skipLocalStats: true,
            cwd: projectDir,
            tracesDir,
          });
          if (
            isOk &&
            !isDry &&
            !isPaused &&
            !isDup &&
            hookRes.persisted &&
            typeof out.payload.receiptId === "string" &&
            out.payload.receiptId
          ) {
            ap402Store.setTraceId(out.payload.receiptId, hookRes.traceId);
          }
          sendJson(res, out.status, {
            ...out.payload,
            ...extra,
            traceId: hookRes.traceId,
            persisted: hookRes.persisted,
            tracePersisted: hookRes.persisted,
            policy: hookRes.policy,
            policyDecision: policyBefore.policy,
            submissions: ap402Store.listSubmissions(),
          });
        };

        // Timed runs are opt-in. Without these flags the submission is handled in-process,
        // which keeps scripted callers fast and deterministic.
        const wantsBrowserRun1 = body.realBrowserRun1 === true && body.runMode === "compile_run1";
        const wantsHttpRun2 = body.realHttpRun2 === true && body.runMode !== "compile_run1";
        if (wantsBrowserRun1 || wantsHttpRun2) {
          // Zero-PCI, validation, dry run and watch pause are decided before anything is typed or sent.
          const early = ap402Store.precheck(body, watch);
          if (early) {
            recordAndSendAp402(early, {}, wantsBrowserRun1 ? "browser" : "direct");
            return;
          }
          const runMode = wantsBrowserRun1 ? "compile_run1" : "direct_run2";
          const runToken = crypto.randomBytes(12).toString("hex");
          ap402Runs.set(runToken, { runMode, outcome: null });
          try {
            const fields = Object.fromEntries(
              AP402_FORM_FIELDS.map((name) => [
                name,
                body[name] === undefined || body[name] === null ? "" : String(body[name]).trim(),
              ]),
            ) as Record<(typeof AP402_FORM_FIELDS)[number], string>;
            const measured = wantsBrowserRun1
              ? await measureAp402BrowserRun(boundPort, runToken, fields)
              : await measureAp402HttpRun(boundPort, runToken, fields);
            const outcome = ap402Runs.get(runToken)?.outcome ?? null;
            if (outcome) {
              const receiptId =
                typeof outcome.payload.receiptId === "string" ? outcome.payload.receiptId : "";
              if (
                measured.ok &&
                outcome.payload.ok === true &&
                outcome.payload.deduplicated !== true &&
                receiptId
              ) {
                ap402Store.setMeasuredLatency(receiptId, measured.totalMs);
              }
              recordAndSendAp402(
                outcome,
                {
                  ...(measured.ok ? { latencyMs: measured.totalMs } : {}),
                  watchInBrowser: watch,
                  runMode,
                  measured,
                },
                wantsBrowserRun1 ? "browser" : "direct",
                measured.ok ? measured.totalMs : undefined,
              );
              return;
            }
            // The timed run never reached the portal (for example local Chromium failed to launch).
            // Report honest failure instead of silently committing in-process.
            recordAndSendAp402(
              {
                status: 503,
                payload: {
                  ok: false,
                  errorCode: wantsBrowserRun1 ? "AP402_BROWSER_RUN_FAILED" : "AP402_HTTP_RUN_FAILED",
                  error:
                    measured.error ??
                    (wantsBrowserRun1
                      ? "Local Chromium did not complete Run 1."
                      : "Direct HTTP round trip did not complete Run 2."),
                  csrfVerified: false,
                },
              },
              { runMode, measured, watchInBrowser: watch },
              wantsBrowserRun1 ? "browser" : "direct",
            );
            return;
          } finally {
            ap402Runs.delete(runToken);
          }
        }
        const out = ap402Store.submit(body, watch);
        recordAndSendAp402(
          out,
          {},
          body.runMode === "compile_run1" ? "browser" : "direct",
        );
        return;
      }

      if (req.method === "GET" && urlObj.pathname === "/api/traces") {
        const limitRaw = Number(urlObj.searchParams.get("limit") ?? "25");
        const hideLocal = urlObj.searchParams.get("hideLocal") === "1";
        const excludeInternal = urlObj.searchParams.get("includeInternal") !== "1";
        const q = urlObj.searchParams.get("q")?.trim() || undefined;
        const frontDoorParam = urlObj.searchParams.get("frontDoor")?.trim() || undefined;
        const actionKindParam = urlObj.searchParams.get("actionKind")?.trim();
        const actionKind =
          actionKindParam === "read" || actionKindParam === "write" ? actionKindParam : undefined;
        const okRaw = urlObj.searchParams.get("ok")?.trim().toLowerCase();
        const okFilter = okRaw === "true" ? true : okRaw === "false" ? false : undefined;
        const cap = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(200, Math.floor(limitRaw)) : 25;

        // One savings model everywhere: per-run figures here use the same estimator that
        // feeds the lifetime totals, not a second set of constants.
        const withSavings = (hideLocal
          ? runner.ledger.listTraces(Math.max(cap * 20, 400)).filter((t) => !isLocalOrTestHost(t.domain))
          : runner.ledger.listTraces(cap)
        )
          .slice(0, cap)
          .map((t) => {
            const est = savingsForTrace(t);
            return {
              ...t,
              estimatedSavedMs: est.savedMs,
              estimatedSavedUsd: est.savedUsd,
              savings: toSavingsPayload(est),
            };
          });
        const ledgerSummary = runner.ledger.getSavingsSummary();
        let unifiedSavedMs = 0;
        let unifiedSavedUsd = 0;
        for (const t of runner.ledger.listTraces(100_000)) {
          const est = savingsForTrace(t);
          unifiedSavedMs += est.savedMs;
          unifiedSavedUsd += est.savedUsd;
        }

        const projectTools = listProjectTools(projectDir);
        const slugByTraceId = new Map<string, string>();
        const slugByAction = new Map<string, string>();
        for (const tool of projectTools) {
          if (tool.sourceTraceId) slugByTraceId.set(tool.sourceTraceId, tool.slug);
          slugByAction.set(`${normalizeDomain(tool.domain)}/${tool.intent}`, tool.slug);
        }

        const rawFlightTraces = listFlightTraces({
          tracesDir,
          cwd: projectDir,
          limit: cap,
          q,
          frontDoor: frontDoorParam as FrontDoorKind | undefined,
          actionKind,
          ok: okFilter,
          excludeInternal,
          hideLocal,
        });

        const flightTraces = rawFlightTraces.map((ft) => {
          // Fail closed: default false when trace record cannot be loaded or lacks SHA-256
          let integrityVerified = false;
          const loaded = loadFlightTrace(ft.traceId, { cwd: projectDir, tracesDir });
          if (loaded) {
            const sha = computeFlightTraceSha256(loaded);
            integrityVerified =
              Boolean(loaded.payloadSha256) &&
              sha === loaded.payloadSha256 &&
              sha.slice(0, 16) === loaded.payloadHash;
          }
          const promotedSlug =
            slugByTraceId.get(ft.traceId) ??
            slugByAction.get(`${normalizeDomain(ft.domain)}/${ft.intent}`) ??
            null;
          return {
            ...ft,
            promoteEligible: integrityVerified ? Boolean(ft.promoteEligible) : false,
            tokensSaved: ft.savedTokens,
            integrityVerified,
            promotedSlug,
            timestamp: ft.recordedAt,
          };
        });

        sendJson(res, 200, {
          ok: true,
          traces: withSavings,
          flightTraces,
          savings: {
            ...ledgerSummary,
            estimatedSavedMs: unifiedSavedMs,
            estimatedSavedUsd: Number(unifiedSavedUsd.toFixed(4)),
          },
        });
        return;
      }

      // Zero-Network, Zero-Side-Effect Deterministic Replay (always offline-safe)
      if (req.method === "POST" && urlObj.pathname === "/api/replay") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 32 * 1024,
        });
        const wantsLast = body.last === true;
        const rawTraceId = typeof body.traceId === "string" ? body.traceId.trim() : "";
        if (!wantsLast) {
          if (!rawTraceId || !SAFE_TRACE_ID_RE.test(rawTraceId)) {
            sendJson(res, 400, {
              ok: false,
              errorCode: "INVALID_TRACE_ID",
              error: 'traceId must match wr_tr_<16 lowercase hex chars> (or pass { "last": true }).',
            });
            return;
          }
        }
        try {
          const result = replayFlightTrace(wantsLast ? "--last" : rawTraceId, {
            cwd: projectDir,
            tracesDir,
          });
          sendJson(res, 200, result);
        } catch (err) {
          const { errorCode, error } = extractPrefixedCode(err, "REPLAY_FAILED");
          const status =
            errorCode === "TRACE_NOT_FOUND"
              ? 404
              : errorCode === "INVALID_TRACE_ID" ||
                  errorCode === "POLICY_INVALID" ||
                  errorCode === "POLICY_SECRET_REJECTED"
                ? 400
                : 400;
          sendJson(res, status, { ok: false, errorCode, error });
        }
        return;
      }

      // Privacy-Gated Public Replay HTML Export (100% local, strict-CSP, zero-script)
      if (req.method === "POST" && urlObj.pathname === "/api/export-replay") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 32 * 1024,
        });
        const rawTraceId = typeof body.traceId === "string" ? body.traceId.trim() : "";
        if (!rawTraceId || !SAFE_TRACE_ID_RE.test(rawTraceId)) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_TRACE_ID",
            error: "traceId must match wr_tr_<16 lowercase hex chars>.",
          });
          return;
        }
        const trace = loadFlightTrace(rawTraceId, { cwd: projectDir, tracesDir });
        if (!trace) {
          sendJson(res, 404, {
            ok: false,
            errorCode: "TRACE_NOT_FOUND",
            error: `Trace ${rawTraceId} was not found.`,
          });
          return;
        }
        const exported = exportVerifiedPublicReplay(trace);
        if (!exported.ok) {
          sendJson(res, exported.statusCode, {
            ok: false,
            errorCode: exported.code,
            error: exported.message,
          });
          return;
        }
        sendJson(res, 200, exported);
        return;
      }

      // Promote Trace or Blueprint into Project Assets (offline-safe)
      if (req.method === "POST" && urlObj.pathname === "/api/promote") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        const traceId = typeof body.traceId === "string" ? body.traceId.trim() : undefined;
        const target = typeof body.target === "string" ? body.target.trim() : undefined;
        const domain = typeof body.domain === "string" ? body.domain.trim() : undefined;
        const intent = typeof body.intent === "string" ? body.intent.trim() : undefined;
        const name = typeof body.name === "string" ? body.name.trim() : undefined;
        const urlArg = typeof body.url === "string" ? body.url.trim() : undefined;
        const titleArg = typeof body.title === "string" ? body.title.trim() : undefined;

        if (traceId !== undefined && traceId !== "" && !SAFE_TRACE_ID_RE.test(traceId)) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_TRACE_ID",
            error: "traceId must match wr_tr_<16 lowercase hex chars>.",
          });
          return;
        }
        if (name !== undefined && name !== "" && !SAFE_TOOL_SLUG_RE.test(name)) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "INVALID_TOOL_SLUG",
            error:
              "Tool slug must start with a lowercase letter and contain 2-64 lowercase letters, digits, underscores, or hyphens.",
          });
          return;
        }

        try {
          const promoteRegistry =
            path.resolve(registryDir) === DEFAULT_BLUEPRINTS_DIR
              ? (Object.assign(Object.create(registry) as BlueprintRegistry, { save: (bp: Blueprint) => bp }))
              : registry;
          const promoted = await promoteToProject({
            traceId: traceId || undefined,
            target: target || undefined,
            domain: domain || undefined,
            intent: intent || undefined,
            name: name || undefined,
            url: urlArg || undefined,
            title: titleArg || undefined,
            pinMcp: typeof body.pinMcp === "boolean" ? body.pinMcp : undefined,
            withCi: body.withCi === true,
            forceCi: body.forceCi === true,
            saveFixture: typeof body.saveFixture === "boolean" ? body.saveFixture : true,
            cwd: projectDir,
            tracesDir,
            registry: promoteRegistry,
            // Somebody has pressed it on the page that only they can open.
            isByPerson: true,
            offline: isStudioOffline(),
          });
          sendJson(res, 200, {
            ...promoted,
            projectStatus: getProjectAssetStatus(projectDir),
          });
        } catch (err) {
          const { errorCode, error } = extractPrefixedCode(err, "PROMOTE_FAILED");
          const status =
            errorCode === "TRACE_NOT_FOUND" || errorCode === "BLUEPRINT_NOT_FOUND"
              ? 404
              : errorCode.startsWith("POLICY_")
                ? 403
                : errorCode === "TOOL_SLUG_CONFLICT"
                  ? 409
                  : 400;
          sendJson(res, status, { ok: false, errorCode, error });
        }
        return;
      }

      // Project Assets, Pinned Tools, Policy & Impact Summary
      if (req.method === "GET" && urlObj.pathname === "/api/project") {
        const status = getProjectAssetStatus(projectDir);
        const polState = getPolicyState();
        const impact = loadLocalStats();
        sendJson(res, 200, {
          ok: true,
          projectName: status.projectName,
          cwd: status.cwd,
          lockfile: status.lockfile,
          typesFile: status.typesFile,
          ciWorkflow: status.ciWorkflow,
          fixtures: status.fixtures,
          pinnedCount: status.pinnedCount,
          status,
          tools: status.tools,
          policy: {
            ...polState.loaded,
            source: polState.source,
            revision: polState.revision,
            writable: polState.writable,
          },
          ...(polState.policyError ? { policyError: polState.policyError } : {}),
          impact,
          receipt: computeSavingsReceiptMetrics(impact),
        });
        return;
      }

      // Policy-as-Code Inspection & Management
      if (req.method === "GET" && urlObj.pathname === "/api/policy") {
        const polState = getPolicyState();
        if (polState.policyError) {
          sendJson(res, 400, {
            ok: false,
            errorCode: polState.policyError.errorCode,
            error: polState.policyError.error,
            policyError: polState.policyError,
            policyPath: polState.loaded.policyPath,
            exists: polState.loaded.exists,
            source: polState.source,
            revision: polState.revision,
            writable: false,
          });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          ...polState.loaded,
          source: polState.source,
          revision: polState.revision,
          policyError: null,
          writable: polState.writable,
        });
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/policy") {
        const body = await readBody(req, {
          requireJsonContentType: true,
          maxBytes: 64 * 1024,
        });
        const action = typeof body.action === "string" ? body.action.trim() : "";
        if (action === "init") {
          const currentPol = getPolicyState();
          if (currentPol.source === "env") {
            sendJson(res, 409, {
              ok: false,
              errorCode: "POLICY_ENV_READONLY",
              error:
                "Active policy is managed by WEBRAIL_POLICY_PATH and is read-only in Studio. Edit the env-configured file directly.",
              source: "env",
              revision: currentPol.revision,
              writable: false,
            });
            return;
          }
          try {
            const initRes = initProjectPolicy(projectDir, {
              mode: body.mode === "audit" ? "audit" : "enforce",
              force: body.force === true,
            });
            const rev = computePolicyRevision(initRes.policyPath, true);
            if (!initRes.created && body.force !== true) {
              sendJson(res, 409, {
                ok: false,
                errorCode: "POLICY_ALREADY_EXISTS",
                error: "webrail.policy.json already exists. Pass force: true to overwrite.",
                created: false,
                policy: initRes.policy,
                policyPath: initRes.policyPath,
                source: "file",
                revision: rev,
                writable: true,
                exists: true,
              });
              return;
            }
            sendJson(res, 200, {
              ok: true,
              created: initRes.created,
              policy: initRes.policy,
              policyPath: initRes.policyPath,
              source: "file",
              revision: rev,
              writable: true,
              exists: true,
            });
          } catch (err) {
            const { errorCode, error } = extractPrefixedCode(err, "POLICY_INVALID");
            sendJson(res, 400, { ok: false, errorCode, error });
          }
          return;
        }
        if (action === "save") {
          const prePol = getPolicyState();
          if (prePol.source === "env") {
            sendJson(res, 409, {
              ok: false,
              errorCode: "POLICY_ENV_READONLY",
              error:
                "Active policy is managed by WEBRAIL_POLICY_PATH and cannot be overwritten from Studio.",
              source: "env",
              revision: prePol.revision,
              writable: false,
            });
            return;
          }
          const policyLockTarget = path.resolve(projectDir, "webrail.policy.json");
          const expectedRevision =
            typeof body.expectedRevision === "string" ? body.expectedRevision.trim() : "";
          try {
            // Serialize policy read + expectedRevision check + atomic write under exclusive file lock
            const saveOutcome = withExclusiveFileLock(policyLockTarget, () => {
              const currentPol = getPolicyState();
              if (currentPol.source === "env") {
                return {
                  status: 409,
                  payload: {
                    ok: false,
                    errorCode: "POLICY_ENV_READONLY",
                    error:
                      "Active policy is managed by WEBRAIL_POLICY_PATH and cannot be overwritten from Studio.",
                    source: "env",
                    revision: currentPol.revision,
                    writable: false,
                  },
                };
              }
              if (currentPol.policyError && body.force !== true) {
                return {
                  status: 409,
                  payload: {
                    ok: false,
                    errorCode: "POLICY_MALFORMED",
                    error: `Refusing to overwrite malformed policy file (${currentPol.policyError.error}). Fix the file on disk or pass force: true.`,
                    policyError: currentPol.policyError,
                    source: currentPol.source,
                    revision: currentPol.revision,
                    writable: false,
                  },
                };
              }
              if (expectedRevision && expectedRevision !== currentPol.revision) {
                return {
                  status: 409,
                  payload: {
                    ok: false,
                    errorCode: "POLICY_CONFLICT",
                    error:
                      "Policy file changed on disk since it was loaded. Refresh before saving to avoid clobbering edits.",
                    currentRevision: currentPol.revision,
                    expectedRevision,
                  },
                };
              }
              assertPolicyHasNoSecrets(body.policy);
              const validated = parsePolicyObject(body.policy);
              const saved = saveProjectPolicy(validated, projectDir);
              const nextRevision = computePolicyRevision(saved.policyPath, true);
              return {
                status: 200,
                payload: {
                  ok: true,
                  policy: saved.policy,
                  policyPath: saved.policyPath,
                  source: "file",
                  revision: nextRevision,
                  writable: true,
                  exists: true,
                },
              };
            });
            sendJson(res, saveOutcome.status, saveOutcome.payload);
          } catch (err) {
            const { errorCode, error } = extractPrefixedCode(err, "POLICY_INVALID");
            sendJson(res, 400, { ok: false, errorCode, error });
          }
          return;
        }
        if (action === "check") {
          try {
            const loaded = loadPolicy({ cwd: projectDir });
            const evalDomain = typeof body.domain === "string" ? body.domain.trim() : "";
            if (!evalDomain) {
              sendJson(res, 400, {
                ok: false,
                errorCode: "INVALID_PARAMS",
                error: "domain is required for policy check.",
              });
              return;
            }
            const amountUsd =
              body.amountUsd !== undefined && body.amountUsd !== null && body.amountUsd !== ""
                ? extractSafeSpendUsd({ amountUsd: body.amountUsd })
                : undefined;
            const evaluation = evaluatePolicy(loaded, {
              domain: evalDomain,
              actionKind: body.actionKind === "write" ? "write" : "read",
              amountUsd,
              idempotencyKey:
                typeof body.idempotencyKey === "string" ? body.idempotencyKey.trim() : undefined,
              dryRun: body.dryRun === true,
              watchInBrowser: body.watchInBrowser === true,
              autoSubmit: body.autoSubmit === true,
              humanApproved: false,
            });
            sendJson(res, 200, { ok: true, evaluation });
          } catch (err) {
            const { errorCode, error } = extractPrefixedCode(err, "POLICY_INVALID");
            sendJson(res, 400, { ok: false, errorCode, error });
          }
          return;
        }
        sendJson(res, 400, {
          ok: false,
          errorCode: "INVALID_PARAMS",
          error: 'action must be "init", "save", or "check".',
        });
        return;
      }

      if (req.method === "GET" && urlObj.pathname.startsWith("/assets/")) {
        const rel = path.basename(urlObj.pathname);
        const full = path.join(ASSETS_DIR, rel);
        let realAssetsRoot: string | null = null;
        let realAssetTarget: string | null = null;
        try {
          if (fs.existsSync(ASSETS_DIR) && fs.existsSync(full)) {
            realAssetsRoot = fs.realpathSync(ASSETS_DIR);
            realAssetTarget = fs.realpathSync(full);
          }
        } catch {
          realAssetsRoot = null;
          realAssetTarget = null;
        }
        if (
          realAssetsRoot &&
          realAssetTarget &&
          realAssetTarget.startsWith(realAssetsRoot + path.sep) &&
          fs.statSync(realAssetTarget).isFile()
        ) {
          const ext = path.extname(realAssetTarget).toLowerCase();
          const mime =
            ext === ".webp"
              ? "image/webp"
              : ext === ".jpg" || ext === ".jpeg"
                ? "image/jpeg"
                : ext === ".svg"
                  ? "image/svg+xml"
                  : "image/png";
          const data = fs.readFileSync(realAssetTarget);
          res.writeHead(200, {
            "content-type": mime,
            "content-length": data.length,
            "cache-control": "public, max-age=3600",
          });
          res.end(data);
          return;
        }
        res.writeHead(404).end();
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/live-demo") {
        const body = await readBody(req, { requireJsonContentType: true });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res);
          return;
        }
        const scenario = String(body.scenario ?? "commerce_3step");
        const canonical = createCanonicalNamespaces(registry, runner);
        const t0 = performance.now();

        if (scenario === "fanout_3store") {
          const domains = ["ridge.com", "fellowproducts.com", "allbirds.com"];
          for (const d of domains) {
            const pol = RuntimeHook.beforeAction({
              frontDoor: "studio_run",
              domain: d,
              intent: "search_products",
              actionKind: "read",
              method: "GET",
              cwd: projectDir,
              tracesDir,
            });
            if (!pol.allowed) {
              sendPolicyBlocked(res, pol);
              return;
            }
          }
          const demoPolicyCheck = buildPolicyChecker();
          const query = String(body.query ?? "wallet");
          const out = await canonical.commerce.search({
            query,
            domains,
            limitPerStore: 3,
            sortBy: "price_asc",
            runOptions: { cwd: projectDir, policyCheck: demoPolicyCheck },
          });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              ok: out.ok,
              scenario,
              title: `3-Store Parallel Commerce Fan-Out ("${query}")`,
              baseline: {
                baselineSource: "reference_estimate",
                latencyMs: 10339,
                tokens: 67715,
                estInputTokens: 67715,
                costUsd: 0.21,
                label: "v1.2 reference: @playwright/mcp 3-store sequential stdio (16 Dec 2026; est. input tokens + modeled output)",
              },
              webrail: {
                latencyMs: out.totalLatencyMs,
                tokens: 0,
                costUsd: 0,
                mode: "direct",
                storesQueried: out.storesQueried,
                storesSucceeded: out.storesSucceeded,
                steps: [
                  {
                    name: "fanout: ridge.com + fellowproducts.com + allbirds.com",
                    latencyMs: out.totalLatencyMs,
                    detail: `${out.storesSucceeded}/${out.storesQueried} stores responded, strict relevance filtered -> ${out.products.length} verified matches`,
                  },
                ],
                items: out.products.slice(0, 4),
              },
            }),
          );
          return;
        }

        if (scenario === "noapi_3site") {
          const targets = [
            { domain: "github.com", intent: "trending_repositories", params: { limit: 3 } },
            { domain: "techmeme.com", intent: "frontpage_news", params: { limit: 3 } },
            { domain: "bbc.com", intent: "tech_news", params: { limit: 3 } },
          ];
          for (const t of targets) {
            const pol = RuntimeHook.beforeAction({
              frontDoor: "studio_run",
              domain: t.domain,
              intent: t.intent,
              actionKind: "read",
              method: "GET",
              cwd: projectDir,
              tracesDir,
            });
            if (!pol.allowed) {
              sendPolicyBlocked(res, pol);
              return;
            }
          }
          const demoPolicyCheck = buildPolicyChecker();
          const fan = await fanoutRun(runner, targets, {
            limit: 3,
            cwd: projectDir,
            policyCheck: demoPolicyCheck,
          });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              ok: fan.ok,
              scenario,
              title: "3-Site Hard No-API Intel (HTML + Next.js __NEXT_DATA__)",
              baseline: {
                baselineSource: "reference_estimate",
                latencyMs: 5963,
                tokens: 91938,
                estInputTokens: 91938,
                costUsd: 0.29,
                label: "v1.2 reference: @playwright/mcp 5-site WebVoyager lookups (16 Dec 2026; est. input tokens + modeled output)",
              },
              webrail: {
                latencyMs: fan.totalLatencyMs,
                tokens: 0,
                costUsd: 0,
                mode: "direct",
                parallel: true,
                steps: fan.results.map((r) => ({
                  name: `${r.domain}/${r.intent}`,
                  latencyMs: r.result.latencyMs,
                  detail: `${r.result.items.length} structured items (0 LLM tokens)`,
                })),
                items: fan.items.slice(0, 6),
              },
            }),
          );
          return;
        }

        // Default: live 3-step verified POST write chain on ridge.com (Search -> Stock -> POST Cart Verify)
        const liveDemoIdemKey =
          typeof body.idempotencyKey === "string" && body.idempotencyKey.trim()
            ? body.idempotencyKey.trim()
            : undefined;
        for (const stepCheck of [
          { intent: "search_products", actionKind: "read" as const, method: "GET" },
          { intent: "get_product", actionKind: "read" as const, method: "GET" },
          { intent: "add_to_cart", actionKind: "write" as const, method: "POST" },
        ]) {
          const pol = RuntimeHook.beforeAction({
            frontDoor: "studio_run",
            domain: "ridge.com",
            intent: stepCheck.intent,
            actionKind: stepCheck.actionKind,
            method: stepCheck.method,
            ...(stepCheck.actionKind === "write"
              ? {
                  idempotencyKey: liveDemoIdemKey,
                  watchInBrowser: getWatchInBrowserPreference(),
                  autoSubmit: false,
                  humanApproved: false,
                }
              : {}),
            cwd: projectDir,
            tracesDir,
          });
          if (!pol.allowed) {
            sendPolicyBlocked(res, pol);
            return;
          }
        }
        const readPolicyCheck = buildPolicyChecker();
        const writePolicyCheck = buildPolicyChecker({
          idempotencyKey: liveDemoIdemKey,
          watchInBrowser: getWatchInBrowserPreference(),
          autoSubmit: false,
          humanApproved: false,
        });
        const query = String(body.query ?? "wallet");
        const s1 = await runner.run(
          "ridge.com",
          "search_products",
          { query, limit: 3 },
          { limit: 3, noCache: true, cwd: projectDir, policyCheck: readPolicyCheck },
        );
        const firstUrl = String(s1.items[0]?.url ?? "");
        const handle = firstUrl.match(/\/products\/([^/?#]+)/i)?.[1] ?? "aluminum-od-green";
        const s2 = await runner.run(
          "ridge.com",
          "get_product",
          { handle },
          { limit: 1, noCache: true, cwd: projectDir, policyCheck: readPolicyCheck },
        );
        const variantId = String(s2.items[0]?.variantId ?? "527970140174");
        const s3 = await runner.run(
          "ridge.com",
          "add_to_cart",
          { variantId, quantity: 1 },
          { limit: 1, cwd: projectDir, policyCheck: writePolicyCheck },
        );
        const totalMs = Math.round(performance.now() - t0);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: s1.ok && s2.ok && s3.ok,
            scenario: "commerce_3step",
            title: "3-Step Verified Write (Search -> Live Stock -> POST Cart Verify)",
            baseline: {
              baselineSource: "reference_estimate",
              latencyMs: 23881,
              tokens: 90687,
              estInputTokens: 90687,
              costUsd: 0.28,
              label: "v1.2 reference: @playwright/mcp 3-step live store write (fellowproducts.com, 16 Dec 2026; est. input tokens + modeled output)",
            },
            webrail: {
              latencyMs: totalMs,
              tokens: 0,
              costUsd: 0,
              mode: "direct",
              postActionVerified: s3.postActionVerified === true,
              checkoutHandoffUrl: s3.checkoutHandoffUrl ?? "https://ridge.com/cart",
              steps: [
                {
                  name: "1. ridge.com/search_products",
                  latencyMs: s1.latencyMs,
                  detail: String(s1.items[0]?.title ?? "Found product"),
                },
                {
                  name: "2. ridge.com/get_product",
                  latencyMs: s2.latencyMs,
                  detail: `variant=${variantId}, inStock=${String(s2.items[0]?.available ?? true)}`,
                },
                {
                  name: "3. ridge.com/add_to_cart (POST)",
                  latencyMs: s3.latencyMs,
                  detail: `postActionVerified=${String(s3.postActionVerified === true)}`,
                },
              ],
              items: s3.items.length > 0 ? s3.items : s1.items.slice(0, 3),
            },
          }),
        );
        return;
      }

      if (req.method === "GET" && urlObj.pathname === "/api/catalog") {
        const actions = registry
          .list()
          .sort((a, b) => a.id.localeCompare(b.id))
          .map((bp) => ({
            id: bp.id,
            domain: bp.domain,
            intent: bp.intent,
            actionKind: bp.actionKind,
            category: classifyBlueprintCategory(bp),
            group: classifyWebsiteGroup(bp),
            description: bp.description,
            version: bp.version,
            inputs: bp.inputs,
            preferredMode: bp.telemetry.preferredMode,
            avgDirectMs:
              typeof bp.telemetry.avgTier1Ms === "number" &&
              Number.isFinite(bp.telemetry.avgTier1Ms) &&
              bp.telemetry.avgTier1Ms > 0
                ? bp.telemetry.avgTier1Ms
                : null,
          }));
        const directLatencies = actions
          .filter((a) => a.preferredMode === "direct" && typeof a.avgDirectMs === "number" && a.avgDirectMs > 0)
          .map((a) => a.avgDirectMs as number)
          .sort((a, b) => a - b);
        const mid = Math.floor(directLatencies.length / 2);
        const medianDirectMs =
          directLatencies.length === 0
            ? null
            : directLatencies.length % 2 === 1
              ? directLatencies[mid]!
              : Math.round((directLatencies[mid - 1]! + directLatencies[mid]!) / 2);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            count: actions.length,
            medianDirectMs,
            writeCount: actions.filter((a) => a.actionKind === "write").length,
            hardNoApiCount: actions.filter((a) => a.group === "Hard no-API").length,
            actions,
          }),
        );
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/run") {
        const body = await readBody(req, { requireJsonContentType: true });
        const domain = String(body.domain ?? "");
        const intent = String(body.intent ?? "");
        const runParams = {
          ...(body.query ? { query: String(body.query) } : {}),
          limit: Number(body.limit ?? 5),
        };
        // Resolve effective blueprint ONCE using exact WebRailRunner project-overlay precedence
        const resolved = resolveEffectiveBlueprint(domain, intent);
        const effectiveBp = resolved.blueprint;
        if (effectiveBp && isEffectiveWriteBlueprint(effectiveBp, runParams)) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "STUDIO_WRITE_BLOCKED",
            error: `Studio /api/run only executes read-only actions (blocked write blueprint "${effectiveBp.id}").`,
          });
          return;
        }
        if (!effectiveBp && isWriteIntentName(intent)) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "STUDIO_WRITE_BLOCKED",
            error: `Studio /api/run only executes read-only actions (blocked write intent "${intent}").`,
          });
          return;
        }
        const effectiveDomain = effectiveBp?.domain ?? domain;
        const effectiveIntent = effectiveBp?.intent ?? intent;
        const policyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_run",
          domain: effectiveDomain,
          intent: effectiveIntent,
          actionKind: "read",
          method: effectiveBp?.tier1_http?.method ?? "GET",
          params: runParams,
          cwd: projectDir,
          tracesDir,
        });
        if (!policyBefore.allowed) {
          sendPolicyBlocked(res, policyBefore);
          return;
        }
        const runPolicyCheck = buildPolicyChecker();
        const savedBefore = effectiveBp ? structuredClone(effectiveBp) : undefined;
        const result = await runner.run(
          domain,
          intent,
          runParams,
          {
            limit: Number(body.limit ?? 5),
            offline: isStudioOffline(),
            cwd: projectDir,
            disableProjectOverlay: !resolved.fromProjectOverlay,
            policyCheck: runPolicyCheck,
            writePolicy: { maxWritesPerDay: 0, maxAmountUsdPerDay: 0 },
          },
        );
        // Keep cache hits and idempotent replays as mode="cache" ($0.00 saved) BEFORE replay
        const runTraceMode =
          result.fromCache || result.idempotentReplay
            ? "cache"
            : result.fromVcrReplay
              ? "replay"
              : result.dryRun
                ? "dry_run"
                : result.mode === "direct" || result.mode === "browser" || result.mode === "healed"
                  ? result.mode
                  : "failed";
        const runSavings = toSavingsPayload(
          estimateRunSavings({
            mode: runTraceMode === "replay" ? "direct" : runTraceMode,
            latencyMs: result.latencyMs,
            ok: result.ok,
            vcrReplay: runTraceMode === "replay",
          }),
          result.estimatedCostUsd,
        );
        const hookAfter = RuntimeHook.afterAction({
          frontDoor: "studio_run",
          ok: result.ok,
          actionKind: "read",
          mode: runTraceMode,
          domain: effectiveDomain,
          authenticated: result.authenticated,
          intent: effectiveIntent,
          blueprint: effectiveBp ?? undefined,
          blueprintId: result.blueprintId,
          blueprintVersion: result.version,
          method: effectiveBp?.tier1_http?.method ?? "GET",
          params: runParams,
          latencyMs: result.latencyMs,
          itemCount: result.items.length,
          output: { items: result.items.slice(0, 20) },
          error: result.error,
          policy: policyBefore.policy,
          webrailUsd: result.estimatedCostUsd,
          statsAlreadyRecorded: true,
          cwd: projectDir,
          tracesDir,
        });
        const repairedNow = result.healed ? resolveEffectiveBlueprint(domain, intent).blueprint : undefined;
        const repairChange =
          savedBefore && repairedNow ? describeActionChange(savedBefore, repairedNow) : undefined;
        sendJson(res, 200, {
          ...result,
          ...(repairChange
            ? {
                repair: {
                  fromVersion: savedBefore!.version,
                  toVersion: repairedNow!.version,
                  change: repairChange,
                  whatChanged: summarizeActionChange(repairChange),
                  itemsAfter: result.items,
                },
              }
            : {}),
          savings: runSavings,
          traceId: hookAfter.traceId,
          persisted: hookAfter.persisted,
          tracePersisted: hookAfter.persisted,
          replayCommand: hookAfter.replayCommand,
          promote: hookAfter.promote,
          policy: hookAfter.policy,
          policyDecision: policyBefore.policy,
        });
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/race") {
        const body = await readBody(req, { requireJsonContentType: true });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res);
          return;
        }
        const domain = String(body.domain ?? "");
        const intent = String(body.intent ?? "");
        const params = {
          ...(body.query ? { query: String(body.query) } : {}),
          limit: Number(body.limit ?? 5),
        };
        // Resolve effective blueprint ONCE using exact WebRailRunner project-overlay precedence
        const resolved = resolveEffectiveBlueprint(domain, intent);
        const bp = resolved.blueprint;
        if (!bp) {
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: "Action not found in local registry" }));
          return;
        }
        if (isEffectiveWriteBlueprint(bp, params)) {
          sendJson(res, 400, {
            ok: false,
            errorCode: "STUDIO_WRITE_BLOCKED",
            error: `Studio /api/race only benchmarks read-only actions (blocked write blueprint "${bp.id}").`,
          });
          return;
        }
        // Derive and SSRF-validate the live Playwright baseline URL BEFORE running race execution
        let baselineUrl = `https://${bp.domain}`;
        if (bp.tier2_dom) {
          const gotoStep = bp.tier2_dom.steps.find((s) => s.action === "goto");
          if (gotoStep && gotoStep.action === "goto") {
            const resolved = resolveParams(bp.inputs, params);
            baselineUrl = buildRequestUrl(gotoStep.urlTemplate, undefined, resolved);
          }
        } else if (bp.tier1_http) {
          const resolved = resolveParams(bp.inputs, params);
          baselineUrl = buildRequestUrl(bp.tier1_http.urlTemplate, bp.tier1_http.queryParams, resolved);
        }
        try {
          await assertSafePublicUrl(baselineUrl, { allowLocalhost: false });
        } catch {
          sendJson(res, 400, {
            ok: false,
            errorCode: "SSRF_BLOCKED",
            error: "Private/loopback addresses are blocked by Webrail SSRF protection",
          });
          return;
        }

        const racePolicyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_run",
          domain: bp.domain,
          intent: bp.intent,
          actionKind: "read",
          url: baselineUrl,
          method: bp.tier1_http?.method ?? "GET",
          params,
          cwd: projectDir,
          tracesDir,
        });
        if (!racePolicyBefore.allowed) {
          sendJson(res, 403, {
            ok: false,
            errorCode: "POLICY_BLOCKED",
            policyCode: racePolicyBefore.errorCode ?? "POLICY_DENIED",
            error: racePolicyBefore.error ?? "Blocked by webrail.policy.json.",
            traceId: racePolicyBefore.blockedTrace?.traceId,
            policy: racePolicyBefore.policy,
            policyDecision: racePolicyBefore.policy,
          });
          return;
        }

        // What Chromium is asked to open. A raw JSON endpoint is not a page that a person or a
        // browser-driving agent could start from, so for those actions the browser opens the
        // site itself: its first page load only, which is the least a browser path needs.
        let browserUrl = baselineUrl;
        let browserTargetKind: "action_page" | "site_home" = "action_page";
        const tier1Kind = bp.tier1_http?.responseType;
        const hasDomGoto = Boolean(bp.tier2_dom?.steps.some((st) => st.action === "goto"));
        if (!hasDomGoto && tier1Kind !== "html" && tier1Kind !== "nextdata" && tier1Kind !== "jsonld") {
          const homeUrl = `https://${bp.domain}/`;
          try {
            await assertSafePublicUrl(homeUrl, { allowLocalhost: false });
            browserUrl = homeUrl;
            browserTargetKind = "site_home";
          } catch {
            // Keep the already validated action URL when the site root cannot be used.
          }
        }

        const wantsStream = body.stream === true;
        const raceLimit = Number(body.limit ?? 5);

        // Chromium is started before the clock, so both sides begin with a running process.
        // A cold start is reported on its own and never added to the browser's time.
        let raceColdStartMs = 0;
        try {
          const launch0 = performance.now();
          await getSharedBrowser();
          const launchMs = performance.now() - launch0;
          raceColdStartMs = launchMs >= 40 ? Math.round(launchMs) : 0;
        } catch {
          sendJson(res, 502, {
            ok: false,
            errorCode: "BROWSER_UNAVAILABLE",
            error: "Local Chromium could not be started for the comparison.",
          });
          return;
        }

        const emit = (event: Record<string, unknown>): void => {
          if (wantsStream && !res.writableEnded) res.write(`${JSON.stringify(event)}\n`);
        };
        if (wantsStream) {
          res.writeHead(200, {
            "content-type": "application/x-ndjson; charset=utf-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
          });
          emit({
            type: "start",
            coldStartMs: raceColdStartMs,
            browserTarget: describeRaceTarget(browserUrl),
            browserTargetKind,
          });
        }

        try {
          const racePolicyCheck = buildPolicyChecker();
          // Same start line. The compiled action goes out live over HTTP with the read cache
          // bypassed, while Chromium opens a tab on the same target.
          const webrailPromise = runner
            .run(domain, intent, params, {
              limit: raceLimit,
              noCache: true,
              cwd: projectDir,
              disableProjectOverlay: !resolved.fromProjectOverlay,
              policyCheck: racePolicyCheck,
              writePolicy: { maxWritesPerDay: 0, maxAmountUsdPerDay: 0 },
            })
            .then((r) => {
              emit({ type: "webrail", webrail: r });
              return r;
            });
          const browserPromise = measureBrowserBaseline(browserUrl, {
            policyCheck: racePolicyCheck,
            cwd: projectDir,
          }).then((b) => {
            if (!b.navBlockedReason && !b.policyBlockedReason) {
              emit({
                type: "browser",
                baseline: { ...publicBaseline(b, browserUrl), targetKind: browserTargetKind },
              });
            }
            return b;
          });
          const [webrail, measuredBrowser] = await Promise.all([webrailPromise, browserPromise]);

          if (measuredBrowser.policyBlockedReason) {
            const policyCode =
              /^POLICY_[A-Z0-9_]+/.exec(measuredBrowser.policyBlockedReason)?.[0] ?? "POLICY_DENIED";
            const blocked = {
              ok: false,
              errorCode: "POLICY_BLOCKED",
              policyCode,
              error: measuredBrowser.policyBlockedReason,
            };
            if (wantsStream) {
              emit({ type: "error", ...blocked });
              res.end();
            } else {
              sendJson(res, 403, blocked);
            }
            return;
          }

          if (measuredBrowser.navBlockedReason) {
            const blocked = {
              ok: false,
              errorCode: "SSRF_BLOCKED",
              error: "Private/loopback addresses are blocked by Webrail SSRF protection",
            };
            if (wantsStream) {
              emit({ type: "error", ...blocked });
              res.end();
            } else {
              sendJson(res, 400, blocked);
            }
            return;
          }

          const baselineMs = measuredBrowser.latencyMs;
          // Check cache/idempotentReplay BEFORE fromVcrReplay so replay followers never double-credit
          const raceTraceMode =
            webrail.fromCache || webrail.idempotentReplay
              ? "cache"
              : webrail.fromVcrReplay
                ? "replay"
                : webrail.dryRun
                  ? "dry_run"
                  : webrail.mode === "direct" || webrail.mode === "browser" || webrail.mode === "healed"
                    ? webrail.mode
                    : "failed";
          const raceEstMode = raceTraceMode === "replay" ? "direct" : raceTraceMode;
          const recorded = estimateRunSavings({
            mode: raceEstMode,
            latencyMs: webrail.latencyMs,
            ok: webrail.ok,
            vcrReplay: raceTraceMode === "replay",
          });
          let finalEstimate = recorded;
          if (measuredBrowser.ok) {
            finalEstimate = estimateRunSavings({
              mode: raceEstMode,
              latencyMs: webrail.latencyMs,
              ok: webrail.ok,
              vcrReplay: raceTraceMode === "replay",
              measuredBrowserMs: baselineMs,
              measuredBrowserTokens: measuredBrowser.agentInputTokens,
            });
            if (webrail.ok && recorded.counted && finalEstimate.counted) {
              // The run was already counted with default assumptions; swap in the measured browser.
              reviseLocalSavings(recorded, finalEstimate);
              const trace = runner.ledger
                .listTraces(8)
                .find((t) => t.blueprintId === webrail.blueprintId && t.latencyMs === webrail.latencyMs);
              if (trace) rememberTraceSavings(trace.traceId, finalEstimate);
            }
          }
          const savings = toSavingsPayload(finalEstimate, webrail.estimatedCostUsd);
          const raceHook = RuntimeHook.afterAction({
            frontDoor: "studio_run",
            ok: webrail.ok,
            actionKind: "read",
            mode: raceTraceMode,
            domain: bp.domain,
            authenticated: webrail.authenticated,
            intent: bp.intent,
            blueprint: bp,
            blueprintId: webrail.blueprintId,
            blueprintVersion: webrail.version,
            url: baselineUrl,
            method: bp.tier1_http?.method ?? "GET",
            params,
            latencyMs: webrail.latencyMs,
            itemCount: webrail.items.length,
            output: { items: webrail.items.slice(0, 20) },
            error: webrail.error,
            policy: racePolicyBefore.policy,
            measuredBrowserMs: measuredBrowser.ok ? baselineMs : undefined,
            rawHtmlTokens: measuredBrowser.ok ? measuredBrowser.agentInputTokens : undefined,
            webrailUsd: webrail.estimatedCostUsd,
            statsAlreadyRecorded: true,
            cwd: projectDir,
            tracesDir,
          });
          if (measuredBrowser.ok && raceHook.persisted) {
            RuntimeHook.updateTraceSavings(raceHook.traceId, finalEstimate, {
              cwd: projectDir,
              tracesDir,
              webrailUsd: webrail.estimatedCostUsd,
            });
          }
          const speedup =
            measuredBrowser.ok && webrail.latencyMs > 0
              ? `${(baselineMs / webrail.latencyMs).toFixed(1)}x faster`
              : "N/A";
          const payload = {
            baseline: {
              ...publicBaseline(measuredBrowser, browserUrl),
              targetKind: browserTargetKind,
              coldStartMs: raceColdStartMs || measuredBrowser.coldStartMs,
              estInputTokens: finalEstimate.browserTokens,
              estCostUsd: finalEstimate.browserUsd,
            },
            webrail,
            speedup,
            costSavings: `${savings.savedPct.toFixed(1)}%`,
            savings,
            traceId: raceHook.traceId,
            persisted: raceHook.persisted,
            tracePersisted: raceHook.persisted,
            replayCommand: raceHook.replayCommand,
            promote: raceHook.promote,
            policy: raceHook.policy,
          };
          if (wantsStream) {
            emit({ type: "result", ...payload });
            res.end();
          } else {
            sendJson(res, 200, payload);
          }
        } catch (err) {
          if (!wantsStream) throw err;
          emit({ type: "error", ok: false, errorCode: "RACE_FAILED", error: "The comparison did not complete." });
          res.end();
        }
        return;
      }

      if (req.method === "POST" && urlObj.pathname === "/api/demo-heal") {
        await readBody(req, { requireJsonContentType: true, maxBytes: 16 * 1024 });
        if (isStudioOffline()) {
          sendStudioOfflineBlocked(res);
          return;
        }
        const healPolicyBefore = RuntimeHook.beforeAction({
          frontDoor: "studio_run",
          domain: "ap402.local",
          intent: "list_invoices",
          actionKind: "read",
          method: "GET",
          cwd: projectDir,
          tracesDir,
        });
        if (!healPolicyBefore.allowed) {
          sendPolicyBlocked(res, healPolicyBefore);
          return;
        }
        sendJson(res, 200, { ...(await healDemo.run(boundPort)) });
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
    } catch (err) {
      if (err instanceof StudioBodyError) {
        sendJson(res, err.status, { ok: false, error: err.message });
        return;
      }
      sendJson(res, 500, {
        ok: false,
        error: "Internal error",
      });
    }
  });

  return {
    server,
    launchToken,
    start: () =>
      new Promise<{ url: string; launchUrl: string; port: number }>((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, "127.0.0.1", () => {
          const addr = server.address();
          const actual = typeof addr === "object" && addr ? addr.port : port;
          boundPort = actual;
          const url = `http://127.0.0.1:${actual}`;
          resolve({ url, launchUrl: `${url}/?token=${launchToken}`, port: actual });
        });
      }),
    stop: async () => {
      await new Promise<void>((resolve) => {
        if (!server.listening) {
          resolve();
          return;
        }
        server.close(() => resolve());
        server.closeIdleConnections?.();
        server.closeAllConnections?.();
      });
      await closeSharedBrowser().catch(() => {});
    },
  };
}

/* ------------------------------------------------------------------ */
/* Shared measurement helpers                                          */
/* ------------------------------------------------------------------ */

interface StudioRawPreview {
  bytes: number;
  chars: number;
  tokens: number;
  excerpt: string;
  truncated: boolean;
  contentType: string;
}

type StudioSavingsPayload = RunSavingsPayload;

function toSavingsPayload(est: RunSavingsEstimate, webrailUsd = 0): StudioSavingsPayload {
  return toRunSavingsPayload(est, webrailUsd);
}

/** Per-run estimate for a stored trace, by the same model that feeds the lifetime totals. */
function estimateTraceSavings(t: { mode: string; ok: boolean; latencyMs: number }): RunSavingsEstimate {
  // Keep mode === "cache" uncounted ($0.00 saved); never convert cache to direct!
  return estimateRunSavings({
    mode: t.mode === "replay" ? "direct" : t.mode,
    latencyMs: t.latencyMs,
    ok: t.ok,
    vcrReplay: t.mode === "replay",
  });
}

const RAW_PREVIEW_CHARS = 24_000;

/**
 * Raw markup of the page exactly as the origin served it, for display next to the
 * structured result. Same guarded fetch as the inspector itself (robots respected,
 * resolved address pinned, policy evaluated on redirects), and identical concurrent requests share one round trip.
 */
async function fetchRawHtmlPreview(
  targetUrl: string,
  policyCheck?: (url: string, actionKind: "read" | "write") => void,
): Promise<StudioRawPreview | null> {
  const url = normalizeUserInputUrl(targetUrl, { allowLocalhost: false });
  const deadlineAt = Date.now() + 10_000;
  const robots = await checkRobotsAllowed(url, {
    timeoutMs: 4_000,
    deadlineAt,
    allowLocalhost: false,
    policyCheck,
  });
  if (!robots.allowed) return null;
  const res = await fetchPinnedPublicHttp({
    url,
    timeoutMs: Math.max(1, deadlineAt - Date.now()),
    deadlineAt,
    maxBytes: 2 * 1024 * 1024,
    allowLocalhost: false,
    coalesce: true,
    respectRobotsOnRedirect: true,
    policyCheck,
  });
  const body = typeof res.body === "string" ? res.body : "";
  if (!body) return null;
  return {
    bytes: Buffer.byteLength(body, "utf-8"),
    chars: body.length,
    tokens: estimateTokens(body),
    excerpt: body.slice(0, RAW_PREVIEW_CHARS),
    truncated: body.length > RAW_PREVIEW_CHARS,
    contentType: String(res.headers["content-type"] ?? ""),
  };
}

async function readRawBody(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const c of req) {
    const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
    total += buf.byteLength;
    if (total > maxBytes) throw new StudioBodyError(413, "Request body too large");
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf-8");
}

function describeRaceTarget(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const text = `${u.host}${u.pathname}${u.search}`;
    return text.length > 120 ? `${text.slice(0, 117)}...` : text;
  } catch {
    return "";
  }
}

interface BrowserBaselineResult {
  ok: boolean;
  navBlockedReason: string | null;
  policyBlockedReason: string | null;
  error?: string;
  /** Tab open + navigation until the load event + reading the DOM, with Chromium already running. */
  latencyMs: number;
  /** Time to start the Chromium process when it was not running yet. Reported separately. */
  coldStartMs: number;
  openMs: number;
  navMs: number;
  readMs: number;
  loadTimedOut: boolean;
  textTokens: number | null;
  domTokens: number | null;
  htmlBytes: number | null;
  /** Size of the accessibility snapshot Chromium produces for AI agents, in tokens. */
  snapshotTokens: number | null;
  /**
   * What a browser-driving agent is handed to read for this page: the accessibility
   * snapshot (visible text when no snapshot could be taken) plus a fixed 2,500-token
   * prompt allowance, bounded at 200,000.
   */
  agentInputTokens: number | undefined;
  ramMb: number | null;
}

function publicBaseline(b: BrowserBaselineResult, targetUrl: string): Record<string, unknown> {
  return {
    ok: b.ok,
    failed: !b.ok,
    ...(b.error ? { error: b.error } : {}),
    latencyMs: b.latencyMs,
    coldStartMs: b.coldStartMs,
    steps: [
      { label: "Open tab", ms: b.openMs },
      { label: "Load page", ms: b.navMs },
      { label: "Read DOM", ms: b.readMs },
    ],
    loadTimedOut: b.loadTimedOut,
    textTokens: b.textTokens,
    domTokens: b.domTokens,
    snapshotTokens: b.snapshotTokens,
    agentInputTokens: b.agentInputTokens ?? null,
    htmlBytes: b.htmlBytes,
    ramMb: b.ramMb,
    target: describeRaceTarget(targetUrl),
  };
}

/**
 * Shown as "typical, est." for one headless Chromium with a single tab until this
 * process has measured the real figure, after which the measured one is used.
 */
const TYPICAL_CHROMIUM_RSS_MB = DEFAULT_BROWSER_RAM_MB;
let lastChromiumRssMb: number | null = null;

/** Resident memory of every Chromium process right now, in MB. Null where it cannot be read. */
async function measureChromiumRssMb(browser: Browser): Promise<number | null> {
  if (process.platform === "win32") return null;
  const session = await browser.newBrowserCDPSession();
  try {
    const info = (await session.send("SystemInfo.getProcessInfo")) as {
      processInfo?: Array<{ id?: number }>;
    };
    const pids = (info.processInfo ?? [])
      .map((p) => Number(p.id))
      .filter((n) => Number.isInteger(n) && n > 0);
    if (pids.length === 0) return null;
    const stdout = await new Promise<string>((resolve, reject) => {
      execFile("ps", ["-o", "rss=", "-p", pids.join(",")], { timeout: 1500 }, (err, out) => {
        if (err && !out) reject(err);
        else resolve(String(out ?? ""));
      });
    });
    const kb = stdout
      .split("\n")
      .map((l) => Number(l.trim()))
      .filter((n) => Number.isFinite(n) && n > 0)
      .reduce((a, n) => a + n, 0);
    return kb > 0 ? Math.round(kb / 1024) : null;
  } finally {
    await session.detach().catch(() => {});
  }
}

/**
 * Loads one public URL in local headless Chromium and times it. Nothing is padded:
 * the clock runs from opening a tab to the load event plus one DOM read.
 */
async function measureBrowserBaseline(
  targetUrl: string,
  opts?: {
    policyCheck?: (url: string, actionKind: "read" | "write") => void;
    cwd?: string;
  },
): Promise<BrowserBaselineResult> {
  const out: BrowserBaselineResult = {
    ok: false,
    navBlockedReason: null,
    policyBlockedReason: null,
    latencyMs: 0,
    coldStartMs: 0,
    openMs: 0,
    navMs: 0,
    readMs: 0,
    loadTimedOut: false,
    textTokens: null,
    domTokens: null,
    htmlBytes: null,
    snapshotTokens: null,
    agentInputTokens: undefined,
    ramMb: null,
  };
  let browser: Browser;
  try {
    const launch0 = performance.now();
    browser = await getSharedBrowser();
    const launchMs = performance.now() - launch0;
    out.coldStartMs = launchMs >= 40 ? Math.round(launchMs) : 0;
  } catch {
    out.error = "Local Chromium could not be started.";
    return out;
  }

  const t0 = performance.now();
  let ctx: BrowserContext | null = null;
  let ssrfGuard: { dispose: () => void } | null = null;
  try {
    ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    ssrfGuard = await installPageSsrfGuards(page, {
      allowLocalhost: false,
      isolatedContext: true,
      allowSafePopups: false,
      policyCheck: opts?.policyCheck,
      cwd: opts?.cwd,
      onNavigationBlock: (reason) => {
        if (/POLICY_[A-Z0-9_]+/i.test(reason)) {
          out.policyBlockedReason = reason;
        } else {
          out.navBlockedReason = reason;
        }
      },
    });
    out.openMs = Math.round(performance.now() - t0);

    const nav0 = performance.now();
    try {
      await page.goto(targetUrl, { waitUntil: "load", timeout: 15_000 });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (out.policyBlockedReason) {
        return out;
      }
      if (/^POLICY_[A-Z0-9_]+:/i.test(msg)) {
        out.policyBlockedReason = msg;
      } else if (!out.navBlockedReason && /ssrf|blocked|private|loopback|metadata|err_blocked_by_client/i.test(msg)) {
        out.navBlockedReason = msg;
      } else if (/timeout/i.test(msg)) {
        out.loadTimedOut = true;
      } else if (!out.navBlockedReason) {
        throw err;
      }
    }
    out.navMs = Math.round(performance.now() - nav0);
    if (out.policyBlockedReason || out.navBlockedReason) return out;

    const finalUrl = page.url();
    if (finalUrl && finalUrl !== "about:blank") {
      if (opts?.policyCheck) {
        try {
          opts.policyCheck(finalUrl, "read");
        } catch (err) {
          out.policyBlockedReason =
            err instanceof Error ? err.message : "POLICY_DOMAIN_DENIED: Blocked by webrail.policy.json.";
          return out;
        }
      }
      try {
        await assertSafePublicUrl(finalUrl, { allowLocalhost: false });
      } catch (err) {
        out.navBlockedReason = err instanceof Error ? err.message : "Private/loopback redirect blocked";
        return out;
      }
    }

    const read0 = performance.now();
    const dom = await page
      .evaluate(() => ({
        text: (document.body?.innerText ?? "").length,
        html: document.documentElement?.outerHTML?.length ?? 0,
      }))
      .catch(() => null);
    out.readMs = Math.round(performance.now() - read0);
    out.latencyMs = Math.max(1, Math.round(performance.now() - t0));

    if (dom) {
      out.textTokens = Math.round(dom.text / 4);
      out.domTokens = Math.round(dom.html / 4);
      out.htmlBytes = dom.html;
    }
    // Taken after the clock has stopped, so reading the page costs the browser nothing here.
    const snapshot = await page.ariaSnapshot({ mode: "ai", timeout: 6_000 }).catch(() => null);
    if (typeof snapshot === "string" && snapshot.length > 0) {
      out.snapshotTokens = estimateTokens(snapshot);
    }
    const readTokens = out.snapshotTokens ?? out.textTokens;
    if (readTokens !== null) {
      out.agentInputTokens = Math.min(readTokens + 2500, 200_000);
    }
    // Memory is read after the clock has stopped, while the tab is still open.
    out.ramMb = await measureChromiumRssMb(browser).catch(() => null);
    if (out.ramMb) lastChromiumRssMb = out.ramMb;
    out.ok = true;
    return out;
  } catch (err) {
    out.latencyMs = Math.max(1, Math.round(performance.now() - t0));
    if (!out.navBlockedReason) {
      out.error = "Chromium could not load the page.";
    }
    void err;
    return out;
  } finally {
    try {
      ssrfGuard?.dispose();
    } catch {
      // ignore dispose errors
    }
    await ctx?.close().catch(() => {});
  }
}

interface Ap402Measured {
  kind: "browser" | "http";
  ok: boolean;
  totalMs: number;
  steps: Array<{ label: string; ms: number }>;
  target: string;
  coldStartMs?: number;
  screenshot?: string;
  error?: string;
}

type Ap402FieldValues = Record<(typeof AP402_FORM_FIELDS)[number], string>;

function round1(n: number): number {
  return Number(n.toFixed(1));
}

/** Run 1: a real local Chromium tab opens the sandbox portal form, fills it and submits it. */
async function measureAp402BrowserRun(
  port: number,
  runToken: string,
  fields: Ap402FieldValues,
): Promise<Ap402Measured> {
  const steps: Array<{ label: string; ms: number }> = [];
  const target = `127.0.0.1:${port}${AP402_PORTAL_PATH}`;
  let coldStartMs = 0;
  let ctx: BrowserContext | null = null;
  try {
    const launch0 = performance.now();
    const browser = await getSharedBrowser();
    const launchMs = performance.now() - launch0;
    coldStartMs = launchMs >= 40 ? Math.round(launchMs) : 0;

    let t = performance.now();
    ctx = await browser.newContext({ viewport: { width: 1000, height: 540 } });
    const page = await ctx.newPage();
    await page.goto(`http://127.0.0.1:${port}${AP402_PORTAL_PATH}?run=${runToken}`, {
      waitUntil: "load",
      timeout: 10_000,
    });
    steps.push({ label: "Open portal form", ms: round1(performance.now() - t) });

    t = performance.now();
    for (const name of AP402_FORM_FIELDS) {
      await page.fill(`#f_${name}`, fields[name]);
    }
    steps.push({ label: "Fill 6 fields", ms: round1(performance.now() - t) });

    // Taken between timed steps, so the picture costs the browser nothing on the clock.
    const shot = await page.screenshot({ type: "jpeg", quality: 70 }).catch(() => null);

    t = performance.now();
    await Promise.all([
      page.waitForSelector("#ap402Outcome", { timeout: 10_000 }),
      page.click("#ap402Submit"),
    ]);
    steps.push({ label: "Submit and read receipt", ms: round1(performance.now() - t) });

    const totalMs = Math.max(1, Math.round(steps.reduce((a, s) => a + s.ms, 0)));
    return {
      kind: "browser",
      ok: true,
      totalMs,
      steps,
      target,
      coldStartMs,
      ...(shot ? { screenshot: `data:image/jpeg;base64,${shot.toString("base64")}` } : {}),
    };
  } catch {
    return {
      kind: "browser",
      ok: false,
      totalMs: 0,
      steps,
      target,
      coldStartMs,
      error: "Local Chromium did not complete the form run, so Run 1 was not timed.",
    };
  } finally {
    await ctx?.close().catch(() => {});
  }
}

function loopbackRequest(
  port: number,
  method: "GET" | "POST",
  reqPath: string,
  formBody?: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: reqPath,
        agent: false,
        timeout: 5_000,
        headers: {
          host: `127.0.0.1:${port}`,
          ...(formBody !== undefined
            ? {
                "content-type": "application/x-www-form-urlencoded",
                "content-length": Buffer.byteLength(formBody),
              }
            : {}),
        },
      },
      (resp) => {
        const chunks: Buffer[] = [];
        resp.on("data", (c: Buffer) => chunks.push(c));
        resp.on("end", () =>
          resolve({ status: resp.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf-8") }),
        );
        resp.on("error", reject);
      },
    );
    req.on("timeout", () => req.destroy(new Error("loopback request timed out")));
    req.on("error", reject);
    if (formBody !== undefined) req.write(formBody);
    req.end();
  });
}

/** Run 2+: the same portal endpoint, reached with two plain HTTP requests and no browser. */
async function measureAp402HttpRun(
  port: number,
  runToken: string,
  fields: Ap402FieldValues,
): Promise<Ap402Measured> {
  const steps: Array<{ label: string; ms: number }> = [];
  const target = `127.0.0.1:${port}${AP402_PORTAL_PATH}`;
  try {
    let t = performance.now();
    const pre = await loopbackRequest(port, "GET", `${AP402_PORTAL_PATH}?run=${runToken}`);
    const csrf = extractAp402CsrfFromHtml(pre.body);
    steps.push({ label: "GET form token", ms: round1(performance.now() - t) });
    if (pre.status !== 200 || !csrf) throw new Error("pre-flight failed");

    t = performance.now();
    const form = new URLSearchParams({ csrf, run: runToken, ...fields }).toString();
    await loopbackRequest(port, "POST", AP402_PORTAL_PATH, form);
    steps.push({ label: "POST invoice", ms: round1(performance.now() - t) });

    const totalMs = Math.max(0.1, round1(steps.reduce((a, s) => a + s.ms, 0)));
    return { kind: "http", ok: true, totalMs, steps, target };
  } catch {
    return {
      kind: "http",
      ok: false,
      totalMs: 0,
      steps,
      target,
      error: "The direct HTTP round trip did not complete, so Run 2 was not timed.",
    };
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.WEBRAIL_STUDIO_PORT ?? 8788);
  const studio = createStudioServer(DEFAULT_BLUEPRINTS_DIR, port);
  const started = await studio.start();
  console.log(`webrail studio running locally at ${started.launchUrl}`);
  let stopping = false;
  const shutdown = () => {
    if (stopping) return;
    stopping = true;
    const hardTimer = setTimeout(() => process.exit(0), 2000);
    hardTimer.unref();
    void studio.stop().finally(() => {
      clearTimeout(hardTimer);
      process.exit(0);
    });
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}
